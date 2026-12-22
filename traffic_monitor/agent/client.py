"""OpenAI-compatible chat and native tool-calling client."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from ..config import LlmConfig, load_project_env
from ..observability import record_llm_request


class LlmError(RuntimeError):
    pass


class LlmTruncatedError(LlmError):
    """The provider exhausted the completion budget before final output."""


class LlmHttpError(LlmError):
    def __init__(
        self,
        status_code: int,
        detail: str,
        *,
        retry_after: str | None = None,
    ):
        super().__init__(f"HTTP {status_code}: {detail}")
        self.status_code = status_code
        self.retry_after = retry_after


@dataclass(slots=True)
class LlmResponse:
    content: str
    usage: dict[str, Any] = field(default_factory=dict)
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    finish_reason: str | None = None
    message: dict[str, Any] = field(default_factory=dict)


class LlmClient:
    def __init__(self, config: LlmConfig):
        self.config = config
        load_project_env()
        missing = []
        if not config.base_url.strip():
            missing.append("LLM_API_BASE")
        if not config.model.strip():
            missing.append("LLM_MODEL")
        if missing:
            raise LlmError(
                "模型 API 配置不完整，请在 .env 中设置：" + "、".join(missing)
            )
        self.base_url = config.base_url.rstrip("/")
        self._unavailable_until = 0.0
        self._last_transport_error = ""

    def _endpoint(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        return self.base_url + "/chat/completions"

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        api_key = os.getenv(self.config.api_key_env, "").strip()
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        return headers

    def _proxy_for(self, endpoint: str) -> str | None:
        if not self.config.trust_env:
            return None
        host = (urlsplit(endpoint).hostname or "").lower()
        if host in {"localhost", "127.0.0.1", "::1"}:
            return None
        return (
            os.getenv("HTTPS_PROXY")
            or os.getenv("HTTP_PROXY")
            or os.getenv("ALL_PROXY")
            or None
        )

    def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        response_format: bool = True,
    ) -> LlmResponse:
        if time.time() < self._unavailable_until:
            raise LlmError(self._last_transport_error or "模型 API 暂不可达")
        use_response_format = response_format
        retries_left = max(0, self.config.max_retries)
        while True:
            started = time.perf_counter()
            try:
                response = self._post(
                    messages,
                    tools=tools,
                    response_format=use_response_format,
                )
                record_llm_request(
                    self.config.model,
                    "ok",
                    time.perf_counter() - started,
                    response.usage,
                )
                return response
            except LlmError as exc:
                message = str(exc)
                status = (
                    "truncated"
                    if isinstance(exc, LlmTruncatedError)
                    else "unreachable"
                    if message.startswith("API 不可达")
                    else "http_error"
                    if message.startswith("HTTP ")
                    else "invalid_response"
                )
                record_llm_request(
                    self.config.model,
                    status,
                    time.perf_counter() - started,
                )
                if isinstance(exc, LlmHttpError):
                    if exc.status_code == 400 and use_response_format:
                        use_response_format = False
                        continue
                    if (
                        exc.status_code == 429 or exc.status_code >= 500
                    ) and retries_left > 0:
                        retries_left -= 1
                        try:
                            delay = float(exc.retry_after or "")
                        except ValueError:
                            delay = 0.5
                        time.sleep(min(5.0, max(0.05, delay)))
                        continue
                if message.startswith("API 不可达"):
                    self._unavailable_until = time.time() + 15.0
                    self._last_transport_error = message
                    raise
                if "HTTP 400" in message and use_response_format:
                    use_response_format = False
                    continue
                if "返回了空内容" in message:
                    if use_response_format:
                        use_response_format = False
                        continue
                    if retries_left > 0:
                        retries_left -= 1
                        time.sleep(0.25)
                        continue
                raise

    def chat(self, messages: list[dict[str, Any]]) -> tuple[str, dict[str, Any]]:
        response = self.complete(messages)
        if not response.content:
            raise LlmError("API 返回了空内容")
        return response.content, response.usage

    def _post(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None,
        response_format: bool,
    ) -> LlmResponse:
        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
        }
        if response_format:
            payload["response_format"] = {"type": "json_object"}
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        if self.config.extra_body:
            payload.update(self.config.extra_body)

        try:
            with httpx.Client(
                timeout=self.config.timeout_seconds,
                trust_env=False,
                proxy=self._proxy_for(self._endpoint()),
            ) as client:
                response = client.post(
                    self._endpoint(),
                    headers=self._headers(),
                    json=payload,
                )
        except (httpx.HTTPError, OSError) as exc:
            raise LlmError(f"API 不可达：{exc}") from exc

        if response.status_code >= 400:
            detail = response.text[:800]
            raise LlmHttpError(
                response.status_code,
                detail,
                retry_after=response.headers.get("Retry-After"),
            )
        try:
            data = response.json()
            choice = data["choices"][0]
            message = choice["message"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LlmError(f"API 响应格式异常：{response.text[:500]!r}") from exc

        content = message.get("content")
        if isinstance(content, list):
            content = "".join(
                part.get("text", "") if isinstance(part, dict) else str(part)
                for part in content
            )
        content = content.strip() if isinstance(content, str) else ""
        tool_calls = message.get("tool_calls") or []
        finish_reason = choice.get("finish_reason")
        usage = data.get("usage", {})
        if finish_reason == "length":
            details = usage.get("completion_tokens_details", {})
            raise LlmTruncatedError(
                "模型输出预算耗尽（finish_reason=length，"
                f"completion_tokens={usage.get('completion_tokens', '?')}，"
                f"reasoning_tokens={details.get('reasoning_tokens', 0)}）。"
                "请在 .env 提高 LLM_MAX_TOKENS。"
            )
        if not content and not tool_calls:
            reasoning = message.get("reasoning_content") or message.get("reasoning")
            if reasoning:
                raise LlmTruncatedError(
                    "模型只返回了推理过程而未返回最终回答，"
                    "请在 .env 提高 LLM_MAX_TOKENS。"
                )
            raise LlmError("API 返回了空内容")
        return LlmResponse(
            content=content,
            usage=usage,
            tool_calls=tool_calls,
            finish_reason=finish_reason,
            message=message,
        )
