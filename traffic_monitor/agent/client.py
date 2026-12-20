"""Minimal OpenAI-compatible chat-completions client using the standard library."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any

from ..config import LlmConfig, load_project_env


class LlmError(RuntimeError):
    pass


class LlmClient:
    def __init__(self, config: LlmConfig):
        self.config = config
        load_project_env()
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

    def chat(self, messages: list[dict[str, str]]) -> tuple[str, dict[str, Any]]:
        if time.time() < self._unavailable_until:
            raise LlmError(self._last_transport_error or "模型 API 暂不可达")
        try:
            return self._post(messages, response_format=True)
        except LlmError as exc:
            message = str(exc)
            if message.startswith("API 不可达"):
                self._unavailable_until = time.time() + 15.0
                self._last_transport_error = message
                raise
            # Not every OpenAI-compatible provider supports response_format.
            # The prompt already requires a single JSON object, so retry once.
            if "HTTP 400" in message:
                return self._post(messages, response_format=False)
            raise

    def _post(
        self, messages: list[dict[str, str]], *, response_format: bool
    ) -> tuple[str, dict[str, Any]]:
        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
        }
        if response_format:
            payload["response_format"] = {"type": "json_object"}

        request = urllib.request.Request(
            self._endpoint(),
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers=self._headers(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(
                request, timeout=self.config.timeout_seconds
            ) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read()[:800].decode("utf-8", errors="replace")
            raise LlmError(f"HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise LlmError(f"API 不可达：{exc}") from exc

        try:
            data = json.loads(raw)
            content = data["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LlmError(f"API 响应格式异常：{raw[:500]!r}") from exc

        if isinstance(content, list):
            content = "".join(
                part.get("text", "") if isinstance(part, dict) else str(part)
                for part in content
            )
        if not isinstance(content, str) or not content.strip():
            raise LlmError("API 返回了空内容")
        return content, data.get("usage", {})
