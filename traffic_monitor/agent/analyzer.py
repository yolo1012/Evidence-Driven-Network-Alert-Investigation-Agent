"""Queueable one-shot LLM workflow with validation and safe fallback."""

from __future__ import annotations

import hashlib
import json
import logging
import queue
import re
import threading
import time
from pathlib import Path
from typing import Any

from ..config import LlmConfig
from ..storage.sqlite_store import EventStore
from .client import LlmClient
from .prompts import SYSTEM_PROMPT, build_user_prompt
from .schema import fallback_verdict, parse_json_object, validate_verdict

logger = logging.getLogger(__name__)

PROMPT_VERSION = "traffic-triage-v1"


class LlmAnalyzer:
    def __init__(
        self,
        store: EventStore,
        client: LlmClient,
        config: LlmConfig,
    ):
        self.store = store
        self.client = client
        self.config = config
        self.assets = self._load_assets(config.assets)
        self.runbook = self._load_text(config.runbook)

    @staticmethod
    def _load_assets(path: str | None) -> dict[str, Any]:
        if not path:
            return {}
        target = Path(path)
        if not target.is_file():
            return {}
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    @staticmethod
    def _load_text(path: str | None) -> str:
        if not path:
            return ""
        target = Path(path)
        if not target.is_file():
            return ""
        try:
            return target.read_text(encoding="utf-8")
        except OSError:
            return ""

    def _asset(self, ip: str, role: str) -> dict[str, Any]:
        item = self.assets.get(ip)
        value = dict(item) if isinstance(item, dict) else {"known": False}
        return {"ref": f"asset:{role}:{ip}", "ip": ip, **value}

    def _runbook_section(self, topic: str) -> str:
        if not self.runbook:
            return ""
        pattern = re.compile(
            rf"^##\s+[^\n]*{re.escape(topic)}[^\n]*$",
            re.IGNORECASE | re.MULTILINE,
        )
        match = pattern.search(self.runbook)
        if not match:
            return self.runbook[:3000]
        next_heading = re.search(
            r"^##\s+", self.runbook[match.end() :], re.MULTILINE
        )
        end = match.end() + next_heading.start() if next_heading else len(self.runbook)
        return self.runbook[match.start() : end][:3000]

    def _context(self, event: dict[str, Any]) -> dict[str, Any]:
        event_id = event["event_id"]
        candidates = self.store.search_by_ip(
            event["src_ip"], limit=self.config.max_history_events + 1
        )
        candidates += self.store.search_by_ip(
            event["dst_ip"], limit=self.config.max_history_events + 1
        )
        history: list[dict[str, Any]] = []
        seen: set[str] = set()
        for item in candidates:
            item_id = item["event_id"]
            if item_id == event_id or item_id in seen:
                continue
            seen.add(item_id)
            history.append(
                {
                    "ref": f"history:{item_id}",
                    "event_id": item_id,
                    "category": item["category"],
                    "sub_type": item["sub_type"],
                    "src_ip": item["src_ip"],
                    "dst_ip": item["dst_ip"],
                    "start_time": item["start_time"],
                    "severity": item["severity"],
                }
            )
            if len(history) >= self.config.max_history_events:
                break

        section = self._runbook_section(event["category"])
        return {
            "event": {"ref": f"event:{event_id}", **event},
            "recent_events": history,
            "assets": {
                "src": self._asset(event["src_ip"], "src"),
                "dst": self._asset(event["dst_ip"], "dst"),
            },
            "runbook": {
                "ref": f"runbook:{event['category']}",
                "available": bool(section),
                "text": section,
            },
        }

    @staticmethod
    def _allowed_refs(context: dict[str, Any]) -> set[str]:
        refs = {context["event"]["ref"], context["runbook"]["ref"]}
        refs.update(item["ref"] for item in context["recent_events"])
        refs.update(item["ref"] for item in context["assets"].values())
        return refs

    def process(self, event_id: str) -> dict[str, Any] | None:
        event = self.store.get_event(event_id)
        if event is None:
            return None
        existing = self.store.find_assessment_by_event(event_id)
        if existing is not None:
            return existing

        context = self._context(event)
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": build_user_prompt(context)},
        ]
        raw_response = ""
        usage: dict[str, Any] = {}
        verdict: dict[str, Any] | None = None
        error = ""
        attempts = 0
        allowed_refs = self._allowed_refs(context)

        for attempt in range(max(0, self.config.max_retries) + 1):
            attempts = attempt + 1
            try:
                raw_response, usage = self.client.chat(messages)
                candidate = parse_json_object(raw_response)
                errors = validate_verdict(candidate)
                if not errors:
                    unknown = [
                        ref
                        for ref in candidate["evidence_refs"]
                        if ref not in allowed_refs
                    ]
                    if unknown:
                        errors.append("引用了上下文中不存在的证据：" + "、".join(unknown))
                if not errors:
                    verdict = candidate
                    break
                error = "模型输出不合法：" + "；".join(errors)
                if attempt < self.config.max_retries:
                    messages.extend(
                        [
                            {"role": "assistant", "content": raw_response[:4000]},
                            {
                                "role": "user",
                                "content": f"上次输出未通过校验：{error}。请修正后只输出 JSON。",
                            },
                        ]
                    )
            except Exception as exc:
                error = f"模型 API 调用失败：{exc}"
                logger.warning("事件 %s 的模型调用失败：%s", event_id, exc)
                break

        fallback = verdict is None
        if verdict is None:
            verdict = fallback_verdict(event, error)

        assessment_id = (
            "ASM-"
            + time.strftime("%Y%m%d")
            + "-"
            + hashlib.sha1(event_id.encode("utf-8")).hexdigest()[:8].upper()
        )
        assessment = {
            "assessment_id": assessment_id,
            "event_id": event_id,
            "created_at": time.time(),
            **verdict,
            "model": self.config.model,
            "prompt_version": PROMPT_VERSION,
            "raw_response": raw_response,
            "fallback": fallback,
            "error": error[:1000],
            "usage": usage,
            "attempts": attempts,
        }
        self.store.insert_assessment(assessment)
        return self.store.get_assessment(assessment_id)


class AgentWorker:
    def __init__(self, analyzer: LlmAnalyzer, max_queue: int = 1000):
        self.analyzer = analyzer
        self.queue: queue.Queue[str | None] = queue.Queue(maxsize=max(1, max_queue))
        self.dropped = 0
        self._pending = 0
        self._lock = threading.Lock()
        self._thread = threading.Thread(
            target=self._run, name="traffic-llm", daemon=True
        )
        self._thread.start()

    def submit(self, event_id: str) -> None:
        with self._lock:
            self._pending += 1
        try:
            self.queue.put_nowait(event_id)
        except queue.Full:
            with self._lock:
                self._pending -= 1
            self.dropped += 1

    def _run(self) -> None:
        while True:
            event_id = self.queue.get()
            if event_id is None:
                return
            try:
                self.analyzer.process(event_id)
            except Exception:
                logger.exception("事件 %s 的研判任务失败", event_id)
            finally:
                with self._lock:
                    self._pending = max(0, self._pending - 1)

    def wait_idle(self, timeout: float = 30.0) -> bool:
        deadline = time.time() + max(0.0, timeout)
        while time.time() < deadline:
            with self._lock:
                pending = self._pending
            if pending == 0:
                return True
            time.sleep(0.05)
        return False

    def close(self) -> None:
        try:
            self.queue.put_nowait(None)
        except queue.Full:
            try:
                self.queue.get_nowait()
                self.queue.task_done()
                self.queue.put_nowait(None)
            except queue.Empty:
                pass
        self._thread.join(timeout=10)
