"""Connect capture, detection, persistence and asynchronous LLM triage."""

from __future__ import annotations

import json
import logging
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any

from .agent.analyzer import AgentWorker, LlmAnalyzer
from .agent.client import LlmClient
from .capture.base import PacketSource
from .config import Config
from .detection.engine import DetectionEngine
from .models import Event
from .storage.sqlite_store import EventStore

logger = logging.getLogger(__name__)


class Runtime:
    def __init__(self, config: Config):
        self.config = config
        self.store = EventStore(config.storage.database)
        self.engine = DetectionEngine(config)
        self.analyzer: LlmAnalyzer | None = None
        self.agent_worker: AgentWorker | None = None
        if config.llm.enabled:
            self.analyzer = LlmAnalyzer(
                self.store, LlmClient(config.llm), config.llm
            )
            self.agent_worker = AgentWorker(self.analyzer)

        self._alerts_lock = threading.Lock()
        self._alerts_path = config.storage.alerts_jsonl
        if self._alerts_path:
            parent = Path(self._alerts_path).parent
            if str(parent) not in ("", "."):
                parent.mkdir(parents=True, exist_ok=True)
        self.stats: dict[str, Any] = {
            "packets": 0,
            "events": 0,
            "by_category": Counter(),
        }

    def _append_alert(self, event: Event) -> None:
        if not self._alerts_path:
            return
        line = json.dumps(event.to_dict(), ensure_ascii=False)
        with self._alerts_lock:
            with open(self._alerts_path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")

    def handle_event(self, event: Event) -> None:
        self.store.insert_event(event)
        self._append_alert(event)
        if self.agent_worker is not None:
            self.agent_worker.submit(event.event_id)
        self.stats["events"] += 1
        self.stats["by_category"][event.category] += 1

    def process_packet(self, packet) -> list[Event]:
        events = self.engine.process(packet)
        for event in events:
            self.handle_event(event)
        self.stats["packets"] += 1
        return events

    def run(
        self,
        source: PacketSource,
        *,
        max_packets: int | None = None,
        duration: float | None = None,
    ) -> dict[str, Any]:
        started = time.time()
        try:
            for packet in source:
                self.process_packet(packet)
                if max_packets is not None and self.stats["packets"] >= max_packets:
                    break
                if duration is not None and time.time() - started >= duration:
                    break
        finally:
            source.close()
        return self.summary()

    def wait_for_agent(self, timeout: float = 30.0) -> bool:
        if self.agent_worker is None:
            return True
        return self.agent_worker.wait_idle(timeout=timeout)

    def analyze_event(self, event_id: str) -> dict[str, Any] | None:
        if self.analyzer is None:
            raise RuntimeError("LLM 研判已在配置中关闭")
        return self.analyzer.process(event_id)

    def analyze_pending(self, limit: int = 50) -> list[dict[str, Any]]:
        if self.analyzer is None:
            raise RuntimeError("LLM 研判已在配置中关闭")
        results = []
        for event in self.store.pending_events(limit=limit):
            result = self.analyzer.process(event["event_id"])
            if result is not None:
                results.append(result)
        return results

    def summary(self) -> dict[str, Any]:
        return {
            "packets": self.stats["packets"],
            "events": self.stats["events"],
            "by_category": dict(self.stats["by_category"]),
            "flows": len(self.engine.flows),
            "agent_dropped": self.agent_worker.dropped if self.agent_worker else 0,
            "store": self.store.stats(),
        }

    def close(self) -> None:
        if self.agent_worker is not None:
            self.agent_worker.close()
        self.store.close()
