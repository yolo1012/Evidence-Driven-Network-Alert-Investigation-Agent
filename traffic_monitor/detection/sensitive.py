"""Plaintext sensitive-information detection.

The dictionary is loaded from configuration; no business-specific keywords
are hard-coded in the detector.

Dictionary format (UTF-8, one rule per line)::

    # comment
    literal:RULE_NAME:exact bytes or text
    keyword:RULE_NAME:keyword text
    regex:RULE_NAME:python regular expression

Matching is best-effort and only applies to plaintext payloads.  Matched
values are never written to alerts or logs; only the rule name, match count
and a payload hash are retained.  ``keyword`` rules are the exception: the
configured keyword itself is reported as ``extra.matched_keyword`` so the
alert shows which keyword fired without copying the surrounding payload.
"""

from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass
from pathlib import Path

from ..config import SensitiveConfig
from ..models import Event, Packet, make_event_id
from .flow_table import FlowState

logger = logging.getLogger(__name__)


@dataclass
class SensitiveRule:
    name: str
    kind: str
    literal: bytes | None = None
    regex: re.Pattern[str] | None = None
    # Only set for ``keyword`` rules: safe to include in the alert.
    keyword: str | None = None


def load_rules(path: str | None) -> list[SensitiveRule]:
    if not path:
        return []
    dictionary = Path(path)
    if not dictionary.is_file():
        logger.warning("敏感信息字典不存在，敏感信息检测不启用：%s", dictionary)
        return []

    rules: list[SensitiveRule] = []
    for line_number, raw_line in enumerate(
        dictionary.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":", 2)
        if len(parts) != 3:
            logger.warning("忽略字典第 %d 行（格式应为 kind:name:value）", line_number)
            continue
        kind, name, value = (part.strip() for part in parts)
        if not name or not value:
            logger.warning("忽略字典第 %d 行（规则名或值为空）", line_number)
            continue
        if kind == "literal":
            rules.append(SensitiveRule(name=name, kind=kind, literal=value.encode("utf-8")))
        elif kind == "keyword":
            rules.append(
                SensitiveRule(
                    name=name,
                    kind=kind,
                    literal=value.encode("utf-8"),
                    keyword=value,
                )
            )
        elif kind == "regex":
            try:
                rules.append(
                    SensitiveRule(name=name, kind=kind, regex=re.compile(value))
                )
            except re.error as exc:
                logger.warning("忽略字典第 %d 行（正则无效：%s）", line_number, exc)
        else:
            logger.warning("忽略字典第 %d 行（未知类型 %s）", line_number, kind)
    logger.info("已加载 %d 条敏感信息规则：%s", len(rules), dictionary)
    return rules


class SensitiveDetector:
    def __init__(self, config: SensitiveConfig):
        self.config = config
        self.rules = load_rules(config.dictionary)
        self._last_emit: dict[tuple[str, str], float] = {}

    def process(self, packet: Packet, flow: FlowState) -> list[Event]:
        if not self.config.enabled or not self.rules or not packet.payload:
            return []
        if packet.fragmented:
            # Reassembly is out of scope for phase 1.
            return []

        payload = packet.payload[: max(1, self.config.max_payload_bytes)]
        text = payload.decode("utf-8", errors="ignore")
        events: list[Event] = []
        limit = max(1, self.config.max_matches_per_event)

        for rule in self.rules:
            match_count = 0
            if rule.literal is not None:
                match_count = min(payload.count(rule.literal), limit)
            elif rule.regex is not None:
                for _match in rule.regex.finditer(text):
                    match_count += 1
                    if match_count >= limit:
                        break
            if not match_count:
                continue

            dedup_key = (flow.flow_id, rule.name)
            last_emit = self._last_emit.get(dedup_key)
            if last_emit is not None and packet.ts - last_emit < self.config.cooldown_seconds:
                continue
            self._last_emit[dedup_key] = packet.ts

            timestamp = int(packet.ts)
            extra = {
                "rule": rule.name,
                "rule_kind": rule.kind,
                "match_count": match_count,
                "payload_length": len(packet.payload),
                "payload_sha256": hashlib.sha256(packet.payload).hexdigest(),
                "flow_id": flow.flow_id,
                "note": "matched value intentionally omitted",
            }
            if rule.keyword is not None:
                extra["matched_keyword"] = rule.keyword
            events.append(
                Event(
                    event_id=make_event_id(
                        "sensitive",
                        rule.name,
                        flow.flow_id,
                        timestamp,
                    ),
                    category="SensitiveInfo",
                    sub_type="PlaintextSensitiveInfo",
                    src_ip=packet.src_ip,
                    src_mac=packet.src_mac or "",
                    src_port=packet.src_port,
                    dst_ip=packet.dst_ip,
                    dst_mac=packet.dst_mac or "",
                    dst_port=packet.dst_port,
                    protocol=packet.protocol,
                    packet_count=1,
                    byte_count=packet.length,
                    pps=0.0,
                    bps=0.0,
                    start_time=timestamp,
                    end_time=timestamp,
                    engine_source="sensitive-engine",
                    severity=3,
                    extra=extra,
                )
            )
        return events

    def prune_dedup(self, now: float) -> None:
        cutoff = now - max(self.config.cooldown_seconds * 10, 300)
        stale = [key for key, ts in self._last_emit.items() if ts < cutoff]
        for key in stale:
            del self._last_emit[key]
