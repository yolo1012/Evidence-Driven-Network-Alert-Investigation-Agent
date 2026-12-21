"""Structured verdict parsing, validation and rule-based fallback."""

from __future__ import annotations

import json
import re
from typing import Any


VERDICT_VALUES = {"malicious", "suspicious", "benign", "needs_review"}
RISK_VALUES = {"critical", "high", "medium", "low", "info"}
THREAT_VALUES = {"flood", "replay", "sensitive_info", "unknown"}
ACTION_VALUES = {
    "monitor",
    "manual_review",
    "isolate_host",
    "block_source",
    "contact_owner",
    "collect_more_evidence",
}
REQUIRED_FIELDS = (
    "verdict",
    "threat_type",
    "risk_level",
    "evidence_refs",
    "findings",
    "uncertainties",
    "recommended_action",
    "requires_human_approval",
)
_THINK_BLOCK = re.compile(r"<think>.*?</think>", re.IGNORECASE | re.DOTALL)


def parse_json_object(
    text: str,
    *,
    preferred_fields: tuple[str, ...] | set[str] = REQUIRED_FIELDS,
) -> dict[str, Any]:
    """Find the best JSON object even when a model adds prose or think tags."""
    cleaned = _THINK_BLOCK.sub("", text.strip()).strip()
    decoder = json.JSONDecoder()
    candidates: list[tuple[int, int, dict[str, Any]]] = []
    for match in re.finditer(r"\{", cleaned):
        try:
            value, end = decoder.raw_decode(cleaned, match.start())
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            score = sum(field in value for field in preferred_fields)
            candidates.append((score, end, value))
    if not candidates:
        raise ValueError("模型输出中没有可解析的 JSON 对象")
    return max(candidates, key=lambda item: (item[0], item[1]))[2]


def validate_verdict(data: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["输出必须是 JSON 对象"]
    for field in REQUIRED_FIELDS:
        if field not in data:
            errors.append(f"缺少字段 {field}")
    if data.get("verdict") not in VERDICT_VALUES:
        errors.append(f"verdict 必须是 {sorted(VERDICT_VALUES)} 之一")
    if data.get("threat_type") not in THREAT_VALUES:
        errors.append(f"threat_type 必须是 {sorted(THREAT_VALUES)} 之一")
    if data.get("risk_level") not in RISK_VALUES:
        errors.append(f"risk_level 必须是 {sorted(RISK_VALUES)} 之一")
    if data.get("recommended_action") not in ACTION_VALUES:
        errors.append(
            f"recommended_action 必须是 {sorted(ACTION_VALUES)} 之一"
        )
    if not isinstance(data.get("requires_human_approval"), bool):
        errors.append("requires_human_approval 必须是布尔值")

    evidence = data.get("evidence_refs")
    if not isinstance(evidence, list) or not evidence:
        errors.append("evidence_refs 必须是非空数组")
    elif not all(isinstance(item, str) and item.strip() for item in evidence):
        errors.append("evidence_refs 中每一项必须是非空字符串")
    elif len(evidence) > 20:
        errors.append("evidence_refs 不能超过 20 项")

    findings = data.get("findings")
    if not isinstance(findings, list) or not findings:
        errors.append("findings 必须是非空数组")
    else:
        for index, item in enumerate(findings):
            if not isinstance(item, dict):
                errors.append(f"findings[{index}] 必须是 Claim 对象")
                continue
            if not isinstance(item.get("text"), str) or not item["text"].strip():
                errors.append(f"findings[{index}].text 不能为空")
            refs = item.get("evidence_refs")
            if not isinstance(refs, list) or not refs or not all(
                isinstance(ref, str) and ref.strip() for ref in refs
            ):
                errors.append(
                    f"findings[{index}].evidence_refs 必须是非空字符串数组"
                )

    uncertainties = data.get("uncertainties")
    if not isinstance(uncertainties, list):
        errors.append("uncertainties 必须是数组")
    elif not all(isinstance(item, str) for item in uncertainties):
        errors.append("uncertainties 中每一项必须是字符串")
    return errors


def fallback_verdict(event: dict[str, Any], reason: str) -> dict[str, Any]:
    threat = {
        "Flood": "flood",
        "Replay": "replay",
        "SensitiveInfo": "sensitive_info",
    }.get(event.get("category", ""), "unknown")
    severity = int(event.get("severity", 4))
    risk = "high" if severity <= 3 else "medium"
    return {
        "verdict": "needs_review",
        "threat_type": threat,
        "risk_level": risk,
        "evidence_refs": [f"event:{event.get('event_id', 'unknown-event')}"],
        "findings": [
            {
                "text": (
                    f"规则引擎产生 {event.get('category', 'unknown')}/"
                    f"{event.get('sub_type', 'unknown')} 事件"
                ),
                "evidence_refs": [
                    f"event:{event.get('event_id', 'unknown-event')}"
                ],
            },
            {
                "text": (
                    f"观测值：{event.get('packet_count', 0)} 包，"
                    f"{event.get('pps', 0)} pps"
                ),
                "evidence_refs": [
                    f"event:{event.get('event_id', 'unknown-event')}"
                ],
            },
        ],
        "uncertainties": [
            reason or "模型研判不可用",
            "当前结论仅基于规则检测结果，需要人工复核",
        ],
        "recommended_action": "manual_review",
        "requires_human_approval": True,
    }


def fallback_incident_verdict(
    incident: dict[str, Any], reason: str
) -> dict[str, Any]:
    threat = {
        "Flood": "flood",
        "Replay": "replay",
        "SensitiveInfo": "sensitive_info",
    }.get(incident.get("primary_category", ""), "unknown")
    severity = int(incident.get("severity", 4))
    return {
        "verdict": "needs_review",
        "threat_type": threat,
        "risk_level": "high" if severity <= 3 else "medium",
        "evidence_refs": [f"incident:{incident['incident_id']}"],
        "findings": [
            {
                "text": (
                    f"规则检测生成 {incident.get('event_count', 0)} 条关联事件"
                ),
                "evidence_refs": [f"incident:{incident['incident_id']}"],
            },
            {
                "text": (
                    f"主要类别为 {incident.get('primary_category', 'unknown')}，"
                    f"涉及目的地址 {', '.join(incident.get('dst_ips', []))}"
                ),
                "evidence_refs": [f"incident:{incident['incident_id']}"],
            },
        ],
        "uncertainties": [
            reason or "模型调查不可用",
            "当前结论仅基于规则检测事实，需要人工复核",
        ],
        "recommended_action": "collect_more_evidence",
        "requires_human_approval": True,
    }
