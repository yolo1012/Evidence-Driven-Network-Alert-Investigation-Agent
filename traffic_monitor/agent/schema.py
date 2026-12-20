"""Structured verdict parsing, validation and rule-based fallback."""

from __future__ import annotations

import json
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


def parse_json_object(text: str) -> dict[str, Any]:
    text = text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end < start:
        raise ValueError("模型输出中没有 JSON 对象")
    value = json.loads(text[start : end + 1])
    if not isinstance(value, dict):
        raise ValueError("模型输出的 JSON 顶层必须是对象")
    return value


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
    elif not all(isinstance(item, str) and item.strip() for item in findings):
        errors.append("findings 中每一项必须是非空字符串")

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
            f"规则引擎产生 {event.get('category', 'unknown')}/"
            f"{event.get('sub_type', 'unknown')} 事件",
            f"观测值：{event.get('packet_count', 0)} 包，"
            f"{event.get('pps', 0)} pps",
        ],
        "uncertainties": [
            reason or "模型研判不可用",
            "当前结论仅基于规则检测结果，需要人工复核",
        ],
        "recommended_action": "manual_review",
        "requires_human_approval": True,
    }
