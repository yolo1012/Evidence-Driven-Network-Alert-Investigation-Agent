"""Stable dictionary representations used by CLI and FastAPI."""

from __future__ import annotations

from typing import Any

from .orm import (
    EventRecord,
    FeedbackRecord,
    IncidentEventRecord,
    IncidentRecord,
    InvestigationRecord,
    JobRecord,
    TraceRecord,
)


def event_dict(row: EventRecord) -> dict[str, Any]:
    return {
        "event_id": row.event_id,
        "created_at": row.created_at,
        "category": row.category,
        "sub_type": row.sub_type,
        "src_ip": row.src_ip,
        "src_mac": row.src_mac,
        "src_port": row.src_port,
        "dst_ip": row.dst_ip,
        "dst_mac": row.dst_mac,
        "dst_port": row.dst_port,
        "protocol": row.protocol,
        "packet_count": row.packet_count,
        "byte_count": row.byte_count,
        "pps": row.pps,
        "bps": row.bps,
        "start_time": row.start_time,
        "end_time": row.end_time,
        "engine_source": row.engine_source,
        "severity": row.severity,
        "extra": row.extra,
    }


def incident_dict(
    row: IncidentRecord, *, include_events: bool = False
) -> dict[str, Any]:
    value = {
        "incident_id": row.incident_id,
        "title": row.title,
        "primary_category": row.primary_category,
        "attack_types": row.attack_types,
        "src_ips": row.src_ips,
        "dst_ips": row.dst_ips,
        "protocols": row.protocols,
        "correlation_reasons": row.correlation_reasons,
        "event_count": row.event_count,
        "packet_count": row.packet_count,
        "byte_count": row.byte_count,
        "severity": row.severity,
        "status": row.status,
        "start_time": row.start_time,
        "end_time": row.end_time,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }
    if include_events:
        value["events"] = [
            {
                "position": link.position,
                "role": link.role,
                **event_dict(link.event),
            }
            for link in row.events
        ]
    return value


def job_dict(row: JobRecord) -> dict[str, Any]:
    return {
        "job_id": row.job_id,
        "job_type": row.job_type,
        "payload": row.payload,
        "status": row.status,
        "attempts": row.attempts,
        "max_attempts": row.max_attempts,
        "priority": row.priority,
        "available_at": row.available_at,
        "lease_owner": row.lease_owner,
        "lease_expires_at": row.lease_expires_at,
        "lease_version": row.lease_version,
        "heartbeat_at": row.heartbeat_at,
        "last_error": row.last_error,
        "result": row.result,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def investigation_dict(row: InvestigationRecord) -> dict[str, Any]:
    findings = [
        item
        if isinstance(item, dict)
        else {"text": str(item), "evidence_refs": []}
        for item in row.findings
    ]
    return {
        "investigation_id": row.investigation_id,
        "incident_id": row.incident_id,
        "status": row.status,
        "verdict": row.verdict,
        "threat_type": row.threat_type,
        "risk_level": row.risk_level,
        "findings": findings,
        "uncertainties": row.uncertainties,
        "evidence_refs": row.evidence_refs,
        "recommended_action": row.recommended_action,
        "requires_human_approval": row.requires_human_approval,
        "model": row.model,
        "prompt_version": row.prompt_version,
        "fallback": row.fallback,
        "verifier_decision": row.verifier_decision,
        "verifier_issues": row.verifier_issues,
        "policy_checks": row.policy_checks,
        "deterministic_checks": row.deterministic_checks,
        "security_flags": row.security_flags,
        "usage": row.usage,
        "error": row.error,
        "created_at": row.created_at,
        "completed_at": row.completed_at,
    }


def trace_dict(row: TraceRecord) -> dict[str, Any]:
    return {
        "trace_id": row.trace_id,
        "investigation_id": row.investigation_id,
        "incident_id": row.incident_id,
        "kind": row.kind,
        "name": row.name,
        "status": row.status,
        "started_at": row.started_at,
        "duration_ms": row.duration_ms,
        "payload": row.payload,
    }


def feedback_dict(row: FeedbackRecord) -> dict[str, Any]:
    return {
        "feedback_id": row.feedback_id,
        "investigation_id": row.investigation_id,
        "label": row.label,
        "analyst": row.analyst,
        "note": row.note,
        "created_at": row.created_at,
    }
