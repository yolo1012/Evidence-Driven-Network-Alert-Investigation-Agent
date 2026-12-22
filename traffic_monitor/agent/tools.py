"""Read-only native tools available to the investigation Agent."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import or_, select
from sqlalchemy.orm import selectinload

from ..config import Config
from ..domain.schemas import (
    IncidentGraphQuery,
    RelatedEventsQuery,
    RunbookQuery,
    SimilarCaseQuery,
)
from ..services.evidence import EvidenceService
from ..services.evidence_graph import EvidenceGraphService
from ..services.incidents import IncidentService
from ..services.knowledge import KnowledgeService
from ..services.security import SecurityInspector
from ..services.trace import TraceWriter
from ..storage.database import Database
from ..storage.orm import EventRecord, IncidentEventRecord
from ..storage.serializers import event_dict, incident_dict
from ..observability import record_tool_call


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IncidentArgs(_Args):
    incident_id: str


class EventArgs(_Args):
    event_id: str


class AssetArgs(_Args):
    ip: str = Field(min_length=3, max_length=64)


TOOL_SCHEMAS = {
    "get_incident": IncidentArgs,
    "list_incident_events": IncidentArgs,
    "search_related_events": RelatedEventsQuery,
    "get_asset": AssetArgs,
    "get_flow_features": EventArgs,
    "get_incident_graph": IncidentGraphQuery,
    "search_runbooks": RunbookQuery,
    "search_similar_cases": SimilarCaseQuery,
}


def _definition(name: str, description: str, model: type[BaseModel]) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": model.model_json_schema(),
        },
    }


TOOL_DEFINITIONS = [
    _definition(
        "get_incident",
        "读取 Incident 的概要信息和统计范围，不包含模型最终结论。",
        IncidentArgs,
    ),
    _definition(
        "list_incident_events",
        "列出 Incident 关联的全部检测事件和时间顺序。",
        IncidentArgs,
    ),
    _definition(
        "search_related_events",
        "按 IP 和时间窗口查询与当前调查有关的历史检测事件。",
        RelatedEventsQuery,
    ),
    _definition(
        "get_asset",
        "查询 IP 对应的资产角色、名称、负责人和重要度。",
        AssetArgs,
    ),
    _definition(
        "get_flow_features",
        "读取指定事件对应的流统计、包数和规则特征。",
        EventArgs,
    ),
    _definition(
        "get_incident_graph",
        "获取当前 Incident 的有界证据图，包含 Event、IP、协议、攻击类型和历史关联。",
        IncidentGraphQuery,
    ),
    _definition(
        "search_runbooks",
        "从研判手册中检索与当前攻击类型或问题相关的章节。",
        RunbookQuery,
    ),
    _definition(
        "search_similar_cases",
        "从经过人工确认的历史案件中检索相似调查。",
        SimilarCaseQuery,
    ),
]


class ToolRegistry:
    def __init__(
        self,
        database: Database,
        config: Config,
        incidents: IncidentService,
        evidence: EvidenceService,
        knowledge: KnowledgeService,
        graph: EvidenceGraphService,
        security: SecurityInspector,
        trace: TraceWriter,
        *,
        incident_id: str,
        investigation_id: str,
    ):
        self.database = database
        self.config = config
        self.incidents = incidents
        self.evidence = evidence
        self.knowledge = knowledge
        self.graph = graph
        self.security = security
        self.trace = trace
        self.incident_id = incident_id
        self.investigation_id = investigation_id
        self.assets = self._load_assets(config.llm.assets)
        self.registered_refs: set[str] = set()
        self.security_flags: set[str] = set()

    @staticmethod
    def _load_assets(path: str | None) -> dict[str, Any]:
        if not path:
            return {}
        target = Path(path)
        if not target.is_file():
            return {}
        try:
            value = json.loads(target.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    @property
    def definitions(self) -> list[dict[str, Any]]:
        return TOOL_DEFINITIONS

    def _register(self, **kwargs) -> dict[str, Any]:
        result = self.evidence.register(
            investigation_id=self.investigation_id,
            **kwargs,
        )
        self.registered_refs.add(result["ref"])
        return result

    def execute(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        started = time.time()
        try:
            model = TOOL_SCHEMAS.get(name)
            if model is None:
                raise ValueError(f"unknown tool: {name}")
            args = model.model_validate(arguments)
            result = getattr(self, f"_tool_{name}")(**args.model_dump())
            warnings = self.security.inspect(result)
            if warnings:
                self.security_flags.update(warnings)
                result["security_warnings"] = warnings
            self.trace.write(
                kind="tool_call",
                name=name,
                incident_id=self.incident_id,
                investigation_id=self.investigation_id,
                duration_ms=round((time.time() - started) * 1000, 3),
                payload={"arguments": arguments, "ok": True},
            )
            record_tool_call(name, "ok", time.time() - started)
            return result
        except (ValidationError, ValueError, TypeError) as exc:
            self.trace.write(
                kind="tool_call",
                name=name,
                incident_id=self.incident_id,
                investigation_id=self.investigation_id,
                status="error",
                duration_ms=round((time.time() - started) * 1000, 3),
                payload={"arguments": arguments, "ok": False, "error": str(exc)},
            )
            record_tool_call(name, "error", time.time() - started)
            return {"ok": False, "error": str(exc)}

    def _tool_get_incident(self, incident_id: str) -> dict[str, Any]:
        if incident_id != self.incident_id:
            return {"ok": False, "error": "tool is scoped to the current incident"}
        incident = self.incidents.get(self.incident_id, include_events=False)
        if not incident:
            return {"ok": False, "error": "incident not found"}
        self._register(
            ref=f"incident:{self.incident_id}",
            incident_id=self.incident_id,
            kind="incident",
            source_id=self.incident_id,
            title=incident["title"],
            content=incident,
        )
        return {
            "ok": True,
            "incident": incident,
            "refs": [f"incident:{self.incident_id}"],
        }

    def _tool_list_incident_events(self, incident_id: str) -> dict[str, Any]:
        if incident_id != self.incident_id:
            return {"ok": False, "error": "tool is scoped to the current incident"}
        incident = self.incidents.get(self.incident_id, include_events=True)
        if not incident:
            return {"ok": False, "error": "incident not found"}
        events = []
        refs = []
        for item in incident.get("events", []):
            event = {key: value for key, value in item.items() if key not in {"position", "role"}}
            ref = f"event:{event['event_id']}"
            warnings = self.security.inspect(event)
            self.security_flags.update(warnings)
            self._register(
                ref=ref,
                incident_id=self.incident_id,
                kind="event",
                source_id=event["event_id"],
                title=f"{event['category']}/{event['sub_type']} {event['src_ip']}->{event['dst_ip']}",
                content=event,
                trust_level=(
                    "authoritative_with_untrusted_fields"
                    if warnings
                    else "authoritative"
                ),
            )
            refs.append(ref)
            events.append({"ref": ref, **event})
        return {"ok": True, "events": events, "refs": refs}

    def _tool_search_related_events(
        self, ip: str, limit: int = 10, window_seconds: int = 3600
    ) -> dict[str, Any]:
        incident = self.incidents.get(self.incident_id, include_events=False)
        anchor = int(incident["end_time"]) if incident else int(time.time())
        cutoff = anchor - window_seconds
        with self.database.session() as session:
            rows = session.scalars(
                select(EventRecord)
                .where(
                    EventRecord.start_time >= cutoff,
                    EventRecord.start_time <= anchor + window_seconds,
                    or_(EventRecord.src_ip == ip, EventRecord.dst_ip == ip),
                )
                .order_by(EventRecord.start_time.desc())
                .limit(max(1, min(50, limit)))
            ).all()
        events = []
        refs = []
        for row in rows:
            value = event_dict(row)
            ref = f"history:{row.event_id}"
            warnings = self.security.inspect(value)
            self.security_flags.update(warnings)
            self._register(
                ref=ref,
                incident_id=self.incident_id,
                kind="history_event",
                source_id=row.event_id,
                title=f"related event {row.category}/{row.sub_type}",
                content=value,
                trust_level=(
                    "authoritative_with_untrusted_fields"
                    if warnings
                    else "authoritative"
                ),
            )
            refs.append(ref)
            events.append({"ref": ref, **value})
        return {"ok": True, "ip": ip, "count": len(events), "events": events, "refs": refs}

    def _tool_get_asset(self, ip: str) -> dict[str, Any]:
        raw = self.assets.get(ip)
        value = {
            "ip": ip,
            "known": isinstance(raw, dict),
            **(raw if isinstance(raw, dict) else {}),
        }
        ref = f"asset:{ip}"
        self._register(
            ref=ref,
            incident_id=self.incident_id,
            kind="asset",
            source_id=ip,
            title=f"asset {ip}",
            content=value,
            trust_level="authoritative",
        )
        return {"ok": True, "asset": value, "refs": [ref]}

    def _tool_get_incident_graph(
        self,
        incident_id: str,
        max_nodes: int = 80,
        max_edges: int = 160,
    ) -> dict[str, Any]:
        if incident_id != self.incident_id:
            return {"ok": False, "error": "tool is scoped to the current incident"}
        graph = self.graph.build(
            self.incident_id,
            max_nodes=max_nodes,
            max_edges=max_edges,
        )
        if graph is None:
            return {"ok": False, "error": "incident not found"}
        warnings = self.security.inspect(graph)
        if warnings:
            self.security_flags.update(warnings)
            graph["security_warnings"] = warnings
        ref = f"graph:{self.incident_id}"
        self._register(
            ref=ref,
            incident_id=self.incident_id,
            kind="incident_graph",
            source_id=self.incident_id,
            title=f"evidence graph {self.incident_id}",
            content=graph,
            trust_level="authoritative",
        )
        return {"ok": True, "graph": graph, "refs": [ref]}

    def _tool_get_flow_features(self, event_id: str) -> dict[str, Any]:
        with self.database.session() as session:
            row = session.get(EventRecord, event_id)
        if row is None:
            return {"ok": False, "error": "event not found"}
        value = event_dict(row)
        ref = f"flow:{event_id}"
        self._register(
            ref=ref,
            incident_id=self.incident_id,
            kind="flow_features",
            source_id=event_id,
            title=f"flow features {event_id}",
            content=value,
        )
        return {"ok": True, "features": value, "refs": [ref]}

    def _tool_search_runbooks(
        self, query: str, category: str | None = None, limit: int = 3
    ) -> dict[str, Any]:
        matches = self.knowledge.search_runbooks(query, category, limit)
        refs = []
        for item in matches:
            self._register(
                ref=item["ref"],
                incident_id=self.incident_id,
                kind="runbook",
                source_id=item["title"],
                title=item["title"],
                content={"title": item["title"], "content": item["content"]},
                trust_level="guidance",
            )
            refs.append(item["ref"])
        return {"ok": True, "matches": matches, "refs": refs}

    def _tool_search_similar_cases(
        self, query: str = "", category: str | None = None, limit: int = 3
    ) -> dict[str, Any]:
        matches = self.knowledge.search_cases(query, category, limit)
        refs = []
        for item in matches:
            self._register(
                ref=item["ref"],
                incident_id=self.incident_id,
                kind="confirmed_case",
                source_id=item["investigation_id"],
                title=f"confirmed case {item['incident_id']}",
                content=item,
                trust_level="confirmed_memory",
            )
            refs.append(item["ref"])
        return {"ok": True, "matches": matches, "refs": refs}

    def register_incident_baseline(self) -> None:
        incident = self.incidents.get(self.incident_id, include_events=True)
        if incident is None:
            return
        incident_warnings = self.security.inspect(
            {key: value for key, value in incident.items() if key != "events"}
        )
        self.security_flags.update(incident_warnings)
        self._register(
            ref=f"incident:{self.incident_id}",
            incident_id=self.incident_id,
            kind="incident",
            source_id=self.incident_id,
            title=incident["title"],
            content={
                key: value
                for key, value in incident.items()
                if key != "events"
            },
            trust_level=(
                "authoritative_with_untrusted_fields"
                if incident_warnings
                else "authoritative"
            ),
        )
        for event in incident.get("events", []):
            event_content = {
                key: value
                for key, value in event.items()
                if key not in {"position", "role"}
            }
            warnings = self.security.inspect(event_content)
            self.security_flags.update(warnings)
            self._register(
                ref=f"event:{event['event_id']}",
                incident_id=self.incident_id,
                kind="event",
                source_id=event["event_id"],
                title=f"{event['category']}/{event['sub_type']}",
                content=event_content,
                trust_level=(
                    "authoritative_with_untrusted_fields"
                    if warnings
                    else "authoritative"
                ),
            )
