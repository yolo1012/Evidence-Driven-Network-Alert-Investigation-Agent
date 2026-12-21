"""Build a deterministic, bounded graph from Incident evidence."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy import or_, select

from ..storage.database import Database
from ..storage.orm import EventRecord
from ..storage.serializers import event_dict
from .incidents import IncidentService


class EvidenceGraphService:
    def __init__(
        self,
        database: Database,
        incidents: IncidentService,
        assets_path: str | None = None,
    ):
        self.database = database
        self.incidents = incidents
        self.assets = self._load_assets(assets_path)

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

    def build(
        self,
        incident_id: str,
        *,
        max_nodes: int = 80,
        max_edges: int = 160,
    ) -> dict[str, Any] | None:
        incident = self.incidents.get(incident_id, include_events=True)
        if incident is None:
            return None
        max_nodes = max(5, min(300, max_nodes))
        max_edges = max(5, min(600, max_edges))
        nodes: dict[str, dict[str, Any]] = {}
        edges: list[dict[str, Any]] = []
        edge_keys: set[tuple[str, str, str]] = set()
        truncated = False

        def add_node(
            node_id: str, node_type: str, label: str, **properties
        ) -> bool:
            nonlocal truncated
            if node_id not in nodes:
                if len(nodes) >= max_nodes:
                    truncated = True
                    return False
                nodes[node_id] = {
                    "id": node_id,
                    "type": node_type,
                    "label": label,
                    "properties": properties,
                }
            return True

        def add_edge(source: str, target: str, relation: str, **properties) -> None:
            nonlocal truncated
            key = (source, target, relation)
            if key in edge_keys:
                return
            if len(edges) >= max_edges:
                truncated = True
                return
            edge_keys.add(key)
            edges.append(
                {
                    "source": source,
                    "target": target,
                    "relation": relation,
                    "properties": properties,
                }
            )

        incident_node = f"incident:{incident_id}"
        add_node(
            incident_node,
            "incident",
            incident["title"],
            category=incident["primary_category"],
            severity=incident["severity"],
        )

        incident_ips: set[str] = set()
        incident_event_ids: set[str] = set()
        for event in incident.get("events", []):
            event_id = event["event_id"]
            incident_event_ids.add(event_id)
            event_node = f"event:{event_id}"
            if not add_node(
                event_node,
                "event",
                f"{event['category']}/{event['sub_type']}",
                event_id=event_id,
                packet_count=event["packet_count"],
                severity=event["severity"],
            ):
                break
            add_edge(incident_node, event_node, "contains")

            attack_id = f"attack:{event['category']}/{event['sub_type']}"
            add_node(
                attack_id,
                "attack_type",
                f"{event['category']}/{event['sub_type']}",
                category=event["category"],
                sub_type=event["sub_type"],
            )
            add_edge(event_node, attack_id, "classified_as")

            protocol_id = f"protocol:{event['protocol']}"
            add_node(
                protocol_id,
                "protocol",
                event["protocol"],
                protocol=event["protocol"],
            )
            add_edge(event_node, protocol_id, "uses_protocol")

            for role, ip, port in (
                ("source_ip", event["src_ip"], event["src_port"]),
                ("destination_ip", event["dst_ip"], event["dst_port"]),
            ):
                incident_ips.add(ip)
                ip_id = f"ip:{ip}"
                asset = self.assets.get(ip)
                add_node(
                    ip_id,
                    "ip",
                    ip,
                    ip=ip,
                    asset_known=isinstance(asset, dict),
                    asset=asset if isinstance(asset, dict) else None,
                )
                add_edge(event_node, ip_id, role, port=port)

        if incident_ips:
            with self.database.session() as session:
                history_rows = session.scalars(
                    select(EventRecord)
                    .where(
                        EventRecord.start_time >= incident["start_time"] - 3600,
                        EventRecord.start_time <= incident["end_time"] + 3600,
                        EventRecord.event_id.not_in(incident_event_ids),
                        or_(
                            EventRecord.src_ip.in_(incident_ips),
                            EventRecord.dst_ip.in_(incident_ips),
                        ),
                    )
                    .order_by(EventRecord.start_time.desc())
                    .limit(10)
                ).all()
            for row in history_rows:
                item = event_dict(row)
                node_id = f"history_event:{row.event_id}"
                if not add_node(
                    node_id,
                    "history_event",
                    f"历史事件 {row.category}/{row.sub_type}",
                    event_id=row.event_id,
                    start_time=row.start_time,
                ):
                    break
                for ip in {row.src_ip, row.dst_ip} & incident_ips:
                    add_edge(
                        incident_node,
                        node_id,
                        "temporally_near",
                        shared_ip=ip,
                    )
                add_edge(
                    incident_node,
                    node_id,
                    "historical_related",
                    evidence_ref=f"history:{row.event_id}",
                )

        return {
            "incident_id": incident_id,
            "nodes": list(nodes.values()),
            "edges": edges,
            "truncated": truncated,
            "limits": {"max_nodes": max_nodes, "max_edges": max_edges},
        }
