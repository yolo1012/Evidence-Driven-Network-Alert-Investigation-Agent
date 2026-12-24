"""Deterministic event-to-incident correlation."""

from __future__ import annotations

import hashlib
import time
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from ..config import IncidentConfig
from ..models import Event
from ..storage.database import Database
from ..storage.orm import EventRecord, IncidentEventRecord, IncidentRecord
from ..storage.serializers import incident_dict


class IncidentService:
    def __init__(self, database: Database, config: IncidentConfig):
        self.database = database
        self.config = config

    def _incident_id(self, correlation_key: str) -> str:
        digest = hashlib.sha1(correlation_key.encode("utf-8")).hexdigest()[:10].upper()
        return "INC-" + time.strftime("%Y%m%d") + "-" + digest

    def correlate_event(
        self, event: Event, *, session=None
    ) -> str:
        owns_session = session is None
        if session is None:
            context = self.database.session()
            session = context.__enter__()
        else:
            context = None
        try:
            record = session.get(EventRecord, event.event_id)
            if record is None:
                record = EventRecord(**event.to_dict())
                session.add(record)
            else:
                for key, value in event.to_dict().items():
                    setattr(record, key, value)
            session.flush()

            window = max(1, int(self.config.window_seconds))
            candidates = session.scalars(
                select(IncidentRecord)
                .options(
                    selectinload(IncidentRecord.events).selectinload(
                        IncidentEventRecord.event
                    )
                )
                .order_by(IncidentRecord.end_time.desc())
                .limit(200)
            ).all()
            incident = None
            match_reasons: list[str] = []
            for item in candidates:
                if not (
                    event.start_time <= item.end_time + window
                    and event.end_time >= item.start_time - window
                ):
                    continue
                reasons: list[str] = []
                score = 0
                same_five_tuple = any(
                    link.event.src_ip == event.src_ip
                    and link.event.src_port == event.src_port
                    and link.event.dst_ip == event.dst_ip
                    and link.event.dst_port == event.dst_port
                    and link.event.protocol == event.protocol
                    for link in item.events
                )
                if same_five_tuple:
                    score += 5
                    reasons.append("same_five_tuple")
                if event.dst_ip in item.dst_ips and item.primary_category == event.category:
                    score += 4
                    reasons.append("same_category_and_destination")
                if event.src_ip in item.src_ips and event.dst_ip in item.dst_ips:
                    score += 3
                    reasons.append("same_source_and_destination")
                if score < 3:
                    continue
                gap = max(
                    0, max(item.start_time - event.end_time, event.start_time - item.end_time)
                )
                reasons.append(f"time_gap_seconds:{gap}")
                incident = item
                match_reasons = reasons
                break
            now = time.time()
            if incident is None:
                correlation_key = (
                    f"{event.category}|{event.dst_ip}|{event.event_id}"
                )
                incident_id = self._incident_id(correlation_key)
                incident = IncidentRecord(
                    incident_id=incident_id,
                    correlation_key=correlation_key,
                    title=f"{event.category} activity involving {event.dst_ip}",
                    primary_category=event.category,
                    attack_types=[],
                    src_ips=[],
                    dst_ips=[],
                    protocols=[],
                    correlation_reasons=["created_new_incident"],
                    event_count=0,
                    packet_count=0,
                    byte_count=0,
                    severity=event.severity,
                    status="open",
                    start_time=event.start_time,
                    end_time=event.end_time,
                    created_at=now,
                    updated_at=now,
                )
                session.add(incident)
                session.flush()
            else:
                incident.correlation_reasons = sorted(
                    set([*incident.correlation_reasons, *match_reasons])
                )

            existing = session.scalar(
                select(IncidentEventRecord).where(
                    IncidentEventRecord.incident_id == incident.incident_id,
                    IncidentEventRecord.event_id == event.event_id,
                )
            )
            if existing is None:
                position = len(incident.events)
                session.add(
                    IncidentEventRecord(
                        incident_id=incident.incident_id,
                        event_id=event.event_id,
                        position=position,
                        role="evidence",
                    )
                )
                session.flush()

            links = session.scalars(
                select(IncidentEventRecord)
                .options(selectinload(IncidentEventRecord.event))
                .where(IncidentEventRecord.incident_id == incident.incident_id)
                .order_by(IncidentEventRecord.position)
            ).all()
            events = [link.event for link in links]
            incident.attack_types = sorted(
                {f"{item.category}/{item.sub_type}" for item in events}
            )
            incident.src_ips = sorted({item.src_ip for item in events})
            incident.dst_ips = sorted({item.dst_ip for item in events})
            incident.protocols = sorted({item.protocol for item in events})
            incident.event_count = len(events)
            incident.packet_count = sum(item.packet_count for item in events)
            incident.byte_count = sum(item.byte_count for item in events)
            incident.severity = min(item.severity for item in events)
            incident.start_time = min(item.start_time for item in events)
            incident.end_time = max(item.end_time for item in events)
            incident.updated_at = now
            session.flush()
            incident_id = incident.incident_id
            if owns_session and context is not None:
                context.__exit__(None, None, None)
            return incident_id
        except Exception as exc:
            if owns_session and context is not None:
                context.__exit__(type(exc), exc, exc.__traceback__)
            raise

    def get(self, incident_id: str, *, include_events: bool = True) -> dict[str, Any] | None:
        with self.database.session() as session:
            query = select(IncidentRecord).where(
                IncidentRecord.incident_id == incident_id
            )
            if include_events:
                query = query.options(
                    selectinload(IncidentRecord.events).selectinload(
                        IncidentEventRecord.event
                    )
                )
            row = session.scalar(query)
            return incident_dict(row, include_events=include_events) if row else None

    def list(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.database.session() as session:
            rows = session.scalars(
                select(IncidentRecord)
                .options(selectinload(IncidentRecord.events))
                .order_by(IncidentRecord.start_time.desc())
                .limit(max(1, limit))
            ).all()
            return [incident_dict(row) for row in rows]
