"""Persist model and tool execution traces."""

from __future__ import annotations

import uuid
import time

from ..storage.database import Database
from ..storage.orm import TraceRecord


class TraceWriter:
    def __init__(self, database: Database):
        self.database = database

    def write(
        self,
        *,
        kind: str,
        name: str,
        incident_id: str | None = None,
        investigation_id: str | None = None,
        status: str = "ok",
        duration_ms: float = 0.0,
        payload: dict | None = None,
    ) -> str:
        trace_id = "TRC-" + uuid.uuid4().hex[:16].upper()
        with self.database.session() as session:
            session.add(
                TraceRecord(
                    trace_id=trace_id,
                    investigation_id=investigation_id,
                    incident_id=incident_id,
                    kind=kind,
                    name=name,
                    status=status,
                    started_at=time.time(),
                    duration_ms=duration_ms,
                    payload=payload or {},
                )
            )
        return trace_id
