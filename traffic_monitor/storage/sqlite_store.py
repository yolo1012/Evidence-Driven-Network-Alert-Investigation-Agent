"""Small SQLite repository for detection events and LLM assessments."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from ..models import Event


_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    category TEXT NOT NULL,
    sub_type TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_mac TEXT,
    src_port INTEGER NOT NULL,
    dst_ip TEXT NOT NULL,
    dst_mac TEXT,
    dst_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    packet_count INTEGER NOT NULL,
    byte_count INTEGER NOT NULL,
    pps REAL NOT NULL,
    bps REAL NOT NULL,
    start_time INTEGER NOT NULL,
    end_time INTEGER NOT NULL,
    engine_source TEXT NOT NULL,
    severity INTEGER NOT NULL,
    extra_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_start ON events(start_time);
CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_dst ON events(dst_ip);

CREATE TABLE IF NOT EXISTS assessments (
    assessment_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    created_at REAL NOT NULL,
    verdict TEXT NOT NULL,
    threat_type TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    uncertainties_json TEXT NOT NULL,
    evidence_refs_json TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    requires_human_approval INTEGER NOT NULL,
    model TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    raw_response TEXT NOT NULL,
    fallback INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_assessments_event ON assessments(event_id);
"""

_JSON_FIELDS = ("findings", "uncertainties", "evidence_refs")


class EventStore:
    def __init__(self, path: str | Path):
        self.path = str(path)
        parent = Path(path).parent
        if str(parent) not in ("", "."):
            parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def insert_event(self, event: Event) -> None:
        payload = event.to_dict()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO events (
                    event_id, created_at, category, sub_type,
                    src_ip, src_mac, src_port, dst_ip, dst_mac, dst_port,
                    protocol, packet_count, byte_count, pps, bps,
                    start_time, end_time, engine_source, severity, extra_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload["event_id"],
                    payload["created_at"],
                    payload["category"],
                    payload["sub_type"],
                    payload["src_ip"],
                    payload["src_mac"],
                    payload["src_port"],
                    payload["dst_ip"],
                    payload["dst_mac"],
                    payload["dst_port"],
                    payload["protocol"],
                    payload["packet_count"],
                    payload["byte_count"],
                    payload["pps"],
                    payload["bps"],
                    payload["start_time"],
                    payload["end_time"],
                    payload["engine_source"],
                    payload["severity"],
                    json.dumps(payload["extra"], ensure_ascii=False),
                ),
            )
            self._conn.commit()

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        result["extra"] = json.loads(result.pop("extra_json") or "{}")
        return result

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM events WHERE event_id = ?", (event_id,)
            ).fetchone()
        return self._row_to_event(row) if row else None

    def list_events(
        self, limit: int = 100, category: str | None = None
    ) -> list[dict[str, Any]]:
        with self._lock:
            if category:
                rows = self._conn.execute(
                    "SELECT * FROM events WHERE category = ? "
                    "ORDER BY start_time DESC LIMIT ?",
                    (category, max(1, int(limit))),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM events ORDER BY start_time DESC LIMIT ?",
                    (max(1, int(limit)),),
                ).fetchall()
        return [self._row_to_event(row) for row in rows]

    def search_by_ip(self, ip: str, limit: int = 5) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE src_ip = ? OR dst_ip = ? "
                "ORDER BY start_time DESC LIMIT ?",
                (ip, ip, max(1, int(limit))),
            ).fetchall()
        return [self._row_to_event(row) for row in rows]

    def pending_events(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT e.* FROM events e
                WHERE NOT EXISTS (
                    SELECT 1 FROM assessments a WHERE a.event_id = e.event_id
                )
                ORDER BY e.created_at ASC LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
        return [self._row_to_event(row) for row in rows]

    def insert_assessment(self, assessment: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO assessments (
                    assessment_id, event_id, created_at, verdict, threat_type,
                    risk_level, findings_json, uncertainties_json,
                    evidence_refs_json, recommended_action,
                    requires_human_approval, model, prompt_version,
                    raw_response, fallback, error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    assessment["assessment_id"],
                    assessment["event_id"],
                    assessment.get("created_at", time.time()),
                    assessment["verdict"],
                    assessment["threat_type"],
                    assessment["risk_level"],
                    json.dumps(assessment.get("findings", []), ensure_ascii=False),
                    json.dumps(
                        assessment.get("uncertainties", []), ensure_ascii=False
                    ),
                    json.dumps(
                        assessment.get("evidence_refs", []), ensure_ascii=False
                    ),
                    assessment["recommended_action"],
                    1 if assessment.get("requires_human_approval") else 0,
                    assessment.get("model", ""),
                    assessment.get("prompt_version", "v1"),
                    assessment.get("raw_response", "")[:16000],
                    1 if assessment.get("fallback") else 0,
                    assessment.get("error", "")[:1000],
                ),
            )
            self._conn.commit()

    def _row_to_assessment(self, row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        for name in _JSON_FIELDS:
            result[name] = json.loads(result.pop(f"{name}_json") or "[]")
        result["requires_human_approval"] = bool(
            result["requires_human_approval"]
        )
        result["fallback"] = bool(result["fallback"])
        return result

    def get_assessment(self, assessment_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM assessments WHERE assessment_id = ?",
                (assessment_id,),
            ).fetchone()
        return self._row_to_assessment(row) if row else None

    def find_assessment_by_event(self, event_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM assessments WHERE event_id = ?", (event_id,)
            ).fetchone()
        return self._row_to_assessment(row) if row else None

    def list_assessments(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM assessments ORDER BY created_at DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        return [self._row_to_assessment(row) for row in rows]

    def stats(self) -> dict[str, Any]:
        with self._lock:
            events = self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            assessments = self._conn.execute(
                "SELECT COUNT(*) FROM assessments"
            ).fetchone()[0]
            pending = self._conn.execute(
                "SELECT COUNT(*) FROM events e WHERE NOT EXISTS "
                "(SELECT 1 FROM assessments a WHERE a.event_id = e.event_id)"
            ).fetchone()[0]
            by_category = {
                row[0]: row[1]
                for row in self._conn.execute(
                    "SELECT category, COUNT(*) FROM events GROUP BY category"
                ).fetchall()
            }
        return {
            "events": events,
            "assessments": assessments,
            "pending": pending,
            "events_by_category": by_category,
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
