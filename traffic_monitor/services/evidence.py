"""Evidence registry with stable references and content hashes."""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from sqlalchemy import select

from ..storage.database import Database
from ..storage.orm import EvidenceRecord


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    return json.dumps(content, ensure_ascii=False, sort_keys=True, default=str)


class EvidenceService:
    def __init__(self, database: Database):
        self.database = database

    def register(
        self,
        *,
        ref: str,
        incident_id: str | None,
        investigation_id: str | None,
        kind: str,
        source_id: str,
        title: str,
        content: Any,
        trust_level: str = "authoritative",
    ) -> dict[str, Any]:
        text = _content_text(content)
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        with self.database.session() as session:
            row = session.get(EvidenceRecord, ref)
            if row is None:
                row = EvidenceRecord(
                    ref=ref,
                    incident_id=incident_id,
                    investigation_id=investigation_id,
                    kind=kind,
                    source_id=source_id,
                    title=title,
                    content=text[:12000],
                    sha256=digest,
                    trust_level=trust_level,
                    created_at=time.time(),
                )
                session.add(row)
            else:
                row.investigation_id = investigation_id or row.investigation_id
                row.content = text[:12000]
                row.sha256 = digest
        return {
            "ref": ref,
            "kind": kind,
            "title": title,
            "sha256": digest,
            "trust_level": trust_level,
        }

    def get_many(self, refs: list[str]) -> list[dict[str, Any]]:
        if not refs:
            return []
        with self.database.session() as session:
            rows = session.execute(
                select(EvidenceRecord).where(EvidenceRecord.ref.in_(refs))
            ).scalars().all()
        by_ref = {row.ref: row for row in rows}
        return [
            {
                "ref": row.ref,
                "kind": row.kind,
                "source_id": row.source_id,
                "title": row.title,
                "content": row.content,
                "sha256": row.sha256,
                "trust_level": row.trust_level,
            }
            for ref in refs
            if (row := by_ref.get(ref)) is not None
        ]

    def exists(self, ref: str) -> bool:
        with self.database.session() as session:
            return session.get(EvidenceRecord, ref) is not None
