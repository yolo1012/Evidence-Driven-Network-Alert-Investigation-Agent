"""Lightweight lexical retrieval for runbooks and human-confirmed cases."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from sqlalchemy import select

from ..storage.database import Database
from ..storage.orm import FeedbackRecord, IncidentRecord, InvestigationRecord


def _tokens(text: str) -> set[str]:
    lowered = text.lower()
    tokens = set(re.findall(r"[a-z0-9_./:-]{2,}", lowered))
    for sequence in re.findall(r"[\u4e00-\u9fff]+", lowered):
        tokens.update(sequence)
        tokens.update(
            sequence[index : index + 2]
            for index in range(max(0, len(sequence) - 1))
        )
    return tokens


def lexical_score(query: str, text: str) -> float:
    query_tokens = _tokens(query)
    if not query_tokens:
        return 0.0
    text_tokens = _tokens(text)
    overlap = query_tokens & text_tokens
    return sum(2.0 if len(token) >= 2 else 0.25 for token in overlap)


class KnowledgeService:
    def __init__(self, database: Database, runbook_path: str | Path | None):
        self.database = database
        self.runbook_path = Path(runbook_path) if runbook_path else None

    def _runbook_sections(self) -> list[dict[str, str]]:
        if self.runbook_path is None or not self.runbook_path.is_file():
            return []
        text = self.runbook_path.read_text(encoding="utf-8")
        sections: list[dict[str, str]] = []
        current_title = "general"
        current_lines: list[str] = []
        for line in text.splitlines():
            if line.startswith("## "):
                if current_lines:
                    sections.append(
                        {
                            "title": current_title,
                            "text": "\n".join(current_lines).strip(),
                        }
                    )
                current_title = line[3:].strip()
                current_lines = []
            elif not line.startswith("# "):
                current_lines.append(line)
        if current_lines:
            sections.append(
                {"title": current_title, "text": "\n".join(current_lines).strip()}
            )
        return [item for item in sections if item["text"]]

    def search_runbooks(
        self,
        query: str,
        category: str | None = None,
        limit: int = 3,
    ) -> list[dict[str, Any]]:
        results = []
        for section in self._runbook_sections():
            title = section["title"]
            score = lexical_score(query + " " + (category or ""), title + " " + section["text"])
            if category and category.lower() in title.lower():
                score += 8.0
            if score <= 0:
                continue
            digest = hashlib.sha1(title.encode("utf-8")).hexdigest()[:8]
            results.append(
                {
                    "ref": f"kb:runbook:{digest}",
                    "title": title,
                    "content": section["text"][:3000],
                    "score": round(score, 3),
                }
            )
        results.sort(key=lambda item: item["score"], reverse=True)
        return results[: max(1, limit)]

    def search_cases(
        self,
        query: str,
        category: str | None = None,
        limit: int = 3,
    ) -> list[dict[str, Any]]:
        with self.database.session() as session:
            rows = session.execute(
                select(InvestigationRecord, IncidentRecord)
                .join(
                    IncidentRecord,
                    IncidentRecord.incident_id == InvestigationRecord.incident_id,
                )
                .join(
                    FeedbackRecord,
                    FeedbackRecord.investigation_id
                    == InvestigationRecord.investigation_id,
                )
                .where(
                    FeedbackRecord.label == "confirmed",
                    InvestigationRecord.status == "completed",
                )
            ).all()
        results = []
        for investigation, incident in rows:
            haystack = json.dumps(
                {
                    "category": incident.primary_category,
                    "attack_types": incident.attack_types,
                    "title": incident.title,
                    "findings": investigation.findings,
                    "verdict": investigation.verdict,
                    "action": investigation.recommended_action,
                },
                ensure_ascii=False,
            )
            score = lexical_score(query + " " + (category or ""), haystack)
            if category and category == incident.primary_category:
                score += 5.0
            if score <= 0:
                continue
            results.append(
                {
                    "ref": f"case:{investigation.investigation_id}",
                    "investigation_id": investigation.investigation_id,
                    "incident_id": incident.incident_id,
                    "category": incident.primary_category,
                    "verdict": investigation.verdict,
                    "risk_level": investigation.risk_level,
                    "findings": investigation.findings,
                    "recommended_action": investigation.recommended_action,
                    "score": round(score, 3),
                }
            )
        results.sort(key=lambda item: item["score"], reverse=True)
        return results[: max(1, limit)]
