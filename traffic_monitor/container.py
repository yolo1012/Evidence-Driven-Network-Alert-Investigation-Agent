"""Application composition root shared by CLI, Worker and FastAPI."""

from __future__ import annotations

import time
import uuid
from typing import Any

from sqlalchemy import func, select

from .agent.client import LlmClient
from .agent.workflow import InvestigationWorkflow
from .config import Config, load_config
from .jobs.queue import JobQueue
from .jobs.worker import JobWorker
from .services.evidence import EvidenceService
from .services.evidence_graph import EvidenceGraphService
from .services.incidents import IncidentService
from .services.ingestion import IngestionService
from .services.knowledge import KnowledgeService
from .services.security import SecurityInspector
from .services.trace import TraceWriter
from .storage.database import Database
from .storage.orm import (
    EventRecord,
    FeedbackRecord,
    IncidentRecord,
    InvestigationRecord,
    JobRecord,
)
from .storage.serializers import feedback_dict


class Application:
    def __init__(self, config: Config):
        self.config = config
        self.database = Database(
            config.storage.database_url or config.storage.database
        )
        self.database.create_all()
        self.incidents = IncidentService(self.database, config.incident)
        self.evidence = EvidenceService(self.database)
        self.security = SecurityInspector()
        self.graph = EvidenceGraphService(
            self.database, self.incidents, config.llm.assets
        )
        self.jobs = JobQueue(self.database, config.queue)
        self.trace = TraceWriter(self.database)
        self.knowledge = KnowledgeService(self.database, config.llm.runbook)
        self.ingestion = IngestionService(
            self.database, config, self.incidents, self.jobs
        )
        self.client: LlmClient | None = None
        self.workflow: InvestigationWorkflow | None = None
        if config.llm.enabled:
            self.client = LlmClient(config.llm)
            self.workflow = InvestigationWorkflow(
                self.database,
                config,
                self.incidents,
                self.evidence,
                self.graph,
                self.security,
                self.knowledge,
                self.trace,
                self.client,
            )

    @classmethod
    def from_config(cls, path: str) -> "Application":
        return cls(load_config(path))

    def investigate_incident(
        self,
        incident_id: str,
        *,
        fencing_context: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        if self.workflow is None:
            raise RuntimeError("LLM investigation is disabled in config")
        return self.workflow.investigate(
            incident_id, fencing_context=fencing_context
        )

    def enqueue_investigation(self, incident_id: str, *, manual: bool = False) -> dict[str, Any]:
        if self.workflow is None:
            raise RuntimeError("LLM investigation is disabled in config")
        if self.incidents.get(incident_id, include_events=False) is None:
            raise KeyError(incident_id)
        key = (
            f"manual-investigate:{incident_id}:{int(time.time() // 60)}"
            if manual
            else f"investigate:{incident_id}"
        )
        job_id, created = self.jobs.enqueue(
            "investigate_incident",
            {"incident_id": incident_id},
            idempotency_key=key,
        )
        return {"job_id": job_id, "created": created}

    def build_worker(self) -> JobWorker:
        def investigate(job: dict[str, Any]) -> dict[str, Any]:
            incident_id = job["payload"].get("incident_id")
            if not incident_id:
                raise ValueError("job payload missing incident_id")
            result = self.investigate_incident(
                str(incident_id),
                fencing_context={
                    "job_id": job["job_id"],
                    "worker_id": job.get("lease_owner"),
                    "lease_version": job.get("lease_version"),
                },
            )
            if result is None:
                raise ValueError(f"incident not found: {incident_id}")
            return {"investigation_id": result["investigation_id"]}

        return JobWorker(
            self.jobs,
            {"investigate_incident": investigate},
            self.config.queue,
        )

    def add_feedback(
        self,
        investigation_id: str,
        *,
        label: str,
        analyst: str,
        note: str,
    ) -> dict[str, Any] | None:
        with self.database.session() as session:
            if session.get(InvestigationRecord, investigation_id) is None:
                return None
            row = FeedbackRecord(
                feedback_id="FDB-" + uuid.uuid4().hex[:16].upper(),
                investigation_id=investigation_id,
                label=label,
                analyst=analyst,
                note=note,
                created_at=time.time(),
            )
            session.add(row)
            session.flush()
            return feedback_dict(row)

    def stats(self) -> dict[str, int]:
        with self.database.session() as session:
            return {
                "events": session.scalar(select(func.count()).select_from(EventRecord)) or 0,
                "incidents": session.scalar(select(func.count()).select_from(IncidentRecord)) or 0,
                "jobs": session.scalar(select(func.count()).select_from(JobRecord)) or 0,
                "investigations": session.scalar(
                    select(func.count()).select_from(InvestigationRecord)
                )
                or 0,
                "feedback": session.scalar(select(func.count()).select_from(FeedbackRecord)) or 0,
            }

    def close(self) -> None:
        self.database.dispose()
