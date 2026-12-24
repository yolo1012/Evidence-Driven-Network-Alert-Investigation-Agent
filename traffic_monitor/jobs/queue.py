"""Lease-based durable job queue with retry and dead-letter states."""

from __future__ import annotations

import time
import uuid
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from ..config import QueueConfig
from ..storage.database import Database
from ..storage.orm import InvestigationRecord, JobRecord
from ..storage.serializers import job_dict


class LeaseLostError(RuntimeError):
    """Raised when a stale worker attempts to commit after losing its lease."""


class JobQueue:
    def __init__(self, database: Database, config: QueueConfig):
        self.database = database
        self.config = config

    def enqueue(
        self,
        job_type: str,
        payload: dict[str, Any],
        *,
        idempotency_key: str | None = None,
        priority: int = 100,
        max_attempts: int | None = None,
    ) -> tuple[str, bool]:
        now = time.time()
        with self.database.session() as session:
            if idempotency_key:
                existing = session.scalar(
                    select(JobRecord).where(
                        JobRecord.idempotency_key == idempotency_key
                    )
                )
                if existing is not None:
                    return existing.job_id, False
            job_id = "JOB-" + uuid.uuid4().hex[:16].upper()
            session.add(
                JobRecord(
                    job_id=job_id,
                    job_type=job_type,
                    payload=payload,
                    idempotency_key=idempotency_key,
                    status="queued",
                    attempts=0,
                    max_attempts=max_attempts or max(1, self.config.max_attempts),
                    priority=priority,
                    available_at=now,
                    last_error="",
                    result={},
                    created_at=now,
                    updated_at=now,
                )
            )
            try:
                session.flush()
            except IntegrityError:
                session.rollback()
                existing = session.scalar(
                    select(JobRecord).where(
                        JobRecord.idempotency_key == idempotency_key
                    )
                )
                if existing is None:
                    raise
                return existing.job_id, False
        return job_id, True

    def claim(self, worker_id: str) -> dict[str, Any] | None:
        now = time.time()
        with self.database.session() as session:
            expired_payloads = session.execute(
                update(JobRecord)
                .where(
                    JobRecord.status == "running",
                    JobRecord.lease_expires_at.is_not(None),
                    JobRecord.lease_expires_at < now,
                )
                .values(
                    status="retrying",
                    lease_owner=None,
                    lease_expires_at=None,
                    available_at=now,
                    updated_at=now,
                    last_error="lease expired",
                )
                .returning(JobRecord.payload)
            ).scalars().all()
            for payload in expired_payloads:
                incident_id = payload.get("incident_id")
                if incident_id:
                    session.execute(
                        update(InvestigationRecord)
                        .where(
                            InvestigationRecord.incident_id == incident_id,
                            InvestigationRecord.status == "running",
                        )
                        .values(
                            status="abandoned",
                            completed_at=now,
                            error="worker lease expired before completion",
                        )
                    )
            session.flush()

            if self.database.backend == "postgresql":
                row = session.scalar(
                    select(JobRecord)
                    .where(
                        JobRecord.status.in_(("queued", "retrying")),
                        JobRecord.available_at <= now,
                    )
                    .order_by(JobRecord.priority, JobRecord.available_at)
                    .limit(1)
                    .with_for_update(skip_locked=True)
                )
                if row is None:
                    return None
                row.status = "running"
                row.attempts += 1
                row.lease_owner = worker_id
                row.lease_expires_at = now + max(
                    0.01, self.config.lease_seconds
                )
                row.lease_version += 1
                row.heartbeat_at = now
                row.updated_at = now
                session.flush()
                return job_dict(row)

            candidate_id = (
                select(JobRecord.job_id)
                .where(
                    JobRecord.status.in_(("queued", "retrying")),
                    JobRecord.available_at <= now,
                )
                .order_by(JobRecord.priority, JobRecord.available_at)
                .limit(1)
                .scalar_subquery()
            )
            row = session.execute(
                update(JobRecord)
                .where(JobRecord.job_id == candidate_id)
                .values(
                    status="running",
                    attempts=JobRecord.attempts + 1,
                    lease_owner=worker_id,
                    lease_expires_at=now
                    + max(0.01, self.config.lease_seconds),
                    lease_version=JobRecord.lease_version + 1,
                    heartbeat_at=now,
                    updated_at=now,
                )
                .returning(JobRecord)
            ).scalar_one_or_none()
            if row is None:
                return None
            return job_dict(row)

    def complete(
        self,
        job_id: str,
        result: dict[str, Any],
        *,
        worker_id: str | None = None,
        lease_version: int | None = None,
    ) -> bool:
        now = time.time()
        with self.database.session() as session:
            conditions = [
                JobRecord.job_id == job_id,
                JobRecord.status == "running",
            ]
            if worker_id is not None:
                conditions.extend(
                    [
                        JobRecord.lease_owner == worker_id,
                        JobRecord.lease_expires_at > now,
                    ]
                )
            if lease_version is not None:
                conditions.append(JobRecord.lease_version == lease_version)
            completed = session.execute(
                update(JobRecord)
                .where(*conditions)
                .values(
                    status="succeeded",
                    result=result,
                    lease_owner=None,
                    lease_expires_at=None,
                    last_error="",
                    updated_at=now,
                )
                .returning(JobRecord.job_id)
            ).scalar_one_or_none()
            return completed is not None

    def fail(
        self,
        job_id: str,
        error: str,
        *,
        worker_id: str | None = None,
        lease_version: int | None = None,
        permanent: bool = False,
    ) -> str:
        now = time.time()
        with self.database.session() as session:
            query = select(JobRecord).where(JobRecord.job_id == job_id)
            if self.database.backend == "postgresql":
                query = query.with_for_update()
            row = session.scalar(query)
            if row is None:
                return "missing"
            if worker_id is not None and row.lease_owner != worker_id:
                return "lease_lost"
            if lease_version is not None and row.lease_version != lease_version:
                return "lease_lost"
            row.last_error = error[:4000]
            row.lease_owner = None
            row.lease_expires_at = None
            row.updated_at = now
            if permanent or row.attempts >= row.max_attempts:
                row.status = "dead_letter"
            else:
                row.status = "retrying"
                row.available_at = now + min(300.0, 2.0 ** row.attempts)
            return row.status

    def heartbeat(
        self,
        job_id: str,
        worker_id: str,
        *,
        lease_version: int | None = None,
    ) -> bool:
        now = time.time()
        with self.database.session() as session:
            conditions = [
                JobRecord.job_id == job_id,
                JobRecord.status == "running",
                JobRecord.lease_owner == worker_id,
            ]
            if lease_version is not None:
                conditions.append(JobRecord.lease_version == lease_version)
            updated = session.execute(
                update(JobRecord)
                .where(*conditions)
                .values(
                    heartbeat_at=now,
                    lease_expires_at=now
                    + max(0.01, self.config.lease_seconds),
                    updated_at=now,
                )
                .returning(JobRecord.job_id)
            ).scalar_one_or_none()
            return updated is not None

    def validate_fencing(
        self,
        job_id: str,
        worker_id: str,
        lease_version: int,
    ) -> bool:
        now = time.time()
        with self.database.session() as session:
            valid = session.scalar(
                select(JobRecord.job_id).where(
                    JobRecord.job_id == job_id,
                    JobRecord.status == "running",
                    JobRecord.lease_owner == worker_id,
                    JobRecord.lease_version == lease_version,
                    JobRecord.lease_expires_at > now,
                )
            )
            return valid is not None

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self.database.session() as session:
            row = session.get(JobRecord, job_id)
            return job_dict(row) if row else None
