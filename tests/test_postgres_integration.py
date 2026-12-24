from __future__ import annotations

import os
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.dialects import postgresql

from traffic_monitor.config import load_config
from traffic_monitor.container import Application
from traffic_monitor.storage.database import Database
from traffic_monitor.storage.orm import Base, JobRecord


PROJECT_ROOT = Path(__file__).resolve().parents[1]
POSTGRES_URL = os.getenv("TEST_DATABASE_URL")


class PostgresSqlShapeTests(unittest.TestCase):
    def test_claim_query_compiles_skip_locked(self):
        statement = (
            select(JobRecord)
            .where(JobRecord.status == "queued")
            .order_by(JobRecord.priority)
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        sql = str(statement.compile(dialect=postgresql.dialect()))
        self.assertIn("FOR UPDATE SKIP LOCKED", sql)


@unittest.skipUnless(POSTGRES_URL, "TEST_DATABASE_URL is not configured")
class PostgresIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.config = load_config(PROJECT_ROOT / "config" / "config.json")
        self.config.storage.database_url = POSTGRES_URL
        self.config.storage.upload_dir = str(
            Path(self.temporary.name) / "uploads"
        )
        self.config.llm.enabled = False
        self.app = Application(self.config)
        Base.metadata.drop_all(self.app.database.engine)
        Base.metadata.create_all(self.app.database.engine)

    def tearDown(self):
        Base.metadata.drop_all(self.app.database.engine)
        self.app.close()
        self.temporary.cleanup()

    def test_skip_locked_claims_are_unique_under_concurrency(self):
        for index in range(60):
            self.app.jobs.enqueue(
                "noop",
                {"index": index},
                idempotency_key=f"pg-claim-{index}",
            )

        def drain(worker_id: str) -> list[str]:
            claimed = []
            while True:
                job = self.app.jobs.claim(worker_id)
                if job is None:
                    return claimed
                claimed.append(job["job_id"])

        with ThreadPoolExecutor(max_workers=10) as pool:
            groups = list(
                pool.map(drain, [f"pg-worker-{i}" for i in range(10)])
            )
        claimed = [job_id for group in groups for job_id in group]
        self.assertEqual(len(claimed), 60)
        self.assertEqual(len(set(claimed)), 60)

    def test_lease_recovery_and_fencing_token(self):
        self.config.queue.lease_seconds = 0.05
        self.app.jobs.config.lease_seconds = 0.05
        job_id, _ = self.app.jobs.enqueue(
            "noop",
            {"incident_id": None},
            idempotency_key="pg-fencing",
            max_attempts=2,
        )
        first = self.app.jobs.claim("worker-old")
        assert first is not None
        self.assertEqual(first["lease_version"], 1)
        time.sleep(0.08)
        second = self.app.jobs.claim("worker-new")
        assert second is not None
        self.assertEqual(second["job_id"], job_id)
        self.assertEqual(second["attempts"], 2)
        self.assertEqual(second["lease_version"], 2)
        self.assertFalse(
            self.app.jobs.complete(
                job_id,
                {"stale": True},
                worker_id="worker-old",
                lease_version=1,
            )
        )
        self.assertTrue(
            self.app.jobs.complete(
                job_id,
                {"ok": True},
                worker_id="worker-new",
                lease_version=2,
            )
        )


if __name__ == "__main__":
    unittest.main()
