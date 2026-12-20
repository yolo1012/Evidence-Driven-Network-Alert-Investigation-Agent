"""Worker process for durable backend jobs."""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Callable

from ..config import QueueConfig
from .queue import JobQueue

logger = logging.getLogger(__name__)
Handler = Callable[[dict], dict]


class JobWorker:
    def __init__(
        self,
        queue: JobQueue,
        handlers: dict[str, Handler],
        config: QueueConfig,
        *,
        worker_id: str | None = None,
    ):
        self.queue = queue
        self.handlers = handlers
        self.config = config
        self.worker_id = worker_id or f"worker-{uuid.uuid4().hex[:8]}"

    def run_once(self) -> dict | None:
        job = self.queue.claim(self.worker_id)
        if job is None:
            return None
        handler = self.handlers.get(job["job_type"])
        if handler is None:
            self.queue.fail(
                job["job_id"], f"no handler for job type {job['job_type']}"
            )
            return {"job_id": job["job_id"], "status": "dead_letter"}
        try:
            stop_heartbeat = threading.Event()

            def heartbeat() -> None:
                interval = max(0.05, min(30.0, self.config.lease_seconds / 3))
                while not stop_heartbeat.wait(interval):
                    self.queue.heartbeat(job["job_id"], self.worker_id)

            heartbeat_thread = threading.Thread(
                target=heartbeat,
                name=f"heartbeat-{job['job_id']}",
                daemon=True,
            )
            heartbeat_thread.start()
            result = handler(job)
            stop_heartbeat.set()
            heartbeat_thread.join(timeout=1.0)
            self.queue.complete(job["job_id"], result)
            return {
                "job_id": job["job_id"],
                "status": "succeeded",
                "result": result,
            }
        except Exception as exc:
            if "stop_heartbeat" in locals():
                stop_heartbeat.set()
            logger.exception("Job %s failed", job["job_id"])
            status = self.queue.fail(job["job_id"], str(exc))
            return {
                "job_id": job["job_id"],
                "status": status,
                "error": str(exc),
            }

    def run_forever(self, *, max_jobs: int | None = None) -> int:
        processed = 0
        while max_jobs is None or processed < max_jobs:
            outcome = self.run_once()
            if outcome is None:
                time.sleep(max(0.05, self.config.poll_seconds))
                continue
            processed += 1
        return processed
