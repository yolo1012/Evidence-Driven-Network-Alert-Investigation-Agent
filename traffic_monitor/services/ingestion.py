"""PCAP ingestion: parse -> detect -> correlate -> enqueue investigation jobs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..config import Config
from ..detection.engine import DetectionEngine
from ..jobs.queue import JobQueue
from ..models import Event
from ..parsing.pcap import read_packets
from ..storage.database import Database
from .incidents import IncidentService


class IngestionService:
    def __init__(
        self,
        database: Database,
        config: Config,
        incidents: IncidentService,
        jobs: JobQueue,
    ):
        self.database = database
        self.config = config
        self.incidents = incidents
        self.jobs = jobs

    def ingest_events(self, events: list[Event], *, enqueue: bool = True) -> dict[str, Any]:
        incident_ids: list[str] = []
        with self.database.session() as session:
            for event in events:
                incident_id = self.incidents.correlate_event(event, session=session)
                if incident_id not in incident_ids:
                    incident_ids.append(incident_id)
        job_ids: list[str] = []
        if enqueue and self.config.llm.enabled:
            for incident_id in incident_ids:
                job_id, created = self.jobs.enqueue(
                    "investigate_incident",
                    {"incident_id": incident_id},
                    idempotency_key=f"investigate:{incident_id}",
                )
                if created:
                    job_ids.append(job_id)
        return {
            "events": len(events),
            "incidents": len(incident_ids),
            "incident_ids": incident_ids,
            "jobs": len(job_ids),
            "job_ids": job_ids,
        }

    def ingest_pcap(
        self, path: str | Path, *, enqueue: bool = True
    ) -> dict[str, Any]:
        engine = DetectionEngine(self.config)
        events: list[Event] = []
        packets = 0
        for packet in read_packets(path):
            packets += 1
            events.extend(engine.process(packet))
        result = self.ingest_events(events, enqueue=enqueue)
        return {"packets": packets, **result}
