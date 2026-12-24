"""FastAPI query and ingestion API for the investigation backend."""

from __future__ import annotations

import re
import logging
import time
import uuid
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import select

from ..config import load_config
from ..container import Application
from ..demo import generate_demo_pcap
from ..domain.schemas import FeedbackCreate
from ..observability import (
    log_context,
    record_http_request,
    update_queue_metrics,
)
from ..storage.orm import EvidenceRecord, InvestigationRecord, TraceRecord
from ..storage.serializers import (
    investigation_dict,
    job_dict,
    trace_dict,
)
from ..storage.orm import JobRecord


PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = PROJECT_ROOT / "frontend"
logger = logging.getLogger(__name__)


def _application(request: Request) -> Application:
    return request.app.state.application


AppDep = Annotated[Application, Depends(_application)]


def create_app(config_path: str | Path | None = None) -> FastAPI:
    path = Path(config_path) if config_path else PROJECT_ROOT / "config" / "config.json"
    config = load_config(path)
    application = Application(config)
    app = FastAPI(
        title="Traffic Investigation Agent API",
        version="0.7.0",
        description="Event -> Incident -> Tool Calling investigation -> Verifier -> Policy",
    )
    app.state.application = application

    @app.middleware("http")
    async def observe_request(request: Request, call_next):
        request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex
        started = time.perf_counter()
        status = 500
        route_path = request.url.path
        with log_context(
            request_id=request_id,
            method=request.method,
            path=route_path,
        ):
            try:
                response = await call_next(request)
                status = response.status_code
                response.headers["X-Request-ID"] = request_id
                return response
            finally:
                route = request.scope.get("route")
                template = getattr(route, "path", route_path)
                duration = time.perf_counter() - started
                record_http_request(
                    request.method, template, status, duration
                )
                logger.info(
                    "HTTP request completed status=%s duration_ms=%.1f",
                    status,
                    duration * 1000,
                )

    @app.get("/health/live")
    def health_live() -> dict:
        return {"status": "alive"}

    @app.get("/health/ready")
    def health_ready(app_ctx: AppDep) -> dict:
        ready = app_ctx.database.ready()
        if not ready:
            raise HTTPException(status_code=503, detail="database unavailable")
        return {
            "status": "ready",
            "database": app_ctx.database.backend,
            "llm_enabled": app_ctx.config.llm.enabled,
        }

    @app.get("/metrics")
    def prometheus_metrics(app_ctx: AppDep) -> Response:
        update_queue_metrics(app_ctx.database)
        return Response(
            generate_latest(),
            media_type=CONTENT_TYPE_LATEST,
        )

    @app.get("/api/v1/health")
    def health(app_ctx: AppDep) -> dict:
        return {
            "status": "ok",
            "llm_enabled": app_ctx.config.llm.enabled,
            "model": app_ctx.config.llm.model,
            "verifier_enabled": app_ctx.config.llm.verifier_enabled,
            "stats": app_ctx.stats(),
        }

    @app.get("/api/v1/stats")
    def stats(app_ctx: AppDep) -> dict:
        return app_ctx.stats()

    @app.post("/api/v1/ingest/pcap")
    async def ingest_pcap(
        app_ctx: AppDep,
        file: Annotated[UploadFile, File(...)],
        enqueue: bool = True,
    ) -> dict:
        filename = file.filename or "upload.pcap"
        suffix = Path(filename).suffix.lower()
        if suffix not in {".pcap", ".pcapng"}:
            raise HTTPException(status_code=400, detail="only .pcap and .pcapng are accepted")
        limit = app_ctx.config.api.max_upload_mb * 1024 * 1024
        data = await file.read(limit + 1)
        if len(data) > limit:
            raise HTTPException(status_code=413, detail="uploaded capture is too large")
        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", Path(filename).name)
        upload_dir = Path(app_ctx.config.storage.upload_dir)
        upload_dir.mkdir(parents=True, exist_ok=True)
        target = upload_dir / f"{uuid.uuid4().hex}_{safe_name}"
        target.write_bytes(data)
        try:
            return app_ctx.ingestion.ingest_pcap(target, enqueue=enqueue)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"capture ingestion failed: {exc}") from exc

    @app.post("/api/v1/demo/ingest")
    def ingest_demo(app_ctx: AppDep, enqueue: bool = True) -> dict:
        target = Path(app_ctx.config.storage.upload_dir) / "demo.pcap"
        generate_demo_pcap(target)
        return app_ctx.ingestion.ingest_pcap(target, enqueue=enqueue)

    @app.post("/api/v1/demo/run")
    def run_demo(app_ctx: AppDep, concurrency: int = 4) -> dict:
        target = Path(app_ctx.config.storage.upload_dir) / "demo.pcap"
        generate_demo_pcap(target)
        ingested = app_ctx.ingestion.ingest_pcap(
            target, enqueue=app_ctx.config.llm.enabled
        )
        processed = 0
        if app_ctx.config.llm.enabled and ingested.get("jobs", 0):
            worker = app_ctx.build_worker()
            processed = worker.run_forever(
                max_jobs=ingested["jobs"],
                concurrency=max(1, min(8, concurrency)),
            )
        return {
            "ingestion": ingested,
            "processed_jobs": processed,
            "stats": app_ctx.stats(),
        }

    @app.get("/api/v1/jobs/{job_id}")
    def get_job(job_id: str, app_ctx: AppDep) -> dict:
        job = app_ctx.jobs.get(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="job not found")
        return job

    @app.get("/api/v1/incidents")
    def list_incidents(app_ctx: AppDep, limit: int = 50) -> dict:
        return {"incidents": app_ctx.incidents.list(limit=max(1, min(200, limit)))}

    @app.get("/api/v1/incidents/{incident_id}")
    def get_incident(incident_id: str, app_ctx: AppDep) -> dict:
        incident = app_ctx.incidents.get(incident_id, include_events=True)
        if incident is None:
            raise HTTPException(status_code=404, detail="incident not found")
        return incident

    @app.get("/api/v1/incidents/{incident_id}/graph")
    def get_incident_graph(
        incident_id: str,
        app_ctx: AppDep,
        max_nodes: int = 80,
        max_edges: int = 160,
    ) -> dict:
        graph = app_ctx.graph.build(
            incident_id, max_nodes=max_nodes, max_edges=max_edges
        )
        if graph is None:
            raise HTTPException(status_code=404, detail="incident not found")
        return graph

    @app.post("/api/v1/incidents/{incident_id}/investigate")
    def investigate(incident_id: str, app_ctx: AppDep) -> dict:
        try:
            return app_ctx.enqueue_investigation(incident_id, manual=True)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="incident not found") from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.get("/api/v1/investigations/{investigation_id}")
    def get_investigation(investigation_id: str, app_ctx: AppDep) -> dict:
        with app_ctx.database.session() as session:
            row = session.get(InvestigationRecord, investigation_id)
            if row is None:
                raise HTTPException(status_code=404, detail="investigation not found")
            return investigation_dict(row)

    @app.get("/api/v1/investigations")
    def list_investigations(
        app_ctx: AppDep,
        incident_id: str | None = None,
        limit: int = 50,
    ) -> dict:
        with app_ctx.database.session() as session:
            query = select(InvestigationRecord)
            if incident_id:
                query = query.where(
                    InvestigationRecord.incident_id == incident_id
                )
            rows = session.scalars(
                query.order_by(InvestigationRecord.created_at.desc())
                .limit(max(1, min(200, limit)))
            ).all()
            return {
                "investigations": [
                    investigation_dict(row) for row in rows
                ]
            }

    @app.get("/api/v1/investigations/{investigation_id}/evidence")
    def get_investigation_evidence(
        investigation_id: str, app_ctx: AppDep
    ) -> dict:
        with app_ctx.database.session() as session:
            if session.get(InvestigationRecord, investigation_id) is None:
                raise HTTPException(
                    status_code=404, detail="investigation not found"
                )
            rows = session.scalars(
                select(EvidenceRecord)
                .where(EvidenceRecord.investigation_id == investigation_id)
                .order_by(EvidenceRecord.created_at)
            ).all()
            return {
                "investigation_id": investigation_id,
                "evidence": [
                    {
                        "ref": row.ref,
                        "kind": row.kind,
                        "source_id": row.source_id,
                        "title": row.title,
                        "content": row.content,
                        "sha256": row.sha256,
                        "trust_level": row.trust_level,
                    }
                    for row in rows
                ],
            }

    @app.get("/api/v1/investigations/{investigation_id}/trace")
    def get_trace(investigation_id: str, app_ctx: AppDep) -> dict:
        with app_ctx.database.session() as session:
            if session.get(InvestigationRecord, investigation_id) is None:
                raise HTTPException(status_code=404, detail="investigation not found")
            rows = session.scalars(
                select(TraceRecord)
                .where(TraceRecord.investigation_id == investigation_id)
                .order_by(TraceRecord.started_at)
            ).all()
            return {"investigation_id": investigation_id, "trace": [trace_dict(row) for row in rows]}

    @app.post("/api/v1/investigations/{investigation_id}/feedback")
    def feedback(
        investigation_id: str,
        payload: FeedbackCreate,
        app_ctx: AppDep,
    ) -> dict:
        result = app_ctx.add_feedback(
            investigation_id,
            label=payload.label,
            analyst=payload.analyst,
            note=payload.note,
        )
        if result is None:
            raise HTTPException(status_code=404, detail="investigation not found")
        return result

    if FRONTEND_DIR.is_dir():
        static_dir = FRONTEND_DIR / "static"
        if static_dir.is_dir():
            app.mount(
                "/static",
                StaticFiles(directory=static_dir),
                name="frontend-static",
            )

        @app.get("/", include_in_schema=False)
        def frontend_index() -> FileResponse:
            return FileResponse(FRONTEND_DIR / "index.html")

    return app
