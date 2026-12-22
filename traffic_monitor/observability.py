"""Structured logging, request context and Prometheus metrics."""

from __future__ import annotations

import contextvars
import json
import logging
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from prometheus_client import Counter, Gauge, Histogram
from sqlalchemy import func, select

from .storage.database import Database
from .storage.orm import JobRecord


_log_context: contextvars.ContextVar[dict[str, Any]] = contextvars.ContextVar(
    "traffic_log_context", default={}
)

HTTP_REQUESTS = Counter(
    "traffic_http_requests_total",
    "HTTP requests processed by the API",
    ["method", "path", "status"],
)
HTTP_DURATION = Histogram(
    "traffic_http_request_duration_seconds",
    "HTTP request duration",
    ["method", "path"],
)
LLM_REQUESTS = Counter(
    "traffic_llm_requests_total",
    "Model API attempts",
    ["model", "status"],
)
LLM_DURATION = Histogram(
    "traffic_llm_request_duration_seconds",
    "Model API attempt duration",
    ["model"],
)
LLM_TOKENS = Counter(
    "traffic_llm_tokens_total",
    "Token usage reported by model API",
    ["model", "type"],
)
TOOL_CALLS = Counter(
    "traffic_tool_calls_total",
    "Investigation tool calls",
    ["tool", "status"],
)
TOOL_DURATION = Histogram(
    "traffic_tool_call_duration_seconds",
    "Investigation tool duration",
    ["tool"],
)
JOBS_PROCESSED = Counter(
    "traffic_jobs_processed_total",
    "Jobs completed by workers",
    ["status"],
)
JOB_DURATION = Histogram(
    "traffic_job_duration_seconds",
    "Worker job duration",
    ["job_type", "status"],
)
INVESTIGATIONS = Counter(
    "traffic_investigations_total",
    "Completed investigations",
    ["verdict", "fallback"],
)
JOB_QUEUE_DEPTH = Gauge(
    "traffic_job_queue_depth",
    "Current jobs by persistent status",
    ["status"],
)


def _context_fields() -> dict[str, Any]:
    return dict(_log_context.get())


@contextmanager
def log_context(**fields: Any) -> Iterator[None]:
    current = dict(_log_context.get())
    current.update({key: value for key, value in fields.items() if value is not None})
    token = _log_context.set(current)
    try:
        yield
    finally:
        _log_context.reset(token)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(
                record.created, tz=timezone.utc
            ).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            **_context_fields(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(verbose: bool = False) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def record_http_request(method: str, path: str, status: int, duration: float) -> None:
    HTTP_REQUESTS.labels(method=method, path=path, status=str(status)).inc()
    HTTP_DURATION.labels(method=method, path=path).observe(duration)


def record_llm_request(
    model: str,
    status: str,
    duration: float,
    usage: dict[str, Any] | None = None,
) -> None:
    LLM_REQUESTS.labels(model=model, status=status).inc()
    LLM_DURATION.labels(model=model).observe(duration)
    usage = usage or {}
    for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
        value = usage.get(key)
        if isinstance(value, (int, float)):
            LLM_TOKENS.labels(model=model, type=key).inc(int(value))


def record_tool_call(tool: str, status: str, duration: float) -> None:
    TOOL_CALLS.labels(tool=tool, status=status).inc()
    TOOL_DURATION.labels(tool=tool).observe(duration)


def record_job(job_type: str, status: str, duration: float) -> None:
    JOBS_PROCESSED.labels(status=status).inc()
    JOB_DURATION.labels(job_type=job_type, status=status).observe(duration)


def record_investigation(verdict: str | None, fallback: bool) -> None:
    INVESTIGATIONS.labels(
        verdict=verdict or "unknown", fallback=str(fallback).lower()
    ).inc()


def update_queue_metrics(database: Database) -> None:
    with database.session() as session:
        rows = session.execute(
            select(JobRecord.status, func.count())
            .group_by(JobRecord.status)
        ).all()
    counts = {status: 0 for status in ("queued", "running", "retrying", "succeeded", "dead_letter")}
    counts.update({status: count for status, count in rows})
    for status, count in counts.items():
        JOB_QUEUE_DEPTH.labels(status=status).set(count)
