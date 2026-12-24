from __future__ import annotations

import io
import json
import logging
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from fastapi.testclient import TestClient

from traffic_monitor.agent.client import LlmClient
from traffic_monitor.api.app import create_app
from traffic_monitor.config import LlmConfig, load_config
from traffic_monitor.container import Application
from traffic_monitor.jobs.worker import JobWorker
from traffic_monitor.observability import JsonFormatter, log_context


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _config(path: Path):
    config = load_config(PROJECT_ROOT / "config" / "config.json")
    config.storage.database_url = None
    config.storage.database = str(path)
    config.storage.upload_dir = str(path.parent / "uploads")
    config.llm.enabled = False
    return config


class _RetryHandler(BaseHTTPRequestHandler):
    requests: list[dict] = []
    statuses: list[tuple[int, dict]] = []

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(size))
        type(self).requests.append(body)
        status, extra_headers = type(self).statuses.pop(0)
        if status >= 400:
            raw = b'{"error":"temporary"}'
        else:
            raw = json.dumps(
                {
                    "choices": [
                        {
                            "message": {"content": '{"ok": true}'},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"total_tokens": 3},
                }
            ).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for key, value in extra_headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format, *args):
        return None


class ObservabilityTests(unittest.TestCase):
    def test_json_formatter_includes_log_context(self):
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(JsonFormatter())
        logger = logging.getLogger("test.observability")
        logger.handlers = [handler]
        logger.propagate = False
        logger.setLevel(logging.INFO)
        with log_context(
            request_id="req-1",
            job_id="job-1",
            investigation_id="inv-1",
        ):
            logger.info("completed")
        payload = json.loads(stream.getvalue())
        self.assertEqual(payload["message"], "completed")
        self.assertEqual(payload["request_id"], "req-1")
        self.assertEqual(payload["job_id"], "job-1")
        self.assertEqual(payload["investigation_id"], "inv-1")

    def test_api_health_metrics_and_request_id(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = _config(root / "api.db")
            config_path = root / "config.json"
            config_path.write_text(
                json.dumps(config.to_dict(), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            app = create_app(config_path)
            try:
                with TestClient(app) as client:
                    live = client.get("/health/live")
                    self.assertEqual(live.status_code, 200)
                    ready = client.get("/health/ready")
                    self.assertEqual(ready.status_code, 200)
                    self.assertEqual(ready.json()["database"], "sqlite")
                    health = client.get(
                        "/api/v1/health", headers={"X-Request-ID": "req-test"}
                    )
                    self.assertEqual(health.headers["X-Request-ID"], "req-test")
                    metrics = client.get("/metrics")
                    self.assertEqual(metrics.status_code, 200)
                    self.assertIn(
                        "traffic_http_requests_total", metrics.text
                    )
                    self.assertIn("traffic_job_queue_depth", metrics.text)
            finally:
                app.state.application.close()


class FaultInjectionTests(unittest.TestCase):
    def test_worker_retries_and_dead_letters_failures(self):
        with tempfile.TemporaryDirectory() as temporary:
            app = Application(_config(Path(temporary) / "jobs.db"))
            try:
                app.jobs.enqueue(
                    "fail_retry", {}, idempotency_key="retry", max_attempts=2
                )
                app.jobs.enqueue(
                    "fail_dead", {}, idempotency_key="dead", max_attempts=1
                )
                worker = JobWorker(
                    app.jobs,
                    {
                        "fail_retry": lambda job: (_ for _ in ()).throw(
                            RuntimeError("temporary failure")
                        ),
                        "fail_dead": lambda job: (_ for _ in ()).throw(
                            RuntimeError("permanent failure")
                        ),
                    },
                    app.config.queue,
                )
                first = worker.run_once()
                second = worker.run_once()
                statuses = {first["status"], second["status"]}
                self.assertEqual(statuses, {"retrying", "dead_letter"})
            finally:
                app.close()

    def test_llm_client_retries_429_and_5xx(self):
        _RetryHandler.requests = []
        _RetryHandler.statuses = [
            (503, {"Retry-After": "0.01"}),
            (429, {"Retry-After": "0.01"}),
            (200, {}),
        ]
        server = ThreadingHTTPServer(("127.0.0.1", 0), _RetryHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        os.environ["TEST_RETRY_KEY"] = "secret"
        config = LlmConfig(
            base_url=f"http://127.0.0.1:{server.server_port}/v1",
            model="test-model",
            api_key_env="TEST_RETRY_KEY",
            max_retries=2,
        )
        try:
            content, _usage = LlmClient(config).chat(
                [{"role": "user", "content": "json"}]
            )
        finally:
            server.shutdown()
            server.server_close()
            os.environ.pop("TEST_RETRY_KEY", None)
        self.assertEqual(content, '{"ok": true}')
        self.assertEqual(len(_RetryHandler.requests), 3)


if __name__ == "__main__":
    unittest.main()
