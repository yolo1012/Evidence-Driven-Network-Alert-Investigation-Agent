from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from traffic_monitor.agent.analyzer import LlmAnalyzer
from traffic_monitor.agent.client import LlmClient
from traffic_monitor.agent.schema import parse_json_object, validate_verdict
from traffic_monitor.config import LlmConfig, load_config, load_env_file
from traffic_monitor.models import Event
from traffic_monitor.storage.sqlite_store import EventStore


def sample_event(event_id: str = "EVT-TEST-1") -> Event:
    return Event(
        event_id=event_id,
        category="Flood",
        sub_type="SYN_Flood",
        src_ip="10.0.0.10",
        src_mac="00:0c:29:7b:13:e3",
        src_port=0,
        dst_ip="10.0.0.20",
        dst_mac="00:0c:29:85:26:51",
        dst_port=80,
        protocol="TCP",
        packet_count=500,
        byte_count=30000,
        pps=500.0,
        bps=240000.0,
        start_time=1792656040,
        end_time=1792656040,
        engine_source="flood-engine",
        severity=4,
    )


class _ApiHandler(BaseHTTPRequestHandler):
    requests: list[dict] = []
    response_content = ""

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(size))
        type(self).requests.append(
            {
                "path": self.path,
                "authorization": self.headers.get("Authorization", ""),
                "body": body,
            }
        )
        raw = json.dumps(
            {
                "choices": [
                    {"message": {"content": type(self).response_content}}
                ],
                "usage": {"total_tokens": 20},
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format, *args):
        return None


class LlmPipelineTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.store = EventStore(Path(self.temporary.name) / "test.db")
        self.store.insert_event(sample_event())

    def tearDown(self):
        self.store.close()
        self.temporary.cleanup()
        os.environ.pop("TEST_LLM_KEY", None)

    def test_openai_compatible_api_creates_assessment(self):
        _ApiHandler.requests = []
        _ApiHandler.response_content = json.dumps(
            {
                "verdict": "suspicious",
                "threat_type": "flood",
                "risk_level": "high",
                "evidence_refs": ["event:EVT-TEST-1"],
                "findings": ["500 个 SYN 报文在短时间内集中到同一目的端"],
                "uncertainties": ["未确认该目的端是否存在正常业务峰值"],
                "recommended_action": "manual_review",
                "requires_human_approval": True,
            },
            ensure_ascii=False,
        )
        server = ThreadingHTTPServer(("127.0.0.1", 0), _ApiHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        os.environ["TEST_LLM_KEY"] = "secret-value"
        config = LlmConfig(
            base_url=f"http://127.0.0.1:{server.server_port}/v1",
            model="test-model",
            api_key_env="TEST_LLM_KEY",
            max_retries=0,
        )
        try:
            analyzer = LlmAnalyzer(self.store, LlmClient(config), config)
            assessment = analyzer.process("EVT-TEST-1")
            again = analyzer.process("EVT-TEST-1")
        finally:
            server.shutdown()
            server.server_close()

        assert assessment is not None and again is not None
        self.assertEqual(assessment["assessment_id"], again["assessment_id"])
        self.assertEqual(assessment["verdict"], "suspicious")
        self.assertFalse(assessment["fallback"])
        self.assertEqual(len(_ApiHandler.requests), 1)
        request = _ApiHandler.requests[0]
        self.assertEqual(request["path"], "/v1/chat/completions")
        self.assertEqual(request["authorization"], "Bearer secret-value")
        self.assertEqual(request["body"]["model"], "test-model")
        self.assertEqual(request["body"]["response_format"], {"type": "json_object"})

    def test_api_failure_uses_explicit_rule_fallback(self):
        socket_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        socket_probe.bind(("127.0.0.1", 0))
        port = socket_probe.getsockname()[1]
        socket_probe.close()
        config = LlmConfig(
            base_url=f"http://127.0.0.1:{port}/v1",
            model="unavailable",
            timeout_seconds=0.2,
            max_retries=0,
        )
        assessment = LlmAnalyzer(
            self.store, LlmClient(config), config
        ).process("EVT-TEST-1")
        assert assessment is not None
        self.assertTrue(assessment["fallback"])
        self.assertEqual(assessment["verdict"], "needs_review")
        self.assertTrue(assessment["requires_human_approval"])
        self.assertIn("EVT-TEST-1", assessment["evidence_refs"][0])


class SchemaAndConfigTests(unittest.TestCase):
    def test_fenced_json_and_validation(self):
        value = parse_json_object('```json\n{"verdict": "benign"}\n```')
        self.assertEqual(value["verdict"], "benign")
        self.assertGreater(len(validate_verdict(value)), 0)

    def test_relative_paths_and_environment_overrides(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path = root / "config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "storage": {"database": "../data/test.db"},
                        "llm": {"base_url": "https://old.example/v1"},
                    }
                ),
                encoding="utf-8",
            )
            previous_base = os.environ.get("LLM_API_BASE")
            previous_model = os.environ.get("LLM_MODEL")
            os.environ["LLM_API_BASE"] = "https://new.example/v1"
            os.environ["LLM_MODEL"] = "new-model"
            try:
                config = load_config(config_path)
            finally:
                if previous_base is None:
                    os.environ.pop("LLM_API_BASE", None)
                else:
                    os.environ["LLM_API_BASE"] = previous_base
                if previous_model is None:
                    os.environ.pop("LLM_MODEL", None)
                else:
                    os.environ["LLM_MODEL"] = previous_model
            self.assertEqual(config.llm.base_url, "https://new.example/v1")
            self.assertEqual(config.llm.model, "new-model")
            self.assertTrue(Path(config.storage.database).is_absolute())

    def test_env_file_is_loaded_and_existing_environment_wins(self):
        with tempfile.TemporaryDirectory() as temporary:
            env_path = Path(temporary) / ".env"
            env_path.write_text(
                'LLM_API_KEY="from-file"\nENV_ONLY_VALUE=created\n',
                encoding="utf-8",
            )
            keys = ("LLM_API_KEY", "ENV_ONLY_VALUE")
            previous = {key: os.environ.get(key) for key in keys}
            os.environ["LLM_API_KEY"] = "from-process"
            os.environ.pop("ENV_ONLY_VALUE", None)
            try:
                self.assertTrue(load_env_file(env_path))
                self.assertEqual(os.environ["LLM_API_KEY"], "from-process")
                self.assertEqual(os.environ["ENV_ONLY_VALUE"], "created")
            finally:
                for key, value in previous.items():
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value

    def test_config_loads_project_env(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_dir = root / "config"
            config_dir.mkdir()
            config_path = config_dir / "config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "llm": {
                            "base_url": "https://config.example/v1",
                            "model": "config-model",
                        }
                    }
                ),
                encoding="utf-8",
            )
            (root / ".env").write_text(
                "LLM_API_BASE=https://dotenv.example/v1\n"
                "LLM_MODEL=dotenv-model\n",
                encoding="utf-8",
            )
            keys = ("LLM_API_BASE", "LLM_MODEL", "TRAFFIC_MONITOR_ENV_FILE")
            previous = {key: os.environ.get(key) for key in keys}
            for key in keys:
                os.environ.pop(key, None)
            try:
                config = load_config(config_path)
                self.assertEqual(config.llm.base_url, "https://dotenv.example/v1")
                self.assertEqual(config.llm.model, "dotenv-model")
            finally:
                for key, value in previous.items():
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value


if __name__ == "__main__":
    unittest.main()
