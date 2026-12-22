from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from traffic_monitor.agent.client import LlmClient, LlmTruncatedError
from traffic_monitor.agent.schema import parse_json_object
from traffic_monitor.config import LlmConfig, load_config, load_env_file


class _Handler(BaseHTTPRequestHandler):
    requests: list[dict] = []
    responses: list[dict] = []

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        type(self).requests.append(
            {
                "path": self.path,
                "authorization": self.headers.get("Authorization", ""),
                "body": json.loads(self.rfile.read(size)),
            }
        )
        payload = type(self).responses.pop(0)
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format, *args):
        return None


class LlmClientTests(unittest.TestCase):
    def test_tool_calls_and_provider_extra_body(self):
        _Handler.requests = []
        _Handler.responses = [
            {
                "choices": [
                    {
                        "message": {
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call-1",
                                    "type": "function",
                                    "function": {
                                        "name": "get_incident",
                                        "arguments": '{"incident_id":"INC-1"}',
                                    },
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {"total_tokens": 10},
            }
        ]
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        os.environ["TEST_LLM_KEY"] = "secret"
        config = LlmConfig(
            base_url=f"http://127.0.0.1:{server.server_port}/v1",
            model="test-model",
            api_key_env="TEST_LLM_KEY",
            extra_body={"thinking": {"type": "disabled"}},
        )
        try:
            response = LlmClient(config).complete(
                [{"role": "user", "content": "investigate"}],
                tools=[
                    {
                        "type": "function",
                        "function": {
                            "name": "get_incident",
                            "description": "read incident",
                            "parameters": {"type": "object"},
                        },
                    }
                ],
            )
        finally:
            server.shutdown()
            server.server_close()
            os.environ.pop("TEST_LLM_KEY", None)
        self.assertEqual(response.tool_calls[0]["function"]["name"], "get_incident")
        request = _Handler.requests[0]
        self.assertEqual(request["authorization"], "Bearer secret")
        self.assertEqual(request["body"]["thinking"], {"type": "disabled"})
        self.assertEqual(request["body"]["tool_choice"], "auto")

    def test_truncated_response_is_actionable(self):
        _Handler.requests = []
        _Handler.responses = [
            {
                "choices": [
                    {
                        "message": {"content": ""},
                        "finish_reason": "length",
                    }
                ],
                "usage": {
                    "completion_tokens": 800,
                    "completion_tokens_details": {"reasoning_tokens": 700},
                },
            }
        ]
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        config = LlmConfig(
            base_url=f"http://127.0.0.1:{server.server_port}/v1",
            model="test-model",
        )
        try:
            with self.assertRaises(LlmTruncatedError) as context:
                LlmClient(config).chat([{"role": "user", "content": "json"}])
        finally:
            server.shutdown()
            server.server_close()
        self.assertIn("LLM_MAX_TOKENS", str(context.exception))

    def test_empty_response_is_retried(self):
        _Handler.requests = []
        _Handler.responses = [
            {
                "choices": [
                    {
                        "message": {"content": ""},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"total_tokens": 1},
            },
            {
                "choices": [
                    {
                        "message": {"content": '{"ok": true}'},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"total_tokens": 2},
            },
        ]
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        config = LlmConfig(
            base_url=f"http://127.0.0.1:{server.server_port}/v1",
            model="test-model",
            max_retries=1,
        )
        try:
            content, _usage = LlmClient(config).chat(
                [{"role": "user", "content": "json"}]
            )
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(content, '{"ok": true}')
        self.assertEqual(len(_Handler.requests), 2)
        self.assertIn("response_format", _Handler.requests[0]["body"])
        self.assertNotIn("response_format", _Handler.requests[1]["body"])


class ConfigAndSchemaTests(unittest.TestCase):
    def test_json_extraction_handles_think_and_prose(self):
        value = parse_json_object(
            '<think>{"draft": true}</think> 结果如下：'
            '{"verdict":"benign","threat_type":"unknown"}'
        )
        self.assertEqual(value["verdict"], "benign")
        verifier = parse_json_object(
            '{"type":"json_object"}\n'
            '{"decision":"pass","issues":[],"unsupported_findings":[]}',
            preferred_fields=("decision", "issues", "unsupported_findings"),
        )
        self.assertEqual(verifier["decision"], "pass")

    def test_dotenv_does_not_override_process_value(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / ".env"
            path.write_text(
                'LLM_API_KEY="from-file"\nENV_ONLY=created\n', encoding="utf-8"
            )
            previous_key = os.environ.get("LLM_API_KEY")
            previous_only = os.environ.get("ENV_ONLY")
            os.environ["LLM_API_KEY"] = "from-process"
            os.environ.pop("ENV_ONLY", None)
            try:
                self.assertTrue(load_env_file(path))
                self.assertEqual(os.environ["LLM_API_KEY"], "from-process")
                self.assertEqual(os.environ["ENV_ONLY"], "created")
            finally:
                if previous_key is None:
                    os.environ.pop("LLM_API_KEY", None)
                else:
                    os.environ["LLM_API_KEY"] = previous_key
                if previous_only is None:
                    os.environ.pop("ENV_ONLY", None)
                else:
                    os.environ["ENV_ONLY"] = previous_only

    def test_llm_provider_settings_come_from_env(self):
        project_root = Path(__file__).resolve().parents[1]
        config = load_config(project_root / "config" / "config.json")
        self.assertEqual(config.llm.extra_body["thinking"], {"type": "disabled"})
        self.assertEqual(config.llm.model, "deepseek-flash")
        self.assertEqual(config.llm.max_tokens, 4096)

    def test_database_url_environment_overrides_sqlite_path(self):
        project_root = Path(__file__).resolve().parents[1]
        previous = os.environ.get("DATABASE_URL")
        os.environ["DATABASE_URL"] = (
            "postgresql://user:pass@127.0.0.1:5432/traffic"
        )
        try:
            config = load_config(project_root / "config" / "config.json")
        finally:
            if previous is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = previous
        self.assertEqual(
            config.storage.database_url,
            "postgresql://user:pass@127.0.0.1:5432/traffic",
        )


if __name__ == "__main__":
    unittest.main()
