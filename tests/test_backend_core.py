from __future__ import annotations

import copy
import json
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select

from traffic_monitor.agent.client import LlmResponse
from traffic_monitor.agent.policy import PolicyGate
from traffic_monitor.agent.workflow import InvestigationWorkflow
from traffic_monitor.api.app import create_app
from traffic_monitor.config import load_config
from traffic_monitor.container import Application
from traffic_monitor.demo import generate_demo_pcap
from traffic_monitor.evaluation import run_smoke_evaluation
from traffic_monitor.services.evidence import EvidenceService
from traffic_monitor.services.incidents import IncidentService
from traffic_monitor.services.knowledge import KnowledgeService
from traffic_monitor.services.trace import TraceWriter
from traffic_monitor.storage.database import Database
from traffic_monitor.storage.orm import InvestigationRecord, TraceRecord


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def project_config(database_path: Path):
    config = load_config(PROJECT_ROOT / "config" / "config.json")
    config.storage.database = str(database_path)
    return config


def write_temp_config(root: Path, *, llm_enabled: bool = False) -> Path:
    config = project_config(root / "backend.db")
    config.llm.enabled = llm_enabled
    target = root / "config.json"
    target.write_text(
        json.dumps(config.to_dict(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return target


class _ScriptedClient:
    def __init__(self, responses: list[LlmResponse]):
        self.responses = list(responses)
        self.calls: list[dict] = []

    def complete(self, messages, *, tools=None, response_format=True):
        self.calls.append(
            {
                "messages": copy.deepcopy(messages),
                "tools": tools,
                "response_format": response_format,
            }
        )
        if not self.responses:
            raise AssertionError("unexpected model call")
        return self.responses.pop(0)


def _verdict(incident_id: str, event_id: str) -> dict:
    return {
        "verdict": "suspicious",
        "threat_type": "flood",
        "risk_level": "high",
        "evidence_refs": [f"incident:{incident_id}", f"event:{event_id}"],
        "findings": ["短时间内检测到大量 SYN 报文", "事件统计与目的端一致"],
        "uncertainties": ["尚未确认该目的端是否存在业务高峰"],
        "recommended_action": "manual_review",
        "requires_human_approval": True,
    }


class IncidentAndQueueTests(unittest.TestCase):
    def test_demo_ingestion_correlates_events_and_enqueues_jobs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = project_config(root / "backend.db")
            config.llm.enabled = False
            app = Application(config)
            try:
                capture = root / "demo.pcap"
                generate_demo_pcap(capture)
                result = app.ingestion.ingest_pcap(capture, enqueue=False)
                self.assertEqual(result["packets"], 1856)
                self.assertEqual(result["events"], 11)
                self.assertEqual(result["incidents"], 8)
                incidents = app.incidents.list(limit=20)
                self.assertEqual(len(incidents), 8)
                flood = next(
                    item for item in incidents if item["primary_category"] == "Flood"
                )
                self.assertEqual(flood["event_count"], 2)
            finally:
                app.close()

    def test_durable_queue_idempotency_lease_recovery_and_dead_letter(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = project_config(root / "jobs.db")
            config.llm.enabled = False
            config.queue.lease_seconds = 0.01
            config.queue.max_attempts = 2
            app = Application(config)
            try:
                first, created = app.jobs.enqueue(
                    "noop", {"value": 1}, idempotency_key="same-key", max_attempts=2
                )
                second, created_again = app.jobs.enqueue(
                    "noop", {"value": 2}, idempotency_key="same-key", max_attempts=2
                )
                self.assertTrue(created)
                self.assertFalse(created_again)
                self.assertEqual(first, second)

                claimed = app.jobs.claim("worker-1")
                assert claimed is not None
                self.assertEqual(claimed["attempts"], 1)
                time.sleep(0.03)
                recovered = app.jobs.claim("worker-2")
                assert recovered is not None
                self.assertEqual(recovered["job_id"], first)
                self.assertEqual(recovered["attempts"], 2)
                self.assertEqual(recovered["lease_owner"], "worker-2")
                status = app.jobs.fail(first, "forced failure")
                self.assertEqual(status, "dead_letter")
            finally:
                app.close()


class InvestigationWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.config = project_config(self.root / "workflow.db")
        self.config.llm.enabled = False
        self.app = Application(self.config)
        capture = self.root / "demo.pcap"
        generate_demo_pcap(capture)
        self.app.ingestion.ingest_pcap(capture, enqueue=False)
        self.incident = next(
            item
            for item in self.app.incidents.list(limit=20)
            if item["primary_category"] == "Flood"
        )

    def tearDown(self):
        self.app.close()
        self.temporary.cleanup()

    def _workflow(self, client, *, verifier_enabled=False):
        self.config.llm.verifier_enabled = verifier_enabled
        return InvestigationWorkflow(
            self.app.database,
            self.config,
            self.app.incidents,
            self.app.evidence,
            self.app.knowledge,
            self.app.trace,
            client,
        )

    def test_native_tool_calling_and_trace(self):
        incident_id = self.incident["incident_id"]
        event_id = self.incident["events"][0]["event_id"] if "events" in self.incident else self.app.incidents.get(incident_id, include_events=True)["events"][0]["event_id"]
        client = _ScriptedClient(
            [
                LlmResponse(
                    content="",
                    tool_calls=[
                        {
                            "id": "call-1",
                            "type": "function",
                            "function": {
                                "name": "get_incident",
                                "arguments": json.dumps(
                                    {"incident_id": incident_id}
                                ),
                            },
                        },
                        {
                            "id": "call-2",
                            "type": "function",
                            "function": {
                                "name": "list_incident_events",
                                "arguments": json.dumps(
                                    {"incident_id": incident_id}
                                ),
                            },
                        },
                    ],
                ),
                LlmResponse(content=json.dumps(_verdict(incident_id, event_id))),
            ]
        )
        workflow = self._workflow(client)
        result = workflow.investigate(incident_id)
        assert result is not None
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["verdict"], "suspicious")
        self.assertFalse(result["fallback"])
        self.assertEqual(len(client.calls), 2)
        self.assertTrue(client.calls[0]["tools"])
        tool_names = {
            item["function"]["name"] for item in client.calls[0]["tools"]
        }
        self.assertIn("search_runbooks", tool_names)
        self.assertIn("search_similar_cases", tool_names)
        with self.app.database.session() as session:
            traces = session.scalars(
                select(TraceRecord).where(
                    TraceRecord.investigation_id == result["investigation_id"]
                )
            ).all()
        self.assertGreaterEqual(sum(row.kind == "tool_call" for row in traces), 2)
        self.assertGreaterEqual(sum(row.kind == "model_call" for row in traces), 2)
        for ref in result["evidence_refs"]:
            self.assertTrue(self.app.evidence.exists(ref))

    def test_verifier_repair_loop(self):
        incident_id = self.incident["incident_id"]
        incident = self.app.incidents.get(incident_id, include_events=True)
        event_id = incident["events"][0]["event_id"]
        verdict = _verdict(incident_id, event_id)
        repair_verdict = dict(verdict)
        repair_verdict["findings"] = ["大量 SYN 报文集中到同一目的端"]
        client = _ScriptedClient(
            [
                LlmResponse(
                    content="",
                    tool_calls=[
                        {
                            "id": "call-1",
                            "type": "function",
                            "function": {
                                "name": "list_incident_events",
                                "arguments": json.dumps(
                                    {"incident_id": incident_id}
                                ),
                            },
                        }
                    ],
                ),
                LlmResponse(content=json.dumps(verdict)),
                LlmResponse(
                    content=json.dumps(
                        {
                            "decision": "repair",
                            "issues": ["第二条结论需要更直接地对应统计"],
                            "unsupported_findings": [],
                        }
                    )
                ),
                LlmResponse(content=json.dumps(repair_verdict)),
                LlmResponse(
                    content=json.dumps(
                        {
                            "decision": "pass",
                            "issues": [],
                            "unsupported_findings": [],
                        }
                    )
                ),
            ]
        )
        result = self._workflow(client, verifier_enabled=True).investigate(
            incident_id
        )
        assert result is not None
        self.assertEqual(len(client.calls), 5)
        self.assertEqual(result["verifier_decision"], "pass")
        self.assertEqual(result["findings"], ["大量 SYN 报文集中到同一目的端"])

    def test_policy_always_requires_approval_for_high_risk_action(self):
        value, checks = PolicyGate().apply(
            {
                "verdict": "malicious",
                "recommended_action": "isolate_host",
                "requires_human_approval": False,
            },
            verifier_decision="pass",
            fallback=False,
        )
        self.assertTrue(value["requires_human_approval"])
        self.assertIn("action:isolate_host:human_approval_required", checks)
        repaired, repair_checks = PolicyGate().apply(
            {
                "verdict": "suspicious",
                "recommended_action": "manual_review",
                "requires_human_approval": True,
            },
            verifier_decision="repair",
            fallback=False,
        )
        self.assertEqual(repaired["verdict"], "needs_review")
        self.assertIn("verifier:repair:forced_human_review", repair_checks)


class ApiAndEvaluationTests(unittest.TestCase):
    def test_fastapi_ingest_and_query(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path = write_temp_config(root, llm_enabled=False)
            app = create_app(config_path)
            try:
                with TestClient(app) as client:
                    health = client.get("/api/v1/health")
                    self.assertEqual(health.status_code, 200)
                    self.assertEqual(health.json()["status"], "ok")
                    ingested = client.post("/api/v1/demo/ingest?enqueue=false")
                    self.assertEqual(ingested.status_code, 200)
                    self.assertEqual(ingested.json()["events"], 11)
                    incidents = client.get("/api/v1/incidents")
                    self.assertEqual(incidents.status_code, 200)
                    self.assertEqual(len(incidents.json()["incidents"]), 8)
                    incident_id = incidents.json()["incidents"][0]["incident_id"]
                    detail = client.get(f"/api/v1/incidents/{incident_id}")
                    self.assertEqual(detail.status_code, 200)
                    self.assertGreater(detail.json()["event_count"], 0)
                    disabled = client.post(
                        f"/api/v1/incidents/{incident_id}/investigate"
                    )
                    self.assertEqual(disabled.status_code, 503)
            finally:
                app.state.application.close()

    def test_detection_smoke_evaluation_passes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = project_config(root / "eval-source.db")
            config.llm.enabled = False
            report = run_smoke_evaluation(
                config, live=False, output_dir=root / "eval"
            )
            self.assertEqual(report["metrics"]["detection_passed"], 3)
            self.assertEqual(report["metrics"]["detection_total"], 3)
            self.assertTrue(Path(report["report_json"]).is_file())
            self.assertTrue(Path(report["report_markdown"]).is_file())


if __name__ == "__main__":
    unittest.main()
