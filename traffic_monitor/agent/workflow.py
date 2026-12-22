"""Bounded Tool Calling investigation, verification and policy workflow."""

from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select

from ..config import Config
from ..domain.schemas import InvestigationVerdict
from ..services.evidence import EvidenceService
from ..services.evidence_graph import EvidenceGraphService
from ..services.incidents import IncidentService
from ..services.knowledge import KnowledgeService
from ..services.security import SecurityInspector
from ..services.trace import TraceWriter
from ..observability import log_context, record_investigation
from ..storage.database import Database
from ..storage.orm import InvestigationRecord
from ..storage.orm import JobRecord
from ..storage.serializers import investigation_dict
from .client import LlmClient
from .fact_check import DeterministicFactChecker
from .policy import PolicyGate
from .prompts import (
    INVESTIGATION_SYSTEM_PROMPT,
    SINGLE_SHOT_SYSTEM_PROMPT,
    correction_prompt,
    initial_user_prompt,
    repair_user_prompt,
)
from .schema import fallback_incident_verdict, parse_json_object, validate_verdict
from .tools import ToolRegistry
from .verifier import Verifier
from ..jobs.queue import LeaseLostError


PROMPT_VERSION = "incident-investigator-v2"
logger = logging.getLogger(__name__)


def _merge_usage(total: dict[str, Any], usage: dict[str, Any]) -> None:
    for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
        if isinstance(usage.get(key), (int, float)):
            total[key] = total.get(key, 0) + int(usage[key])
    reasoning = usage.get("completion_tokens_details", {}).get("reasoning_tokens")
    if isinstance(reasoning, (int, float)):
        details = total.setdefault("completion_tokens_details", {})
        details["reasoning_tokens"] = details.get("reasoning_tokens", 0) + int(
            reasoning
        )


class InvestigationWorkflow:
    def __init__(
        self,
        database: Database,
        config: Config,
        incidents: IncidentService,
        evidence: EvidenceService,
        graph: EvidenceGraphService,
        security: SecurityInspector,
        knowledge: KnowledgeService,
        trace: TraceWriter,
        client: LlmClient,
    ):
        self.database = database
        self.config = config
        self.incidents = incidents
        self.evidence = evidence
        self.graph = graph
        self.security = security
        self.knowledge = knowledge
        self.trace = trace
        self.client = client
        self.verifier = Verifier(client, evidence, trace, config.llm)
        self.fact_checker = DeterministicFactChecker(evidence, trace)
        self.policy = PolicyGate()

    def _validate_refs(
        self, verdict: dict[str, Any], tools: ToolRegistry
    ) -> list[str]:
        errors = validate_verdict(verdict)
        if errors:
            return errors
        unknown = [
            ref
            for ref in verdict["evidence_refs"]
            if ref not in tools.registered_refs and not self.evidence.exists(ref)
        ]
        if unknown:
            errors.append("引用了未获取的证据：" + "、".join(unknown[:10]))
        return errors

    def _call_model(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None,
        name: str,
        incident_id: str,
        investigation_id: str,
        usage: dict[str, Any],
    ):
        started = time.time()
        try:
            response = self.client.complete(messages, tools=tools)
            _merge_usage(usage, response.usage)
            self.trace.write(
                kind="model_call",
                name=name,
                incident_id=incident_id,
                investigation_id=investigation_id,
                duration_ms=round((time.time() - started) * 1000, 3),
                payload={
                    "usage": response.usage,
                    "tool_calls": len(response.tool_calls),
                },
            )
            return response
        except Exception as exc:
            self.trace.write(
                kind="model_call",
                name=name,
                incident_id=incident_id,
                investigation_id=investigation_id,
                status="error",
                duration_ms=round((time.time() - started) * 1000, 3),
                payload={"error": str(exc)},
            )
            raise

    def investigate(
        self,
        incident_id: str,
        *,
        fencing_context: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        incident = self.incidents.get(incident_id, include_events=True)
        if incident is None:
            return None
        investigation_id = "INV-" + uuid.uuid4().hex[:16].upper()
        created_at = time.time()
        with self.database.session() as session:
            session.add(
                InvestigationRecord(
                    investigation_id=investigation_id,
                    incident_id=incident_id,
                    status="running",
                    model=self.config.llm.model,
                    prompt_version=PROMPT_VERSION,
                    created_at=created_at,
                )
            )

        tools = ToolRegistry(
            self.database,
            self.config,
            self.incidents,
            self.evidence,
            self.knowledge,
            self.graph,
            self.security,
            self.trace,
            incident_id=incident_id,
            investigation_id=investigation_id,
        )
        tools.register_incident_baseline()
        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    INVESTIGATION_SYSTEM_PROMPT
                    if self.config.llm.tools_enabled
                    else SINGLE_SHOT_SYSTEM_PROMPT
                ),
            },
            {"role": "user", "content": initial_user_prompt(incident)},
        ]
        usage: dict[str, Any] = {}
        raw_response = ""
        verdict: dict[str, Any] | None = None
        last_error = ""
        verifier_decision = "not_run"
        verifier_issues: list[str] = []
        deterministic_checks: list[dict[str, Any]] = []
        deterministic_passed = True
        tool_calls_used = 0
        seen_tool_calls: set[str] = set()
        max_tool_calls = max(1, self.config.llm.max_tool_calls)

        for step in range(max(1, self.config.llm.max_turns)):
            try:
                response = self._call_model(
                    messages,
                    tools=(
                        tools.definitions
                        if self.config.llm.tools_enabled
                        and tool_calls_used < max_tool_calls
                        else None
                    ),
                    name=f"investigator_step_{step + 1}",
                    incident_id=incident_id,
                    investigation_id=investigation_id,
                    usage=usage,
                )
            except Exception as exc:
                last_error = f"模型调用失败：{exc}"
                break
            raw_response = response.content

            if response.tool_calls:
                if not self.config.llm.tools_enabled:
                    last_error = "当前基线已禁用工具调用，请直接输出最终 JSON"
                    messages.extend(
                        [
                            {
                                "role": "assistant",
                                "content": response.content
                                or "I attempted a disabled tool call.",
                            },
                            {
                                "role": "user",
                                "content": correction_prompt(last_error),
                            },
                        ]
                    )
                    continue
                if response.content.strip():
                    try:
                        early_candidate = parse_json_object(response.content)
                        early_errors = validate_verdict(early_candidate)
                        if not early_errors:
                            early_candidate = InvestigationVerdict.model_validate(
                                early_candidate
                            ).model_dump()
                            early_errors = self._validate_refs(
                                early_candidate, tools
                            )
                        if not early_errors:
                            early_check = self.fact_checker.check(
                                early_candidate,
                                incident_id=incident_id,
                                investigation_id=investigation_id,
                            )
                            deterministic_checks = early_check.checks
                            deterministic_passed = not early_check.errors
                            early_errors = early_check.errors
                        if not early_errors:
                            verdict = early_candidate
                            break
                    except (ValueError, ValidationError):
                        pass
                messages.append(
                    {
                        "role": "assistant",
                        "content": response.content,
                        "tool_calls": response.tool_calls,
                    }
                )
                for call in response.tool_calls:
                    function = call.get("function", {})
                    name = str(function.get("name", ""))
                    raw_arguments = function.get("arguments", "{}")
                    try:
                        arguments = (
                            json.loads(raw_arguments)
                            if isinstance(raw_arguments, str)
                            else raw_arguments
                        )
                    except (ValueError, TypeError):
                        arguments = {}
                    fingerprint = name + "|" + json.dumps(
                        arguments, ensure_ascii=False, sort_keys=True, default=str
                    )
                    if tool_calls_used >= max_tool_calls:
                        result = {
                            "ok": False,
                            "error": "tool call budget exhausted; produce the final JSON",
                        }
                    elif fingerprint in seen_tool_calls:
                        result = {
                            "ok": False,
                            "error": "duplicate tool call suppressed",
                        }
                    else:
                        seen_tool_calls.add(fingerprint)
                        tool_calls_used += 1
                        result = tools.execute(name, arguments)
                    serialized = json.dumps(result, ensure_ascii=False, default=str)
                    serialized = serialized[
                        : self.config.llm.max_tool_result_chars
                    ]
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call.get("id", ""),
                            "name": name,
                            "content": serialized,
                        }
                    )
                continue

            try:
                candidate = parse_json_object(response.content)
                errors = validate_verdict(candidate)
            except ValueError as exc:
                candidate = {}
                errors = [f"不是合法 JSON：{exc}"]
            if not errors:
                try:
                    candidate = InvestigationVerdict.model_validate(
                        candidate
                    ).model_dump()
                    errors = self._validate_refs(candidate, tools)
                except ValidationError as exc:
                    errors = [str(exc)]
            if not errors and self.config.llm.deterministic_enabled:
                checked = self.fact_checker.check(
                    candidate,
                    incident_id=incident_id,
                    investigation_id=investigation_id,
                )
                deterministic_checks = checked.checks
                deterministic_passed = not checked.errors
                errors = checked.errors
            elif not errors:
                deterministic_checks = [
                    {
                        "rule": "deterministic_checks",
                        "passed": True,
                        "disabled": True,
                    }
                ]
            if not errors:
                verdict = candidate
                break
            last_error = "模型输出不合法：" + "；".join(errors)
            messages.extend(
                [
                    {"role": "assistant", "content": response.content},
                    {"role": "user", "content": correction_prompt(last_error)},
                ]
            )

        fallback = verdict is None
        if verdict is None:
            verdict = fallback_incident_verdict(
                incident, last_error or "调查未在步数预算内形成合法结论"
            )
            if self.config.llm.deterministic_enabled:
                checked = self.fact_checker.check(
                    verdict,
                    incident_id=incident_id,
                    investigation_id=investigation_id,
                )
                deterministic_checks = checked.checks
                deterministic_passed = not checked.errors
            else:
                deterministic_checks = [
                    {
                        "rule": "deterministic_checks",
                        "passed": True,
                        "disabled": True,
                    }
                ]

        outcome = self.verifier.verify(
            incident=incident,
            verdict=verdict,
            investigation_id=investigation_id,
        )
        verifier_decision = outcome.decision
        verifier_issues = outcome.issues
        _merge_usage(usage, outcome.usage)

        if verifier_decision == "repair" and not fallback:
            messages.extend(
                [
                    {"role": "assistant", "content": raw_response},
                    {"role": "user", "content": repair_user_prompt(verifier_issues)},
                ]
            )
            try:
                repaired = self._call_model(
                    messages,
                    tools=None,
                    name="repair",
                    incident_id=incident_id,
                    investigation_id=investigation_id,
                    usage=usage,
                )
                repaired_value = parse_json_object(repaired.content)
                repaired_errors = validate_verdict(repaired_value)
                if not repaired_errors:
                    repaired_value = InvestigationVerdict.model_validate(
                        repaired_value
                    ).model_dump()
                    repaired_errors = self._validate_refs(
                        repaired_value, tools
                    )
                if not repaired_errors and self.config.llm.deterministic_enabled:
                    repaired_check = self.fact_checker.check(
                        repaired_value,
                        incident_id=incident_id,
                        investigation_id=investigation_id,
                    )
                    deterministic_checks = repaired_check.checks
                    deterministic_passed = not repaired_check.errors
                    repaired_errors = repaired_check.errors
                elif not repaired_errors:
                    deterministic_checks = [
                        {
                            "rule": "deterministic_checks",
                            "passed": True,
                            "disabled": True,
                        }
                    ]
                if not repaired_errors:
                    verdict = repaired_value
                    raw_response = repaired.content
                    second = self.verifier.verify(
                        incident=incident,
                        verdict=verdict,
                        investigation_id=investigation_id,
                    )
                    verifier_decision = second.decision
                    verifier_issues = second.issues
                    _merge_usage(usage, second.usage)
                else:
                    verifier_decision = "needs_review"
                    verifier_issues = repaired_errors
            except Exception as exc:
                verifier_decision = "needs_review"
                verifier_issues = [f"repair failed: {exc}"]

        if self.config.llm.policy_enabled:
            verdict, policy_checks = self.policy.apply(
                verdict,
                verifier_decision=verifier_decision,
                fallback=fallback,
                deterministic_passed=deterministic_passed,
                security_flags=sorted(tools.security_flags),
            )
        else:
            policy_checks = ["policy:disabled"]
        completed_at = time.time()
        lease_lost = False
        with self.database.session() as session:
            row = session.get(InvestigationRecord, investigation_id)
            if row is None:
                return None
            lease_valid = True
            if fencing_context:
                job_id = fencing_context.get("job_id")
                worker_id = fencing_context.get("worker_id")
                lease_version = fencing_context.get("lease_version")
                if not job_id or not worker_id or lease_version is None:
                    lease_valid = False
                else:
                    valid_job = session.scalar(
                        select(JobRecord.job_id).where(
                            JobRecord.job_id == job_id,
                            JobRecord.status == "running",
                            JobRecord.lease_owner == worker_id,
                            JobRecord.lease_version == lease_version,
                            JobRecord.lease_expires_at > time.time(),
                        )
                    )
                    lease_valid = valid_job is not None
            if not lease_valid:
                row.status = "abandoned"
                row.error = "fencing token rejected: worker lease is stale"
                row.completed_at = completed_at
                lease_lost = True
            else:
                row.status = "completed"
                row.verdict = verdict["verdict"]
                row.threat_type = verdict["threat_type"]
                row.risk_level = verdict["risk_level"]
                row.findings = verdict["findings"]
                row.uncertainties = verdict["uncertainties"]
                row.evidence_refs = verdict["evidence_refs"]
                row.recommended_action = verdict["recommended_action"]
                row.requires_human_approval = verdict["requires_human_approval"]
                row.fallback = fallback
                row.verifier_decision = verifier_decision
                row.verifier_issues = verifier_issues
                row.policy_checks = policy_checks
                row.deterministic_checks = deterministic_checks
                row.security_flags = sorted(tools.security_flags)
                row.raw_response = raw_response[:32000]
                row.usage = usage
                row.error = last_error[:4000]
                row.completed_at = completed_at
        if lease_lost:
            raise LeaseLostError(
                f"investigation {investigation_id} fencing token rejected"
            )
        record_investigation(verdict["verdict"], fallback)
        with log_context(
            investigation_id=investigation_id,
            incident_id=incident_id,
            verdict=verdict["verdict"],
            fallback=fallback,
        ):
            logger.info("Investigation completed")
        return self.get(investigation_id)

    def get(self, investigation_id: str) -> dict[str, Any] | None:
        with self.database.session() as session:
            row = session.get(InvestigationRecord, investigation_id)
            return investigation_dict(row) if row else None
