"""Independent LLM verifier for evidence-grounded conclusions."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from ..config import LlmConfig
from ..domain.schemas import VerifierResult
from ..services.evidence import EvidenceService
from ..services.trace import TraceWriter
from .client import LlmClient
from .prompts import VERIFIER_SYSTEM_PROMPT, verifier_user_prompt
from .schema import parse_json_object


@dataclass(slots=True)
class VerificationOutcome:
    decision: str
    issues: list[str]
    raw_response: str
    usage: dict[str, Any]


class Verifier:
    def __init__(
        self,
        client: LlmClient,
        evidence: EvidenceService,
        trace: TraceWriter,
        config: LlmConfig,
    ):
        self.client = client
        self.evidence = evidence
        self.trace = trace
        self.config = config

    def verify(
        self,
        *,
        incident: dict[str, Any],
        verdict: dict[str, Any],
        investigation_id: str,
    ) -> VerificationOutcome:
        if not self.config.verifier_enabled:
            return VerificationOutcome("disabled", [], "", {})
        evidence = self.evidence.get_many(verdict.get("evidence_refs", []))
        messages = [
            {"role": "system", "content": VERIFIER_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": verifier_user_prompt(incident, verdict, evidence),
            },
        ]
        started = time.time()
        try:
            response = self.client.complete(messages)
            parsed = parse_json_object(
                response.content,
                preferred_fields=(
                    "decision",
                    "issues",
                    "unsupported_findings",
                    "finding_reviews",
                ),
            )
            result = VerifierResult.model_validate(parsed)
            review_issues = [
                f"finding[{review.index}]: {review.issue or 'not supported by cited evidence'}"
                for review in result.finding_reviews
                if not review.supported
            ]
            self.trace.write(
                kind="model_call",
                name="verifier",
                incident_id=incident["incident_id"],
                investigation_id=investigation_id,
                duration_ms=round((time.time() - started) * 1000, 3),
                payload={
                    "decision": result.decision,
                    "usage": response.usage,
                    "issues": result.issues,
                },
            )
            return VerificationOutcome(
                decision=result.decision,
                issues=[
                    *result.issues,
                    *result.unsupported_findings,
                    *review_issues,
                ],
                raw_response=response.content,
                usage=response.usage,
            )
        except Exception as exc:
            self.trace.write(
                kind="model_call",
                name="verifier",
                incident_id=incident["incident_id"],
                investigation_id=investigation_id,
                status="error",
                duration_ms=round((time.time() - started) * 1000, 3),
                payload={"error": str(exc)},
            )
            return VerificationOutcome(
                decision="unavailable",
                issues=[f"verifier unavailable: {exc}"],
                raw_response="",
                usage={},
            )
