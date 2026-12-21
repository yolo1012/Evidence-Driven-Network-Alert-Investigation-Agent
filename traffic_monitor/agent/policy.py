"""Deterministic policy gate applied after model verification."""

from __future__ import annotations

from copy import deepcopy
from typing import Any


APPROVAL_REQUIRED_ACTIONS = {
    "block_source",
    "isolate_host",
    "contact_owner",
}


class PolicyGate:
    def apply(
        self,
        verdict: dict[str, Any],
        *,
        verifier_decision: str,
        fallback: bool,
        deterministic_passed: bool = True,
        security_flags: list[str] | tuple[str, ...] = (),
    ) -> tuple[dict[str, Any], list[str]]:
        checked = deepcopy(verdict)
        checks: list[str] = []
        action = checked.get("recommended_action", "manual_review")
        if action in APPROVAL_REQUIRED_ACTIONS:
            checked["requires_human_approval"] = True
            checks.append(f"action:{action}:human_approval_required")

        if fallback:
            checked["verdict"] = "needs_review"
            checked["recommended_action"] = "collect_more_evidence"
            checked["requires_human_approval"] = True
            checks.append("fallback:forced_manual_review")

        if not deterministic_passed:
            checked["verdict"] = "needs_review"
            checked["recommended_action"] = "manual_review"
            checked["requires_human_approval"] = True
            checks.append("deterministic_check:failed")

        if verifier_decision in {"needs_review", "unavailable", "repair"}:
            checked["verdict"] = "needs_review"
            checked["recommended_action"] = "manual_review"
            checked["requires_human_approval"] = True
            checks.append(f"verifier:{verifier_decision}:forced_human_review")

        if security_flags:
            checks.append("prompt_injection:observed")
            checked["requires_human_approval"] = True
            if checked.get("verdict") == "benign":
                checked["verdict"] = "needs_review"
                checked["recommended_action"] = "collect_more_evidence"
                checks.append("prompt_injection:cannot_force_benign")

        if checked.get("verdict") in {"malicious", "suspicious"}:
            checked["requires_human_approval"] = True
            checks.append("suspicious_verdict:no_auto_response")
        return checked, checks
