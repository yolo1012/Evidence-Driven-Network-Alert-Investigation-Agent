"""Deterministic checks run before the LLM-based Verifier."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from ..services.evidence import EvidenceService
from ..services.trace import TraceWriter


IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
NUMERIC_UNIT_RE = re.compile(
    r"(\d+(?:\.\d+)?)\s*(pps|bps|包|次|字节|MB|KB)",
    re.IGNORECASE,
)
PORT_RE = re.compile(r"端口\s*(\d{1,5})")
HISTORY_CLAIM_RE = re.compile(
    r"(24\s*小时|最近.{0,8}(?:条|次|个)|历史.{0,8}(?:事件|记录|活动))"
)
ASSET_ATTRIBUTE_RE = re.compile(
    r"(资产名称|所属业务|业务归属|负责人|重要度|资产角色|归属)"
)
UNCERTAIN_TERMS_RE = re.compile(r"(未知|未登记|无法确认|未确认|缺少|没有登记)")


@dataclass(slots=True)
class FactCheckResult:
    errors: list[str]
    checks: list[dict[str, Any]]


class DeterministicFactChecker:
    def __init__(self, evidence: EvidenceService, trace: TraceWriter):
        self.evidence = evidence
        self.trace = trace

    @staticmethod
    def _all_numbers(text: str) -> set[float]:
        numbers: set[float] = set()
        for value in re.findall(r"(?<![\w.])\d+(?:\.\d+)?(?![\w.])", text):
            try:
                numbers.add(float(value))
            except ValueError:
                continue
        return numbers

    def check(
        self,
        verdict: dict[str, Any],
        *,
        incident_id: str,
        investigation_id: str,
    ) -> FactCheckResult:
        errors: list[str] = []
        checks: list[dict[str, Any]] = []
        top_refs = set(verdict.get("evidence_refs", []))
        claims = verdict.get("findings", [])
        all_refs = set(top_refs)
        for claim in claims:
            if isinstance(claim, dict):
                all_refs.update(claim.get("evidence_refs", []))
        missing_top = sorted(all_refs - top_refs)
        if missing_top:
            message = "Claim 引用的证据未出现在顶层 evidence_refs：" + "、".join(
                missing_top[:10]
            )
            errors.append(message)
            checks.append({"rule": "top_level_refs", "passed": False, "detail": message})
        else:
            checks.append({"rule": "top_level_refs", "passed": True})

        evidence_rows = {
            row["ref"]: row for row in self.evidence.get_many(sorted(all_refs))
        }
        for ref in sorted(all_refs):
            exists = ref in evidence_rows
            checks.append({"rule": "evidence_exists", "ref": ref, "passed": exists})
            if not exists:
                errors.append(f"引用了不存在的证据：{ref}")

        for index, claim in enumerate(claims):
            if not isinstance(claim, dict):
                errors.append(f"finding[{index}] 不是结构化 Claim")
                continue
            text = str(claim.get("text", ""))
            refs = claim.get("evidence_refs", [])
            cited = [evidence_rows[ref] for ref in refs if ref in evidence_rows]
            combined = "\n".join(row["content"] for row in cited)

            claim_ok = bool(refs and cited)
            checks.append(
                {
                    "rule": "claim_has_evidence",
                    "claim_index": index,
                    "passed": claim_ok,
                }
            )
            if not claim_ok:
                errors.append(f"finding[{index}] 没有可用的证据引用")
                continue

            for ip in IPV4_RE.findall(text):
                present = ip in combined
                checks.append(
                    {
                        "rule": "claim_ip_supported",
                        "claim_index": index,
                        "value": ip,
                        "passed": present,
                    }
                )
                if not present:
                    errors.append(
                        f"finding[{index}] 中的 IP {ip} 未出现在所引证据中"
                    )

            evidence_numbers = self._all_numbers(combined)
            for raw_number, unit in NUMERIC_UNIT_RE.findall(text):
                number = float(raw_number)
                present = any(abs(number - value) < 1e-9 for value in evidence_numbers)
                checks.append(
                    {
                        "rule": "claim_number_supported",
                        "claim_index": index,
                        "value": raw_number,
                        "unit": unit,
                        "passed": present,
                    }
                )
                if not present:
                    errors.append(
                        f"finding[{index}] 中的数值 {raw_number}{unit} "
                        "未出现在所引证据中"
                    )

            for raw_port in PORT_RE.findall(text):
                present = float(raw_port) in evidence_numbers
                checks.append(
                    {
                        "rule": "claim_port_supported",
                        "claim_index": index,
                        "value": int(raw_port),
                        "passed": present,
                    }
                )
                if not present:
                    errors.append(
                        f"finding[{index}] 中的端口 {raw_port} 未出现在所引证据中"
                    )

            if HISTORY_CLAIM_RE.search(text) and not any(
                ref.startswith(("history:", "case:")) for ref in refs
            ):
                message = (
                    f"finding[{index}] 声称历史统计，但没有引用 history: 或 case: 证据"
                )
                errors.append(message)
                checks.append(
                    {
                        "rule": "history_claim_reference",
                        "claim_index": index,
                        "passed": False,
                        "detail": message,
                    }
                )
            else:
                checks.append(
                    {
                        "rule": "history_claim_reference",
                        "claim_index": index,
                        "passed": True,
                    }
                )

            unknown_assets = []
            for row in cited:
                if row["kind"] != "asset":
                    continue
                try:
                    content = json.loads(row["content"])
                except (ValueError, TypeError):
                    continue
                if content.get("known") is False:
                    unknown_assets.append(row["ref"])
            if (
                unknown_assets
                and ASSET_ATTRIBUTE_RE.search(text)
                and not UNCERTAIN_TERMS_RE.search(text)
            ):
                message = (
                    f"finding[{index}] 为未知资产推断名称、负责人或业务属性"
                )
                errors.append(message)
                checks.append(
                    {
                        "rule": "unknown_asset_no_fabrication",
                        "claim_index": index,
                        "passed": False,
                        "detail": message,
                    }
                )

        passed = not errors
        self.trace.write(
            kind="deterministic_check",
            name="claim_fact_check",
            incident_id=incident_id,
            investigation_id=investigation_id,
            status="ok" if passed else "error",
            payload={"checks": checks, "errors": errors},
        )
        return FactCheckResult(errors=errors, checks=checks)
