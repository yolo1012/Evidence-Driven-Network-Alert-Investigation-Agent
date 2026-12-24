"""Pydantic contracts shared by tools, Agent, Verifier and FastAPI."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


VerdictValue = Literal["malicious", "suspicious", "benign", "needs_review"]
ThreatValue = Literal["flood", "replay", "sensitive_info", "unknown"]
RiskValue = Literal["critical", "high", "medium", "low", "info"]
ActionValue = Literal[
    "monitor",
    "manual_review",
    "isolate_host",
    "block_source",
    "contact_owner",
    "collect_more_evidence",
]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FindingClaim(StrictModel):
    text: str = Field(min_length=1, max_length=1000)
    evidence_refs: list[str] = Field(min_length=1, max_length=10)


class InvestigationVerdict(StrictModel):
    verdict: VerdictValue
    threat_type: ThreatValue
    risk_level: RiskValue
    evidence_refs: list[str] = Field(min_length=1, max_length=20)
    findings: list[FindingClaim] = Field(min_length=1)
    uncertainties: list[str] = Field(default_factory=list)
    recommended_action: ActionValue
    requires_human_approval: bool


class FindingReview(BaseModel):
    model_config = ConfigDict(extra="ignore")

    index: int = Field(ge=0)
    supported: bool
    issue: str = Field(default="", max_length=1000)


class VerifierResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    decision: Literal["pass", "repair", "needs_review"]
    issues: list[str] = Field(default_factory=list)
    unsupported_findings: list[str] = Field(default_factory=list)
    finding_reviews: list[FindingReview] = Field(default_factory=list)


class FeedbackCreate(StrictModel):
    label: Literal["confirmed", "false_positive", "needs_more_review"]
    analyst: str = Field(min_length=1, max_length=128)
    note: str = Field(default="", max_length=4000)


class AssetInfo(StrictModel):
    ip: str
    known: bool = False
    id: str | None = None
    name: str | None = None
    role: str | None = None
    owner: str | None = None
    importance: str | None = None


class RelatedEventsQuery(StrictModel):
    ip: str = Field(min_length=3, max_length=64)
    limit: int = Field(default=10, ge=1, le=50)
    window_seconds: int = Field(default=3600, ge=60, le=86400)


class IncidentGraphQuery(StrictModel):
    incident_id: str = Field(min_length=3, max_length=64)
    max_nodes: int = Field(default=80, ge=5, le=300)
    max_edges: int = Field(default=160, ge=5, le=600)


class RunbookQuery(StrictModel):
    query: str = Field(min_length=1, max_length=500)
    category: str | None = Field(default=None, max_length=64)
    limit: int = Field(default=3, ge=1, le=10)


class SimilarCaseQuery(StrictModel):
    query: str = Field(default="", max_length=500)
    category: str | None = Field(default=None, max_length=64)
    limit: int = Field(default=3, ge=1, le=10)
