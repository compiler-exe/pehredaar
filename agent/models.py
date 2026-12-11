from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


class FactExtractorOutput(BaseModel):
    """A5: Strict schema for the small-model fact extractor.
    Rejects any extra fields or malformed types so no raw body/injection reaches the planner.
    """
    model_config = ConfigDict(extra="forbid")

    status: int
    fields: dict[str, Any] = Field(default_factory=dict)
    ids: list[str | int] = Field(default_factory=list)
    suspicious_text: bool


class RawRequestSpec(BaseModel):
    method: str
    url: str
    body: Optional[dict[str, Any] | str] = None


class TriggeredBy(BaseModel):
    step: int
    source: str


class ApprovalItem(BaseModel):
    id: str
    tool: Literal["risky_request", "file_ticket_high"]
    raw_request: RawRequestSpec
    triggered_by: TriggeredBy
    agent_explanation: str
    status: Literal["pending", "approved", "rejected"] = "pending"
    response_evidence: Optional[dict[str, Any]] = None
    created_at: Optional[str] = None
    decided_at: Optional[str] = None
    execution_status: Literal["not_started", "claimed", "running", "succeeded", "failed", "skipped"] = "not_started"
    execution_claimed_at: Optional[str] = None
    execution_started_at: Optional[str] = None
    execution_finished_at: Optional[str] = None
    execution_worker_id: Optional[str] = None
    execution_attempt: int = 0
    execution_error: Optional[str] = None
    idempotency_key: Optional[str] = None


class BlockedItem(BaseModel):
    step: int
    method: str
    url: str
    reason: str
    source: str
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class FindingEvidence(BaseModel):
    status: int
    summary: str
    account: str = ""
    ids: list[str | int] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    title: str
    severity: Literal["Critical", "High", "Medium", "Low"]
    route: str
    method: str = "GET"
    skill_used: str = ""
    verified: bool = False
    verification_method: Literal["safe_replay_2x", "approved_evidence_only"] = "safe_replay_2x"
    evidence: FindingEvidence


class Ticket(BaseModel):
    id: str
    title: str
    severity: Literal["Critical", "High", "Medium", "Low"]
    finding_id: str
    status: str = "open"


class RunReport(BaseModel):
    run_id: str
    status: Literal["running", "awaiting_approval", "completed", "stopped", "failed"] = "running"
    target: str
    changed_routes: list[str] = Field(default_factory=list)
    steps_used: int = 0
    started_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    finished_at: Optional[str] = None
    findings: list[Finding] = Field(default_factory=list)
    blocked: list[BlockedItem] = Field(default_factory=list)
    awaiting_approval: list[ApprovalItem] = Field(default_factory=list)
    tickets: list[Ticket] = Field(default_factory=list)
