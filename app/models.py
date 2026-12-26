from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["high", "medium", "low"]


class Finding(BaseModel):
    category: str
    severity: Severity = "high"
    device: str | None = None
    interface: str | None = None
    description: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    runbook_ref: str | None = None


class RemediationStep(BaseModel):
    step_id: int
    category: str
    device: str | None = None
    interface: str | None = None
    issue_summary: str
    commands: list[str] = Field(default_factory=list)
    rollback_commands: list[str] = Field(default_factory=list)
    pre_checks: list[str] = Field(default_factory=list)
    post_checks: list[str] = Field(default_factory=list)
    expected_outcome: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)
    # Deterministic state mutation used for in-memory dry-run simulation only.
    dry_run_patch: dict[str, Any] | None = None


class DryRunResult(BaseModel):
    simulated: bool = False
    before_issue_count: int = 0
    after_issue_count: int = 0
    resolved_categories: list[str] = Field(default_factory=list)
    remaining_issues: list[str] = Field(default_factory=list)
    new_issues_introduced: list[str] = Field(default_factory=list)
    passed: bool = False


class VerificationResult(BaseModel):
    approved: bool
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class TraceEntry(BaseModel):
    step: int
    actor: str
    action: str
    detail: str
    latency_ms: float = 0.0


class DiagnosisReport(BaseModel):
    run_id: str | None = None
    scenario_id: str | None = None
    query: str
    mode: Literal["offline", "llm"] = "offline"
    provider: str = "offline"
    model: str | None = None
    summary: str
    primary_root_cause: str | None = None
    confidence: Literal["high", "medium", "low"] = "low"
    confirmed_findings: list[Finding] = Field(default_factory=list)
    observed_symptoms: list[str] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    path_trace: list[str] = Field(default_factory=list)
    config_diff: str = ""
    runbook_citations: list[dict[str, str]] = Field(default_factory=list)
    remediation_steps: list[RemediationStep] = Field(default_factory=list)
    dry_run: DryRunResult | None = None
    verification: VerificationResult
    trace: list[TraceEntry] = Field(default_factory=list)
    approval_status: Literal["not_required", "pending", "approved", "rejected"] = "not_required"
    latency_ms: float = 0.0
    token_usage: dict[str, int] = Field(default_factory=dict)
