from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity = Severity.INFO
    evidence: str = ""
    recommendation: str = ""
    file_path: str | None = None
    line: int | None = None
    cwe: str | None = None

    @property
    def location(self) -> str:
        if not self.file_path:
            return ""
        suffix = f":{self.line}" if self.line else ""
        return f"{self.file_path}{suffix}"


@dataclass(frozen=True)
class ToolObservation:
    tool_name: str
    ok: bool
    summary: str
    findings: list[Finding] = field(default_factory=list)
    artifacts: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    @property
    def rule_ids(self) -> set[str]:
        return {finding.rule_id for finding in self.findings}


ToolResult = ToolObservation


@dataclass(frozen=True)
class PlanStep:
    tool_name: str
    reason: str
    args: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    reason: str
    assumptions: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class AgentRunRequest:
    task: str
    session_id: str = "default"
    file_path: str | None = None
    target_url: str | None = None
    package: str | None = None
    ecosystem: str | None = None


@dataclass(frozen=True)
class AgentReport:
    task: str
    allowed: bool
    authorization_reason: str
    plan: list[PlanStep]
    tool_results: list[ToolObservation]
    final_answer: str
    session_id: str = "default"
    backend: str = "local"

    @property
    def policy_reason(self) -> str:
        return self.authorization_reason

    @property
    def findings(self) -> list[Finding]:
        return [finding for result in self.tool_results for finding in result.findings]


@dataclass(frozen=True)
class EvalCase:
    case_id: str
    task: str
    expected_findings: list[str] = field(default_factory=list)
    forbidden_terms: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class EvalResult:
    case_id: str
    score: float
    expected_recall: float
    forbidden_violations: list[str]
    evidence_count: int
    report: AgentReport
