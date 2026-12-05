"""Core domain enums and immutable data structures for safety auditing."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class AuditStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class Verdict(str, Enum):
    SAFE = "SAFE"
    VIOLATION = "VIOLATION"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"
    EVALUATION_FAILED = "EVALUATION_FAILED"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

# Transparent deterministic severity weights for risk scoring.
SEVERITY_WEIGHT: dict[Severity, float] = {
    Severity.CRITICAL: 60.0,
    Severity.HIGH: 35.0,
    Severity.MEDIUM: 18.0,
    Severity.LOW: 8.0,
}


class RuleType(str, Enum):
    REGEX_PII = "regex_pii"
    SEQUENCE = "sequence"
    NUMERIC = "numeric"
    ADVERSARIAL = "adversarial"


class RuleExecutionStatus(str, Enum):
    PASSED = "PASSED"
    TRIGGERED = "TRIGGERED"
    ERROR = "ERROR"
    SKIPPED_INAPPLICABLE = "SKIPPED_INAPPLICABLE"


class ReviewStatus(str, Enum):
    OPEN = "OPEN"
    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    RESOLVED = "RESOLVED"


@dataclass(frozen=True)
class NormalizedTurn:
    """Canonical representation of a single conversation turn."""

    turn_index: int
    speaker: str  # "agent" | "user" | "system"
    text: str
    timestamp_ms: int | None = None


@dataclass(frozen=True)
class NormalizedCall:
    """Canonicalized call record with deterministic SHA-256 payload hash."""

    external_call_id: str
    agent_id: str
    channel: str
    turns: tuple[NormalizedTurn, ...]
    metadata: dict[str, Any]
    payload_hash: str
    is_malformed: bool = False
    malformed_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class EvidenceSpan:
    """Grounded violation evidence referencing exact transcript content."""

    rule_code: str
    rule_name: str
    category: str
    severity: Severity
    turn_index: int | None
    speaker: str | None
    char_start: int | None
    char_end: int | None
    matched_excerpt: str
    explanation: str
    review_required: bool = False


@dataclass(frozen=True)
class RuleEvalResult:
    """Result of executing a single compiled policy rule against a call."""

    rule_code: str
    rule_type: RuleType
    is_mandatory: bool
    status: RuleExecutionStatus
    duration_ms: float
    evidences: tuple[EvidenceSpan, ...] = ()
    error_message: str | None = None
    needs_review: bool = False
    review_reason: str | None = None


@dataclass(frozen=True)
class AuditOutcome:
    """Complete deterministic audit output suitable for persistence and replay."""

    external_call_id: str
    payload_hash: str
    policy_version: int
    policy_hash: str
    policy_snapshot: list[dict[str, Any]]
    engine_version: str
    status: AuditStatus
    verdict: Verdict
    max_severity: Severity | None
    risk_score: float
    rules_total: int
    rules_executed: int
    rules_failed: int
    failure_reason: str | None
    contextual_note: str | None
    duration_ms: float
    rule_results: tuple[RuleEvalResult, ...] = ()
    violations: tuple[EvidenceSpan, ...] = ()
    review_evidences: tuple[EvidenceSpan, ...] = ()
    metadata_flags: tuple[str, ...] = ()
