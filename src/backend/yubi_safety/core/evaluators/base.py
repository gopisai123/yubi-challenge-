"""Base protocol and shared helpers for deterministic rule evaluators."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Protocol

from yubi_safety.core.models import EvidenceSpan, NormalizedCall, RuleType, Severity


@dataclass(frozen=True)
class RuleSpec:
    """Validated configuration for a single policy rule."""

    rule_code: str
    name: str
    category: str
    rule_type: RuleType
    severity: Severity
    is_mandatory: bool
    enabled: bool
    config: Mapping[str, Any]


class CompiledEvaluator(Protocol):
    """Interface implemented by every compiled deterministic rule evaluator."""

    spec: RuleSpec

    def evaluate(self, call: NormalizedCall) -> tuple[EvidenceSpan, ...]:
        """Return grounded EvidenceSpan objects for any detected violation."""
        ...
