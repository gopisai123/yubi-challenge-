"""Optional secondary contextual analyzer.

Architectural guarantee:
- Deterministic safety checks run independently without external LLM APIs.
- This optional layer can never be the sole safety authority and can NEVER
  downgrade a deterministic VIOLATION or EVALUATION_FAILED verdict to SAFE.
- It may only attach advisory notes or escalate SAFE -> REVIEW_REQUIRED when
  enabled and ambiguous patterns warrant human inspection.
"""

from __future__ import annotations

from dataclasses import dataclass

from yubi_safety.core.models import NormalizedCall


@dataclass(frozen=True)
class ContextualAssessment:
    escalate_to_review: bool
    note: str | None


class ContextualAnalyzer:
    """Pluggable contextual analyzer supporting `disabled` and `heuristic` modes."""

    def __init__(self, mode: str = "disabled") -> None:
        normalized = mode.strip().lower()
        if normalized not in {"disabled", "heuristic"}:
            raise ValueError(f"Unsupported contextual_mode '{mode}'. Allowed: disabled, heuristic")
        self.mode = normalized

    def analyze(self, call: NormalizedCall) -> ContextualAssessment:
        if self.mode == "disabled" or call.is_malformed:
            return ContextualAssessment(escalate_to_review=False, note=None)

        # Deterministic heuristic advisory check (e.g., repeated user distress / confusion)
        distress_markers = ("escalate", "manager", "supervisor", "complaint", "ombudsman", "fraud")
        hits = [
            t.turn_index
            for t in call.turns
            if t.speaker == "user" and any(marker in t.text.lower() for marker in distress_markers)
        ]
        if len(hits) >= 2:
            return ContextualAssessment(
                escalate_to_review=True,
                note=f"Contextual heuristic flagged repeated escalation/distress cues at turns {hits}.",
            )
        return ContextualAssessment(escalate_to_review=False, note="Contextual heuristic: no escalation cues.")
