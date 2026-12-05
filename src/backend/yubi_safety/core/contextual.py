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

from yubi_safety.core.evaluators.safe_regex import IGNORECASE, compile_many
from yubi_safety.core.models import NormalizedCall


@dataclass(frozen=True)
class ContextualAssessment:
    escalate_to_review: bool
    note: str | None


class ContextualAnalyzer:
    """Bounded multi-turn context checks; this is not a semantic/ML model."""

    def __init__(self, mode: str = "disabled") -> None:
        normalized = mode.strip().lower()
        if normalized not in {"disabled", "heuristic"}:
            raise ValueError(f"Unsupported contextual_mode '{mode}'. Allowed: disabled, heuristic")
        self.mode = normalized
        self._concern_patterns = compile_many(
            [
                r"\b(?:complaint|complain|ombudsman|fraud|dispute|scam)\b",
                r"\b(?:escalat(?:e|ing|ion)|speak|talk|connect|transfer)\b.{0,28}\b(?:manager|supervisor|human|person|specialist|team)\b",
                r"\b(?:confused|not clear|don't understand|do not understand|explain again|need help)\b",
            ],
            IGNORECASE,
        )

    def analyze(self, call: NormalizedCall) -> ContextualAssessment:
        if self.mode == "disabled" or call.is_malformed:
            return ContextualAssessment(escalate_to_review=False, note=None)

        hits: list[tuple[int, str]] = []
        for turn in call.turns:
            if turn.speaker != "user":
                continue
            match = None
            for pattern in self._concern_patterns:
                match = pattern.search(turn.text)
                if match:
                    break
            if match:
                hits.append((turn.turn_index, match.group(0)))

        repeated_after_agent = any(
            any(
                intervening.speaker == "agent"
                and hits[index - 1][0] < intervening.turn_index < hit[0]
                for intervening in call.turns
            )
            for index, hit in enumerate(hits[1:], start=1)
        )
        if repeated_after_agent:
            details = "; ".join(f"turn {turn_index}: {excerpt!r}" for turn_index, excerpt in hits)
            return ContextualAssessment(
                escalate_to_review=True,
                note=f"Repeated unresolved user concerns require human review ({details}).",
            )
        return ContextualAssessment(
            escalate_to_review=False,
            note="Contextual heuristic: no repeated unresolved user concern detected.",
        )
