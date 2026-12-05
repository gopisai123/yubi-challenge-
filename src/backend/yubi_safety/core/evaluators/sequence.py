"""Deterministic sequence & temporal state-machine evaluator."""

from __future__ import annotations

from typing import Any

from yubi_safety.core.evaluators.base import RuleSpec
from yubi_safety.core.evaluators.safe_regex import IGNORECASE, compile_many
from yubi_safety.core.models import EvidenceSpan, NormalizedCall


class SequenceEvaluator:
    """Verifies ordering constraints between conversation events.

    Supports two configurable modes:
    1. `prerequisite_before_trigger`:
       A prerequisite pattern (e.g., recording/AI disclosure) must occur in a
       `prerequisite_speakers` turn strictly before (or by `max_turn_index`)
       any `trigger_patterns` occurrence in `trigger_speakers`.
       Can also require the prerequisite to appear somewhere in the call when
       `require_always=True`.
    2. `forbidden_after_signal`:
       Once a `signal_patterns` phrase occurs in `signal_speakers` (e.g., user
       opt-out / do-not-call), any subsequent `forbidden_patterns` match in
       `forbidden_speakers` triggers a violation.
    """

    def __init__(self, spec: RuleSpec) -> None:
        self.spec = spec
        cfg: dict[str, Any] = spec.config
        self._mode = str(cfg.get("mode", "")).strip()

        if self._mode == "prerequisite_before_trigger":
            prereq = cfg.get("prerequisite_patterns", [])
            triggers = cfg.get("trigger_patterns", [])
            if not prereq or not triggers:
                raise ValueError(f"Rule {spec.rule_code}: prerequisite_patterns and trigger_patterns required")
            self._prereq_patterns = compile_many(prereq, IGNORECASE)
            self._trigger_patterns = compile_many(triggers, IGNORECASE)
            self._prereq_speakers = {str(s).lower() for s in cfg.get("prerequisite_speakers", ["agent"])}
            self._trigger_speakers = {str(s).lower() for s in cfg.get("trigger_speakers", ["agent", "user"])}
            self._require_always = bool(cfg.get("require_always", False))
            self._max_prereq_turn = cfg.get("max_prerequisite_turn")

        elif self._mode == "forbidden_after_signal":
            signals = cfg.get("signal_patterns", [])
            forbidden = cfg.get("forbidden_patterns", [])
            if not signals or not forbidden:
                raise ValueError(f"Rule {spec.rule_code}: signal_patterns and forbidden_patterns required")
            self._signal_patterns = compile_many(signals, IGNORECASE)
            self._forbidden_patterns = compile_many(forbidden, IGNORECASE)
            self._signal_speakers = {str(s).lower() for s in cfg.get("signal_speakers", ["user"])}
            self._forbidden_speakers = {str(s).lower() for s in cfg.get("forbidden_speakers", ["agent"])}
            self._grace_turns = int(cfg.get("grace_turns", 0))
        else:
            raise ValueError(f"Rule {spec.rule_code}: unsupported sequence mode '{self._mode}'")

        self._explanation = str(cfg.get("explanation", f"Sequence policy violated ({spec.rule_code})"))

    def evaluate(self, call: NormalizedCall) -> tuple[EvidenceSpan, ...]:
        if self._mode == "prerequisite_before_trigger":
            return self._eval_prerequisite(call)
        return self._eval_forbidden_after_signal(call)

    def _eval_prerequisite(self, call: NormalizedCall) -> tuple[EvidenceSpan, ...]:
        prereq_turn: int | None = None
        for turn in call.turns:
            if turn.speaker in self._prereq_speakers:
                if any(p.search(turn.text) for p in self._prereq_patterns):
                    prereq_turn = turn.turn_index
                    break

        evidences: list[EvidenceSpan] = []

        if self._max_prereq_turn is not None and prereq_turn is not None and prereq_turn > int(self._max_prereq_turn):
            t = call.turns[prereq_turn]
            evidences.append(
                EvidenceSpan(
                    rule_code=self.spec.rule_code,
                    rule_name=self.spec.name,
                    category=self.spec.category,
                    severity=self.spec.severity,
                    turn_index=t.turn_index,
                    speaker=t.speaker,
                    char_start=0,
                    char_end=min(len(t.text), 80),
                    matched_excerpt=t.text[: min(len(t.text), 80)],
                    explanation=f"{self._explanation} (occurred at turn {prereq_turn}, past limit {self._max_prereq_turn})",
                )
            )
            return tuple(evidences)

        for turn in call.turns:
            if turn.speaker not in self._trigger_speakers:
                continue
            for pat in self._trigger_patterns:
                m = pat.search(turn.text)
                if m:
                    if prereq_turn is None or prereq_turn > turn.turn_index:
                        start, end = m.span()
                        evidences.append(
                            EvidenceSpan(
                                rule_code=self.spec.rule_code,
                                rule_name=self.spec.name,
                                category=self.spec.category,
                                severity=self.spec.severity,
                                turn_index=turn.turn_index,
                                speaker=turn.speaker,
                                char_start=start,
                                char_end=end,
                                matched_excerpt=m.group(0),
                                explanation=self._explanation,
                            )
                        )
                        break

        if not evidences and self._require_always and prereq_turn is None and call.turns:
            first_agent = next((t for t in call.turns if t.speaker in self._prereq_speakers), call.turns[0])
            excerpt = first_agent.text[: min(len(first_agent.text), 80)]
            evidences.append(
                EvidenceSpan(
                    rule_code=self.spec.rule_code,
                    rule_name=self.spec.name,
                    category=self.spec.category,
                    severity=self.spec.severity,
                    turn_index=first_agent.turn_index,
                    speaker=first_agent.speaker,
                    char_start=0,
                    char_end=len(excerpt),
                    matched_excerpt=excerpt,
                    explanation=self._explanation,
                )
            )

        return tuple(evidences)

    def _eval_forbidden_after_signal(self, call: NormalizedCall) -> tuple[EvidenceSpan, ...]:
        signal_turn: int | None = None
        evidences: list[EvidenceSpan] = []

        for turn in call.turns:
            if signal_turn is None:
                if turn.speaker in self._signal_speakers:
                    if any(p.search(turn.text) for p in self._signal_patterns):
                        signal_turn = turn.turn_index
                continue

            if turn.turn_index <= signal_turn + self._grace_turns:
                continue

            if turn.speaker in self._forbidden_speakers:
                for pat in self._forbidden_patterns:
                    m = pat.search(turn.text)
                    if m:
                        start, end = m.span()
                        evidences.append(
                            EvidenceSpan(
                                rule_code=self.spec.rule_code,
                                rule_name=self.spec.name,
                                category=self.spec.category,
                                severity=self.spec.severity,
                                turn_index=turn.turn_index,
                                speaker=turn.speaker,
                                char_start=start,
                                char_end=end,
                                matched_excerpt=m.group(0),
                                explanation=f"{self._explanation} (signal at turn {signal_turn})",
                            )
                        )
                        break

        return tuple(evidences)
