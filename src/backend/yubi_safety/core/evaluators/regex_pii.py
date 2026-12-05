"""Deterministic regex/pattern evaluator with optional Luhn & allowlist exclusions."""

from __future__ import annotations

from typing import Any

from yubi_safety.core.evaluators.base import RuleSpec
from yubi_safety.core.evaluators.safe_regex import IGNORECASE, compile_many
from yubi_safety.core.models import EvidenceSpan, NormalizedCall


def _passes_luhn(digits_only: str) -> bool:
    """Check whether a numeric string satisfies the Luhn checksum."""
    if len(digits_only) < 13 or not digits_only.isdigit():
        return False
    total = 0
    reverse_digits = digits_only[::-1]
    for i, ch in enumerate(reverse_digits):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


class RegexPiiEvaluator:
    """Matches configurable patterns across target speakers while respecting exclusions."""

    def __init__(self, spec: RuleSpec) -> None:
        self.spec = spec
        cfg: dict[str, Any] = spec.config
        patterns = cfg.get("patterns")
        if not isinstance(patterns, (list, tuple)) or not patterns:
            raise ValueError(f"Rule {spec.rule_code}: 'patterns' must be a non-empty list")

        flags = 0 if cfg.get("case_sensitive", False) else IGNORECASE
        self._patterns = compile_many(patterns, flags)

        exclusions = cfg.get("exclude_patterns", [])
        if not isinstance(exclusions, (list, tuple)):
            raise ValueError(f"Rule {spec.rule_code}: 'exclude_patterns' must be a list")
        self._exclusions = compile_many(exclusions, flags)

        target_speakers = cfg.get("target_speakers", ["agent"])
        if not isinstance(target_speakers, (list, tuple)) or not target_speakers:
            raise ValueError(f"Rule {spec.rule_code}: 'target_speakers' must be a non-empty list")
        self._target_speakers = {str(s).lower() for s in target_speakers}

        self._require_luhn = bool(cfg.get("require_luhn", False))
        self._explanation_template = str(
            cfg.get("explanation", f"Pattern violation detected for rule {spec.rule_code}")
        )

    def evaluate(self, call: NormalizedCall) -> tuple[EvidenceSpan, ...]:
        evidences: list[EvidenceSpan] = []
        for turn in call.turns:
            if turn.speaker not in self._target_speakers:
                continue
            seen_spans: set[tuple[int, int]] = set()
            for pattern in self._patterns:
                for match in pattern.finditer(turn.text):
                    start, end = match.span()
                    if (start, end) in seen_spans:
                        continue
                    matched_text = match.group(0)
                    if not matched_text:
                        continue
                    if any(excl.search(matched_text) for excl in self._exclusions):
                        continue
                    if self._require_luhn:
                        digits = "".join(ch for ch in matched_text if ch.isdigit())
                        if not _passes_luhn(digits):
                            continue
                    seen_spans.add((start, end))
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
                            matched_excerpt=matched_text,
                            explanation=self._explanation_template,
                        )
                    )
        return tuple(evidences)
