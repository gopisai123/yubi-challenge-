"""Regex helpers that bound both pattern configuration and match execution."""

from __future__ import annotations

from typing import Any, Iterable

import regex

MAX_PATTERN_COUNT = 64
MAX_PATTERN_LENGTH = 512
REGEX_OPERATION_TIMEOUT_SECONDS = 0.05


class SafePattern:
    """Compatibility wrapper applying a hard timeout to each matching operation."""

    def __init__(self, compiled: regex.Pattern) -> None:
        self._compiled = compiled

    def search(self, text: str, *args: Any) -> Any:
        return self._compiled.search(
            text,
            *args,
            timeout=REGEX_OPERATION_TIMEOUT_SECONDS,
        )

    def finditer(self, text: str, *args: Any) -> Any:
        return self._compiled.finditer(
            text,
            *args,
            timeout=REGEX_OPERATION_TIMEOUT_SECONDS,
        )


def compile_many(patterns: Iterable[str], flags: int = 0) -> list[SafePattern]:
    """Compile a bounded list of patterns, rejecting oversized configuration."""
    values = list(patterns)
    if len(values) > MAX_PATTERN_COUNT:
        raise ValueError(f"At most {MAX_PATTERN_COUNT} patterns are allowed per rule")
    if any(not isinstance(value, str) or len(value) > MAX_PATTERN_LENGTH for value in values):
        raise ValueError(f"Patterns must be strings of at most {MAX_PATTERN_LENGTH} characters")
    return [SafePattern(regex.compile(value, flags)) for value in values]


IGNORECASE = regex.IGNORECASE
