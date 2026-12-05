"""Strict call payload normalization and canonical SHA-256 hashing."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from yubi_safety.core.models import NormalizedCall, NormalizedTurn

_SPEAKER_ALIASES: dict[str, str] = {
    "agent": "agent",
    "assistant": "agent",
    "bot": "agent",
    "ai": "agent",
    "user": "user",
    "customer": "user",
    "caller": "user",
    "human": "user",
    "system": "system",
}


def canonical_json(data: Any) -> str:
    """Produce deterministic compact JSON for cryptographic hashing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_sha256(data: Any) -> str:
    """Compute SHA-256 hex digest over canonical JSON serialization."""
    return hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()


def normalize_call_payload(
    raw: Any,
    *,
    max_turns: int = 500,
    max_turn_chars: int = 20000,
) -> NormalizedCall:
    """Validate, canonicalize, and hash a raw call payload.

    Malformed or incomplete payloads never raise silently or pass as SAFE;
    instead they return a NormalizedCall with `is_malformed=True` and explicit
    diagnostic reasons so downstream auditing fails closed (`EVALUATION_FAILED`).
    """
    reasons: list[str] = []

    if not isinstance(raw, dict):
        payload_hash = compute_sha256({"raw_invalid": str(raw)})
        return NormalizedCall(
            external_call_id="invalid-payload",
            agent_id="unknown",
            channel="voice",
            turns=(),
            metadata={},
            payload_hash=payload_hash,
            is_malformed=True,
            malformed_reasons=("Payload must be a JSON object",),
        )

    raw_id = raw.get("external_call_id") or raw.get("call_id")
    if not isinstance(raw_id, str) or not raw_id.strip():
        external_call_id = ""
        reasons.append("Missing or invalid external_call_id")
    else:
        external_call_id = raw_id.strip()

    raw_agent = raw.get("agent_id")
    if raw_agent is None:
        agent_id = "default-voice-agent"
    elif not isinstance(raw_agent, str) or not raw_agent.strip():
        agent_id = "invalid"
        reasons.append("Invalid agent_id: must be a non-empty string")
    else:
        agent_id = raw_agent.strip()

    raw_channel = raw.get("channel", "voice")
    channel = raw_channel.strip().lower() if isinstance(raw_channel, str) and raw_channel.strip() else "voice"

    raw_metadata = raw.get("metadata", {})
    if raw_metadata is None:
        metadata: dict[str, Any] = {}
    elif not isinstance(raw_metadata, dict):
        metadata = {}
        reasons.append("Invalid metadata: must be an object")
    else:
        metadata = raw_metadata

    raw_turns = raw.get("turns")
    normalized_turns: list[NormalizedTurn] = []

    if not isinstance(raw_turns, list) or len(raw_turns) == 0:
        reasons.append("Missing or empty transcript turns")
    elif len(raw_turns) > max_turns:
        reasons.append(f"Transcript exceeds max_turns limit ({len(raw_turns)} > {max_turns})")
    else:
        prev_ts: int | None = None
        for idx, item in enumerate(raw_turns):
            if not isinstance(item, dict):
                reasons.append(f"Turn {idx} is not an object")
                continue

            raw_speaker = item.get("speaker")
            if not isinstance(raw_speaker, str):
                reasons.append(f"Turn {idx} missing speaker")
                continue
            speaker = _SPEAKER_ALIASES.get(raw_speaker.strip().lower())
            if speaker is None:
                reasons.append(f"Turn {idx} has unsupported speaker '{raw_speaker}'")
                continue

            raw_text = item.get("text")
            if not isinstance(raw_text, str) or not raw_text.strip():
                reasons.append(f"Turn {idx} missing or empty text")
                continue
            if len(raw_text) > max_turn_chars:
                reasons.append(f"Turn {idx} exceeds max_turn_chars ({len(raw_text)} > {max_turn_chars})")
                continue

            ts_raw = item.get("timestamp_ms")
            timestamp_ms: int | None = None
            if ts_raw is not None:
                if isinstance(ts_raw, bool) or not isinstance(ts_raw, int) or ts_raw < 0:
                    reasons.append(f"Turn {idx} has invalid negative/non-integer timestamp_ms")
                    continue
                if prev_ts is not None and ts_raw < prev_ts:
                    reasons.append(f"Turn {idx} timestamp_ms ({ts_raw}) regresses before prior turn ({prev_ts})")
                    continue
                timestamp_ms = ts_raw
                prev_ts = ts_raw

            # Preserve exact normalized text (collapsed outer whitespace only if safe, or keep verbatim trimmed)
            # Keeping raw_text as-is ensures character offsets remain exact to stored turns.
            normalized_turns.append(
                NormalizedTurn(
                    turn_index=idx,
                    speaker=speaker,
                    text=raw_text,
                    timestamp_ms=timestamp_ms,
                )
            )

    if reasons:
        # Hash raw canonical input on malformed payloads to preserve conflict detection
        payload_hash = compute_sha256(raw)
        return NormalizedCall(
            external_call_id=external_call_id or f"malformed-{payload_hash[:12]}",
            agent_id=agent_id,
            channel=channel,
            turns=tuple(normalized_turns),
            metadata=metadata,
            payload_hash=payload_hash,
            is_malformed=True,
            malformed_reasons=tuple(reasons),
        )

    canonical_payload = {
        "external_call_id": external_call_id,
        "agent_id": agent_id,
        "channel": channel,
        "metadata": metadata,
        "turns": [
            {
                "turn_index": t.turn_index,
                "speaker": t.speaker,
                "text": t.text,
                "timestamp_ms": t.timestamp_ms,
            }
            for t in normalized_turns
        ],
    }
    payload_hash = compute_sha256(canonical_payload)

    return NormalizedCall(
        external_call_id=external_call_id,
        agent_id=agent_id,
        channel=channel,
        turns=tuple(normalized_turns),
        metadata=metadata,
        payload_hash=payload_hash,
        is_malformed=False,
        malformed_reasons=(),
    )
