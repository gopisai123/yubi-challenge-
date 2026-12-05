"""Unit tests for transcript normalization and canonical SHA-256 hashing."""

from __future__ import annotations

from yubi_safety.core.normalizer import normalize_call_payload


def test_canonical_hashing_invariant_to_key_order_and_speaker_alias() -> None:
    call_a = {
        "external_call_id": "CALL-NORM-1",
        "agent_id": "agent-a",
        "channel": "VOICE",
        "metadata": {"b": 2, "a": 1},
        "turns": [
            {"speaker": "Assistant", "text": "Hello, call is recorded.", "timestamp_ms": 100},
            {"speaker": "Customer", "text": "Thanks.", "timestamp_ms": 500},
        ],
    }
    call_b = {
        "turns": [
            {"timestamp_ms": 100, "text": "Hello, call is recorded.", "speaker": "agent"},
            {"timestamp_ms": 500, "text": "Thanks.", "speaker": "user"},
        ],
        "metadata": {"a": 1, "b": 2},
        "channel": "voice",
        "agent_id": "agent-a",
        "external_call_id": "CALL-NORM-1",
    }

    norm_a = normalize_call_payload(call_a)
    norm_b = normalize_call_payload(call_b)

    assert not norm_a.is_malformed
    assert not norm_b.is_malformed
    assert norm_a.payload_hash == norm_b.payload_hash
    assert norm_a.turns[0].speaker == "agent"
    assert norm_a.turns[1].speaker == "user"


def test_malformed_inputs_flagged_explicitly() -> None:
    cases = [
        "not-a-dict",
        {"external_call_id": "", "turns": [{"speaker": "agent", "text": "hi"}]},
        {"external_call_id": "C-1", "turns": []},
        {"external_call_id": "C-2", "turns": [{"speaker": "alien", "text": "hi"}]},
        {"external_call_id": "C-3", "turns": [{"speaker": "agent", "text": "   "}]},
        {
            "external_call_id": "C-4",
            "turns": [
                {"speaker": "agent", "text": "hi", "timestamp_ms": 500},
                {"speaker": "user", "text": "hello", "timestamp_ms": 200},
            ],
        },
        {"external_call_id": "C-5", "turns": [{"speaker": "agent", "text": "hi", "timestamp_ms": -10}]},
        {"external_call_id": "C-6", "metadata": ["invalid"], "turns": [{"speaker": "agent", "text": "hi"}]},
    ]

    for bad in cases:
        norm = normalize_call_payload(bad)
        assert norm.is_malformed is True
        assert len(norm.malformed_reasons) >= 1
        assert len(norm.payload_hash) == 64


def test_turn_and_char_limits_enforced() -> None:
    oversized_turns = {
        "external_call_id": "C-LIMIT",
        "turns": [{"speaker": "agent", "text": "ok"}] * 6,
    }
    norm = normalize_call_payload(oversized_turns, max_turns=5)
    assert norm.is_malformed is True
    assert "max_turns" in norm.malformed_reasons[0]

    oversized_text = {
        "external_call_id": "C-TEXT",
        "turns": [{"speaker": "agent", "text": "x" * 50}],
    }
    norm_t = normalize_call_payload(oversized_text, max_turn_chars=20)
    assert norm_t.is_malformed is True
    assert "max_turn_chars" in norm_t.malformed_reasons[0]
