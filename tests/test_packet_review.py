"""Packet-review prompt and suspicion-gating tests."""

from __future__ import annotations

from netaresenal.analysis.review import is_suspicious
from netaresenal.config.models import Severity
from netaresenal.detectors.base import Event
from netaresenal.llm.base import LLMAnalysis
from netaresenal.llm.prompts import PACKET_REVIEW_DETECTOR, build_user_prompt


def test_packet_review_prompt_contains_batch_marker() -> None:
    event = Event(
        detector=PACKET_REVIEW_DETECTOR,
        severity_hint=Severity.LOW,
        raw_features={
            "window_seconds": 5,
            "packet_count": 1,
            "packets": [
                {
                    "src": "10.0.0.5:50000",
                    "dst": "10.0.0.10:22",
                    "protocol": "TCP",
                    "length": 60,
                    "info": "SYN",
                }
            ],
        },
    )

    prompt = build_user_prompt(event)

    assert "PACKET_BATCH_JSON" in prompt
    assert "10.0.0.5:50000" in prompt
    assert "Review the following captured packet batch" in prompt


def test_review_suspicion_threshold() -> None:
    suspicious = LLMAnalysis(
        severity=Severity.HIGH,
        category="other",
        summary="Possible SSH brute force from one host.",
        evidence=["10 authentication attempts in five seconds"],
        confidence=0.8,
    )
    clean = LLMAnalysis(
        severity=Severity.LOW,
        category="other",
        summary="No suspicious activity detected in this batch.",
        confidence=0.1,
    )
    confident_low = LLMAnalysis(
        severity=Severity.LOW,
        category="other",
        summary="Odd but low severity traffic.",
        evidence=["periodic external connections"],
        confidence=0.75,
    )
    no_evidence = LLMAnalysis(
        severity=Severity.HIGH,
        category="other",
        summary="Odd but high severity traffic.",
        evidence=[],
        confidence=0.9,
    )

    assert is_suspicious(suspicious) is True
    assert is_suspicious(clean) is False
    assert is_suspicious(confident_low) is True
    assert is_suspicious(no_evidence) is False
