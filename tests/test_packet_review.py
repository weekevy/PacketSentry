"""Live packet-batch LLM review helpers."""

from __future__ import annotations

from netsentinel.config.models import Severity
from netsentinel.detectors.base import Event
from netsentinel.llm.base import LLMAnalysis
from netsentinel.llm.prompts import PACKET_REVIEW_DETECTOR, build_user_prompt
from netsentinel.tui.app import NetSentinelApp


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


def test_review_suspicion_threshold(tmp_path: object) -> None:
    from pathlib import Path

    path = Path(str(tmp_path))
    app = NetSentinelApp(config_path=path / "config.yaml", env_path=path / ".env")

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

    assert app._is_suspicious(suspicious) is True
    assert app._is_suspicious(clean) is False
    assert app._is_suspicious(confident_low) is True


def test_review_batch_adds_suspicious_row(tmp_path: object) -> None:
    import asyncio
    from pathlib import Path

    from textual.widgets import DataTable

    from netsentinel.llm.base import LLMClient

    class FakeClient(LLMClient):
        name = "fake"

        def analyze(self, event: Event) -> LLMAnalysis:
            return LLMAnalysis(
                severity=Severity.HIGH,
                category="other",
                summary="Possible SSH brute force from one host.",
                evidence=["20 SYN-only packets to port 22"],
                confidence=0.9,
            )

        def health_check(self) -> bool:
            return True

    path = Path(str(tmp_path))

    async def scenario() -> None:
        app = NetSentinelApp(config_path=path / "config.yaml", env_path=path / ".env")
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app._review_client = FakeClient()
            flows = [
                {
                    "src_ip": "10.0.0.5",
                    "dst_ip": "10.0.0.10",
                    "src_port": 50000,
                    "dst_port": 22,
                    "protocol": "TCP",
                    "packets": 20,
                    "bytes": 1200,
                    "score": 60,
                    "reasons": ["20 SYN-only packets"],
                    "samples": [
                        {
                            "time": "12:00:00",
                            "src": "10.0.0.5:50000",
                            "dst": "10.0.0.10:22",
                            "protocol": "TCP",
                            "info": "SYN",
                        }
                    ],
                }
            ]
            await app._review_batch(flows, 60)
            await pilot.pause()
            table = app.query_one("#review-table", DataTable)
            assert table.row_count == 1

    asyncio.run(scenario())
