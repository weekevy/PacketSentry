"""End-to-end monitor pipeline tests with an in-memory alert channel."""

from __future__ import annotations

from pathlib import Path

from netsentinel.alerts.base import Alert, AlertChannel
from netsentinel.capture.tshark_runner import load_capture_source
from netsentinel.config.loader import load_all
from netsentinel.config.models import Severity, severity_rank
from netsentinel.detectors.base import Event
from netsentinel.detectors.registry import DetectorRegistry
from netsentinel.errors import LLMError
from netsentinel.llm.base import LLMAnalysis, LLMClient, MockLLMClient
from netsentinel.main import Monitor
from netsentinel.storage.db import Database
from netsentinel.storage.events import EventStore, read_events

REPO = Path(__file__).resolve().parents[1]
FIXTURE = REPO / "tests" / "fixtures" / "sample_packets.json"
CONFIG = REPO / "config" / "config.yaml"


class RecordingChannel(AlertChannel):
    name = "recording"

    def __init__(self) -> None:
        super().__init__()
        self.alerts: list[Alert] = []

    def is_configured(self) -> bool:
        return True

    def send(self, alert: Alert) -> bool:
        self.alerts.append(alert)
        return True


class FailingLLM(LLMClient):
    name = "failing"

    def analyze(self, event: Event) -> LLMAnalysis:
        raise LLMError("provider is down")

    def health_check(self) -> bool:
        return False


class LowSeverityLLM(LLMClient):
    name = "low"

    def analyze(self, event: Event) -> LLMAnalysis:
        return LLMAnalysis(
            severity=Severity.LOW,
            category=event.detector,
            summary="The model thinks this is low priority.",
            confidence=0.1,
        )

    def health_check(self) -> bool:
        return True


def build_monitor(
    tmp_path: Path, channels: list[AlertChannel]
) -> tuple[Monitor, Database, EventStore]:
    config, rules = load_all(CONFIG, tmp_path / "missing.env")
    config.alerts.min_severity = Severity.LOW
    detectors = DetectorRegistry.build(config, rules)
    db = Database(tmp_path / "netsentinel.db")
    events = EventStore(tmp_path / "events.jsonl")
    monitor = Monitor(
        config=config,
        detectors=detectors,
        llm=MockLLMClient(),
        channels=channels,
        db=db,
        events=events,
    )
    return monitor, db, events


def test_monitor_persists_dispatches_and_dedupes(tmp_path: Path) -> None:
    channel = RecordingChannel()
    monitor, db, events = build_monitor(tmp_path, [channel])
    packets = load_capture_source(FIXTURE)

    try:
        monitor._process_window(packets)

        assert db.count_events() == 4
        assert db.count_alerts() == 4
        assert len(channel.alerts) == 4
        rows = db.recent_alerts(10)
        assert len(rows) == 4
        assert all(row["dispatched_to"] == ["recording"] for row in rows)

        # The same window immediately afterwards is inside the cooldown.
        monitor._process_window(packets)
        assert db.count_events() == 4
        assert len(channel.alerts) == 4
    finally:
        monitor._shutdown()

    records = read_events(events.path)
    assert len(records) == 4
    assert {record["event"]["detector"] for record in records} == {
        "port_scan",
        "dns_tunnel",
        "arp_spoof",
        "traffic_spike",
    }


def test_llm_cannot_de_escalate_detector_severity(tmp_path: Path) -> None:
    channel = RecordingChannel()
    monitor, _, _ = build_monitor(tmp_path, [channel])
    monitor.llm = LowSeverityLLM()
    try:
        monitor._process_window(load_capture_source(FIXTURE))
    finally:
        monitor._shutdown()

    assert len(channel.alerts) == 4
    for alert in channel.alerts:
        assert severity_rank(alert.final_severity) >= severity_rank(alert.event.severity_hint)


def test_monitor_falls_back_when_the_llm_fails(tmp_path: Path) -> None:
    monitor, _, _ = build_monitor(tmp_path, [])
    monitor.llm = FailingLLM()
    event = Event(
        detector="port_scan",
        src_ip="10.0.0.66",
        dst_ip="10.0.0.10",
        severity_hint=Severity.HIGH,
        raw_features={"unique_ports": 25},
    )
    try:
        analysis = monitor._analyze(event)
    finally:
        monitor._shutdown()

    assert analysis.category == "port_scan"
    assert analysis.confidence == 0.35
    assert "25" in analysis.summary
