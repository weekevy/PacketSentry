"""Unit tests for the four deterministic detectors."""

from __future__ import annotations

import json
from pathlib import Path

from netsentinel.capture.packet_parser import Packet, parse_packet_dict
from netsentinel.config.models import Severity
from netsentinel.detectors.arp_spoof import ArpSpoofDetector
from netsentinel.detectors.dns_tunnel import DnsTunnelDetector
from netsentinel.detectors.port_scan import PortScanDetector
from netsentinel.detectors.traffic_spike import TrafficSpikeDetector

FIXTURE = Path(__file__).parent / "fixtures" / "sample_packets.json"

PORT_PARAMS = {"port_scan_unique_ports": 20, "port_scan_window_seconds": 5.0}
DNS_PARAMS = {
    "dns_tunnel_entropy_threshold": 4.0,
    "dns_tunnel_min_queries": 10,
    "dns_tunnel_min_label_length": 20,
}
ARP_PARAMS = {"arp_spoof_window_seconds": 10.0}
TRAFFIC_PARAMS = {
    "traffic_spike_bytes_per_sec": 10_000_000,
    "traffic_spike_multiplier": 2.0,
    "traffic_spike_min_bytes": 100_000,
}


def load_fixture() -> list[Packet]:
    raw = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return [parse_packet_dict(item) for item in raw]


def make_packet(**overrides: object) -> Packet:
    values: dict[str, object] = {
        "timestamp": 0.0,
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "protocol": "TCP",
        "length": 60,
    }
    values.update(overrides)
    return Packet(**values)  # type: ignore[arg-type]


def port_detector(**params: object) -> PortScanDetector:
    merged = {**PORT_PARAMS, **params}
    return PortScanDetector(rule_name="port-scan-test", severity=Severity.HIGH, params=merged)


def dns_detector(**params: object) -> DnsTunnelDetector:
    merged = {**DNS_PARAMS, **params}
    return DnsTunnelDetector(rule_name="dns-test", severity=Severity.HIGH, params=merged)


def arp_detector(**params: object) -> ArpSpoofDetector:
    merged = {**ARP_PARAMS, **params}
    return ArpSpoofDetector(rule_name="arp-test", severity=Severity.HIGH, params=merged)


def traffic_detector(**params: object) -> TrafficSpikeDetector:
    merged = {**TRAFFIC_PARAMS, **params}
    return TrafficSpikeDetector(rule_name="traffic-test", severity=Severity.MEDIUM, params=merged)


# -- port scan -------------------------------------------------------------
def test_port_scan_fires_on_fixture() -> None:
    events = port_detector().analyze(load_fixture())
    assert len(events) == 1
    event = events[0]
    assert event.detector == "port_scan"
    assert event.src_ip == "10.0.0.66"
    assert event.dst_ip == "10.0.0.10"
    assert event.raw_features["unique_ports"] >= 20
    assert event.severity_hint is Severity.HIGH


def test_port_scan_below_threshold_does_not_fire() -> None:
    packets = [
        make_packet(timestamp=i * 0.1, dst_port=1000 + i, src_port=40000 + i)
        for i in range(19)
    ]
    assert port_detector().analyze(packets) == []


def test_port_scan_outside_time_window_does_not_fire() -> None:
    packets = [
        make_packet(timestamp=i * 0.5, dst_port=1000 + i, src_port=40000 + i)
        for i in range(25)
    ]
    assert port_detector().analyze(packets) == []


# -- DNS tunnel ------------------------------------------------------------
def test_dns_tunnel_fires_on_fixture() -> None:
    events = dns_detector().analyze(load_fixture())
    assert len(events) == 1
    event = events[0]
    assert event.src_ip == "10.0.0.77"
    assert event.raw_features["high_entropy_queries"] >= 10
    assert event.raw_features["avg_entropy"] >= 4.0


def test_dns_tunnel_ignores_normal_names() -> None:
    packets = [
        make_packet(
            timestamp=i * 0.2,
            src_ip="10.0.0.21",
            dst_ip="10.0.0.53",
            protocol="DNS",
            src_port=50000 + i,
            dst_port=53,
            dns_query="www.example.com",
            dns_query_type="A",
        )
        for i in range(20)
    ]
    assert dns_detector().analyze(packets) == []


# -- ARP spoof -------------------------------------------------------------
def test_arp_spoof_fires_on_fixture() -> None:
    events = arp_detector().analyze(load_fixture())
    assert len(events) == 1
    event = events[0]
    assert event.src_ip == "10.0.0.1"
    assert event.raw_features["mac_count"] == 2
    assert set(event.raw_features["macs"]) == {"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"}


def test_arp_spoof_detects_cross_window_flip() -> None:
    detector = arp_detector()
    first = [
        make_packet(
            timestamp=0.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.5",
            src_mac="aa:bb:cc:dd:ee:01",
            dst_mac="aa:bb:cc:dd:ee:05",
            protocol="ARP",
            length=42,
        )
    ]
    second = [
        make_packet(
            timestamp=10.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.5",
            src_mac="aa:bb:cc:dd:ee:02",
            dst_mac="aa:bb:cc:dd:ee:05",
            protocol="ARP",
            length=42,
        )
    ]
    assert detector.analyze(first) == []
    events = detector.analyze(second)
    assert len(events) == 1
    assert events[0].raw_features["detection"] == "mac_flip"


def test_arp_spoof_single_mac_is_benign() -> None:
    packets = [
        make_packet(
            timestamp=i * 0.1,
            src_ip="10.0.0.1",
            src_mac="aa:bb:cc:dd:ee:01",
            protocol="ARP",
            length=42,
        )
        for i in range(5)
    ]
    assert arp_detector().analyze(packets) == []


# -- traffic spike ---------------------------------------------------------
def test_traffic_spike_fires_on_fixture() -> None:
    events = traffic_detector().analyze(load_fixture())
    assert len(events) == 1
    event = events[0]
    assert event.src_ip == "10.0.0.88"
    assert event.raw_features["bytes"] == 50_000_000
    assert event.raw_features["bytes_per_sec"] > 10_000_000


def test_traffic_spike_below_threshold_does_not_fire() -> None:
    packets = [
        make_packet(timestamp=i, length=1_000, src_ip="10.0.0.9") for i in range(3)
    ]
    assert traffic_detector().analyze(packets) == []


def test_traffic_spike_uses_rolling_baseline() -> None:
    detector = traffic_detector(
        traffic_spike_bytes_per_sec=1_000_000,
        traffic_spike_min_bytes=1,
        traffic_spike_multiplier=2.0,
    )
    baseline = [make_packet(timestamp=i, length=200_000, src_ip="10.0.0.9") for i in range(2)]
    assert detector.analyze(baseline) == []
    spike = [make_packet(timestamp=i, length=5_000_000, src_ip="10.0.0.9") for i in range(2)]
    events = detector.analyze(spike)
    assert len(events) == 1
    assert events[0].raw_features["baseline_bytes_per_sec"] is not None


# -- fixture integration ---------------------------------------------------
def test_every_detector_fires_on_the_bundled_fixture() -> None:
    packets = load_fixture()
    detectors = [port_detector(), dns_detector(), arp_detector(), traffic_detector()]
    fired = {detector.name for detector in detectors if detector.analyze(packets)}
    assert fired == {"port_scan", "dns_tunnel", "arp_spoof", "traffic_spike"}
