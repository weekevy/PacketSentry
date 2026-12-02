"""Rolling traffic analytics tests."""

from __future__ import annotations

from netsentinel.analysis.traffic import analyze_traffic, is_private_ip


def packet(
    *,
    timestamp: float,
    src: str = "10.0.0.5",
    dst: str = "10.0.0.10",
    protocol: str = "TCP",
    length: int = 100,
    sport: int | None = 50000,
    dport: int | None = 443,
    dns: str | None = None,
) -> dict[str, object]:
    return {
        "timestamp": timestamp,
        "src_ip": src,
        "dst_ip": dst,
        "protocol": protocol,
        "length": length,
        "src_port": sport,
        "dst_port": dport,
        "dns_query": dns,
        "info": "",
    }


def test_private_ip_detection() -> None:
    assert is_private_ip("192.168.1.5") is True
    assert is_private_ip("10.1.2.3") is True
    assert is_private_ip("172.16.1.1") is True
    assert is_private_ip("8.8.8.8") is False


def test_empty_snapshot() -> None:
    snapshot = analyze_traffic([])
    assert snapshot.packet_count == 0
    assert snapshot.top_talkers == []


def test_traffic_aggregates_talkers_protocols_and_external() -> None:
    packets = [
        packet(timestamp=float(i), dst="203.0.113.10", length=1000, dport=443)
        for i in range(6)
    ]
    packets.append(packet(timestamp=7.0, dst="192.168.1.1", protocol="UDP", dport=53, length=80, dns="example.com"))

    snapshot = analyze_traffic(packets, window_seconds=60)

    assert snapshot.packet_count == 7
    assert snapshot.byte_count == 6080
    assert snapshot.dns_queries == 1
    assert snapshot.external_hosts == 1
    assert snapshot.top_talkers[0]["host"] == "10.0.0.5"
    assert snapshot.protocols[0]["protocol"] == "TCP"
    assert snapshot.external_destinations[0]["host"] == "203.0.113.10"


def test_beaconing_candidate_is_detected() -> None:
    packets = [
        packet(timestamp=float(i), dst="203.0.113.10", dport=443, length=60)
        for i in range(6)
    ]
    snapshot = analyze_traffic(packets, window_seconds=60)

    assert snapshot.beacons
    assert snapshot.beacons[0]["frames"] == 6
    assert snapshot.beacons[0]["jitter"] == 0


def test_upload_asymmetry_is_detected() -> None:
    packets = [
        packet(timestamp=float(i), dst="203.0.113.10", length=50_000)
        for i in range(5)
    ]
    packets.append(packet(timestamp=6.0, src="203.0.113.10", dst="10.0.0.5", length=100))

    snapshot = analyze_traffic(packets, window_seconds=60)

    assert snapshot.asymmetry
    assert snapshot.asymmetry[0]["direction"] == "upload"
    assert snapshot.asymmetry[0]["ratio"] > 3
