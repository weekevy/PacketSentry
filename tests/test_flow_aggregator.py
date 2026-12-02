"""Flow aggregation and deterministic LLM pre-filter tests."""

from __future__ import annotations

from netsentinel.analysis.flows import FlowAggregator, score_flows


def packet(
    *,
    src_ip: str = "10.0.0.5",
    dst_ip: str = "10.0.0.10",
    protocol: str = "TCP",
    src_port: int | None = 50000,
    dst_port: int | None = 443,
    length: int = 60,
    info: str = "SYN",
    src_mac: str | None = None,
    dns_query: str | None = None,
    dns_type: str | None = None,
    wlan_subtype: int | None = None,
    wlan_bssid: str | None = None,
    wlan_dst: str | None = None,
) -> dict[str, object]:
    return {
        "time": "12:00:00",
        "src": f"{src_ip}:{src_port}",
        "dst": f"{dst_ip}:{dst_port}",
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "src_mac": src_mac,
        "protocol": protocol,
        "length": length,
        "info": info,
        "dns_query": dns_query,
        "dns_query_type": dns_type,
        "wlan_subtype": wlan_subtype,
        "wlan_bssid": wlan_bssid,
        "wlan_dst": wlan_dst,
    }


def test_port_scan_flow_is_flagged() -> None:
    aggregator = FlowAggregator()
    for port in range(1000, 1020):
        aggregator.add(packet(dst_port=port))

    flows, top_score = aggregator.take()

    assert top_score >= 60
    assert flows
    assert any("destination ports" in reason for reason in flows[0]["reasons"])


def test_arp_mac_conflict_is_flagged() -> None:
    aggregator = FlowAggregator()
    aggregator.add(packet(protocol="ARP", src_mac="aa:bb:cc:00:00:01", dst_port=None))
    aggregator.add(packet(protocol="ARP", src_mac="aa:bb:cc:00:00:02", dst_port=None))

    flows, top_score = aggregator.take()

    assert top_score >= 80
    assert any("MAC addresses" in reason for reason in flows[0]["reasons"])


def test_high_entropy_dns_is_flagged() -> None:
    aggregator = FlowAggregator()
    for label in (
        "aGVsbG8xMjM0NTY3",
        "Zm9vYmFyOTg3NjU0",
        "c2VjcmV0MTIzNDU2Nw",
        "cGFzc3dvcmQ5ODc2NTQz",
        "dG9rZW4xMjM0NTY3ODkw",
    ):
        aggregator.add(
            packet(
                dst_port=53,
                protocol="DNS",
                dns_query=f"{label}.tunnel.example.com",
                dns_type="TXT",
                info="Standard query TXT",
            )
        )

    flows, top_score = aggregator.take()

    assert top_score >= 40
    assert any("high-entropy DNS" in reason for reason in flows[0]["reasons"])


def test_wifi_deauth_flow_is_flagged() -> None:
    aggregator = FlowAggregator()
    for _ in range(6):
        aggregator.add(
            packet(
                src_ip=None,
                dst_ip=None,
                protocol="802.11",
                src_port=None,
                dst_port=None,
                length=42,
                info="Deauthentication",
                wlan_subtype=12,
                wlan_bssid="aa:bb:cc:dd:ee:ff",
                wlan_dst="aa:bb:cc:dd:ee:02",
            )
        )

    flows, top_score = aggregator.take()

    assert top_score >= 80
    assert any("deauth" in reason for reason in flows[0]["reasons"])


def test_network_sweep_is_flagged() -> None:
    aggregator = FlowAggregator()
    for host in range(10, 20):
        aggregator.add(packet(dst_ip=f"192.168.1.{host}", dst_port=443))

    flows, top_score = aggregator.take()

    assert top_score >= 50
    assert any("network sweep" in reason for reason in flows[0]["reasons"])


def test_authentication_bruteforce_is_flagged() -> None:
    aggregator = FlowAggregator()
    for _ in range(10):
        aggregator.add(packet(dst_port=22, info="SYN"))

    flows, top_score = aggregator.take()

    assert top_score >= 35
    assert any("authentication ports" in reason for reason in flows[0]["reasons"])


def test_rst_flood_is_flagged() -> None:
    aggregator = FlowAggregator()
    for _ in range(15):
        aggregator.add(packet(dst_port=443, info="RST, ACK"))

    flows, top_score = aggregator.take()

    assert top_score >= 30
    assert any("RST packets" in reason for reason in flows[0]["reasons"])


def test_dns_txt_burst_is_flagged() -> None:
    aggregator = FlowAggregator()
    for index in range(10):
        aggregator.add(
            packet(
                dst_port=53,
                protocol="DNS",
                dns_query=f"chunk{index}.example.com",
                dns_type="TXT",
            )
        )

    flows, top_score = aggregator.take()

    assert top_score >= 35
    assert any("TXT/NULL/ANY" in reason for reason in flows[0]["reasons"])


def test_large_outbound_transfer_is_flagged() -> None:
    aggregator = FlowAggregator()
    for _ in range(20):
        aggregator.add(
            packet(
                dst_ip="203.0.113.10",
                dst_port=8443,
                length=60_000,
                info="Application Data",
            )
        )

    flows, top_score = aggregator.take()

    assert top_score >= 35
    assert any("outbound transfer" in reason for reason in flows[0]["reasons"])


def test_clean_https_flow_is_not_flagged() -> None:
    aggregator = FlowAggregator()
    aggregator.add(packet(dst_ip="93.184.216.34", dst_port=443, info="Application Data"))

    flows, top_score = aggregator.take()

    assert flows == []
    assert top_score == 0


def test_score_flows_keeps_reasons_and_samples() -> None:
    aggregator = FlowAggregator()
    for port in range(1000, 1012):
        aggregator.add(packet(dst_port=port))

    flows, _ = score_flows(aggregator._flows.values()), 0

    assert flows
    assert flows[0]["score"] >= 60
    assert flows[0]["samples"]
    assert flows[0]["unique_dst_ports"] == 12
