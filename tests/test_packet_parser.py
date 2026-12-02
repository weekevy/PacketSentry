"""Packet normalization tests for tshark EK and fixture input."""

from __future__ import annotations

from netsentinel.capture.packet_parser import (
    parse_ek_packet,
    parse_packet_dict,
)


def test_parse_ek_dns_packet() -> None:
    # This is the exact key style emitted by `tshark -T ek` (dots become
    # underscores in the layers object).
    packet = parse_ek_packet(
        {
            "timestamp": "1795959187405",
            "layers": {
                "frame_time_epoch": ["1700000000.5"],
                "frame_len": ["110"],
                "ip_src": ["10.0.0.77"],
                "ip_dst": ["10.0.0.53"],
                "udp_srcport": ["53000"],
                "udp_dstport": ["53"],
                "eth_src": ["AA:BB:CC:00:00:77"],
                "eth_dst": ["AA:BB:CC:00:00:53"],
                "dns_qry_name": ["aGVsbG8.tunnel.example.com."],
                "dns_qry_type": ["16"],
                "_ws_col_protocol": ["DNS"],
                "_ws_col_info": ["Standard query 0x1 TXT aGVsbG8.tunnel.example.com"],
            },
        }
    )

    assert packet is not None
    assert packet.timestamp == 1700000000.5
    assert packet.src_ip == "10.0.0.77"
    assert packet.dst_ip == "10.0.0.53"
    assert packet.src_mac == "aa:bb:cc:00:00:77"
    assert packet.src_port == 53000
    assert packet.dst_port == 53
    assert packet.protocol == "DNS"
    assert packet.dns_query == "aGVsbG8.tunnel.example.com"
    assert packet.dns_query_type == "TXT"
    assert packet.length == 110
    assert packet.info == "Standard query 0x1 TXT aGVsbG8.tunnel.example.com"


def test_parse_ek_arp_packet() -> None:
    packet = parse_ek_packet(
        {
            "layers": {
                "frame_time_epoch": ["1700000001"],
                "frame_len": ["42"],
                "arp_src_hw_mac": ["AA:BB:CC:DD:EE:01"],
                "arp_dst_hw_mac": ["00:00:00:00:00:00"],
                "arp_src_proto_ipv4": ["10.0.0.1"],
                "arp_dst_proto_ipv4": ["10.0.0.66"],
                "_ws_col_Protocol": ["ARP"],
            }
        }
    )

    assert packet is not None
    assert packet.is_arp is True
    assert packet.src_ip == "10.0.0.1"
    assert packet.dst_ip == "10.0.0.66"
    assert packet.src_mac == "aa:bb:cc:dd:ee:01"
    assert packet.protocol == "ARP"


def test_parse_ek_arp_prefers_claimed_hardware_address() -> None:
    packet = parse_ek_packet(
        {
            "layers": {
                "frame_time_epoch": ["1700000002"],
                "frame_len": ["42"],
                "eth_src": ["aa:bb:cc:00:00:99"],
                "arp_src_hw_mac": ["aa:bb:cc:dd:ee:01"],
                "arp_src_proto_ipv4": ["10.0.0.1"],
                "arp_dst_proto_ipv4": ["10.0.0.66"],
                "_ws_col_protocol": ["ARP"],
            }
        }
    )

    assert packet is not None
    assert packet.src_mac == "aa:bb:cc:dd:ee:01"


def test_parse_ek_ignores_index_lines() -> None:
    assert parse_ek_packet({"index": {"_index": "packets"}}) is None
    assert parse_ek_packet({"layers": {}}) is None


def test_parse_ek_accepts_dotted_field_aliases() -> None:
    packet = parse_ek_packet(
        {
            "layers": {
                "frame.time_epoch": ["1700000000.5"],
                "frame.len": ["60"],
                "ip.src": ["192.0.2.1"],
                "ip.dst": ["198.51.100.2"],
                "tcp.srcport": ["40000"],
                "tcp.dstport": ["443"],
            }
        }
    )

    assert packet is not None
    assert packet.src_ip == "192.0.2.1"
    assert packet.dst_port == 443


def test_parse_flat_fixture_packet() -> None:
    packet = parse_packet_dict(
        {
            "timestamp": "2026-01-01T00:00:00Z",
            "src_ip": "192.0.2.1",
            "dst_ip": "198.51.100.2",
            "protocol": "TCP",
            "length": "60",
            "src_port": "40000",
            "dst_port": "443",
        }
    )

    assert packet.timestamp > 0
    assert packet.src_port == 40000
    assert packet.dst_port == 443
    assert packet.length == 60
    assert packet.protocol == "TCP"


def test_parse_ek_wifi_deauth_packet() -> None:
    packet = parse_ek_packet(
        {
            "layers": {
                "frame_time_epoch": ["1700000003.25"],
                "frame_len": ["42"],
                "wlan_fc_type_subtype": ["12"],
                "wlan_fc_type": ["0"],
                "wlan_fc_subtype": ["12"],
                "wlan_sa": ["AA:BB:CC:DD:EE:01"],
                "wlan_da": ["AA:BB:CC:DD:EE:02"],
                "wlan_bssid": ["AA:BB:CC:DD:EE:FF"],
                "wlan_fixed_reason_code": ["7"],
                "_ws_col_Protocol": ["802.11"],
                "_ws_col_Info": ["Deauthentication, SN=1, FN=0, Flags=........"],
            }
        }
    )

    assert packet is not None
    assert packet.wlan_type == 0
    assert packet.wlan_subtype == 12
    assert packet.wlan_src == "AA:BB:CC:DD:EE:01"
    assert packet.wlan_bssid == "AA:BB:CC:DD:EE:FF"
    assert packet.wlan_reason == 7
    assert packet.protocol == "802.11"
