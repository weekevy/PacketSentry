"""Normalize tshark / Scapy / JSON fixture data into a single Packet model."""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_DNS_TYPE_NAMES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    10: "NULL",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    35: "NAPTR",
    43: "DS",
    46: "RRSIG",
    47: "NSEC",
    48: "DNSKEY",
    64: "SVCB",
    65: "HTTPS",
    255: "ANY",
}


@dataclass(frozen=True, slots=True)
class Packet:
    """A minimal, provider-agnostic view of one captured packet."""

    timestamp: float
    src_ip: str | None = None
    dst_ip: str | None = None
    src_mac: str | None = None
    dst_mac: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    length: int = 0
    dns_query: str | None = None
    dns_query_type: str | None = None
    tcp_flags: str | None = None
    info: str | None = None
    wlan_type: int | None = None
    wlan_subtype: int | None = None
    wlan_src: str | None = None
    wlan_dst: str | None = None
    wlan_bssid: str | None = None
    wlan_reason: int | None = None
    http_method: str | None = None
    http_uri: str | None = None
    http_user_agent: str | None = None
    http_status: int | None = None
    http_auth: str | None = None

    @property
    def is_arp(self) -> bool:
        return bool(self.protocol and self.protocol.upper().startswith("ARP"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _first(layers: dict[str, Any], *keys: str) -> Any:
    """Return the first present field value.

    ``tshark -T ek`` normalizes field names by replacing dots with
    underscores (``ip.src`` becomes ``ip_src``).  Accept both spellings so
    fixtures written with either convention work.
    """

    for key in keys:
        normalized = key.replace(".", "_")
        value = layers.get(key)
        if value is None:
            value = layers.get(normalized)
        if value is None:
            # Some tshark versions lowercase the synthetic _ws.col fields.
            value = layers.get(normalized.lower())
        if isinstance(value, list):
            if value:
                return value[0]
            continue
        if value not in (None, ""):
            return value
    return None


def _to_int(value: Any) -> int | None:
    if value is None:
        return None
    text = str(value).strip()
    try:
        return int(text, 0)
    except (TypeError, ValueError):
        try:
            return int(text, 10)
        except (TypeError, ValueError):
            return None


def _to_epoch(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    try:
        return float(text)
    except ValueError:
        pass
    normalized = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return 0.0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def _normalize_protocol(value: Any, *, dns_query: str | None, src_port: int | None, dst_port: int | None, is_arp: bool) -> str:
    if is_arp:
        return "ARP"
    if dns_query:
        return "DNS"
    if value:
        text = str(value).strip()
        if text:
            return text.upper()
    if src_port is not None or dst_port is not None:
        # tshark exposes tcp/udp port fields separately; the caller can infer
        # from which field was populated.  Default to TCP when unknown.
        return "TCP"
    return "OTHER"


def parse_ek_packet(obj: dict[str, Any]) -> Packet | None:
    """Parse one line of ``tshark -T ek`` output.

    EK emits a bulk-index line and a data line.  Index-only lines are ignored.
    Field values are usually single-element lists.
    """

    layers = obj.get("layers")
    if not isinstance(layers, dict):
        return None

    timestamp = _to_epoch(_first(layers, "frame.time_epoch") or 0.0)
    length = _to_int(_first(layers, "frame.len")) or 0

    arp_src = _first(layers, "arp.src.proto_ipv4")
    if arp_src is not None:
        # For ARP, trust the claimed hardware address over the Ethernet header:
        # spoofed frames can disagree, and the claim is what poisons caches.
        src_mac = _first(layers, "arp.src.hw_mac") or _first(layers, "eth.src")
        dst_mac = _first(layers, "arp.dst.hw_mac") or _first(layers, "eth.dst")
    else:
        src_mac = _first(layers, "wlan.sa", "eth.src")
        dst_mac = _first(layers, "wlan.da", "eth.dst")

    src_ip = _first(layers, "ip.src", "ipv6.src", "arp.src.proto_ipv4")
    dst_ip = _first(layers, "ip.dst", "ipv6.dst", "arp.dst.proto_ipv4")

    src_port = _to_int(_first(layers, "tcp.srcport", "udp.srcport"))
    dst_port = _to_int(_first(layers, "tcp.dstport", "udp.dstport"))

    dns_query = _first(layers, "dns.qry.name")
    if dns_query is not None:
        dns_query = str(dns_query).rstrip(".")
    dns_type_raw = _to_int(_first(layers, "dns.qry.type"))
    dns_query_type = _DNS_TYPE_NAMES.get(dns_type_raw, str(dns_type_raw)) if dns_type_raw is not None else None

    tcp_flags = _first(layers, "tcp.flags.str", "tcp.flags")
    info = _first(layers, "_ws.col.Info")
    wlan_type = _to_int(_first(layers, "wlan.fc.type"))
    wlan_subtype = _to_int(_first(layers, "wlan.fc.subtype"))
    wlan_src = _first(layers, "wlan.sa")
    wlan_dst = _first(layers, "wlan.da")
    wlan_bssid = _first(layers, "wlan.bssid")
    wlan_reason = _to_int(_first(layers, "wlan.fixed.reason_code"))
    http_method = _first(layers, "http.request.method")
    http_uri = _first(layers, "http.request.uri")
    http_user_agent = _first(layers, "http.user_agent")
    http_status = _to_int(_first(layers, "http.response.code"))
    http_auth = _first(layers, "http.authbasic")
    wlan_type_subtype = _to_int(_first(layers, "wlan.fc.type_subtype"))
    if wlan_subtype is None and wlan_type_subtype is not None:
        wlan_subtype = wlan_type_subtype & 0x0F
    if wlan_type is None and wlan_type_subtype is not None:
        wlan_type = (wlan_type_subtype >> 2) & 0x03

    protocol_raw = _first(layers, "_ws.col.Protocol")
    if protocol_raw is None and wlan_type_subtype is not None:
        protocol_raw = "802.11"
    if protocol_raw is None and src_port is not None:
        protocol_raw = "TCP" if _first(layers, "tcp.srcport") is not None else "UDP"
    is_arp = arp_src is not None or str(protocol_raw or "").upper().startswith("ARP")
    protocol = _normalize_protocol(
        protocol_raw,
        dns_query=str(dns_query) if dns_query is not None else None,
        src_port=src_port,
        dst_port=dst_port,
        is_arp=is_arp,
    )

    if src_ip is None and src_mac is None and dst_ip is None and dst_mac is None:
        return None

    return Packet(
        timestamp=timestamp,
        src_ip=str(src_ip) if src_ip is not None else None,
        dst_ip=str(dst_ip) if dst_ip is not None else None,
        src_mac=str(src_mac).lower() if src_mac is not None else None,
        dst_mac=str(dst_mac).lower() if dst_mac is not None else None,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        length=length,
        dns_query=str(dns_query) if dns_query is not None else None,
        dns_query_type=dns_query_type,
        tcp_flags=str(tcp_flags) if tcp_flags is not None else None,
        info=str(info) if info is not None else None,
        wlan_type=wlan_type,
        wlan_subtype=wlan_subtype,
        wlan_src=str(wlan_src) if wlan_src is not None else None,
        wlan_dst=str(wlan_dst) if wlan_dst is not None else None,
        wlan_bssid=str(wlan_bssid) if wlan_bssid is not None else None,
        wlan_reason=wlan_reason,
        http_method=str(http_method) if http_method is not None else None,
        http_uri=str(http_uri) if http_uri is not None else None,
        http_user_agent=str(http_user_agent) if http_user_agent is not None else None,
        http_status=http_status,
        http_auth=str(http_auth) if http_auth is not None else None,
    )


def parse_packet_dict(data: dict[str, Any]) -> Packet:
    """Parse a fixture/JSONL packet object.

    Accepts either the flat Packet field names or a nested tshark EK object.
    """

    if "layers" in data:
        parsed = parse_ek_packet(data)
        if parsed is None:
            raise ValueError("packet object contains no usable layers")
        return parsed

    timestamp_raw = data.get("timestamp", data.get("ts", data.get("time", 0.0)))
    dns_query = data.get("dns_query")
    if dns_query is not None:
        dns_query = str(dns_query).rstrip(".")

    src_port = _to_int(data.get("src_port"))
    dst_port = _to_int(data.get("dst_port"))
    protocol_raw = data.get("protocol")
    is_arp = str(protocol_raw or "").upper().startswith("ARP")
    protocol = _normalize_protocol(
        protocol_raw,
        dns_query=dns_query,
        src_port=src_port,
        dst_port=dst_port,
        is_arp=is_arp,
    )

    return Packet(
        timestamp=_to_epoch(timestamp_raw),
        src_ip=data.get("src_ip"),
        dst_ip=data.get("dst_ip"),
        src_mac=str(data["src_mac"]).lower() if data.get("src_mac") else None,
        dst_mac=str(data["dst_mac"]).lower() if data.get("dst_mac") else None,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        length=_to_int(data.get("length")) or 0,
        dns_query=dns_query,
        dns_query_type=str(data["dns_query_type"]) if data.get("dns_query_type") is not None else None,
        tcp_flags=str(data["tcp_flags"]) if data.get("tcp_flags") is not None else None,
        info=str(data["info"]) if data.get("info") is not None else None,
    )


def load_packet_file(path: str | Path) -> list[Packet]:
    """Load a JSON array, JSONL stream, or single JSON object of packets."""

    source = Path(path)
    if not source.exists():
        raise FileNotFoundError(f"packet fixture not found: {source}")
    text = source.read_text(encoding="utf-8").strip()
    if not text:
        return []

    packets: list[Packet] = []
    if text.startswith("["):
        try:
            items = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON array in {source}: {exc}") from exc
        if not isinstance(items, list):
            raise ValueError(f"{source} must contain a JSON array")
        return [parse_packet_dict(item) for item in items if isinstance(item, dict)]

    for line_number, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON on line {line_number} of {source}: {exc}") from exc
        if isinstance(item, dict):
            packets.append(parse_packet_dict(item))
    return packets


def packet_from_scapy(pkt: Any) -> Packet:
    """Convert a Scapy packet into the common Packet model (lazy imports)."""

    from scapy.layers.dns import DNS
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import ARP, Ether

    timestamp = float(pkt.time)
    length = len(pkt)
    src_mac = pkt[Ether].src if Ether in pkt else None
    dst_mac = pkt[Ether].dst if Ether in pkt else None

    if ARP in pkt:
        arp = pkt[ARP]
        return Packet(
            timestamp=timestamp,
            src_ip=str(arp.psrc),
            dst_ip=str(arp.pdst),
            src_mac=str(arp.hwsrc).lower(),
            dst_mac=str(arp.hwdst).lower(),
            protocol="ARP",
            length=length,
            info=f"ARP {arp.op}",
        )

    src_ip: str | None = None
    dst_ip: str | None = None
    protocol = "OTHER"
    if IP in pkt:
        src_ip = str(pkt[IP].src)
        dst_ip = str(pkt[IP].dst)
        protocol = "TCP" if TCP in pkt else "UDP" if UDP in pkt else "IP"
    elif IPv6 in pkt:
        src_ip = str(pkt[IPv6].src)
        dst_ip = str(pkt[IPv6].dst)
        protocol = "TCP" if TCP in pkt else "UDP" if UDP in pkt else "IPv6"

    src_port: int | None = None
    dst_port: int | None = None
    if TCP in pkt:
        src_port = int(pkt[TCP].sport)
        dst_port = int(pkt[TCP].dport)
    elif UDP in pkt:
        src_port = int(pkt[UDP].sport)
        dst_port = int(pkt[UDP].dport)

    dns_query: str | None = None
    dns_query_type: str | None = None
    if DNS in pkt and getattr(pkt[DNS], "qd", None) is not None:
        question = pkt[DNS].qd
        if question is not None:
            dns_query = question.qname.decode(errors="replace").rstrip(".")
            qtype = int(question.qtype)
            dns_query_type = _DNS_TYPE_NAMES.get(qtype, str(qtype))
            protocol = "DNS"

    tcp_flags = str(pkt[TCP].flags) if TCP in pkt else None
    info = pkt.summary() if hasattr(pkt, "summary") else None

    return Packet(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_mac=str(src_mac).lower() if src_mac else None,
        dst_mac=str(dst_mac).lower() if dst_mac else None,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        length=length,
        dns_query=dns_query,
        dns_query_type=dns_query_type,
        tcp_flags=tcp_flags,
        info=str(info) if info else None,
    )
