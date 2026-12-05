"""Flow aggregation and deterministic suspicion scoring for LLM review."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..detectors.dns_tunnel import shannon_entropy

FLOW_REVIEW_THRESHOLD = 25
AUTH_PORTS = {21, 22, 23, 25, 110, 143, 445, 3389, 5432, 5900, 3306}
EXTERNAL_SENSITIVE_PORTS = {21, 23, 445, 3389, 5900}
BENIGN_PROTOCOLS = {"ARP", "MDNS", "SSDP", "DHCP", "DNS", "NTP"}


@dataclass(slots=True)
class Flow:
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int | None
    dst_port: int | None
    packets: int = 0
    bytes: int = 0
    syn: int = 0
    rst: int = 0
    icmp: int = 0
    dns_entropy: list[float] = field(default_factory=list)
    dns_types: list[str] = field(default_factory=list)
    src_macs: set[str] = field(default_factory=set)
    deauth_frames: int = 0
    bssids: set[str] = field(default_factory=set)
    victims: set[str] = field(default_factory=set)
    samples: list[dict[str, Any]] = field(default_factory=list)

    def add(self, packet: dict[str, Any]) -> None:
        self.packets += 1
        self.bytes += int(packet.get("length") or 0)
        flags = str(packet.get("tcp_flags") or packet.get("info") or "").upper()
        if "SYN" in flags and "ACK" not in flags:
            self.syn += 1
        if "RST" in flags:
            self.rst += 1
        if self.protocol.upper() == "ICMP" or "ICMP" in flags:
            self.icmp += 1
        query = packet.get("dns_query")
        if query:
            self.dns_entropy.append(shannon_entropy(str(query)))
        dns_type = packet.get("dns_query_type")
        if dns_type:
            self.dns_types.append(str(dns_type).upper())
        mac = packet.get("src_mac")
        if mac:
            self.src_macs.add(str(mac).lower())
        subtype = packet.get("wlan_subtype")
        info_text = str(packet.get("info") or "").lower()
        if subtype in (10, 12) or "deauthentication" in info_text or "disassociation" in info_text:
            self.deauth_frames += 1
            if packet.get("wlan_bssid"):
                self.bssids.add(str(packet["wlan_bssid"]))
            if packet.get("wlan_dst"):
                self.victims.add(str(packet["wlan_dst"]))
        if len(self.samples) < 3:
            self.samples.append(packet)


def _is_private_ip(value: str) -> bool:
    if not value or value == "-":
        return True
    if value.startswith(("10.", "127.", "169.254.", "192.168.")):
        return True
    if value.startswith("172."):
        try:
            return 16 <= int(value.split(".", 2)[1]) <= 31
        except (IndexError, ValueError):
            return False
    if ":" in value:
        return value.startswith(("fe80:", "fc", "fd", "::1"))
    return False


def score_flows(flows: list[Flow]) -> list[dict[str, Any]]:
    """Return scored flow summaries, highest risk first.

    Scores are intentionally additive: a single weak signal should not reach
    the LLM threshold on its own, while strong patterns or corroborating
    signals do.
    """

    ports_by_source: dict[str, set[int]] = {}
    destinations_by_source: dict[str, set[str]] = {}
    macs_by_source: dict[str, set[str]] = {}
    auth_attempts: dict[str, int] = {}
    pair_bytes: dict[tuple[str, str], int] = {}

    for flow in flows:
        if flow.dst_port is not None:
            ports_by_source.setdefault(flow.src_ip, set()).add(flow.dst_port)
            if flow.dst_port in AUTH_PORTS:
                auth_attempts[flow.src_ip] = (
                    auth_attempts.get(flow.src_ip, 0) + flow.packets
                )
        destinations_by_source.setdefault(flow.src_ip, set()).add(flow.dst_ip)
        macs_by_source.setdefault(flow.src_ip, set()).update(flow.src_macs)
        pair_bytes[(flow.src_ip, flow.dst_ip)] = (
            pair_bytes.get((flow.src_ip, flow.dst_ip), 0) + flow.bytes
        )

    scored: list[dict[str, Any]] = []
    for flow in flows:
        score = 0
        reasons: list[str] = []
        unique_ports = len(ports_by_source.get(flow.src_ip, set()))
        unique_destinations = len(destinations_by_source.get(flow.src_ip, set()))
        macs = macs_by_source.get(flow.src_ip, set())

        if unique_ports >= 10:
            score += 60
            reasons.append(f"{unique_ports} destination ports from one source")
        if unique_destinations >= 10:
            score += 50
            reasons.append(f"network sweep across {unique_destinations} hosts")
        if auth_attempts.get(flow.src_ip, 0) >= 8:
            score += 35
            reasons.append(f"{auth_attempts[flow.src_ip]} attempts to authentication ports")
        if flow.syn >= 20:
            score += 40
            reasons.append(f"{flow.syn} SYN-only packets")
        if flow.rst >= 15:
            score += 30
            reasons.append(f"{flow.rst} RST packets")
        if flow.icmp >= 100:
            score += 30
            reasons.append(f"{flow.icmp} ICMP packets")
        if len(macs) > 1:
            score += 80
            reasons.append(f"{len(macs)} MAC addresses claim {flow.src_ip}")
        if flow.deauth_frames >= 5:
            score += 80
            reasons.append(f"{flow.deauth_frames} deauth/disassoc frames")
            reasons.append(f"{len(flow.victims)} targeted client(s)")
        high_entropy = [value for value in flow.dns_entropy if value >= 4.0]
        if len(high_entropy) >= 5:
            score += 40
            reasons.append(f"{len(high_entropy)} high-entropy DNS queries")
        txt_like = sum(
            1 for dns_type in flow.dns_types if dns_type in {"TXT", "NULL", "ANY"}
        )
        if txt_like >= 8:
            score += 35
            reasons.append(f"{txt_like} TXT/NULL/ANY DNS queries")
        if flow.bytes >= 500_000:
            score += 20
            reasons.append(f"{flow.bytes} bytes in five seconds")
        if (
            flow.protocol.upper() not in BENIGN_PROTOCOLS
            and not _is_private_ip(flow.dst_ip)
            and flow.bytes >= 1_000_000
        ):
            reverse = pair_bytes.get((flow.dst_ip, flow.src_ip), 0)
            if reverse == 0 or flow.bytes >= reverse * 3:
                score += 35
                reasons.append("large outbound transfer to an external host")
        if (
            flow.protocol.upper() not in BENIGN_PROTOCOLS
            and not _is_private_ip(flow.dst_ip)
            and flow.dst_port in EXTERNAL_SENSITIVE_PORTS
        ):
            score += 25
            reasons.append(f"external access to sensitive port {flow.dst_port}")
        if (
            flow.protocol.upper() not in BENIGN_PROTOCOLS
            and not _is_private_ip(flow.dst_ip)
            and flow.dst_port not in {80, 443, 53, 123, 22}
        ):
            score += 10
            reasons.append(f"external {flow.protocol} to port {flow.dst_port}")
        if not reasons:
            continue
        scored.append(
            {
                "src_ip": flow.src_ip,
                "dst_ip": flow.dst_ip,
                "protocol": flow.protocol,
                "src_port": flow.src_port,
                "dst_port": flow.dst_port,
                "packets": flow.packets,
                "bytes": flow.bytes,
                "syn": flow.syn,
                "rst": flow.rst,
                "icmp": flow.icmp,
                "unique_dst_ports": unique_ports,
                "unique_dst_hosts": unique_destinations,
                "src_macs": sorted(macs),
                "deauth_frames": flow.deauth_frames,
                "bssids": sorted(flow.bssids),
                "victims": sorted(flow.victims),
                "score": score,
                "reasons": reasons,
                "samples": flow.samples,
            }
        )
    scored.sort(key=lambda item: int(item["score"]), reverse=True)
    return scored


class FlowAggregator:
    """Accumulate packet summaries, then emit scored flows for the LLM."""

    def __init__(self) -> None:
        self._flows: dict[tuple[Any, ...], Flow] = {}

    def add(self, packet: dict[str, Any]) -> None:
        key = (
            packet.get("src_ip") or "-",
            packet.get("dst_ip") or "-",
            packet.get("protocol") or "?",
            packet.get("src_port"),
            packet.get("dst_port"),
        )
        flow = self._flows.get(key)
        if flow is None:
            if len(self._flows) > 5_000:
                self._flows.pop(next(iter(self._flows)))
            flow = Flow(
                src_ip=str(key[0]),
                dst_ip=str(key[1]),
                protocol=str(key[2]),
                src_port=packet.get("src_port"),
                dst_port=packet.get("dst_port"),
            )
            self._flows[key] = flow
        flow.add(packet)

    def take(self, limit: int = 12) -> tuple[list[dict[str, Any]], int]:
        """Return scored flows and the highest score, then reset."""

        flows = list(self._flows.values())
        self._flows.clear()
        scored = score_flows(flows)
        top_score = int(scored[0]["score"]) if scored else 0
        return scored[:limit], top_score
