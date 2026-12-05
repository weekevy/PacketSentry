"""Rolling traffic analytics for the shell ``traffic`` command."""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass
from itertools import pairwise
from typing import Any


@dataclass(frozen=True, slots=True)
class TrafficSnapshot:
    packet_count: int
    byte_count: int
    packets_per_second: float
    bytes_per_second: float
    flow_count: int
    dns_queries: int
    dns_per_second: float
    external_hosts: int
    top_talkers: list[dict[str, Any]]
    protocols: list[dict[str, Any]]
    external_destinations: list[dict[str, Any]]
    beacons: list[dict[str, Any]]
    asymmetry: list[dict[str, Any]]


def is_private_ip(value: str | None) -> bool:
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


def _human_bytes(value: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(value) < 1024 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{value:.1f} TB"


def _flow_label(packet: dict[str, Any]) -> str:
    src = str(packet.get("src_ip") or "-")
    dst = str(packet.get("dst_ip") or "-")
    if packet.get("src_port") is not None:
        src += f":{packet['src_port']}"
    if packet.get("dst_port") is not None:
        dst += f":{packet['dst_port']}"
    return f"{src} -> {dst} {packet.get('protocol') or '?'}"


def analyze_traffic(
    packets: list[dict[str, Any]], *, window_seconds: float = 60.0
) -> TrafficSnapshot:
    """Aggregate captured packet summaries into a dashboard snapshot."""

    if not packets:
        return TrafficSnapshot(
            packet_count=0,
            byte_count=0,
            packets_per_second=0.0,
            bytes_per_second=0.0,
            flow_count=0,
            dns_queries=0,
            dns_per_second=0.0,
            external_hosts=0,
            top_talkers=[],
            protocols=[],
            external_destinations=[],
            beacons=[],
            asymmetry=[],
        )

    timestamps = [float(packet.get("timestamp") or 0.0) for packet in packets]
    span = max(1.0, max(timestamps) - min(timestamps))
    span = min(span, window_seconds)
    byte_count = sum(int(packet.get("length") or 0) for packet in packets)

    talker_bytes: Counter[str] = Counter()
    talker_packets: Counter[str] = Counter()
    protocol_packets: Counter[str] = Counter()
    protocol_bytes: Counter[str] = Counter()
    flow_keys: set[tuple[Any, ...]] = set()
    dns_queries = 0
    external_ports: dict[str, set[int]] = defaultdict(set)
    external_packets: Counter[str] = Counter()
    external_bytes: Counter[str] = Counter()
    beacon_times: dict[tuple[str, str, Any, str], list[float]] = defaultdict(list)
    pair_bytes: Counter[tuple[str, str]] = Counter()

    for packet in packets:
        src = str(packet.get("src_ip") or "-")
        dst = str(packet.get("dst_ip") or "-")
        protocol = str(packet.get("protocol") or "?")
        length = int(packet.get("length") or 0)
        flow_keys.add(
            (
                src,
                dst,
                protocol,
                packet.get("src_port"),
                packet.get("dst_port"),
            )
        )
        talker_bytes[src] += length
        talker_packets[src] += 1
        protocol_packets[protocol] += 1
        protocol_bytes[protocol] += length
        pair_bytes[(src, dst)] += length
        if packet.get("dns_query"):
            dns_queries += 1
        if not is_private_ip(dst):
            external_packets[dst] += 1
            external_bytes[dst] += length
            if packet.get("dst_port") is not None:
                external_ports[dst].add(int(packet["dst_port"]))
            beacon_times[
                (
                    src,
                    dst,
                    packet.get("dst_port"),
                    protocol,
                )
            ].append(float(packet.get("timestamp") or 0.0))

    top_talkers = [
        {
            "host": host,
            "packets": talker_packets[host],
            "bytes": size,
            "share": size / byte_count if byte_count else 0.0,
        }
        for host, size in talker_bytes.most_common(8)
    ]
    protocols = [
        {
            "protocol": protocol,
            "packets": protocol_packets[protocol],
            "bytes": protocol_bytes[protocol],
            "share": protocol_bytes[protocol] / byte_count if byte_count else 0.0,
        }
        for protocol in sorted(
            protocol_packets, key=lambda item: protocol_bytes[item], reverse=True
        )[:8]
    ]
    external_destinations = [
        {
            "host": host,
            "ports": sorted(external_ports[host])[:8],
            "packets": external_packets[host],
            "bytes": external_bytes[host],
        }
        for host, size in external_bytes.most_common(8)
    ]

    beacons: list[dict[str, Any]] = []
    for (src, dst, port, protocol), times in beacon_times.items():
        if len(times) < 6:
            continue
        ordered = sorted(times)
        intervals = [later - earlier for earlier, later in pairwise(ordered)]
        if not intervals:
            continue
        mean = statistics.fmean(intervals)
        if mean <= 0 or mean > 120:
            continue
        jitter = statistics.pstdev(intervals) / mean if len(intervals) > 1 else 0.0
        if jitter <= 0.35:
            beacons.append(
                {
                    "flow": f"{src} -> {dst}:{port} {protocol}",
                    "frames": len(times),
                    "interval_seconds": mean,
                    "jitter": jitter,
                }
            )
    beacons.sort(key=lambda item: (item["jitter"], -item["frames"]))

    asymmetry: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for (src, dst), size in pair_bytes.items():
        if (dst, src) in seen:
            continue
        seen.add((src, dst))
        reverse = pair_bytes.get((dst, src), 0)
        if size >= 100_000 or reverse >= 100_000:
            ratio = max(size, reverse) / max(1, min(size, reverse))
            if ratio >= 3:
                heavy = "upload" if size >= reverse else "download"
                asymmetry.append(
                    {
                        "flow": f"{src} <-> {dst}",
                        "direction": heavy,
                        "up_bytes": size,
                        "down_bytes": reverse,
                        "ratio": ratio,
                    }
                )
    asymmetry.sort(key=lambda item: item["ratio"], reverse=True)

    return TrafficSnapshot(
        packet_count=len(packets),
        byte_count=byte_count,
        packets_per_second=len(packets) / span,
        bytes_per_second=byte_count / span,
        flow_count=len(flow_keys),
        dns_queries=dns_queries,
        dns_per_second=dns_queries / span,
        external_hosts=len(external_bytes),
        top_talkers=top_talkers,
        protocols=protocols,
        external_destinations=external_destinations,
        beacons=beacons[:6],
        asymmetry=asymmetry[:6],
    )
