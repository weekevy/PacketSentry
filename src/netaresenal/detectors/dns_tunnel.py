"""DNS tunneling detector based on query volume, label length, and entropy."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from collections.abc import Sequence

from ..capture.packet_parser import Packet
from .base import Detector, Event


def shannon_entropy(text: str) -> float:
    """Shannon entropy in bits per character."""

    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def leftmost_label(qname: str) -> str:
    """Return the leftmost DNS label, which is where tunnels encode data."""

    cleaned = qname.rstrip(".")
    if not cleaned:
        return ""
    return cleaned.split(".", 1)[0]


class DnsTunnelDetector(Detector):
    """Detect many long, high-entropy DNS queries from one host in a window."""

    name = "dns_tunnel"

    def analyze(self, window: Sequence[Packet]) -> list[Event]:
        packets = [
            packet
            for packet in self._packets(window)
            if packet.src_ip is not None and packet.dns_query
        ]
        if not packets:
            return []

        entropy_threshold = float(self.param("dns_tunnel_entropy_threshold", 4.0))
        min_queries = int(self.param("dns_tunnel_min_queries", 10))
        min_label_length = int(self.param("dns_tunnel_min_label_length", 20))

        by_source: dict[str, list[Packet]] = defaultdict(list)
        for packet in packets:
            if packet.src_ip is not None:
                by_source[packet.src_ip].append(packet)

        events: list[Event] = []
        for src_ip, source_packets in by_source.items():
            scored: list[tuple[Packet, str, float]] = []
            for packet in source_packets:
                label = leftmost_label(packet.dns_query or "")
                entropy = shannon_entropy(label)
                if len(label) >= min_label_length and entropy >= entropy_threshold:
                    scored.append((packet, label, entropy))

            if len(scored) < min_queries:
                continue

            destinations = Counter(packet.dst_ip for packet in source_packets if packet.dst_ip)
            dst_ip = destinations.most_common(1)[0][0] if destinations else None
            entropies = [entry[2] for entry in scored]
            labels = [entry[1] for entry in scored]
            types = sorted({packet.dns_query_type for packet in source_packets if packet.dns_query_type})
            span = source_packets[-1].timestamp - source_packets[0].timestamp

            events.append(
                self._event(
                    timestamp=scored[-1][0].timestamp,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    features={
                        "query_count": len(source_packets),
                        "high_entropy_queries": len(scored),
                        "avg_entropy": round(sum(entropies) / len(entropies), 3),
                        "max_entropy": round(max(entropies), 3),
                        "max_label_length": max(len(label) for label in labels),
                        "entropy_threshold": entropy_threshold,
                        "min_queries": min_queries,
                        "window_seconds": round(span, 3),
                        "query_types": types,
                        "sample_queries": [packet.dns_query for packet, _, _ in scored[:5]],
                    },
                )
            )
        return events
