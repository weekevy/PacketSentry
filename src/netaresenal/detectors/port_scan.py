"""Port-scan detector: one source hitting many distinct destination ports."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Sequence

from ..capture.packet_parser import Packet
from .base import Detector, Event


class PortScanDetector(Detector):
    """Detect a single source IP contacting >= N distinct ports within T seconds."""

    name = "port_scan"

    def analyze(self, window: Sequence[Packet]) -> list[Event]:
        packets = [
            packet
            for packet in self._packets(window)
            if packet.src_ip is not None and packet.dst_port is not None
        ]
        if not packets:
            return []

        threshold = int(self.param("port_scan_unique_ports", 20))
        span = float(self.param("port_scan_window_seconds", 5.0))
        by_source: dict[str, list[Packet]] = defaultdict(list)
        for packet in packets:
            by_source[packet.src_ip].append(packet)  # type: ignore[index]

        events: list[Event] = []
        for src_ip, source_packets in by_source.items():
            best: tuple[int, list[Packet]] | None = None
            left = 0
            port_counts: Counter[int] = Counter()

            for right, packet in enumerate(source_packets):
                current_port = packet.dst_port
                if current_port is None:
                    continue
                port_counts[current_port] += 1
                while packet.timestamp - source_packets[left].timestamp > span:
                    old_port = source_packets[left].dst_port
                    if old_port is not None:
                        port_counts[old_port] -= 1
                        if port_counts[old_port] <= 0:
                            del port_counts[old_port]
                    left += 1

                unique_ports = len(port_counts)
                if unique_ports >= threshold and (best is None or unique_ports > best[0]):
                    best = (unique_ports, source_packets[left : right + 1])

            if best is None:
                continue

            unique_ports, subset = best
            destinations = Counter(packet.dst_ip for packet in subset if packet.dst_ip)
            dst_ip = destinations.most_common(1)[0][0] if destinations else None
            ports = sorted({int(packet.dst_port) for packet in subset if packet.dst_port is not None})
            protocols = sorted({packet.protocol for packet in subset if packet.protocol})

            events.append(
                self._event(
                    timestamp=subset[-1].timestamp,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    features={
                        "unique_ports": unique_ports,
                        "packet_count": len(subset),
                        "window_seconds": span,
                        "sample_ports": ports[:25],
                        "protocols": protocols,
                    },
                )
            )
        return events
