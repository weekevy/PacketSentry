"""Traffic-spike detector: per-source throughput versus a rolling baseline."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Mapping, Sequence
from typing import Any

from ..capture.packet_parser import Packet
from ..config.models import Severity
from .base import Detector, Event


class TrafficSpikeDetector(Detector):
    """Flag sources whose bytes/second exceed both a floor and their baseline."""

    name = "traffic_spike"

    def __init__(
        self,
        *,
        rule_name: str,
        severity: Severity,
        params: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(rule_name=rule_name, severity=severity, params=params)
        self._baseline: dict[str, deque[float]] = {}
        self._max_tracked = 10_000

    def analyze(self, window: Sequence[Packet]) -> list[Event]:
        packets = [packet for packet in self._packets(window) if packet.src_ip is not None]
        if not packets:
            return []

        threshold = float(self.param("traffic_spike_bytes_per_sec", 10_000_000))
        multiplier = float(self.param("traffic_spike_multiplier", 2.0))
        min_bytes = int(self.param("traffic_spike_min_bytes", 100_000))
        baseline_windows = int(self.param("traffic_spike_baseline_windows", 5))

        by_source: dict[str, list[Packet]] = defaultdict(list)
        for packet in packets:
            if packet.src_ip is not None:
                by_source[packet.src_ip].append(packet)

        events: list[Event] = []
        for src_ip, source_packets in by_source.items():
            total_bytes = sum(max(packet.length, 0) for packet in source_packets)
            if total_bytes < min_bytes:
                continue

            span = source_packets[-1].timestamp - source_packets[0].timestamp
            duration = span if span > 0 else 1.0
            rate = total_bytes / duration

            history = self._baseline.get(src_ip)
            baseline = sum(history) / len(history) if history else None
            is_spike = rate >= threshold and (baseline is None or rate >= multiplier * baseline)

            if is_spike:
                destinations = Counter(packet.dst_ip for packet in source_packets if packet.dst_ip)
                dst_ip = destinations.most_common(1)[0][0] if destinations else None
                events.append(
                    self._event(
                        timestamp=source_packets[-1].timestamp,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        features={
                            "bytes": total_bytes,
                            "duration_seconds": round(duration, 3),
                            "bytes_per_sec": round(rate, 2),
                            "threshold_bytes_per_sec": threshold,
                            "baseline_bytes_per_sec": round(baseline, 2) if baseline else None,
                            "ratio_to_baseline": round(rate / baseline, 2) if baseline else None,
                            "packet_count": len(source_packets),
                        },
                    )
                )

            if history is None:
                history = deque(maxlen=baseline_windows)
                self._baseline[src_ip] = history
            history.append(rate)

        if len(self._baseline) > self._max_tracked:
            for stale in list(self._baseline)[: len(self._baseline) - self._max_tracked]:
                self._baseline.pop(stale, None)
        return events
