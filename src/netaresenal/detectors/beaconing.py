"""Periodic beaconing detector: a command-and-control heuristic."""

from __future__ import annotations

import statistics
from collections import deque
from collections.abc import Mapping, Sequence
from itertools import pairwise
from typing import Any

from ..analysis.traffic import is_private_ip
from ..capture.packet_parser import Packet
from ..config.models import Severity
from .base import Detector, Event


class BeaconingDetector(Detector):
    """Flag hosts that contact an external destination on a fixed schedule.

    Compromised endpoints commonly "beacon" to a command-and-control server at
    regular intervals. The detector accumulates the timestamps of each
    ``(src, dst, dst_port, protocol)`` flow across windows and fires when the
    intervals are regular (low jitter) and the cadence is within a plausible
    range.
    """

    name = "beaconing"

    def __init__(
        self,
        *,
        rule_name: str,
        severity: Severity,
        params: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(rule_name=rule_name, severity=severity, params=params)
        self._beacons: dict[tuple[str, str, int | None, str], deque[float]] = {}
        self._max_tracked = int(self.param("beaconing_max_tracked_flows", 2000))
        self._max_samples = int(self.param("beaconing_max_samples", 200))

    def analyze(self, window: Sequence[Packet]) -> list[Event]:
        min_beacons = int(self.param("beaconing_min_beacons", 6))
        max_interval = float(self.param("beaconing_max_interval_seconds", 120.0))
        max_jitter = float(self.param("beaconing_max_jitter", 0.35))

        for packet in self._packets(window):
            src = packet.src_ip
            dst = packet.dst_ip
            if not src or not dst or is_private_ip(dst):
                continue
            key = (src, dst, packet.dst_port, packet.protocol or "?")
            times = self._beacons.get(key)
            if times is None:
                times = deque(maxlen=self._max_samples)
                self._beacons[key] = times
            times.append(packet.timestamp)

        self._trim()

        events: list[Event] = []
        for key in list(self._beacons):
            times = self._beacons[key]
            if len(times) < min_beacons:
                continue
            ordered = sorted(times)
            intervals = [later - earlier for earlier, later in pairwise(ordered)]
            if not intervals:
                continue
            mean = statistics.fmean(intervals)
            if mean <= 0 or mean > max_interval:
                continue
            jitter = (
                statistics.pstdev(intervals) / mean if len(intervals) > 1 else 0.0
            )
            if jitter > max_jitter:
                continue

            src, dst, port, protocol = key
            events.append(
                self._event(
                    timestamp=ordered[-1],
                    src_ip=src,
                    dst_ip=dst,
                    features={
                        "dst_port": port,
                        "protocol": protocol,
                        "beacons": len(ordered),
                        "interval_seconds": round(mean, 3),
                        "jitter": round(jitter, 3),
                        "detection": "periodic_beaconing",
                    },
                )
            )
            # Reset so the same flow must re-accumulate before alerting again.
            del self._beacons[key]

        return events

    def _trim(self) -> None:
        if len(self._beacons) <= self._max_tracked:
            return
        overflow = len(self._beacons) - self._max_tracked
        for key in list(self._beacons)[:overflow]:
            del self._beacons[key]
