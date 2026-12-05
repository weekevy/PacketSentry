"""ARP spoofing detector: one IP claimed by multiple MAC addresses."""

from __future__ import annotations

import time
from collections import Counter, OrderedDict, defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from ..capture.packet_parser import Packet
from ..config.models import Severity
from .base import Detector, Event

_INVALID_ARP_IPS = {"0.0.0.0", "255.255.255.255", "::"}
_BROADCAST_MACS = {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}


def _valid_arp_source(ip: str | None, mac: str | None) -> bool:
    if not ip or not mac or ip in _INVALID_ARP_IPS:
        return False
    if ip.startswith(("224.", "239.")):
        return False
    normalized = mac.lower().replace("-", ":")
    if normalized in _BROADCAST_MACS:
        return False
    try:
        first_octet = int(normalized.split(":", 1)[0], 16)
    except ValueError:
        return False
    return not (first_octet & 1)


class ArpSpoofDetector(Detector):
    """Detect conflicting ARP bindings within and across windows."""

    name = "arp_spoof"

    def __init__(
        self,
        *,
        rule_name: str,
        severity: Severity,
        params: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(rule_name=rule_name, severity=severity, params=params)
        self._last_mac: OrderedDict[str, str] = OrderedDict()
        self._max_tracked = int(self.param("arp_spoof_max_tracked_ips", 10_000))

    def analyze(self, window: Sequence[Packet]) -> list[Event]:
        arp_packets = [
            packet
            for packet in self._packets(window)
            if packet.is_arp
            and _valid_arp_source(packet.src_ip, packet.src_mac)
        ]
        if not arp_packets:
            return []

        ip_macs: dict[str, set[str]] = defaultdict(set)
        observed_macs: dict[str, set[str]] = defaultdict(set)
        ip_packets: dict[str, list[Packet]] = defaultdict(list)
        ip_destinations: dict[str, Counter[str]] = defaultdict(Counter)
        conflicts: set[str] = set()

        for packet in arp_packets:
            src_ip = packet.src_ip
            src_mac = packet.src_mac
            if src_ip is None or src_mac is None:
                continue
            ip_macs[src_ip].add(src_mac)
            observed_macs[src_ip].add(src_mac)
            ip_packets[src_ip].append(packet)
            if packet.dst_ip:
                ip_destinations[src_ip][packet.dst_ip] += 1

            previous = self._last_mac.get(src_ip)
            if previous is not None and previous != src_mac:
                conflicts.add(src_ip)
                observed_macs[src_ip].add(previous)
            self._last_mac[src_ip] = src_mac
            self._last_mac.move_to_end(src_ip)
            if len(self._last_mac) > self._max_tracked:
                self._last_mac.popitem(last=False)

        conflicts.update(ip for ip, macs in ip_macs.items() if len(macs) > 1)

        events: list[Event] = []
        for ip in sorted(conflicts):
            packets = ip_packets.get(ip, [])
            destinations = ip_destinations.get(ip)
            dst_ip = destinations.most_common(1)[0][0] if destinations else None
            macs = sorted(observed_macs.get(ip) or ip_macs.get(ip, set()))
            timestamp = max((packet.timestamp for packet in packets), default=time.time())
            detection = "multiple_macs" if len(ip_macs.get(ip, set())) > 1 else "mac_flip"
            events.append(
                self._event(
                    timestamp=timestamp,
                    src_ip=ip,
                    dst_ip=dst_ip,
                    features={
                        "claimed_ip": ip,
                        "macs": macs,
                        "mac_count": len(macs),
                        "packet_count": len(packets),
                        "detection": detection,
                        "tracked_ips": len(self._last_mac),
                    },
                )
            )
        return events
