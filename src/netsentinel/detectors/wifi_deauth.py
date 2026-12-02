"""Wi-Fi deauthentication/disassociation flood detector."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence

from ..capture.packet_parser import Packet
from .base import Detector, Event

_DEAUTH_SUBTYPES = {10, 12}  # disassociation, deauthentication


def _is_deauth(packet: Packet) -> bool:
    if packet.wlan_subtype in _DEAUTH_SUBTYPES:
        return True
    text = str(packet.info or "").lower()
    return "deauthentication" in text or "disassociation" in text


class WifiDeauthDetector(Detector):
    """Detect bursts of deauth/disassoc frames from one transmitter."""

    name = "wifi_deauth"

    def analyze(self, window: Sequence[Packet]) -> list[Event]:
        frames = [packet for packet in self._packets(window) if _is_deauth(packet)]
        if not frames:
            return []

        threshold = int(self.param("wifi_deauth_min_frames", 5))
        span = float(self.param("wifi_deauth_window_seconds", 10.0))
        groups: dict[tuple[str, str], list[Packet]] = defaultdict(list)
        for packet in frames:
            source = str(packet.wlan_src or packet.src_mac or "unknown")
            bssid = str(packet.wlan_bssid or packet.dst_mac or "unknown")
            groups[(source, bssid)].append(packet)

        events: list[Event] = []
        for (source, bssid), packets in groups.items():
            packets.sort(key=lambda packet: packet.timestamp)
            for index in range(len(packets)):
                start = packets[index].timestamp
                burst = [
                    packet for packet in packets[index:] if packet.timestamp - start <= span
                ]
                if len(burst) < threshold:
                    continue
                victims = sorted(
                    {
                        str(packet.wlan_dst or packet.dst_mac)
                        for packet in burst
                        if packet.wlan_dst or packet.dst_mac
                    }
                )
                reasons = sorted(
                    str(packet.wlan_reason)
                    for packet in burst
                    if packet.wlan_reason is not None
                )
                timestamp = max(packet.timestamp for packet in burst)
                events.append(
                    self._event(
                        timestamp=timestamp,
                        src_ip=source,
                        dst_ip=bssid,
                        features={
                            "source_mac": source,
                            "bssid": bssid,
                            "frame_count": len(burst),
                            "window_seconds": span,
                            "victims": victims[:10],
                            "reason_codes": reasons[:10],
                            "detection": "deauth_burst",
                        },
                    )
                )
                break
        return events
