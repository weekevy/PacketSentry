"""Critical detector for access attempts against the router admin interface."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from ..capture.network import default_gateway, gateway_for_interface
from ..capture.packet_parser import Packet
from ..config.models import Severity
from .base import Detector, Event

DEFAULT_ADMIN_PORTS = "22,23,80,443,8000,8008,8080,8443,8888,5000,10443"
_LOGIN_MARKERS = (
    "login",
    "signin",
    "admin",
    "auth",
    "cgi-bin",
    "goform",
    "setup",
    "manage",
    "session",
)


def _looks_like_login(packet: Packet) -> bool:
    if packet.http_auth:
        return True
    text = " ".join(
        str(value or "").lower()
        for value in (packet.http_uri, packet.info)
    )
    return any(marker in text for marker in _LOGIN_MARKERS)


class RouterAdminDetector(Detector):
    """Flag traffic from clients to the default gateway's admin ports.

    The gateway is auto-detected from the default route. A router that lives at
    10.0.0.1, 192.168.1.1, 192.168.0.1, or any other address works without
    configuration.
    """

    name = "router_admin"

    def __init__(
        self,
        *,
        rule_name: str,
        severity: Severity,
        params: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(rule_name=rule_name, severity=severity, params=params)
        self._router_ip = str(self.param("router_admin_ip", "")).strip()
        self._interface = str(self.param("capture_interface", "")).strip()
        configured_ports = self.param("router_admin_ports", DEFAULT_ADMIN_PORTS)
        if isinstance(configured_ports, (list, tuple)):
            values = configured_ports
        else:
            values = str(configured_ports).split(",")
        self._ports: set[int] = set()
        for value in values:
            try:
                self._ports.add(int(str(value).strip()))
            except (TypeError, ValueError):
                continue
        self._min_attempts = int(self.param("router_admin_min_attempts", 1))

    def analyze(self, window: Sequence[Packet]) -> list[Event]:
        router_ip = self._router_ip
        if not router_ip:
            router_ip = (
                gateway_for_interface(self._interface)
                if self._interface
                else default_gateway()
            ) or ""
        if not router_ip:
            return []
        self._router_ip = router_ip

        packets = [
            packet
            for packet in self._packets(window)
            if packet.dst_ip == router_ip
            and packet.src_ip
            and packet.src_ip != router_ip
            and packet.dst_port in self._ports
        ]
        if not packets:
            return []

        by_source: dict[str, list[Packet]] = defaultdict(list)
        for packet in packets:
            if packet.src_ip:
                by_source[packet.src_ip].append(packet)

        events: list[Event] = []
        for source, attempts in by_source.items():
            if len(attempts) < self._min_attempts:
                continue
            ports = sorted({int(packet.dst_port) for packet in attempts if packet.dst_port})
            paths = sorted(
                {
                    str(packet.http_uri)
                    for packet in attempts
                    if packet.http_uri
                }
            )
            login_attempts = sum(1 for packet in attempts if _looks_like_login(packet))
            statuses = sorted(
                {
                    int(packet.http_status)
                    for packet in attempts
                    if packet.http_status is not None
                }
            )
            events.append(
                self._event(
                    timestamp=max(packet.timestamp for packet in attempts),
                    src_ip=source,
                    dst_ip=router_ip,
                    features={
                        "router_ip": router_ip,
                        "attempts": len(attempts),
                        "ports": ports,
                        "login_attempts": login_attempts,
                        "paths": paths[:10],
                        "http_statuses": statuses[:10],
                        "detection": "router_admin_access",
                    },
                )
            )
        return events
