"""Build detector instances from runtime config + JSON rules."""

from __future__ import annotations

from collections.abc import Sequence

from ..config.models import AppConfig, DetectionRule
from ..errors import ConfigError
from .arp_spoof import ArpSpoofDetector
from .base import Detector
from .beaconing import BeaconingDetector
from .dns_tunnel import DnsTunnelDetector
from .port_scan import PortScanDetector
from .router_admin import RouterAdminDetector
from .traffic_spike import TrafficSpikeDetector
from .wifi_deauth import WifiDeauthDetector

DETECTOR_CLASSES: dict[str, type[Detector]] = {
    "port_scan": PortScanDetector,
    "dns_tunnel": DnsTunnelDetector,
    "arp_spoof": ArpSpoofDetector,
    "traffic_spike": TrafficSpikeDetector,
    "wifi_deauth": WifiDeauthDetector,
    "router_admin": RouterAdminDetector,
    "beaconing": BeaconingDetector,
}


class DetectorRegistry:
    """Validate rules and instantiate the enabled detectors."""

    @staticmethod
    def build(config: AppConfig, rules: Sequence[DetectionRule]) -> list[Detector]:
        if not rules:
            raise ConfigError("no detection rules are configured")

        enabled = set(config.detection.enabled)
        thresholds = config.detection.thresholds.model_dump()

        for rule in rules:
            if rule.detector not in DETECTOR_CLASSES:
                raise ConfigError(
                    f"rule {rule.name!r} references unknown detector {rule.detector!r}; "
                    f"known detectors: {', '.join(sorted(DETECTOR_CLASSES))}"
                )

        covered = {rule.detector for rule in rules if rule.enabled}
        missing = sorted(enabled - covered)
        if missing:
            raise ConfigError(
                "detection.enabled contains detectors with no enabled rule: " + ", ".join(missing)
            )

        detectors: list[Detector] = []
        for rule in rules:
            if not rule.enabled or rule.detector not in enabled:
                continue
            detector_class = DETECTOR_CLASSES[rule.detector]
            params = {**thresholds, **rule.params}
            if detector_class is RouterAdminDetector:
                params.setdefault("capture_interface", config.capture.interface)
            detectors.append(
                detector_class(
                    rule_name=rule.name,
                    severity=rule.severity,
                    params=params,
                )
            )
        return detectors
