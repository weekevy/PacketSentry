"""Local network discovery helpers with no third-party dependencies."""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

# ARPHRD_IEEE80211_RADIOTAP: the kernel interface type used for monitor-mode
# Wi-Fi captures. A normal (managed) Wi-Fi adapter is exposed as ARPHRD_ETHER.
_ARPHRD_RADIOTAP = 803

# RTL8188EUS (TP-Link TL-WN722N v2/v3 and friends) needs the out-of-tree
# ``8188eu`` driver for reliable monitor mode; the in-tree ``rtl8xxxu`` driver
# does not expose monitor mode on these chipsets.
RTL8188EU_DRIVER = "8188eu"
RTL8XXXU_DRIVER = "rtl8xxxu"


def interface_wireless_info(
    interface: str, sysfs_base: Path = Path("/sys/class/net")
) -> dict[str, bool]:
    """Return whether an interface is wireless and running in monitor mode.

    Relies only on ``sysfs``, so no extra tools (``iw``/``airmon-ng``) are
    required. On Wi-Fi in managed mode only your own unicast traffic plus
    broadcasts (ARP, DHCP) are visible; full network visibility requires a
    monitor-mode interface.
    """

    if not interface:
        return {"wireless": False, "monitor_mode": False}
    base = sysfs_base / interface
    if not base.exists():
        return {"wireless": False, "monitor_mode": False}
    wireless = (base / "wireless").exists()
    monitor_mode = False
    try:
        monitor_mode = int((base / "type").read_text().strip()) == _ARPHRD_RADIOTAP
    except (OSError, ValueError):
        monitor_mode = False
    return {"wireless": wireless, "monitor_mode": monitor_mode}


def find_iw() -> str | None:
    """Locate the ``iw`` wireless tool, which may live outside ``PATH``."""

    for candidate in (shutil.which("iw"), "/sbin/iw", "/usr/sbin/iw", "/usr/bin/iw"):
        if candidate and Path(candidate).exists():
            return str(candidate)
    return None


def interface_driver(
    interface: str, sysfs_base: Path = Path("/sys/class/net")
) -> str | None:
    """Return the kernel module currently bound to an interface."""

    driver_link = sysfs_base / interface / "device" / "driver"
    try:
        return os.path.basename(os.readlink(driver_link))
    except OSError:
        return None


def usb_device_id(
    interface: str, sysfs_base: Path = Path("/sys/class/net")
) -> str | None:
    """Return the USB device identifier used for driver bind/unbind."""

    device_link = sysfs_base / interface / "device"
    try:
        return os.path.basename(os.path.realpath(device_link))
    except OSError:
        return None


def _run_root(
    command: list[str], *, stdin: str | None = None, timeout: int = 30
) -> subprocess.CompletedProcess[str]:
    """Run a command, escalating to non-interactive sudo when not root."""

    if os.geteuid() == 0:
        return subprocess.run(
            command,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    return subprocess.run(
        ["sudo", "-n", *command],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _needs_root(detail: str) -> bool:
    lowered = detail.lower()
    return any(
        marker in lowered
        for marker in ("password", "sudo", "not permitted", "operation not permitted")
    )


def ensure_monitor_driver(
    interface: str,
    *,
    preferred: str = RTL8188EU_DRIVER,
    fallback: str = RTL8XXXU_DRIVER,
) -> tuple[bool, str]:
    """Make sure the interface uses the driver that supports monitor mode.

    For the RTL8188EUS chipset this rebinds the USB device from the in-tree
    ``rtl8xxxu`` driver to the ``8188eu`` driver, which is required for monitor
    mode. Returns ``(ok, message)``.
    """

    current = interface_driver(interface)
    if current is None:
        return False, f"cannot determine the driver for {interface}"
    if current == preferred:
        return True, f"{interface} already uses {preferred}"
    if current != fallback:
        return False, (
            f"{interface} uses unexpected driver {current}; "
            f"expected {preferred} or {fallback}"
        )

    device = usb_device_id(interface)
    if not device or ":" not in device:
        return False, f"cannot identify the USB device for {interface}"

    try:
        result = _run_root(["modprobe", preferred])
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return False, f"could not load {preferred}: {exc}"
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        if _needs_root(detail):
            return False, "requires root; grant sudo access or run manually"
        return False, detail or f"modprobe {preferred} failed"

    # Bring the link down before rebinding the USB driver.
    with contextlib.suppress(Exception):
        _run_root(["ip", "link", "set", interface, "down"])

    unbind = f"/sys/bus/usb/drivers/{fallback}/unbind"
    bind = f"/sys/bus/usb/drivers/{preferred}/bind"

    try:
        result = _run_root(["tee", unbind], stdin=device)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False, "could not unbind the fallback driver"
    if result.returncode != 0:
        detail = (result.stderr or "").strip()
        if _needs_root(detail):
            return False, "requires root; grant sudo access or run manually"
        return False, detail or f"could not unbind {fallback}"

    time.sleep(2)

    try:
        result = _run_root(["tee", bind], stdin=device)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False, "could not bind the preferred driver"
    if result.returncode != 0:
        detail = (result.stderr or "").strip()
        if _needs_root(detail):
            return False, "requires root; grant sudo access or run manually"
        return False, detail or f"could not bind {preferred}"

    time.sleep(3)

    if interface_driver(interface) != preferred:
        return False, f"driver switch failed; {interface} did not bind to {preferred}"

    return True, f"{interface} switched to {preferred}"


def set_monitor_mode(interface: str, *, enable: bool) -> tuple[bool, str]:
    """Toggle monitor mode on a wireless interface.

    Before enabling, ensures the interface uses a monitor-capable driver (for
    RTL8188EUS that means rebinding from ``rtl8xxxu`` to ``8188eu``). Uses
    ``iw`` and ``ip``, escalating to ``sudo -n`` when not running as root.
    Reverts to managed mode when ``enable`` is False. Returns ``(ok, message)``.
    """

    iw = find_iw()
    if iw is None:
        return False, "iw is not installed (install with: sudo apt install iw)"

    if enable:
        ok, message = ensure_monitor_driver(interface)
        if not ok:
            return False, message

    mode = "monitor" if enable else "managed"
    steps = [
        ["ip", "link", "set", interface, "down"],
        [iw, "dev", interface, "set", "type", mode],
        ["ip", "link", "set", interface, "up"],
    ]
    for step in steps:
        try:
            result = _run_root(step)
        except FileNotFoundError:
            return False, "sudo is not available; run as root instead"
        except subprocess.TimeoutExpired:
            return False, f"timed out running {' '.join(step)}"
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            if _needs_root(detail):
                return False, "requires root; grant sudo access or run the command manually"
            return False, detail or f"{' '.join(step)} failed"

    action = "enabled" if enable else "disabled"
    return True, f"{interface}: monitor mode {action}"


def scan_access_points(interface: str) -> tuple[list[dict[str, object]], str | None]:
    """Scan for nearby Wi-Fi networks with ``iw dev <iface> scan``.

    Returns ``(access_points, error)``. Each access point is a dict with
    ``bssid``, ``ssid``, ``channel``, ``freq`` and ``signal`` keys. Requires
    root; uses ``sudo -n`` when not running as root.
    """

    iw = find_iw()
    if iw is None:
        return [], "iw is not installed (install with: sudo apt install iw)"
    try:
        result = _run_root([iw, "dev", interface, "scan"], timeout=45)
    except FileNotFoundError:
        return [], "sudo is not available; run as root instead"
    except subprocess.TimeoutExpired:
        return [], "the scan timed out"
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        if _needs_root(detail):
            return [], "requires root; grant sudo access or run as root"
        return [], detail or "the scan failed"
    return _parse_iw_scan(result.stdout), None


def _freq_to_channel(freq: int) -> int | None:
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if freq == 2484:
        return 14
    if 5000 <= freq <= 5900:
        return (freq - 5000) // 5
    return None


def _parse_iw_scan(output: str) -> list[dict[str, object]]:
    """Parse the text output of ``iw dev <iface> scan`` into access points."""

    aps: list[dict[str, object]] = []
    current: dict[str, object] | None = None
    for raw in output.splitlines():
        line = raw.strip()
        if line.startswith("BSS "):
            if current is not None:
                aps.append(current)
            bssid = line[4:].split("(")[0].strip()
            current = {
                "bssid": bssid,
                "ssid": "",
                "channel": None,
                "freq": None,
                "signal": None,
            }
            continue
        if current is None:
            continue
        if line.startswith("SSID:"):
            current["ssid"] = line[5:].strip()
        elif line.startswith("freq:"):
            with contextlib.suppress(ValueError, IndexError):
                current["freq"] = int(line.split(":", 1)[1].strip())
        elif line.startswith("signal:"):
            match = re.search(r"signal:\s*(-?[\d.]+)\s*dBm", line)
            if match:
                with contextlib.suppress(ValueError):
                    current["signal"] = float(match.group(1))
        else:
            match = re.search(r"DS Parameter set:\s*channel\s*(\d+)", line)
            if match is None:
                match = re.search(r"primary channel:\s*(\d+)", line)
            if match is not None:
                current["channel"] = int(match.group(1))

    if current is not None:
        aps.append(current)

    result: list[dict[str, object]] = []
    for ap in aps:
        freq = ap.get("freq")
        if ap.get("channel") is None and isinstance(freq, int):
            ap["channel"] = _freq_to_channel(freq)
        if not ap.get("ssid"):
            ap["ssid"] = "<hidden>"
        if ap.get("bssid"):
            result.append(ap)
    return result


def set_channel(interface: str, channel: int) -> tuple[bool, str]:
    """Lock a monitor-mode interface to a single Wi-Fi channel."""

    iw = find_iw()
    if iw is None:
        return False, "iw is not installed"
    try:
        result = _run_root([iw, "dev", interface, "set", "channel", str(channel)])
    except FileNotFoundError:
        return False, "sudo is not available; run as root instead"
    except subprocess.TimeoutExpired:
        return False, "timed out setting the channel"
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        if _needs_root(detail):
            return False, "requires root; grant sudo access or run as root"
        return False, detail or "could not set the channel"
    return True, f"{interface} locked to channel {channel}"


def gateway_for_interface(interface: str) -> str | None:
    """Return the default gateway associated with one interface."""

    if not interface:
        return default_gateway()
    try:
        result = subprocess.run(
            ["ip", "route", "show", "default", "dev", interface],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return default_gateway()
    match = re.search(r"\bvia\s+([0-9a-fA-F:.]+)", result.stdout)
    return match.group(1) if match else default_gateway()


def default_gateway() -> str | None:
    """Return the current default gateway IP, or None when unavailable."""

    try:
        result = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        result = None

    if result is not None:
        match = re.search(r"\bdefault\s+via\s+([0-9a-fA-F:.]+)", result.stdout)
        if match:
            return match.group(1)

    try:
        result = subprocess.run(
            ["ip", "route", "get", "1.1.1.1"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        result = None

    if result is not None:
        match = re.search(r"\bvia\s+([0-9a-fA-F:.]+)", result.stdout)
        if match:
            return match.group(1)

    # macOS fallback.
    try:
        result = subprocess.run(
            ["route", "-n", "get", "default"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.search(r"gateway:\s*([0-9a-fA-F:.]+)", result.stdout)
    return match.group(1) if match else None
