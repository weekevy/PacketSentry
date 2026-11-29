#!/usr/bin/env bash
# Install tshark/tcpdump and grant packet-capture capabilities on common distros.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  SUDO="sudo"
else
  SUDO=""
fi

install_debian() {
  echo "wireshark-common wireshark-common/install-setuid boolean true" | ${SUDO} debconf-set-selections
  ${SUDO} apt-get update
  ${SUDO} DEBIAN_FRONTEND=noninteractive apt-get install -y tshark tcpdump libpcap-dev
}

install_fedora() {
  ${SUDO} dnf install -y wireshark-cli tcpdump libpcap-devel
}

install_arch() {
  ${SUDO} pacman -Sy --needed --noconfirm wireshark-cli tcpdump libpcap
}

if command -v apt-get >/dev/null 2>&1; then
  install_debian
elif command -v dnf >/dev/null 2>&1; then
  install_fedora
elif command -v pacman >/dev/null 2>&1; then
  install_arch
else
  echo "Unsupported distribution. Install tshark, tcpdump, and libpcap manually." >&2
  exit 1
fi

if id -u wireshark >/dev/null 2>&1 && [[ -n "${SUDO_USER:-}" ]]; then
  ${SUDO} usermod -aG wireshark "${SUDO_USER}"
  echo "Added ${SUDO_USER} to the wireshark group (log out and back in to apply)."
fi

DUMPCAP="$(command -v dumpcap || true)"
if [[ -n "$DUMPCAP" ]]; then
  ${SUDO} setcap cap_net_raw,cap_net_admin=eip "$DUMPCAP" || true
  echo "Granted capture capabilities to $DUMPCAP"
fi

echo "Done. Verify with: tshark -D"
