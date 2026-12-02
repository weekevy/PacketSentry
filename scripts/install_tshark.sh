#!/usr/bin/env bash
# Install tshark/tcpdump and grant packet-capture permissions on common distros.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  SUDO="sudo"
else
  SUDO=""
fi

install_debian() {
  echo "wireshark-common wireshark-common/install-setuid boolean true" | ${SUDO} debconf-set-selections
  ${SUDO} apt-get update
  ${SUDO} DEBIAN_FRONTEND=noninteractive apt-get install -y \
    tshark tcpdump libpcap-dev libcap2-bin acl
}

install_fedora() {
  ${SUDO} dnf install -y wireshark-cli tcpdump libpcap-devel libcap acl
}

install_arch() {
  ${SUDO} pacman -Sy --needed --noconfirm wireshark-cli tcpdump libpcap libcap acl
}

find_dumpcap() {
  local candidate
  for candidate in "$(command -v dumpcap || true)" \
    /usr/bin/dumpcap /usr/sbin/dumpcap /usr/local/bin/dumpcap; do
    if [[ -n "$candidate" && -f "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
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

if id -u wireshark >/dev/null 2>&1 && [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  ${SUDO} usermod -aG wireshark "${SUDO_USER}"
  echo "Added ${SUDO_USER} to the wireshark group."
fi

DUMPCAP="$(find_dumpcap || true)"
if [[ -z "$DUMPCAP" ]]; then
  echo "dumpcap was not found; install the Wireshark CLI package and retry." >&2
  exit 1
fi

SETCAP="$(command -v setcap || true)"
if [[ -z "$SETCAP" && -x /usr/sbin/setcap ]]; then
  SETCAP=/usr/sbin/setcap
fi
if [[ -n "$SETCAP" && -x "$SETCAP" ]]; then
  ${SUDO} "$SETCAP" cap_net_raw,cap_net_admin=eip "$DUMPCAP"
  echo "Granted capture capabilities to $DUMPCAP"
else
  echo "WARNING: setcap was not found; live capture will fail." >&2
fi

# Wireshark ships dumpcap as root:wireshark mode 0750. Keep that restriction
# and grant the invoking user immediate access with an ACL, without requiring
# a logout/login cycle.
if command -v setfacl >/dev/null 2>&1 && [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  ${SUDO} setfacl -m "u:${SUDO_USER}:r-x" "$DUMPCAP" || true
fi

if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  if ${SUDO} -u "${SUDO_USER}" test -x "$DUMPCAP"; then
    echo "Capture permission OK for ${SUDO_USER}."
  else
    echo "WARNING: ${SUDO_USER} still cannot execute $DUMPCAP." >&2
    echo "Log out and back in after the wireshark group change, then retry." >&2
  fi
fi

echo "Done. Verify with: netsentinel interfaces && netsentinel validate --offline"
