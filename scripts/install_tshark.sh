#!/usr/bin/env bash
# Backwards-compatible wrapper. Prefer ./scripts/install_host_tools.sh.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/install_host_tools.sh" "$@"
