#!/usr/bin/env bash
# netaresenal container entrypoint.
#
# The container runs the headless analyzer and offline jobs only. The
# interactive shell and guided setup are host-only: they need a real TTY and
# (for monitor mode) the host kernel + wireless adapter.
set -euo pipefail

cd /app

if [[ "$#" -eq 0 ]]; then
  set -- run
fi

case "${1:-}" in
  setup|shell|tui)
    cat >&2 <<'EOF'
netaresenal: the interactive shell and guided setup run on the host, not
inside the container.

On the host checkout run:
  make setup          # configure .env + config/config.yaml, then open the shell
  make run            # open the interactive shell

Then start the analyzer:
  docker compose up -d
  docker compose logs -f netaresenal

Monitor mode is also host-only:
  sudo netaresenal monitor-mode <wifi-interface>
EOF
    exit 64
    ;;
esac

# The Python entrypoint refuses to start interactive setup without a TTY, so a
# missing .env fails fast with the same host-only guidance.
exec netaresenal "$@"
