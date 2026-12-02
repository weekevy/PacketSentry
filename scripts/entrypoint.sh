#!/usr/bin/env bash
# NetSentinel-AI container entrypoint.
set -euo pipefail

cd /app

ENV_FILE="${NETSENTINEL_ENV_FILE:-/app/.env}"

# Real environment variables are authoritative; fall back to .env values.
provider="${LLM_PROVIDER:-}"
openai_key="${OPENAI_API_KEY:-}"
if [[ -f "$ENV_FILE" ]]; then
  if [[ -z "$provider" ]]; then
    provider="$(grep -E '^[[:space:]]*LLM_PROVIDER[[:space:]]*=' "$ENV_FILE" | tail -n1 | cut -d= -f2- | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]' || true)"
  else
    provider="$(printf '%s' "$provider" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
  fi
  if [[ -z "$openai_key" ]]; then
    openai_key="$(grep -E '^[[:space:]]*OPENAI_API_KEY[[:space:]]*=' "$ENV_FILE" | tail -n1 | cut -d= -f2- | tr -d '[:space:]' || true)"
  fi
fi

# Tolerate quoted values such as LLM_PROVIDER="ollama".
provider="$(printf '%s' "$provider" | tr -d "\"'")"
openai_key="$(printf '%s' "$openai_key" | tr -d "\"'")"

needs_setup=0
if [[ "$provider" != "ollama" && "$provider" != "openai" ]]; then
  needs_setup=1
elif [[ "$provider" == "openai" && -z "$openai_key" ]]; then
  needs_setup=1
fi

# Default CMD is `python -m netsentinel.main`; drop into the wizard when the
# environment has not been configured yet.
if [[ "$needs_setup" -eq 1 && ( "$#" -eq 0 || ( "$1" == "python" && "${2:-}" == "-m" && "${3:-}" == "netsentinel.main" ) ) ]]; then
  echo "No usable LLM configuration found. Starting the NetSentinel-AI setup wizard..."
  netsentinel setup
  # The container runs as root for packet capture; return generated files to
  # the owner of the bind-mounted checkout so the host user can edit them.
  if [[ "$(id -u)" -eq 0 && -d /app ]]; then
    app_owner="$(stat -c '%u:%g' /app 2>/dev/null || true)"
    if [[ -n "$app_owner" ]]; then
      chown "$app_owner" "$ENV_FILE" 2>/dev/null || true
      [[ -f /app/config/config.yaml ]] && chown "$app_owner" /app/config/config.yaml 2>/dev/null || true
      [[ -d /app/data ]] && chown -R "$app_owner" /app/data 2>/dev/null || true
    fi
  fi
  # The wizard wrote .env; the Python entrypoint loads it directly, so the
  # monitor can start in the same container without a recreate.
  exec python -m netsentinel.main
fi

# Allow `docker compose run --rm netsentinel setup` (and friends).
if [[ "$#" -gt 0 ]]; then
  case "$1" in
    setup|config|tui|run|validate|test-alert|replay|dashboard|interfaces|providers|version)
      exec netsentinel "$@"
      ;;
  esac
  exec "$@"
fi

exec python -m netsentinel.main
