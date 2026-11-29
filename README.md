# NetSentinel-AI

**LLM-assisted network security monitoring for networks you own or administer.**

NetSentinel-AI captures traffic with `tshark` (Scapy fallback), runs four
deterministic detectors over a rolling window, asks a local or remote LLM to
explain suspicious events, stores everything in SQLite/JSONL, and pushes
alerts to Telegram, Discord, or the desktop.

> **Authorized use only.** This tool is for monitoring networks you own or are
> explicitly authorized to administer. Do not deploy it on third-party
> networks, and do not use it to intercept traffic you have no legal right to
> inspect. See [SECURITY.md](SECURITY.md) for the full notice.

---

## Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Quickstart: Docker](#quickstart-docker)
- [Quickstart: native Python](#quickstart-native-python)
- [Control center (TUI)](#control-center-tui)
- [CLI reference](#cli-reference)
- [Interactive settings menu](#interactive-settings-menu)
- [Configuration](#configuration)
- [Detection logic](#detection-logic)
- [LLM output contract](#llm-output-contract)
- [Pipeline flow](#pipeline-flow)
- [Replay fixtures](#replay-fixtures)
- [Adding a detector](#adding-a-detector)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Security and privacy](#security-and-privacy)
- [Project layout](#project-layout)
- [License](#license)

---

## Overview

| Capability | Implementation |
|---|---|
| Capture | `tshark -T ek` streaming subprocess, Scapy `AsyncSniffer` fallback |
| Detection | `port_scan`, `dns_tunnel`, `arp_spoof`, `traffic_spike` |
| Analysis | Ollama, OpenAI, Anthropic Claude, DeepSeek, or any OpenAI-compatible endpoint |
| Alerts | Telegram Bot API, Discord webhook, desktop notifications |
| Storage | SQLite (`data/netsentinel.db`) + append-only JSONL (`data/events.jsonl`) |
| Control center | Full-screen Textual TUI: tabs, live status, start/stop/restart, logs |
| Setup | `rich` + `questionary` first-run wizard and re-runnable settings menu |
| Packaging | Docker/compose and a standard `pyproject.toml` venv path |
| Tests | `pytest` with mocked HTTP transports and fixture packets |

The detectors are deterministic and run first. The LLM is an **enrichment**
layer: it never decides whether an event exists, and a provider outage never
stops monitoring. If the LLM is disabled, unreachable, or returns malformed
JSON, NetSentinel-AI falls back to a conservative heuristic analysis.

---

## Architecture

```text
                         ┌─────────────────────────────┐
                         │  tshark -T ek / Scapy       │
                         │  (live capture or pcap)     │
                         └──────────────┬──────────────┘
                                        │ JSON lines
                                        ▼
                         ┌─────────────────────────────┐
                         │  Packet parser              │
                         │  capture/packet_parser.py   │
                         └──────────────┬──────────────┘
                                        │ Packet dataclass
                                        ▼
                         ┌─────────────────────────────┐
                         │  Rolling window             │
                         │  capture.window_seconds     │
                         └──────────────┬──────────────┘
                                        │
             ┌──────────────────────────┼──────────────────────────┐
             ▼                          ▼                          ▼
     ┌───────────────┐          ┌───────────────┐          ┌───────────────┐
     │ port_scan     │          │ dns_tunnel    │          │ arp_spoof     │
     └───────┬───────┘          └───────┬───────┘          └───────┬───────┘
             │                          │                          │
             └──────────────┬───────────┴───────────┬──────────────┘
                            ▼                       ▼
                    ┌───────────────┐       ┌───────────────┐
                    │ traffic_spike │       │ Event objects │
                    └───────┬───────┘       └───────┬───────┘
                            └───────────┬───────────┘
                                        ▼
                         ┌─────────────────────────────┐
                         │  LLM analysis (optional)    │
                         │  Ollama/OpenAI/Claude/      │
                         │  DeepSeek/custom + validate │
                         └──────────────┬──────────────┘
                                        │
             ┌──────────────────────────┼──────────────────────────┐
             ▼                          ▼                          ▼
     ┌───────────────┐          ┌───────────────┐          ┌───────────────┐
     │ SQLite + JSONL│          │ Telegram      │          │ Discord /     │
     │ persistence   │          │               │          │ desktop       │
     └───────────────┘          └───────────────┘          └───────────────┘
```

The pipeline is deliberately one-directional. Detectors are pure-ish given a
packet window; the LLM cannot mutate detector state; alert failures are logged
and do not interrupt capture.

---

## Quickstart: Docker

### Requirements

- Linux host (Docker Desktop on macOS/Windows cannot see host interfaces
  through `network_mode: host`).
- Docker Engine with Compose v2.24+ (for `env_file.required: false`).
- `NET_RAW` and `NET_ADMIN` capabilities (compose grants them).

### First run

```bash
git clone <your-fork-url> netsentinel-ai
cd netsentinel-ai
docker compose up --build
```

On the first run the container detects that no usable `.env` exists and drops
into the interactive setup wizard. The wizard:

1. Lists host interfaces and asks which one to monitor.
2. Asks for Ollama, OpenAI, Anthropic Claude, DeepSeek, or a custom
   OpenAI-compatible endpoint, then validates the provider health endpoint.
3. Asks for Telegram/Discord/desktop channels and minimum alert severity.
4. Writes `.env` (mode `0600`) and `config/config.yaml`.
5. Offers to send a test alert.

When the wizard finishes, the same container starts the monitor. Because the
repository is mounted at `/app`, `.env`, `config/`, and `data/` persist across
container re-creation.

If you prefer a one-off setup step:

```bash
docker compose run --rm netsentinel setup
docker compose up -d
docker compose logs -f netsentinel
```

To use the full-screen control center instead of the headless daemon:

```bash
docker compose run --rm netsentinel tui
```

### Optional local LLM with Ollama

```bash
docker compose --profile ollama up -d ollama
docker compose exec ollama ollama pull mistral
```

Then choose `Ollama` in the wizard (default base URL
`http://localhost:11434`). With `network_mode: host`, the monitor reaches the
published Ollama port on localhost.

### Verify the Docker path

```bash
# Config and dependency checks without making an LLM request
docker compose run --rm netsentinel validate --offline

# Inspect the effective configuration with secrets redacted
docker compose run --rm netsentinel config --show

# Replay the bundled fixture with the offline mock LLM
docker compose run --rm netsentinel replay tests/fixtures/sample_packets.json --mock-llm
```

The replay command should report **61 packets**, **1 window**, and four events
(`port_scan`, `dns_tunnel`, `arp_spoof`, `traffic_spike`) in mock mode. It does
not require `.env`, network access, or a running LLM.

### Stop

```bash
docker compose down
```

---

## Quickstart: native Python

### Requirements

- Python 3.11+
- `tshark`/`dumpcap` and `tcpdump` (install script below)
- Linux/macOS; live capture needs packet-capture privileges

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"

# Debian/Ubuntu/Fedora/Arch helper; grants dumpcap capabilities
sudo ./scripts/install_tshark.sh

# First-run wizard writes .env and config/config.yaml
netsentinel setup

# Validate everything (skip the provider call with --offline)
netsentinel validate

# Open the full-screen control center (configure, start/stop/restart, logs)
netsentinel tui

# Or run the monitor headless (Docker / systemd style)
netsentinel run

# Change individual settings later without the TUI
netsentinel config
```

`make run` opens the control center; `make run-headless` starts the monitor
without it.

To run without the wizard, copy the example file and edit it:

```bash
cp .env.example .env
chmod 600 .env
$EDITOR .env
$EDITOR config/config.yaml
```

`netsentinel run` automatically launches the wizard if `.env` is missing or
does not contain a usable `LLM_PROVIDER`.

### Capture privileges

`tshark` needs `CAP_NET_RAW`/`CAP_NET_ADMIN` (or membership in the `wireshark`
group). The install script sets capabilities on `dumpcap`:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip "$(command -v dumpcap)"
```

Do not run the whole agent as root unless your environment requires it.

---

## Control center (TUI)

`make run` (or `netsentinel tui`) clears the terminal and opens a full-screen
Textual application with tabbed windows:

| Tab | Contents |
|---|---|
| Dashboard | Run state, PID, uptime, provider/model, interface, event/alert counts, recent alerts, Start/Stop/Restart/Validate buttons. |
| Configuration | Provider/API, Capture, Detection (all thresholds), Alerts, Storage, and Appearance/theme. Save, Reload, and Validate in one place. |
| Events | Recent alerts with severity, detector, source, destination, and summary. Refreshes every two seconds. |
| Logs | Live monitor output, validation output, and a clear button. |

Keyboard shortcuts:

| Key | Action |
|---|---|
| `F5` | Start the monitor. |
| `F6` | Stop the monitor. |
| `F7` | Restart the monitor. |
| `Ctrl+S` | Save the configuration to `config.yaml` and `.env`. |
| `1` … `4` | Jump to Dashboard, Configuration, Events, or Logs. |
| `q` | Stop the monitor and quit. |

The monitor runs as a child process, so restart is clean and the UI stays
responsive. The Configuration tab contains every static setting: API provider,
key, base URL, model, timeout, capture interface, BPF filter, detector
selection, thresholds, alert channels and secrets, storage paths, and theme.

```bash
make run                 # same as: netsentinel tui
make run-headless        # same as: netsentinel run
docker compose run --rm netsentinel tui
```

The TUI needs a real TTY. In scripts, systemd, or CI use `netsentinel run`
instead.

---

## CLI reference

| Command | Purpose |
|---|---|
| `netsentinel setup` | Interactive first-run wizard. `--force` overwrites existing files. |
| `netsentinel tui` | Full-screen control center: configuration, live status, start/stop/restart, events, and logs. |
| `netsentinel config` | Interactive settings menu for capture, detection, LLM, alerts, storage, and theme. `--show`/`--json` print the redacted config; `--theme NAME` sets and saves a theme. |
| `netsentinel run` | Headless capture/detect/analyze/alert loop (Docker, systemd, scripts). |
| `netsentinel validate` | Validate config, rules, tshark/Scapy, interface, storage, channels, LLM. `--offline` skips the provider call. |
| `netsentinel test-alert` | Send a synthetic alert through every configured channel. `--severity` selects the test severity. |
| `netsentinel replay <file>` | Run detectors against a pcap/pcapng/JSON/JSONL file. `--mock-llm`, `--no-llm`, `--json`. |
| `netsentinel dashboard` | Live `rich` view of recent alerts from SQLite. `--db`, `--refresh`. |
| `netsentinel version` | Print the version. |

Common options: `--config PATH`, `--env-file PATH`.

Useful examples:

```bash
netsentinel tui
netsentinel replay tests/fixtures/sample_packets.json --mock-llm
netsentinel replay capture.pcap --no-llm --json > events.json
netsentinel run --interface eth0 --no-alerts
netsentinel validate --offline
netsentinel test-alert --severity critical
```

---

## Interactive settings menu

`netsentinel setup` is the first-run wizard. After that, use `netsentinel config`
to change individual settings without re-running the whole wizard:

```bash
netsentinel config
```

The menu edits the in-memory configuration and writes files only when you choose
**Save and exit**:

| Section | What it changes |
|---|---|
| Capture | Interface (picked from the host), BPF filter, window size, buffer cap. |
| Detection | Enabled detectors, alert cooldown, and every detector threshold. |
| LLM analysis | Provider (Ollama, OpenAI, Claude, DeepSeek, custom), model, base URL, API key, timeout, minimum severity. |
| Alerts | Telegram/Discord/desktop channels, credentials, minimum alert severity. |
| Storage | SQLite and JSONL paths. |
| Appearance / theme | Terminal theme with an immediate preview. |
| Show current settings | Effective config with secrets shown as `set`/`missing`. |

Available themes: `default`, `dark`, `light`, `mono`, and `cyber`. The choice is
stored in `config.yaml` under `ui.theme` and applies to the setup wizard,
validation output, replay tables, and the dashboard.

Non-interactive equivalents:

```bash
netsentinel config --show              # redacted YAML
netsentinel config --show --json       # machine-readable JSON
netsentinel config --theme cyber       # set and save a theme
```

Inside Docker:

```bash
docker compose run --rm netsentinel config
docker compose run --rm netsentinel config --show
```

The interactive menu needs a TTY. Use `--show` or edit `config/config.yaml` and
`.env` directly in scripts and CI.

---

## Configuration

Configuration is split deliberately:

- **`.env`** — secrets and provider selection only. Never commit it.
- **`config/config.yaml`** — runtime behavior, safe to commit.
- **`config/detection_rules.json`** — detector rules, parameters, and severity hints.

Environment variables take precedence over `.env` values. `config.yaml` is
validated with Pydantic; unknown keys are rejected to catch typos.

Path overrides are available for packaged or container deployments:

| Variable | Meaning |
|---|---|
| `NETSENTINEL_HOME` | Project root containing `config/` and `data/`. |
| `NETSENTINEL_CONFIG` | Explicit path to `config.yaml`. |
| `NETSENTINEL_ENV_FILE` | Explicit path to `.env`. |
| `NETSENTINEL_RULES` | Explicit path to `detection_rules.json`. |
| `NETSENTINEL_LOG_LEVEL` | Default log level when `--log-level` is not passed. |

### `.env`

Provider wire formats:

- **Ollama** — `/api/chat` with `format: "json"`.
- **OpenAI / DeepSeek / Custom** — `/chat/completions`, with a text-mode retry
  when a server rejects `response_format`.
- **Anthropic Claude** — `/v1/messages` with the `x-api-key` and
  `anthropic-version` headers.

| Key | Default | Notes |
|---|---|---|
| `LLM_PROVIDER` | `ollama` | `ollama`, `openai`, `deepseek`, `anthropic`, or `custom`. |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama server root. |
| `OLLAMA_MODEL` | `mistral` | Any model pulled into Ollama. |
| `OPENAI_API_KEY` | empty | Required for `openai`. |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | Works with vLLM, LM Studio, OpenRouter, etc. |
| `OPENAI_MODEL` | `gpt-4o-mini` | Provider-specific model id. |
| `DEEPSEEK_API_KEY` | empty | Required for `deepseek`. |
| `DEEPSEEK_BASE_URL` | `https://api.deepseek.com/v1` | DeepSeek OpenAI-compatible root. |
| `DEEPSEEK_MODEL` | `deepseek-chat` | DeepSeek model id. |
| `ANTHROPIC_API_KEY` | empty | Required for `anthropic` (Claude). |
| `ANTHROPIC_BASE_URL` | `https://api.anthropic.com/v1` | Anthropic Messages API root. |
| `ANTHROPIC_MODEL` | `claude-3-5-sonnet-latest` | Claude model id. |
| `CUSTOM_API_KEY` | empty | Optional for local `custom` endpoints. |
| `CUSTOM_BASE_URL` | `http://localhost:8000/v1` | Any OpenAI-compatible endpoint. |
| `CUSTOM_MODEL` | `local-model` | Model served by the custom endpoint. |
| `TELEGRAM_BOT_TOKEN` | empty | From `@BotFather`. |
| `TELEGRAM_CHAT_ID` | empty | Target chat/channel id. |
| `DISCORD_WEBHOOK_URL` | empty | Server settings → Integrations → Webhooks. |

### `config/config.yaml`

| Section | Key | Default | Meaning |
|---|---|---|---|
| `capture` | `interface` | `eth0` | Interface to sniff. |
| `capture` | `bpf_filter` | `ip or arp` | BPF filter passed to tshark/Scapy. Empty disables it. |
| `capture` | `window_seconds` | `10` | Analysis window length. |
| `capture` | `buffer_size` | `5000` | Max packets per window; processed early when full. |
| `detection` | `enabled` | all four | Detector names to run. |
| `detection` | `cooldown_seconds` | `60` | Suppress repeat alerts for the same detector/src/dst. |
| `detection.thresholds` | `port_scan_unique_ports` | `20` | Distinct destination ports to flag. |
| | `port_scan_window_seconds` | `5` | Sliding window for the port count. |
| | `dns_tunnel_entropy_threshold` | `4.0` | Bits/char for a suspicious label. |
| | `dns_tunnel_min_queries` | `10` | High-entropy queries needed to fire. |
| | `dns_tunnel_min_label_length` | `20` | Minimum leftmost label length. |
| | `arp_spoof_window_seconds` | `10` | Informational window for ARP events. |
| | `arp_spoof_max_tracked_ips` | `10000` | Bound on cross-window ARP history. |
| | `traffic_spike_bytes_per_sec` | `10000000` | Absolute rate floor. |
| | `traffic_spike_multiplier` | `2.0` | Required multiple of the rolling baseline. |
| | `traffic_spike_min_bytes` | `100000` | Ignore tiny windows. |
| | `traffic_spike_baseline_windows` | `5` | Baseline history depth. |
| `llm` | `enabled` | `true` | Toggle LLM enrichment. |
| `llm` | `min_severity_to_analyze` | `low` | Events below this skip the LLM. |
| `llm` | `timeout_seconds` | `30` | Provider request timeout. |
| `alerts` | `enabled` | `[telegram, discord]` | Any of `telegram`, `discord`, `desktop`. |
| `alerts` | `min_severity` | `medium` | Minimum final severity to dispatch. |
| `storage` | `db_path` | `data/netsentinel.db` | SQLite path. |
| `storage` | `jsonl_path` | `data/events.jsonl` | Raw event JSONL path. |
| `ui` | `theme` | `default` | Terminal theme: `default`, `dark`, `light`, `mono`, or `cyber`. |

### `config/detection_rules.json`

Each rule maps a detector to parameters and a severity hint. Rule parameters
override the corresponding values in `config.yaml`.

```json
{
  "name": "port-scan-burst",
  "detector": "port_scan",
  "params": {
    "port_scan_unique_ports": 20,
    "port_scan_window_seconds": 5
  },
  "severity": "high",
  "enabled": true
}
```

The file may be a top-level array or an object with a `rules` array. Rule names
must be unique. `severity` becomes the event's `severity_hint`; the LLM may
escalate it, but the final severity is always at least the detector hint.

---

## Detection logic

### `port_scan`

Groups TCP/UDP packets by source IP and slides a `port_scan_window_seconds`
window over them. If one source contacts at least
`port_scan_unique_ports` distinct destination ports in that window, one event
is emitted with the sampled ports, packet count, and destination.

### `dns_tunnel`

Groups DNS queries by source IP. For each query, takes the leftmost label,
computes Shannon entropy, and counts queries whose label is at least
`dns_tunnel_min_label_length` characters and whose entropy is at least
`dns_tunnel_entropy_threshold`. Fires when at least
`dns_tunnel_min_queries` such queries appear in the window.

### `arp_spoof`

Examines ARP packets and tracks `IP -> MAC` bindings. An event fires when:

- the same IP is advertised by two different MACs in the window, or
- a previously seen IP changes MAC across windows (bounded history).

This can also catch legitimate HA/failover MAC changes; correlate before
blocking.

### `traffic_spike`

Sums bytes per source IP over the window and computes bytes/second. Fires when
the rate is at least `traffic_spike_bytes_per_sec` **and** at least
`traffic_spike_multiplier` times the source's rolling baseline (once a baseline
exists). A minimum byte count avoids firing on tiny windows.

Each detector returns `Event` objects:

```json
{
  "id": "…",
  "timestamp": "2026-01-01T00:00:00Z",
  "detector": "port_scan",
  "src_ip": "10.0.0.66",
  "dst_ip": "10.0.0.10",
  "severity_hint": "high",
  "raw_features": {"unique_ports": 25}
}
```

---

## LLM output contract

The provider must return strict JSON. NetSentinel-AI validates it with Pydantic,
strips optional markdown fences, and downgrades unparseable responses to
`other`/`low` with confidence `0.0`:

```json
{
  "severity": "low|medium|high|critical",
  "category": "port_scan|dns_tunnel|arp_spoof|traffic_spike|other",
  "summary": "one-sentence plain-English description",
  "evidence": ["bullet 1", "bullet 2"],
  "recommended_action": "what the operator should do",
  "confidence": 0.0
}
```

The system prompt explicitly treats event fields as untrusted data to reduce
prompt-injection risk from attacker-controlled DNS names, HTTP fields, and
similar strings.

---

## Pipeline flow

1. Load `.env` → `config.yaml` → `detection_rules.json`; fail fast on invalid
   configuration.
2. If no usable `.env`, launch the setup wizard (TTY required).
3. Start tshark (or Scapy) and stream parsed `Packet` objects.
4. Accumulate a rolling window (`capture.window_seconds` or `buffer_size`).
5. Run enabled detectors → `Event` list.
6. For events at or above `llm.min_severity_to_analyze`, call the LLM and
   validate its JSON. On failure, use the heuristic fallback.
7. Merge detector hint + analysis; final severity is the maximum.
8. Persist the event and alert to SQLite and JSONL.
9. If final severity ≥ `alerts.min_severity`, dispatch to enabled channels.
10. On `SIGINT`/`SIGTERM`, stop capture, flush the final window, and close
    storage/channels.

---

## Replay fixtures

`tests/fixtures/sample_packets.json` contains 61 synthetic packets that trigger
all four detectors:

```bash
netsentinel replay tests/fixtures/sample_packets.json --mock-llm
```

Expected summary:

- 61 packets, 1 analysis window
- 4 events: `port_scan`, `dns_tunnel`, `arp_spoof`, `traffic_spike`
- analysis mode `mock` (or `ollama (live)` after setup with a reachable model)

Replay accepts:

- `.json` array or JSONL of packet objects
- `.pcap` / `.pcapng` via tshark (Scapy fallback)

Replay never writes to SQLite/JSONL, so it is safe for CI and demos.

---

## Adding a detector

1. Create `src/netsentinel/detectors/my_detector.py`:

   ```python
   from collections.abc import Sequence
   from ..capture.packet_parser import Packet
   from .base import Detector, Event

   class MyDetector(Detector):
       name = "my_detector"

       def analyze(self, window: Sequence[Packet]) -> list[Event]:
           packets = self._packets(window)
           # ... deterministic logic ...
           return []
   ```

2. Add the name to `KNOWN_DETECTORS` in `src/netsentinel/config/models.py`.
3. Register the class in `DETECTOR_CLASSES` in
   `src/netsentinel/detectors/registry.py`.
4. Add default thresholds to `DetectionThresholds` (or use `params` in rules).
5. Add a rule to `config/detection_rules.json` and include the detector in
   `config/config.yaml` → `detection.enabled`.
6. Add fixture packets and tests in `tests/test_detectors.py`.
7. Update this README's detection table.

Detectors receive a window snapshot and may keep only small, bounded state
(for baselines). Do not perform I/O, call the LLM, or mutate global state inside
`analyze`.

---

## Testing

```bash
make test        # pytest
make cov         # pytest --cov
make lint        # ruff
make typecheck   # mypy
```

The suite:

- Exercises every detector against positive and negative fixtures.
- Mocks every provider with `httpx.MockTransport`; no network calls.
- Validates config precedence, secret handling, and atomic writers.
- Covers SQLite/JSONL persistence, alert rendering, and the monitor pipeline.
- Runs the full replay pipeline against the bundled fixture with the mock LLM.
- Exercises tshark EK and flat-fixture packet normalization.
- Drives the setup wizard and settings menu with mocked prompts, and verifies
  the written files, secret redaction, and theme persistence.
- Renders every built-in theme to confirm all themed markup resolves.
- Covers Ollama, OpenAI, Anthropic Claude, DeepSeek, and custom
  OpenAI-compatible provider wiring with mocked HTTP transports.
- Mounts the Textual control center headlessly and verifies tab switching,
  provider fields, theme changes, and configuration saving.

CI-safe environment variables are cleared per test; tests never read your real
`.env` or provider keys.

---

## Troubleshooting

**`tshark: command not found`**  
Run `sudo ./scripts/install_tshark.sh`, or install `tshark` from your package
manager. Without it, the Scapy fallback is used automatically.

**`tshark` exits with a permissions error**  
Grant capture capabilities to `dumpcap` or add your user to the `wireshark`
group. In Docker, compose already adds `NET_RAW`/`NET_ADMIN`.

**No packets on the chosen interface**  
Check `ip addr` and `ip route`. In Docker, `network_mode: host` only exposes
host interfaces on Linux. Use `tshark -D` to list interfaces.

**Docker first run shows no wizard**  
Compose needs a TTY: run `docker compose up` (not `-d`) for the first run, or
`docker compose run --rm netsentinel setup`. For logs, `docker compose logs -f`.

**Ollama connection refused**  
Start `ollama serve`, pull the model (`ollama pull mistral`), and verify
`curl http://localhost:11434/api/tags`. In Docker, use the `ollama` profile and
keep the default base URL.

**LLM analysis falls back to heuristic**  
Check `netsentinel validate` (without `--offline`). Provider errors are logged
and downgraded without stopping capture.

**The control center will not start the monitor**  
The TUI blocks Start until provider credentials and enabled alert channels are
configured. Open the Configuration tab, fill in the provider and any channel
secrets, press `Ctrl+S`, then `F5`. `netsentinel validate` shows exactly what is
missing.

**The TUI is garbled or has no colors**  
Use a modern terminal with 256-color support and run `netsentinel tui` from a
real TTY (not a pipe). `make run-headless` is the non-interactive path.

**DeepSeek, Claude, or a custom endpoint returns 401/404**  
Check the provider's `*_BASE_URL` and model id. Claude uses
`https://api.anthropic.com/v1`; DeepSeek uses `https://api.deepseek.com/v1`.
Custom endpoints must expose an OpenAI-compatible `/chat/completions` path.

**No alerts arrive**  
Run `netsentinel test-alert`. Confirm the channel is listed in
`alerts.enabled`, credentials are present, and the final severity meets
`alerts.min_severity`. Desktop notifications need `notify-send` (Linux),
`osascript` (macOS), or PowerShell (Windows).

**Too many/too few alerts**  
Tune `detection.thresholds` and `detection.cooldown_seconds`. Rule `params`
override config thresholds, so check both files.

---

## Security and privacy

- NetSentinel-AI is **passive**: it does not inject, block, or modify traffic.
- Only packet metadata and derived features are stored. Payload bytes are not
  persisted. Event features may include DNS names and IP addresses.
- Secrets live in `.env` (mode `0600`) and are excluded from YAML serialization,
  logs, and exception messages. Telegram bot tokens and Discord webhook URLs are
  never logged.
- LLM prompts contain event metadata, not raw packet payloads. Choose Ollama for
  sensitive networks so data stays local.
- The Docker image runs as root inside the container because packet capture
  requires capabilities; the container is limited to `NET_RAW`/`NET_ADMIN` and
  host networking. Review `docker-compose.yml` before deploying.
- Prompt-injection defenses are best-effort. Treat LLM output as advisory and
  verify recommended actions before blocking or isolating hosts.

Read [SECURITY.md](SECURITY.md) for reporting and hardening guidance.

---

## Project layout

```text
.
├── README.md
├── LICENSE
├── SECURITY.md
├── .env.example
├── .gitignore
├── .dockerignore
├── pyproject.toml
├── requirements.txt
├── docker-compose.yml
├── Dockerfile
├── Makefile
├── config/
│   ├── config.yaml
│   ├── detection_rules.json
│   └── logging.yaml
├── src/netsentinel/
│   ├── main.py
│   ├── cli.py
│   ├── replay.py
│   ├── errors.py
│   ├── config/{loader,models}.py
│   ├── capture/{tshark_runner,packet_parser}.py
│   ├── detectors/{base,port_scan,dns_tunnel,arp_spoof,traffic_spike,registry}.py
│   ├── llm/{base,ollama_client,openai_client,anthropic_client,prompts,providers}.py
│   ├── alerts/{base,telegram,discord,desktop}.py
│   ├── storage/{db,events}.py
│   ├── tui/{app,setup_wizard,config_menu,dashboard,theme}.py
│   ├── tui/app.tcss
│   └── utils/logger.py
├── tests/
│   ├── fixtures/sample_packets.json
│   ├── conftest.py
│   ├── test_config_loader.py
│   ├── test_config_menu.py
│   ├── test_detectors.py
│   ├── test_llm_clients.py
│   ├── test_monitor.py
│   ├── test_packet_parser.py
│   ├── test_replay.py
│   ├── test_setup_wizard.py
│   ├── test_storage_and_alerts.py
│   ├── test_theme.py
│   └── test_tui.py
└── scripts/
    ├── entrypoint.sh
    └── install_tshark.sh
```

---

## License

MIT. See [LICENSE](LICENSE).
