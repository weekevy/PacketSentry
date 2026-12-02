# NetSentinel-AI

**LLM-assisted network security monitoring for networks you own or administer.**

NetSentinel-AI captures traffic with `tshark` (Scapy fallback), runs seven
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
| Detection | `port_scan`, `dns_tunnel`, `arp_spoof`, `traffic_spike`, `wifi_deauth`, `router_admin`, `beaconing` |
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
Textual application with a pure black OLED theme, a compact status bar at the
top, tabbed windows, and a compact action bar at the bottom right.

| Tab | Contents |
|---|---|
| Threats | Recent detector alerts and LLM review findings in one timeline, using the full window height. Run state, provider/model, interface, and counts live in the top status bar. |
| Packets | Live raw tshark packet feed with time, protocol, source, destination, bytes, and the Wireshark info column. Starts automatically on launch. A Filter popup narrows the feed to matching traffic (e.g. an IP, `http`, `GET`, `dns`). |
| Review | Live LLM review of five-second flow batches. Suspicious flows show severity, confidence, summary, and the exact flow/IP/packet evidence. |
| Traffic | Rolling 120-second analytics: throughput, top talkers, protocol mix, external destinations, beaconing candidates, and upload/download asymmetry. |
| Configuration | API, Capture, Detection (all thresholds), Alerts, Storage, and Appearance/theme. Save, Reload, and Validate in one place. |
| Logs | Live monitor output, validation output, and a clear button. |

The top bar is a one-line status strip with no box or title bar. Run state sits
on the left; provider, interface, and counters are aligned on the right. The
Packets tab starts a separate tshark preview automatically so real packet data
is visible immediately; use Start, Stop, Pause, and Clear to control it.

Every five seconds the Review service aggregates packets into flows and scores
them locally first. A flow is sent to the configured LLM provider only when its
deterministic score crosses the review threshold, which keeps normal mDNS, SSDP,
ARP, and HTTPS chatter from spending tokens. If the model finds nothing
suspicious, the Review status says clean and nothing else happens. If it finds
something suspicious, the Review tab adds a row with severity, confidence,
summary, and the exact flow/IP/packet lines; colors the row; rings the bell; and
shows a notification. Use TP or FP to store operator feedback in SQLite for future tuning. Disable LLM analysis in Configuration to
stop live review entirely.

Flow scoring covers:

- port scans and network sweeps
- authentication brute force against SSH, RDP, SMB, FTP, and Telnet
- SYN, RST, and ICMP floods
- high-entropy DNS and TXT/NULL/ANY bursts
- ARP/MAC conflicts
- deauthentication floods
- external access to sensitive ports
- large one-way outbound transfers

False-positive controls:

- weak single signals stay below the review threshold
- strong signals need a score of 25 or more before the LLM is called
- the prompt excludes normal CDN HTTPS, backups, updates, mDNS, SSDP, DHCP,
  ARP, and NTP
- a Review finding needs supporting evidence and at least 0.5 confidence

The bottom bar keeps the key hints on the left and swaps the action buttons
when you change sections:

- Threats: Start, Stop, Restart, Check, Clear (wipes stored alerts + review findings)
- Traffic: Start, Stop, Restart, Check
- Packets: Start, Stop, Pause, Filter, Clear
- Review: Review, Clear, TP, FP
- Configuration: Save, Load, Check, plus Def, Test, All for API or Scan for Capture
- Logs: Clear

Action buttons are flat and borderless with a subtle fill on hover/focus.
Configuration labels, inputs, selects, and buttons use a compact bordered style.
Tab switching is instant; animations are disabled.

Themes:

- `default` — pure black OLED with cyan accents.
- `dark` — Tokyo Night.
- `light` — light terminal palette.
- `mono` — accessible, no color.
- `cyber` — neon green and magenta.

Keyboard shortcuts:

| Key | Action |
|---|---|
| `F5` | Start the monitor. |
| `F6` | Stop the monitor. |
| `F7` | Restart the monitor. |
| `Ctrl+S` | Save the configuration to `config.yaml` and `.env`. |
| `1` … `6` | Jump to Threats, Packets, Review, Traffic, Configuration, or Logs. |
| `q` | Stop the monitor and quit. |

The monitor runs as a child process, so restart is clean and the UI stays
responsive. The Configuration tab contains every static setting: API provider,
key, base URL, model, timeout, capture interface, BPF filter, detector
selection, thresholds, alert channels and secrets, storage paths, and theme.

The Capture tab lists only physical interfaces: the laptop Ethernet/Wi-Fi
adapters plus USB-backed adapters. Loopback, Docker bridges, veth pairs, and VPN
tunnels are hidden. It detects USB adapters through sysfs and shows their
vendor/product names, for example `wlx... · USB: Realtek 802.11n NIC`. Use the
Scan button after plugging one in. The same information is available
from `netsentinel interfaces` (`--all` shows virtual interfaces too).

**A note on visibility:** a Wi-Fi adapter in *managed* mode (the default) only
hands the kernel your own unicast traffic plus broadcasts such as ARP and DHCP.
That means detectors "only see what you do", not what other devices are doing.
NetSentinel warns about this in the TUI and in `netsentinel validate --offline`.
To monitor the whole segment, use the **Monitor** button on the Capture tab (or
`netsentinel monitor-mode <iface>`), or capture on a wired/mirrored (SPAN)
interface.

**RTL8188EUS adapters** (TP-Link TL-WN722N v2/v3 and similar) ship with the
in-tree `rtl8xxxu` driver, which does not expose monitor mode. The Monitor
button detects this and automatically rebinds the USB device to the `8188eu`
driver before switching to monitor mode, so monitor mode works without manual
driver juggling. The driver stays on `8188eu` afterward.

After entering monitor mode, a **Choose a network** popup scans for nearby
access points (`iw dev <iface> scan`) and lists their SSID, channel, BSSID, and
signal. Pick one to lock the adapter to that channel — a monitor-mode radio
listens to a single channel at a time, so this targets the network you actually
want to watch. Skip keeps the current channel. The same is available from
`netsentinel monitor-mode <iface>` (see `--status`).

The API tab has Test connection for the active provider and Test all
providers for a parallel check of Ollama, OpenAI, Anthropic Claude, DeepSeek, and
Custom. Missing keys and unreachable endpoints are shown inline. The CLI
equivalent is `netsentinel providers --check`.

New alerts appear in the Threats tab, color the entire row red for high/critical
findings, flash the alert count in the top bar, play the terminal bell, and show
a notification toast. Detected events still trigger a toast even when alert
delivery is disabled or suppressed by the cooldown. The Threats tab shows every
severity — low, medium, high, and critical — in one merged timeline of detector
alerts and LLM review findings. Use the Clear button on the Threats tab to wipe
stored alerts and review findings; they otherwise persist in SQLite across
restarts. The Traffic tab summarizes the last 120 seconds instead of listing
individual events.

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
| `netsentinel validate` | Validate config, rules, tshark/Scapy, capture permissions, interface, storage, channels, LLM. `--offline` skips the provider call. |
| `netsentinel test-alert` | Send a synthetic alert through every configured channel. `--severity` selects the test severity. |
| `netsentinel replay <file>` | Run detectors against a pcap/pcapng/JSON/JSONL file. `--mock-llm`, `--no-llm`, `--json`. |
| `netsentinel dashboard` | Live `rich` view of recent alerts from SQLite. `--db`, `--refresh`. |
| `netsentinel interfaces` | List physical and USB-backed interfaces with addresses and adapter names. `--all` includes loopback/Docker/virtual interfaces. |
| `netsentinel monitor-mode <iface>` | Enter monitor mode on a wireless interface (`--off` to revert, `--status` to report). Rebinds RTL8188EUS adapters to the `8188eu` driver first. Needs root. |
| `netsentinel providers` | List every LLM provider. `--check` tests all configured API keys and endpoints; `--json`, `--strict`. |
| `netsentinel version` | Print the version. |

Common options: `--config PATH`, `--env-file PATH`.

Useful examples:

```bash
netsentinel tui
netsentinel interfaces
netsentinel providers --check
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

Available themes: `default` (cyan accents; pure black OLED in the control
center), `dark`, `light`, `mono`, and `cyber`. The choice is stored in
`config.yaml` under `ui.theme` and applies to the setup wizard, validation
output, replay tables, and the dashboard.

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
| `detection` | `enabled` | all seven | Detector names to run. |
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
| | `wifi_deauth_min_frames` | `5` | Deauth/disassoc frames needed in a burst. |
| | `wifi_deauth_window_seconds` | `10` | Burst window for deauth detection. |
| | `router_admin_ip` | empty | Router IP; empty auto-detects the default gateway. |
| | `router_admin_ports` | `22,23,80,443,...` | Admin/login ports on the router. |
| | `router_admin_min_attempts` | `1` | Attempts needed before a critical event. |
| | `beaconing_min_beacons` | `6` | Contacts needed before a flow is flagged as beaconing. |
| | `beaconing_max_interval_seconds` | `120` | Largest accepted mean beacon interval. |
| | `beaconing_max_jitter` | `0.35` | Max relative jitter (`stdev/mean`) for a regular cadence. |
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

### `wifi_deauth`

Detects 802.11 deauthentication and disassociation floods. Fires when one
transmitter sends at least `wifi_deauth_min_frames` frames toward the same BSSID
inside `wifi_deauth_window_seconds`.

This detector requires a monitor-mode interface and a BPF filter that admits
802.11 management frames. A normal managed Wi-Fi interface cannot see deauth
frames from other clients, and the default `ip or arp` filter excludes them.

On Linux:

```bash
sudo airmon-ng start wlx306893553503
# use the resulting monitor interface, e.g. wlx306893553503mon
netsentinel config    # select it and clear the BPF filter
make run
```

Monitor mode usually disconnects the adapter from its normal network, so use a
dedicated adapter or expect the host to lose Wi-Fi while capturing.

### `router_admin`

Critical detector for access or login attempts against the router admin
interface. It auto-detects the gateway for the selected capture interface, so
`192.168.1.1`, `192.168.0.1`, `10.0.0.1`, or any other router address works
without editing the config.

It watches traffic from clients to the gateway on admin ports:

- HTTP/HTTPS web UI
- SSH and Telnet
- common alternate admin ports such as 8000, 8008, 8080, 8443, 8888, 5000,
  and 10443

Login-ish paths such as `/login`, `/admin`, `/cgi-bin`, `/goform`, and `/setup`
are included in the event details. These alerts are **critical** and appear in
the Threats tab immediately (subject to the normal cooldown). Set
`router_admin_ip` manually if the router is not the default gateway.

### `beaconing`

Detects hosts that contact an external destination on a fixed schedule — a
classic command-and-control (C2) or periodic-exfiltration signal. It groups
traffic by `(source, destination, port, protocol)`, accumulates timestamps
across windows, and fires when the intervals are regular enough:

- at least `beaconing_min_beacons` contacts (default 6)
- mean interval within `beaconing_max_interval_seconds` (default 120)
- relative jitter (`stdev / mean`) at or below `beaconing_max_jitter`
  (default 0.35)

Internal destinations are ignored, so normal LAN polling does not fire. These
alerts are **medium** severity.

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
  "category": "port_scan|dns_tunnel|arp_spoof|traffic_spike|wifi_deauth|router_admin|beaconing|other",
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
the four IP-level detectors:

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
- Parses fake USB sysfs data to verify adapter-name detection.
- Verifies full-row severity colors for alert and review rows.
- Verifies packet-batch prompt construction, suspicion thresholds, and Review
  table insertion with a fake LLM client.
- Checks all-provider diagnostics, including missing keys and healthy clients.
- Scores aggregated flows and verifies port scans, network sweeps, brute force,
  RST floods, DNS TXT bursts, ARP conflicts, deauth floods, outbound transfers,
  and clean-traffic pre-filter behavior.
- Stores Review true-positive/false-positive labels in SQLite.
- Tests rolling traffic analytics: top talkers, protocol mix, external
  destinations, beaconing candidates, and upload/download asymmetry.
- Tests router-admin login detection, critical severity, and automatic gateway
  discovery.

CI-safe environment variables are cleared per test; tests never read your real
`.env` or provider keys.

---

## Troubleshooting

**`tshark: command not found`**  
Run `sudo ./scripts/install_tshark.sh`, or install `tshark` from your package
manager. Without it, the Scapy fallback is used automatically.

**`tshark` exits with a permissions error**  
Typical symptom: the monitor starts, stops after one second, and the log shows
`Couldn't run /usr/bin/dumpcap in child process: Permission denied`.

Run the capture-permission fix once:

```bash
make fix-capture          # same as: sudo ./scripts/install_tshark.sh
```

The script grants `dumpcap` the `cap_net_raw` and `cap_net_admin`
capabilities, adds your user to the `wireshark` group, and applies an ACL so it
works immediately without a logout. Verify with:

```bash
netsentinel validate --offline   # capture should now be PASS
netsentinel interfaces
```

In Docker, compose already adds `NET_RAW`/`NET_ADMIN`, so live capture works
without host changes.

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
│   ├── analysis/{flows,traffic}.py
│   ├── detectors/{base,port_scan,dns_tunnel,arp_spoof,traffic_spike,wifi_deauth,router_admin,beaconing,registry}.py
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
│   ├── test_traffic.py
│   └── test_tui.py
└── scripts/
    ├── entrypoint.sh
    └── install_tshark.sh
```

---

## License

MIT. See [LICENSE](LICENSE).
