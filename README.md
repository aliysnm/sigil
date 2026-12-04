# Sigil

**Self-hosted autonomous Telegram AI agent** built for continuous single-chat operation, isolated Docker Chrome automation, BM25 deferred tool loading, semantic long-term memory, parallel multi-agent workers, and time-locked host security.

[![CI](https://github.com/aliysnm/sigil/actions/workflows/ci.yml/badge.svg)](https://github.com/aliysnm/sigil/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)

---

## About

Sigil is a production-hardened, self-hosted autonomous assistant built to run 24/7 on your own Linux machine and talk to a single owner over one continuous Telegram thread. Rather than acting as a stateless chatbot, Sigil maintains long-term semantic memory, compacts and archives its own history without losing details, automates a real persistent Chrome browser inside an isolated Docker sandbox, delegates long tasks to parallel background sub-agents, runs recurring monitors and timers, and enforces strict safety boundaries around passive OSINT, USB drives, and time-locked host access.

### Why Sigil?

- **One continuous thread instead of disposable chats:** Atomic state writes (`fsync` + `os.replace`), automatic compaction with verbatim archives, semantic archive recall, and interrupted-turn recovery keep long-running work intact across restarts.
- **Prompt-cache-safe BM25 deferred tool loading:** Exposing 20+ tool schemas on every step wastes context and busts caches. Sigil keeps a tiny static core prefix, discovers deferred tools on demand via BM25 (`search_tools`), and evicts idle tools after unused turns.
- **Safe time-locked host escape hatch (`sigil-host-access`):** Disabled by default. When enabled for homelab maintenance, a root helper enforces turn-separated two-step owner confirmation, a mandatory 1-hour wait, a fixed 10-minute active window, and `systemd-run` control-group teardown when time expires.
- **Real persistent Chrome, isolated cleanly:** Runs inside `sigil-sandbox` with Deep Shadow DOM numbered snapshots, visual coordinate-grid clicking, managed Chrome security policies, and localhost-only noVNC (`127.0.0.1:6080`).

See [docs/SYSTEM_GUIDE.md](docs/SYSTEM_GUIDE.md) for the runtime manual, [SECURITY.md](SECURITY.md) for the threat model, and [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.

---

## Architecture

```mermaid
flowchart LR
    Owner["Owner (Telegram)"] <--> Core["Sigil Core Daemon\n(Owner-Locked by Numeric User ID)"]
    Core <--> Router["Gemini 3 Failover Router\n(Vertex AI / Multi-Key AI Studio)"]
    Core <--> Memory["Semantic Memory & Archive\n(memory.md + Embeddings + Compaction)"]
    Core <--> Sub["Background Sub-Agents\n(Up to 5 Parallel Workers)"]
    Core <--> Sched["Scheduler Engine\n(Tasks, Monitors, Timers)"]
    Core -- "docker exec + HTTP RPC" --> Sandbox["Isolated Docker Sandbox\n(Debian + Chrome CDP + Xvfb + noVNC)"]
    Sandbox -- "Read-Only Mounts" --> RO["/workspace/osint-reports:ro\nChrome Managed Policy:ro"]
    Core -. "Opt-In, Time-Locked" .-> Host["Root Host Helpers\n(sigil-host-access / sigil-usb)"]
```

## Key Features

### Core Engine
- **Continuous Single-Chat Resilience**: Atomic file persistence (`fsync` + `os.replace`), automatic conversation compaction into append-only searchable archives (`search_history`), semantic archive recall, interrupted-turn recovery after crashes/restarts, live mid-turn interruptions, and instant `stop`.
- **Multi-Provider Gemini 3 Failover Router**: Native support for both Google AI Studio (primary + backup API key pool) and Vertex AI (multi-region hedging with automatic AI Studio backup failover). Tracks per-`(model, key)` RPM/RPD cooldowns, per-key auth cooldowns, silent primary recovery probes, and strips malformed empty `thought_signature` payloads.
- **BM25 Deferred Tool Loading (`registry.py`)**: Keeps only a small static core tool prefix active on every turn to maximize prompt-cache hit rates. All remaining tools appear in a compact `<deferred_tools>` catalog, load dynamically via `search_tools`, and evict automatically after idle turns.
- **Isolated Docker Chrome Sandbox (`sandbox/`)**: Runs untrusted shell commands (`shell`, `background_job`) and unified single-tool Chrome automation (`browser`) inside `sigil-sandbox` with Deep Shadow DOM numbered snapshots, stealth flags, managed Chrome policies, visual coordinate-grid clicking, X11 desktop input/window controls, and localhost-only noVNC (`127.0.0.1:6080`).
- **Semantic Memory (`memory.md`)**: Injects core `Identity` and `Instructions` every turn, indexes remaining notes with `gemini-embedding-001` for semantic recall (`search_memory`), and automatically distills durable facts during compaction while scrubbing secrets.
- **Rich Telegram Interface**: Owner-locked by numeric `TELEGRAM_ALLOWED_USER_ID`. Supports album/forward coalescing, live progress messages (`progress_message`), emoji reactions (`react`), up to 80-question interactive inline option wizards with custom "Other" text replies (`ask_options`), file inspection for images/PDFs/video/audio/text (`inspect_file`), auto-compressed file delivery under 50 MB (`send_file`), voice STT transcription, and OGG/OPUS TTS voice replies (`send_voice`).
- **Parallel Sub-Agent Orchestrator (`subagents.py`)**: Spawns up to 5 concurrent background workers across configurable model tiers (`lite`, `balanced`, `deep`), supports live thoughts inspection, mid-run `ask_parent` queries, and opt-in inter-agent discussion rooms with cycle/deadlock detection.
- **Scheduler Engine (`scheduler_engine.py`)**: Persistent one-shot and recurring tasks (`scheduled_tasks`), periodic condition monitors with history (`monitors`), countdown timers (`timer`), and missed-job recovery.
- **Time-Locked Host Access (Opt-In, Disabled by Default)**: Root-owned Linux state machine (`host_helpers/sigil-host-access`) enforcing two-step turn-separated owner confirmation, a mandatory wait delay (default 1 hour), a fixed active window (default 10 minutes), and automatic `systemd-run` control-group termination.

### Optional Modules (Opt-In via `.env`)

| Module | Env Flag | Description |
| --- | --- | --- |
| **Web Search** | `WEB_SEARCH_ENABLED=true` + `SERPER_API_KEY` | Live web search using your own Serper API key |
| **Wikipedia** | `WIKIPEDIA_ENABLED=true` | Fast Wikipedia REST & opensearch summaries |
| **Weather** | `WEATHER_ENABLED=true` | Current, historical, and up to 16-day forecasts via Open-Meteo (no API key required) |
| **Passive OSINT** | `OSINT_ENABLED=false` (opt-in) | Multi-clue passive public-source intelligence (WhatsMyName, public developer APIs, DoH/WHOIS/RDAP, crt.sh, Shodan InternetDB, RIPEstat, EXIF/PDF/Office metadata) with strict SSRF IP/hostname blocks, rate limits, and read-only report mounting |
| **Linux USB Helper** | `USB_HELPER_ENABLED=false` (opt-in) | Safe `flock`-serialized USB drive listing, `nosuid,nodev` mounting, formatting, rescanning, and ejection via `host_helpers/sigil-usb` |

---

## Default Gemini 3 Model Chain

All model IDs are configurable in `.env`:

| Role | Environment Variable | Default |
| --- | --- | --- |
| Primary chat | `LLM_PRIMARY_MODEL` | `gemini-3.8-flash` |
| Fallback chain | `LLM_FALLBACK_MODELS` | `gemini-3.7-flash,gemini-3.6-flash` |
| Compaction & memory | `LLM_MEMORY_MODEL` | `gemini-3.5-flash-lite` |
| Semantic embeddings | `LLM_EMBEDDING_MODEL` | `gemini-embedding-001` |
| Speech-to-Text (STT) | `LLM_STT_MODEL` | `gemini-3.5-transcribe` |
| Text-to-Speech (TTS) | `LLM_TTS_MODEL` | `gemini-3.1-flash-tts-preview` |
| Sub-agent tiers | `SUBAGENT_{LITE,BALANCED,DEEP}_MODEL` | `gemini-3.5-flash-lite`, `gemini-3.8-flash`, `gemini-4-neon` |

---

## Quickstart (Docker Compose)

1. **Clone and configure environment:**
   ```bash
   git clone https://github.com/aliysnm/sigil.git
   cd sigil
   cp .env.example .env
   ```

2. **Edit `.env`** and set at minimum:
   - `TELEGRAM_BOT_TOKEN` (from `@BotFather`)
   - `TELEGRAM_ALLOWED_USER_ID` (your numeric Telegram user ID — never a mutable `@username`)
   - `GEMINI_API_KEY` (Google AI Studio) or Vertex AI credentials (`LLM_PRIMARY_MODE=vertex`)
   - Optional: `WEB_SEARCH_ENABLED=true` + `SERPER_API_KEY`, `OSINT_ENABLED=true`, `WEATHER_DEFAULT_CITY`/`LAT`/`LON`

3. **Create runtime directories and launch:**
   ```bash
   mkdir -p data workspace secrets
   docker compose up -d --build
   ```

4. **Optional CLI mode (local development):**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -e ".[dev]"
   sigil --cli
   ```

### Optional Linux Host Helpers (Native systemd Setup)

For native Linux deployments, see `host_helpers/`:
- `host_helpers/sigil.service` + `host_helpers/sigil-hardening.conf`: Hardened systemd service protecting Sigil's own source code via `ReadOnlyPaths`.
- `host_helpers/sigil-host-access`: Install to `/usr/local/sbin/sigil-host-access` (`root:root`, `0700`) and grant scoped `NOPASSWD` sudo ONLY if enabling `HOST_ACCESS_ENABLED=true`.
- `host_helpers/sigil-usb`: Install to `/usr/local/sbin/sigil-usb` (`root:root`, `0755`) if enabling `USB_HELPER_ENABLED=true`.
- `host_helpers/sigil-vnc.sh`: Localhost-bound noVNC supervisor (`127.0.0.1:6080`; use an SSH tunnel or private VPN to view remotely).

---

## Security

Read [SECURITY.md](SECURITY.md) before enabling `OSINT_ENABLED`, `USB_HELPER_ENABLED`, or `HOST_ACCESS_ENABLED`.

- Telegram access is locked strictly to numeric `TELEGRAM_ALLOWED_USER_ID`.
- All untrusted shell and Chrome activity runs inside `sigil-sandbox`, with noVNC bound to `127.0.0.1`.
- OSINT is passive and public-only, blocking private RFC1918, loopback, link-local, CGNAT (`100.64.0.0/10`), and `.local`/`.internal` targets.
- Never commit `.env`, `secrets/`, `data/`, or `memory.md`.

---

## Running Tests

```bash
pip install -e ".[dev]"
pytest
```

---

## License & Mandatory Attribution

Sigil is licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

You are free to use, modify, distribute, and build commercial or non-commercial products with Sigil, **provided that** you retain the copyright notice, license text, and the attribution notice in [NOTICE](NOTICE) in accordance with Apache-2.0 Section 4(d).
