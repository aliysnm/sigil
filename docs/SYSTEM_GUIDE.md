# Sigil System Guide

This operational manual describes Sigil's runtime architecture, safety boundaries, and tool contracts. Sigil can read sections of this guide via `system_docs`.

## Architecture

Sigil splits untrusted execution from privileged orchestration across two layers:

1. **Core Agent (`sigil-core`)**: Runs on the host or core container, handles Telegram polling locked to a single numeric `TELEGRAM_ALLOWED_USER_ID`, manages Gemini 3 multi-region / multi-key failover, semantic memory, conversation compaction, scheduling, sub-agent orchestration, and tool dispatch.
2. **Isolated Sandbox (`sigil-sandbox`)**: A Debian container holding `/workspace`, headless Xvfb, Google Chrome with managed security policies, `browser_daemon.py` (Selenium + CDP + Deep Shadow DOM + X11 automation), localhost-bound noVNC, and `osint_scan.py`.

## Provider Failover and Models

Sigil targets the **Gemini 3** series (with optional deep-research sub-agent tier):

- **Primary chat model**: `LLM_PRIMARY_MODEL` (default `gemini-3.8-flash`)
- **Fallback chain**: `LLM_FALLBACK_MODELS` (default `gemini-3.7-flash,gemini-3.6-flash`)
- **Memory & compaction**: `LLM_MEMORY_MODEL` (default `gemini-3.5-flash-lite`)
- **Semantic embeddings**: `LLM_EMBEDDING_MODEL` (default `gemini-embedding-001`)
- **Voice transcription (STT)**: `LLM_STT_MODEL` (default `gemini-3.5-transcribe`)
- **Voice synthesis (TTS)**: `LLM_TTS_MODEL` (default `gemini-3.1-flash-tts-preview`)

When running in `vertex` primary mode, Sigil rotates across `VERTEX_LOCATION` and `VERTEX_BACKUP_LOCATIONS` with hedged requests and automatically fails over to `GEMINI_BACKUP_API_KEYS` (Google AI Studio) on billing/quota exhaustion, tracking per-`(model, key)` cooldowns for HTTP 429 and per-key cooldowns for HTTP 401/403, while periodically probing whether the primary provider has recovered.

## Deferred Tool Loading

To keep prompt token usage low and maximize prefix cache hits, Sigil loads only the static `core_tools` prefix plus `search_tools` on every turn. All remaining enabled tools appear in a compact `<deferred_tools>` catalog and are dynamically activated via BM25 keyword discovery (`search_tools`), then evicted automatically after `IDLE_TOOL_EVICT_TURNS` (default `7`) unused turns.

## Continuous Conversation, Compaction, and Memory

- **Atomic persistence**: State files are written via `os.fsync` + `os.replace` so sudden restarts never corrupt conversation or schedule state.
- **Compaction & Archive**: Once active context exceeds `CONTEXT_COMPACT_TOKENS` (default `80,000`), older turns are archived verbatim to append-only files and summarized into `<PRIOR_CONVERSATION_SUMMARY>`. Semantic archive recall and `search_history` allow retrieving exact past details at any time.
- **Long-term Memory**: `memory.md` stores persistent notes. Core sections (`instructions`, `identity`) are injected on every turn; all other entries are indexed with `gemini-embedding-001` and recalled semantically or via `search_memory`. At compaction time, an automatic extractor distills durable facts while stripping secrets.
- **Interrupted Turn Recovery**: An active turn marker records in-flight requests so unexpected restarts notify the owner cleanly.

## Sub-Agents

`subagent` can run up to 5 concurrent background worker agents across three configurable tiers (`lite`, `balanced`, `deep`). Sub-agents cannot message the owner directly or call `host_access`, `send_file`, `send_voice`, `ask_options`, or `subagent`. When `allow_communication=True`, agents in the same discussion group can exchange messages (`list_peers`, `message_peer`, `discussion_board`) with built-in cycle/deadlock prevention. Sub-agents can pause and query the main agent via `ask_parent`.

## Optional Modules

All five optional modules are disabled or cleanly configurable via `.env`:

- **Web Search (`web_search`)**: Requires your own `SERPER_API_KEY` and `WEB_SEARCH_ENABLED=true`.
- **Wikipedia (`wikipedia`)**: Encyclopedia lookup via Wikipedia REST API (`WIKIPEDIA_ENABLED=true`).
- **Weather (`weather`)**: Current, historical, and up to 16-day forecasts via Open-Meteo (`WEATHER_ENABLED=true`, default coordinates from `.env`).
- **Passive OSINT (`osint_research`)**: Opt-in (`OSINT_ENABLED=false` by default). Strictly passive public-source research (WhatsMyName, public developer APIs, DNS/DoH, WHOIS/RDAP, crt.sh, Shodan InternetDB, RIPEstat, file metadata) with RFC1918/loopback/link-local/CGNAT SSRF guards, concurrency & hourly rate limits, and read-only report mounting at `/workspace/osint-reports`.
- **Linux USB Helper (`usb`)**: Opt-in (`USB_HELPER_ENABLED=false` by default). Invokes root-owned `host_helpers/sigil-usb` which rejects the system disk, validates USB transport via `lsblk`/`sysfs`, mounts with `nosuid,nodev`, and safely synchronizes container device nodes using `lstat`.

## Time-Locked Host Access

`host_access` is disabled by default (`HOST_ACCESS_ENABLED=false`). When enabled with root-owned `host_helpers/sigil-host-access`:

1. Step 1 (`request`): Opens a pending request and requires explicit owner confirmation in a **separate later turn** (same-turn self-confirmation is rejected by the root helper).
2. Step 2 (`confirm`): Starts a mandatory wait period (`HOST_ACCESS_WAIT_SECONDS`, default 1 hour).
3. Execution Window: Once the wait expires, an active execution window opens (`HOST_ACCESS_WINDOW_SECONDS`, default 10 minutes). Every host command executes inside an isolated `systemd-run` transient service with `KillMode=control-group` and `RuntimeMaxSec` capped to the remaining window.
4. Auto-Lock: When the window expires or `cancel`/`close` is called, all transient units are killed and the state resets to `LOCKED`.
