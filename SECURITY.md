# Security Policy & Threat Model

Sigil is designed as a **single-owner, self-hosted personal AI agent**. Because it executes shell commands and automates a live browser, security boundaries are enforced at the OS and container layer rather than relying solely on prompt instructions.

## Security Boundaries

1. **Strict Owner Lock (`TELEGRAM_ALLOWED_USER_ID`)**
   - Authorization is bound to a numeric Telegram user ID, never a mutable username.
   - Messages from any other user ID are dropped before reaching the LLM.

2. **Containerized Execution (`sigil-sandbox`)**
   - All `shell`, `background_job`, and `browser` actions run inside an isolated Docker container with only `/workspace` mounted.
   - Host secrets (`.env`, API keys, service account JSON, conversation state, and memory files) are **never** mounted inside `sigil-sandbox`.

3. **Time-Locked Host Access (`host_access`, disabled by default)**
   - Disabled unless `HOST_ACCESS_ENABLED=true` is explicitly configured.
   - Enforced out-of-band by a root-owned helper (`host_helpers/sigil-host-access`):
     - Requires two-step, turn-separated verbal confirmation (same-turn self-approval is rejected in code).
     - Enforces a mandatory cooldown delay (default: 1 hour) before unlocking.
     - Grants a strictly bounded execution window (default: 10 minutes) using `systemd-run` with `KillMode=control-group`, automatically terminating all spawned processes when the window expires.

4. **Passive OSINT Guardrails (`osint_research`, disabled by default)**
   - Designed exclusively for passive, publicly accessible open-source intelligence.
   - Blocks private/loopback/link-local IPs and `.local` domains (SSRF protection).
   - Enforces concurrency and hourly rate limits.
   - Generated reports are written atomically to a host directory and mounted **read-only** into the sandbox.
   - Users are solely responsible for complying with applicable laws and terms of service.

5. **Secret Hygiene**
   - Never commit `.env`, `secrets/`, `data/`, or `config.local/` to version control.
   - Run `pytest tests/test_privacy_and_hygiene.py` before publishing any fork or release.

## Reporting a Vulnerability

Please open a private security advisory on GitHub rather than posting exploitable details in public issues.
