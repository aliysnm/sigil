"""Sigil background sub-agent orchestration engine.

Sigil can run up to 5 independent background sub-agents concurrently while
handling primary conversations or other work. Sub-agents have no direct
communication channel with the user (messaging, media, reactions, buttons,
and host access are blocked); they communicate only with Sigil — and, when
explicitly started with `allow_communication=True`, with other opted-in
sub-agents in the same discussion group:
- Sigil can select from 3 configurable Gemini 3+ model tiers:
  * Fast & Lightweight (default `gemini-3.5-flash-lite`)
  * Balanced (default `gemini-3.8-flash`)
  * Deep Research & Analysis (default `gemini-4-neon`)
- Automatic prefix caching is enabled by default for every sub-agent through
  static system instructions, deterministic tool ordering, sticky endpoint
  routing, and tool schema preservation on the final summary turn.
- Sigil controls each sub-agent's system prompt, task prompt, thinking level
  (`minimal`/`low`/`medium`/`high`), `temperature`, `top_p`, `top_k`,
  `max_output_tokens`, `seed`, `stop_sequences`, authorized tools, step limit,
  and opt-in peer communication settings (`allow_communication`, `group`,
  `max_messages`).
- Sub-agents can ask Sigil for decisions via the built-in `ask_parent` tool.
- Opted-in sub-agents (`allow_communication=True`) receive `list_peers`,
  `message_peer` (with cycle/deadlock prevention), and `discussion_board`.
  Isolated sub-agents (`allow_communication=False`) remain fully sandboxed.
- Sigil can inspect live status, model thoughts (`include_thoughts=True`),
  tool step traces, outputs, and inter-agent discussion logs at any time,
  answer pending questions, send steering notes, or cancel running agents.
"""
from __future__ import annotations

import functools
import json
import os
import threading
import time
import uuid
import warnings
from datetime import datetime
from zoneinfo import ZoneInfo

from google.genai import _extra_utils, errors, types
import httpx

warnings.filterwarnings("ignore", message="Pydantic serializer warnings")

LOCAL_TIMEZONE = ZoneInfo(os.getenv("SIGIL_TIMEZONE", "UTC").strip() or "UTC")


def _default_endpoints() -> tuple[str, ...]:
    primary = os.getenv("VERTEX_LOCATION", "global").strip() or "global"
    raw_backups = os.getenv("VERTEX_BACKUP_LOCATIONS")
    if raw_backups is None:
        backups: tuple[str, ...] = ("eu", "us")
    else:
        backups = tuple(part.strip() for part in raw_backups.split(",") if part.strip())
    endpoints: list[str] = [primary]
    for loc in backups:
        if loc not in endpoints:
            endpoints.append(loc)
    return tuple(endpoints)


def _env_csv_default(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.getenv(name)
    if raw is None:
        return default
    items = tuple(part.strip() for part in raw.split(",") if part.strip())
    return items or default


DEFAULT_ENDPOINTS = _default_endpoints()
SUBAGENT_LITE_MODEL = os.getenv("SUBAGENT_LITE_MODEL", "gemini-3.5-flash-lite").strip() or "gemini-3.5-flash-lite"
SUBAGENT_BALANCED_MODEL = os.getenv("SUBAGENT_BALANCED_MODEL", "gemini-3.8-flash").strip() or "gemini-3.8-flash"
SUBAGENT_DEEP_MODEL = os.getenv("SUBAGENT_DEEP_MODEL", "gemini-4-neon").strip() or "gemini-4-neon"
SUBAGENT_BALANCED_FALLBACKS = _env_csv_default(
    "SUBAGENT_BALANCED_FALLBACKS",
    ("gemini-3.7-flash", "gemini-3.6-flash"),
)
DEFAULT_SUBAGENT_MODEL = SUBAGENT_LITE_MODEL
DEFAULT_LOG_DISPLAY_DIR = os.getenv("SUBAGENT_LOG_DISPLAY_DIR", "/workspace/temp/subagents").rstrip("/")

MAX_CONCURRENT_SUBAGENTS = 5
MAX_RETAINED_FINISHED = 30
MAX_RETAINED_ROOMS = 20
MAX_ROOM_MESSAGES = 120
DEFAULT_MAX_STEPS = 15
MAX_ALLOWED_STEPS = 40
DEFAULT_MAX_MESSAGES = 12
MAX_ALLOWED_MESSAGES = 30
DEFAULT_MAX_OUTPUT_TOKENS = 8192
MAX_ALLOWED_OUTPUT_TOKENS = 65536
QUESTION_TIMEOUT_SECONDS = 21600
RETRYABLE_STATUS_CODES = (408, 429, 500, 502, 503, 504)
ENDPOINT_COOLDOWN_SECONDS = 90


def _build_subagent_models() -> dict[str, dict]:
    entries = [
        (
            SUBAGENT_LITE_MODEL,
            {
                "tier": "Fast & Lightweight",
                "description": (
                    "Fastest and most economical model; ideal for routine scanning, concise summarization, "
                    "classification, lightweight extraction, and simple background jobs."
                ),
                "endpoints": DEFAULT_ENDPOINTS,
                "fallback_models": (SUBAGENT_BALANCED_MODEL,),
                "thinking_levels": ("minimal", "low", "medium", "high"),
                "aliases": (
                    "lite",
                    "fast",
                    "lightweight",
                    "flash-lite",
                    "flashlite",
                    "fast_lightweight",
                    "3.5-flash-lite",
                    "3.5flashlite",
                ),
            },
        ),
        (
            SUBAGENT_BALANCED_MODEL,
            {
                "tier": "Balanced",
                "description": (
                    "Best balance of speed, cost, and reasoning; suited for general research, multi-step tool use, "
                    "document review, and mid-complexity engineering work."
                ),
                "endpoints": DEFAULT_ENDPOINTS,
                "fallback_models": SUBAGENT_BALANCED_FALLBACKS,
                "thinking_levels": ("minimal", "low", "medium", "high"),
                "aliases": (
                    "balanced",
                    "flash",
                    "3.8-flash",
                    "3.8flash",
                    "standard",
                ),
            },
        ),
        (
            SUBAGENT_DEEP_MODEL,
            {
                "tier": "Deep Research & Analysis",
                "description": (
                    "Top-tier model with the strongest reasoning-to-speed balance for multi-source deep research, "
                    "cross-verification, synthesizing conflicting findings, complex comparisons, and critical technical analysis."
                ),
                "endpoints": DEFAULT_ENDPOINTS,
                "fallback_models": (SUBAGENT_BALANCED_MODEL,),
                "thinking_levels": ("low", "medium", "high"),
                "aliases": (
                    "deep",
                    "research",
                    "analysis",
                    "neon",
                    "deep_research",
                    "4-neon",
                    "4neon",
                    "gemini4neon",
                ),
            },
        ),
    ]
    catalog: dict[str, dict] = {}
    for model_id, info in entries:
        if model_id in catalog:
            existing_aliases = list(catalog[model_id]["aliases"])
            for alias in info["aliases"]:
                if alias not in existing_aliases:
                    existing_aliases.append(alias)
            catalog[model_id]["aliases"] = tuple(existing_aliases)
        else:
            catalog[model_id] = info
    return catalog


SUBAGENT_MODELS = _build_subagent_models()

SUBAGENT_BLOCKED_TOOLS = frozenset({
    "progress_message",
    "ask_options",
    "react",
    "send_file",
    "cancel_send",
    "send_voice",
    "subagent",
    "search_tools",
    "host_access",
})

SUBAGENT_FORCED_ARGS = {
    "browser": {"send": False},
}

THINKING_LEVEL_MAP = {
    "minimal": types.ThinkingLevel.MINIMAL,
    "low": types.ThinkingLevel.LOW,
    "medium": types.ThinkingLevel.MEDIUM,
    "high": types.ThinkingLevel.HIGH,
}

ACTIVE_STATUSES = ("running", "asking")


class _SubAgentCancelled(Exception):
    pass


def _now_text() -> str:
    return datetime.now(LOCAL_TIMEZONE).strftime("%Y-%m-%d %H:%M:%S")


def _truncate(text: str, limit: int) -> str:
    s = str(text or "")
    if len(s) <= limit:
        return s
    return s[:limit] + f"... [+{len(s) - limit} chars]"


def _normalize_text(text: str) -> str:
    return (
        str(text or "")
        .strip()
        .lower()
        .replace(" ", "")
        .replace("_", "")
        .replace("-", "")
    )


def _normalize_group(group: str) -> str:
    cleaned = " ".join(str(group or "").split()).strip()[:40]
    return cleaned or "general"


def resolve_model(name: str) -> str | None:
    """Resolve a model ID, tier name, or alias to a configured Gemini 3+ sub-agent model ID."""
    raw = (name or "").strip()
    if not raw:
        return DEFAULT_SUBAGENT_MODEL
    if raw in SUBAGENT_MODELS:
        return raw
    norm = _normalize_text(raw)
    for model_id, info in SUBAGENT_MODELS.items():
        if norm == _normalize_text(model_id) or norm == _normalize_text(info["tier"]):
            return model_id
        if any(norm == _normalize_text(alias) for alias in info["aliases"]):
            return model_id
    return None


def _build_thinking_config(level: str) -> types.ThinkingConfig:
    return types.ThinkingConfig(thinking_level=THINKING_LEVEL_MAP[level], include_thoughts=True)


def _wrap_tool_with_forced_args(func, forced_args: dict):
    """Force safety-critical arguments on every invocation while preserving the function schema."""
    @functools.wraps(func)
    def wrapped(*args, **kwargs):
        kwargs.update(forced_args)
        return func(*args, **kwargs)
    return wrapped


class SubAgentManager:
    """Manager for live-observable background sub-agents with parent Q&A and opt-in peer discussions."""

    def __init__(
        self,
        *,
        state_file: str,
        log_dir: str,
        client_factory,
        tool_provider,
        media_attacher=None,
        time_label_provider=None,
        wakeup_callback=None,
        atomic_writer=None,
        fallback_active_fn=None,
        fallback_switch_fn=None,
        fallback_call_fn=None,
        log_display_dir: str | None = None,
    ):
        self.state_file = str(state_file)
        self.log_dir = str(log_dir) if log_dir else ""
        self._log_display_dir = (
            DEFAULT_LOG_DISPLAY_DIR if log_display_dir is None else str(log_display_dir).rstrip("/")
        )
        self._client_factory = client_factory
        self._tool_provider = tool_provider
        self._media_attacher = media_attacher
        self._time_label_provider = time_label_provider
        self._wakeup_callback = wakeup_callback
        self._atomic_writer = atomic_writer
        self._fallback_active_fn = fallback_active_fn
        self._fallback_switch_fn = fallback_switch_fn
        self._fallback_call_fn = fallback_call_fn

        self._lock = threading.RLock()
        self._agents: dict[str, dict] = {}
        self._rooms: dict[str, list[dict]] = {}
        self._runtime: dict[str, dict] = {}
        self._events: list[dict] = []
        self._endpoint_cooldown: dict[tuple[str, str], float] = {}
        self._load_state()

    def _atomic_write(self, path: str, content: str, mode: int = 0o600):
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        if self._atomic_writer:
            self._atomic_writer(path, content)
        else:
            tmp_path = f"{path}.tmp.{os.getpid()}.{threading.get_ident()}"
            with open(tmp_path, "w", encoding="utf-8") as f:
                f.write(content)
            os.replace(tmp_path, path)
        try:
            os.chmod(path, mode)
        except OSError:
            pass

    def _load_state(self):
        if not os.path.exists(self.state_file):
            return
        try:
            with open(self.state_file, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if not isinstance(raw, dict):
                return
            if "agents" in raw and isinstance(raw.get("agents"), dict):
                agent_dict = raw["agents"]
                room_dict = raw.get("rooms") if isinstance(raw.get("rooms"), dict) else {}
            else:
                agent_dict = raw
                room_dict = {}
            changed = False
            for aid, record in agent_dict.items():
                if not isinstance(record, dict):
                    continue
                if record.get("status") in ACTIVE_STATUSES:
                    record["status"] = "interrupted"
                    record["error"] = "Task interrupted because the server or service restarted."
                    record["pending_question"] = None
                    record["finished_at"] = record.get("finished_at") or time.time()
                    changed = True
                self._agents[aid] = record
            for room_name, messages in room_dict.items():
                if isinstance(messages, list):
                    self._rooms[str(room_name)] = messages[-MAX_ROOM_MESSAGES:]
            if changed:
                self._save_state_locked()
        except Exception as e:
            print(f"[subagent] Failed to load state file: {e}", flush=True)

    def _prune_old_locked(self):
        finished = [
            (aid, rec) for aid, rec in self._agents.items()
            if rec.get("status") not in ACTIVE_STATUSES
        ]
        if len(finished) > MAX_RETAINED_FINISHED:
            finished.sort(key=lambda kv: float(kv[1].get("finished_at") or kv[1].get("started_at") or 0))
            for aid, _ in finished[: len(finished) - MAX_RETAINED_FINISHED]:
                self._agents.pop(aid, None)
                self._runtime.pop(aid, None)
        if len(self._rooms) > MAX_RETAINED_ROOMS:
            active_rooms = {
                rec.get("group") for rec in self._agents.values()
                if rec.get("allow_communication") and rec.get("group")
            }
            sorted_rooms = sorted(
                self._rooms.items(),
                key=lambda kv: (kv[0] in active_rooms, float((kv[1][-1].get("timestamp") if kv[1] else 0) or 0)),
            )
            while len(sorted_rooms) > MAX_RETAINED_ROOMS and sorted_rooms[0][0] not in active_rooms:
                old_room, _ = sorted_rooms.pop(0)
                self._rooms.pop(old_room, None)

    def _save_state_locked(self):
        self._prune_old_locked()
        try:
            payload = {"agents": self._agents, "rooms": self._rooms}
            self._atomic_write(self.state_file, json.dumps(payload, ensure_ascii=False, indent=2), mode=0o600)
        except Exception as e:
            print(f"[subagent] Failed to save state: {e}", flush=True)

    def _write_log(self, record: dict):
        if not self.log_dir:
            return
        try:
            os.makedirs(self.log_dir, exist_ok=True)
            path = os.path.join(self.log_dir, f"{record['id']}.md")
            p = record.get("parameters") or {}
            t = record.get("tokens") or {}
            comm_summary = (
                f"ENABLED (group=`{record.get('group')}`, max_messages=`{p.get('max_messages')}`, "
                f"sent={record.get('sent_messages', 0)}, received={record.get('received_messages', 0)})"
                if record.get("allow_communication")
                else "DISABLED (isolated)"
            )
            lines = [
                f"# Sub-Agent: {record.get('name') or record['id']} (`{record['id']}`)",
                "",
                f"- **Status:** `{record.get('status')}`",
                f"- **Model:** `{record.get('model')}` ({record.get('model_tier', '')})",
                f"- **Inter-Agent Communication:** {comm_summary}",
                f"- **Started:** {record.get('started_text', '')}",
                f"- **Finished:** {record.get('finished_text') or '-'}",
                f"- **Settings:** thinking=`{p.get('thinking')}`, temperature=`{p.get('temperature')}`, top_p=`{p.get('top_p')}`, top_k=`{p.get('top_k')}`, max_output_tokens=`{p.get('max_output_tokens')}`, seed=`{p.get('seed')}`, max_steps=`{p.get('max_steps')}`",
                f"- **Authorized Tools:** {', '.join(p.get('tools') or []) or '(none - pure text and reasoning)'}",
                f"- **Prompt Cache:** ENABLED (endpoint=`{record.get('active_endpoint') or '-'}`, hits={t.get('cache_hits', 0)}/{t.get('call_count', 0)} calls, rate={t.get('cache_hit_rate', 0.0)}%)",
                f"- **Token Usage:** input={t.get('input', 0)}, cached={t.get('cached', 0)} ({t.get('cache_hit_rate', 0.0)}%), thinking={t.get('thinking', 0)}, output={t.get('output', 0)}, total={t.get('total', 0)} ({t.get('call_count', 0)} calls)",
                "",
                "## Task (User Prompt)",
                p.get("task") or "",
                "",
                "## System Prompt",
                p.get("system_prompt") or "(default)",
                "",
            ]
            if record.get("thoughts"):
                lines.append("## Thoughts")
                for th in record["thoughts"]:
                    lines.append(f"### Turn {th.get('turn')} ({th.get('time', '')})")
                    lines.append(th.get("text") or "")
                    lines.append("")
            if record.get("steps"):
                lines.append("## Tool Steps")
                for st in record["steps"]:
                    lines.append(f"- **Step {st.get('step')} (Turn {st.get('turn')}) — `{st.get('tool')}` ({st.get('duration_s', 0)}s)**")
                    lines.append(f"  - Args: `{_truncate(st.get('args', ''), 500)}`")
                    lines.append(f"  - Result: {_truncate(st.get('result', ''), 1200)}")
                lines.append("")
            if record.get("message_history"):
                lines.append("## Inter-Agent Discussion & Messages")
                for m in record["message_history"]:
                    direction = "BOARD" if m.get("type") == "board" else f"{m.get('from_name')} -> {m.get('to_name')}"
                    lines.append(f"- **[{m.get('time', '')}] {direction}:** {m.get('message', '')}")
                lines.append("")
            if record.get("question_history"):
                lines.append("## Parent Q&A History")
                for q in record["question_history"]:
                    lines.append(f"- **Question ({q.get('time', '')}, urgency={q.get('urgency')}):** {q.get('question')}")
                    if q.get("options"):
                        lines.append(f"  - Options: {q.get('options')}")
                    lines.append(f"  - **Sigil's reply:** {q.get('reply') or '(awaiting reply)'}")
                lines.append("")
            if record.get("output"):
                lines.append("## Output")
                lines.append(record["output"])
                lines.append("")
            if record.get("error"):
                lines.append("## Error")
                lines.append(record["error"])
                lines.append("")
            self._atomic_write(path, "\n".join(lines), mode=0o644)
        except Exception as e:
            print(f"[subagent] Failed to write log ({record.get('id')}): {e}", flush=True)

    def allowed_tool_map(self) -> dict:
        """Return all tools that Sigil may grant to a sub-agent, wrapped with safety overrides."""
        raw = self._tool_provider() or {}
        output = {}
        for name, fn in raw.items():
            if name in SUBAGENT_BLOCKED_TOOLS:
                continue
            if name in SUBAGENT_FORCED_ARGS:
                output[name] = _wrap_tool_with_forced_args(fn, SUBAGENT_FORCED_ARGS[name])
            else:
                output[name] = fn
        return output

    def list_models(self) -> dict:
        """Return available Gemini 3+ sub-agent model tiers and configuration metadata."""
        return {
            "ok": True,
            "default_model": DEFAULT_SUBAGENT_MODEL,
            "max_concurrent": MAX_CONCURRENT_SUBAGENTS,
            "models": [
                {
                    "model": model_id,
                    "tier": info["tier"],
                    "description": info["description"],
                    "supported_thinking": list(info["thinking_levels"]),
                    "aliases": list(info["aliases"][:4]),
                }
                for model_id, info in SUBAGENT_MODELS.items()
            ],
        }

    def list_tools(self) -> dict:
        """Return the catalog of tools permitted and blocked for sub-agents."""
        allowed = sorted(self.allowed_tool_map().keys())
        return {
            "ok": True,
            "max_concurrent": MAX_CONCURRENT_SUBAGENTS,
            "allowed_tool_count": len(allowed),
            "allowed_tools": allowed,
            "blocked_tools": sorted(SUBAGENT_BLOCKED_TOOLS),
            "note": (
                "Pass 'all' to grant every tool except direct user-messaging and restricted system tools, "
                "a list or comma-separated string for specific tools, or leave empty for pure text and reasoning. "
                "Direct user-send flags (browser.send) are automatically forced off in sub-agents. "
                "Sub-agents started with `allow_communication=True` also receive `list_peers`, `message_peer`, "
                "and `discussion_board`."
            ),
        }

    def _push_event(self, event: dict):
        with self._lock:
            self._events.append(event)
        if self._wakeup_callback:
            try:
                self._wakeup_callback()
            except Exception:
                pass

    def drain_events(self) -> list[dict]:
        """Pop and return all pending sub-agent events for the parent coordinator."""
        with self._lock:
            out = list(self._events)
            self._events.clear()
        return out

    def has_pending_events(self) -> bool:
        """Return True if any unread sub-agent events are queued."""
        with self._lock:
            return bool(self._events)

    def _call_model(
        self,
        model_id: str,
        contents: list,
        config: types.GenerateContentConfig,
        stop_event: threading.Event,
        preferred_endpoint: str = "",
        use_fallback: bool = True,
    ) -> tuple:
        """Call a model with sticky endpoint priority for cache locality and automatic 429/transient failover."""
        info = SUBAGENT_MODELS.get(model_id)
        if info is not None:
            fallback_models = info.get("fallback_models") or ()
            default_endpoints = info["endpoints"]
        else:
            fallback_models = tuple(m for m in SUBAGENT_BALANCED_FALLBACKS if m != model_id)
            default_endpoints = DEFAULT_ENDPOINTS

        candidate_models = [model_id]
        if use_fallback:
            for fm in fallback_models:
                if fm and fm not in candidate_models:
                    candidate_models.append(fm)

        if self._fallback_active_fn and self._fallback_call_fn and self._fallback_active_fn():
            return self._fallback_call_fn(candidate_models, contents, config, stop_event)

        last_error = None
        for m_idx, active_model in enumerate(candidate_models):
            m_info = SUBAGENT_MODELS.get(active_model)
            endpoints = m_info["endpoints"] if m_info is not None else default_endpoints
            now = time.time()
            ordered = sorted(
                endpoints,
                key=lambda ep: (
                    self._endpoint_cooldown.get((active_model, ep), 0.0) > now,
                    0 if (m_idx == 0 and preferred_endpoint and ep == preferred_endpoint) else 1,
                    endpoints.index(ep),
                ),
            )
            rounds = 1 if (m_idx == 0 and len(candidate_models) > 1) else 2
            for attempt_round in range(rounds):
                for ep in ordered:
                    if stop_event.is_set():
                        raise _SubAgentCancelled()
                    try:
                        client = self._client_factory(ep)
                        response = client.models.generate_content(
                            model=active_model,
                            contents=contents,
                            config=config,
                        )
                        self._endpoint_cooldown.pop((active_model, ep), None)
                        if active_model != model_id:
                            print(
                                f"[subagent] {model_id} busy (429/transient error), fell back to {active_model}@{ep}",
                                flush=True,
                            )
                        return response, ep, active_model
                    except (httpx.TransportError, errors.APIError) as e:
                        last_error = e
                        code = getattr(e, "code", None)
                        if isinstance(e, errors.APIError) and code == 403 and self._fallback_switch_fn and self._fallback_call_fn:
                            if self._fallback_switch_fn(e):
                                return self._fallback_call_fn(candidate_models, contents, config, stop_event)
                        if isinstance(e, errors.APIError) and code not in RETRYABLE_STATUS_CODES:
                            raise
                        if code == 429:
                            self._endpoint_cooldown[(active_model, ep)] = time.time() + ENDPOINT_COOLDOWN_SECONDS
                        print(f"[subagent] {active_model}@{ep} transient error ({code}): {str(e)[:120]}", flush=True)
                if attempt_round < rounds - 1 and not stop_event.is_set():
                    stop_event.wait(2.0)
        raise last_error or RuntimeError(f"{model_id} did not respond")

    def _has_wait_cycle_locked(self, sender_id: str, target_id: str) -> bool:
        """Detect direct or transitive mutual waiting cycles (deadlocks) between sub-agents."""
        visited = {sender_id}
        current = target_id
        while current:
            if current in visited:
                return True
            visited.add(current)
            rt = self._runtime.get(current)
            current = rt.get("waiting_for") if rt else None
        return False

    def _find_target_agent_locked(self, sender_id: str, group: str, target: str) -> tuple[dict | None, str]:
        query = (target or "").strip()
        if not query:
            return None, "Target sub-agent ID or name cannot be empty."
        if query in self._agents:
            candidate = self._agents[query]
            if candidate["id"] == sender_id:
                return None, "You cannot send a message to yourself."
            if not candidate.get("allow_communication") or candidate.get("group") != group:
                return None, f"Sub-agent '{query}' is not in this discussion group or has communication disabled."
            return candidate, ""
        norm = _normalize_text(query)
        matches = [
            rec for rec in self._agents.values()
            if rec["id"] != sender_id
            and rec.get("allow_communication")
            and rec.get("group") == group
            and _normalize_text(rec.get("name", "")) == norm
        ]
        if not matches:
            return (
                None,
                f"No other communication-enabled sub-agent named '{query}' was found in group '{group}'. "
                "Call `list_peers` to see available peers.",
            )
        matches.sort(key=lambda r: (r.get("status") in ACTIVE_STATUSES, float(r.get("started_at") or 0)), reverse=True)
        return matches[0], ""

    def _append_room_message_locked(self, group: str, message_record: dict):
        room_list = self._rooms.setdefault(group, [])
        message_record["seq"] = (room_list[-1]["seq"] + 1) if room_list else 1
        room_list.append(message_record)
        if len(room_list) > MAX_ROOM_MESSAGES:
            del room_list[: len(room_list) - MAX_ROOM_MESSAGES]

    def _build_peer_tools(self, aid: str, runtime: dict) -> list:
        """Create the three inter-agent discussion tools granted only when `allow_communication=True`."""

        def list_peers() -> str:
            """List other communication-enabled sub-agents in the same discussion group and their current status."""
            with self._lock:
                me = self._agents[aid]
                group = me["group"]
                peers = []
                for rec in sorted(self._agents.values(), key=lambda r: float(r.get("started_at") or 0)):
                    if rec["id"] == aid or not rec.get("allow_communication") or rec.get("group") != group:
                        continue
                    item = {
                        "agent_id": rec["id"],
                        "name": rec["name"],
                        "status": rec["status"],
                        "model": rec["model"],
                        "current_activity": rec.get("current_activity", ""),
                        "task_summary": _truncate((rec.get("parameters") or {}).get("task", ""), 200),
                    }
                    if rec.get("status") == "completed" and rec.get("output"):
                        item["final_output_summary"] = _truncate(rec["output"], 500)
                    peers.append(item)
                board_count = len(self._rooms.get(group) or [])
                remaining = max(
                    0,
                    (me.get("parameters") or {}).get("max_messages", DEFAULT_MAX_MESSAGES) - me.get("sent_messages", 0),
                )
            return json.dumps({
                "ok": True,
                "group": group,
                "self_id": aid,
                "remaining_messages": remaining,
                "board_message_count": board_count,
                "peers": peers,
                "note": (
                    "If no peers appear yet, sibling sub-agents may still be starting; "
                    "begin your initial analysis and check again shortly."
                    if not peers
                    else ""
                ),
            }, ensure_ascii=False)

        def message_peer(target: str, message: str, wait_for_reply: bool = False, wait_seconds: int = 25) -> str:
            """Send a direct message, critique, or question to another communication-enabled peer in the same group.
            - target: Target sub-agent ID (`sub-...`) or name from `list_peers`.
            - message: Clear, substantive argument, finding, critique, or question (avoid filler pleasantries).
            - wait_for_reply: If True, waits briefly for the peer's direct reply (mutual deadlocks are automatically prevented).
            - wait_seconds: Maximum wait duration when `wait_for_reply=True` (5-60s, default 25)."""
            text = (message or "").strip()
            if not text:
                return json.dumps({"ok": False, "error": "message cannot be empty."}, ensure_ascii=False)
            if runtime["stop"].is_set():
                raise _SubAgentCancelled()

            with self._lock:
                me = self._agents[aid]
                group = me["group"]
                limit = int((me.get("parameters") or {}).get("max_messages", DEFAULT_MAX_MESSAGES))
                if me.get("sent_messages", 0) >= limit:
                    return json.dumps({
                        "ok": False,
                        "error": (
                            f"You reached the inter-agent message limit ({limit}). "
                            "Synthesize the discussion so far and write your final report."
                        ),
                    }, ensure_ascii=False)

                target_rec, err = self._find_target_agent_locked(aid, group, target)
                if err or not target_rec:
                    return json.dumps({"ok": False, "error": err}, ensure_ascii=False)

                target_id = target_rec["id"]
                target_name = target_rec["name"]
                target_status = target_rec.get("status")
                if target_status not in ACTIVE_STATUSES:
                    return json.dumps({
                        "ok": True,
                        "delivered": False,
                        "target_id": target_id,
                        "target_name": target_name,
                        "target_status": target_status,
                        "target_final_output": _truncate(target_rec.get("output", ""), 1500),
                        "note": (
                            "Target sub-agent has already finished and can no longer receive messages; "
                            "you can review its final output above."
                        ),
                    }, ensure_ascii=False)

                now_ts = time.time()
                msg_record = {
                    "time": _now_text(),
                    "timestamp": now_ts,
                    "type": "direct",
                    "group": group,
                    "from_id": aid,
                    "from_name": me["name"],
                    "to_id": target_id,
                    "to_name": target_name,
                    "message": _truncate(text, 2500),
                }
                self._append_room_message_locked(group, msg_record)
                sent_seq = int(msg_record["seq"])
                me["sent_messages"] = me.get("sent_messages", 0) + 1
                me["message_history"].append(msg_record)
                me["updated_at"] = now_ts

                target_rec["received_messages"] = target_rec.get("received_messages", 0) + 1
                target_rec["message_history"].append(msg_record)
                target_rec["updated_at"] = now_ts

                target_rt = self._runtime.get(target_id)
                if target_rt:
                    target_rt["peer_inbox"].append(msg_record)
                    target_rt["peer_event"].set()

                self._save_state_locked()
                self._write_log(me)
                self._write_log(target_rec)
                remaining = max(0, limit - me["sent_messages"])

                if wait_for_reply and self._has_wait_cycle_locked(aid, target_id):
                    pending = [m for m in runtime["peer_inbox"] if m.get("from_id") == target_id]
                    runtime["peer_inbox"] = [m for m in runtime["peer_inbox"] if m.get("from_id") != target_id]
                    return json.dumps({
                        "ok": True,
                        "delivered": True,
                        "target_id": target_id,
                        "target_name": target_name,
                        "remaining_messages": remaining,
                        "deadlock_prevented": True,
                        "incoming_replies": pending,
                        "note": (
                            "The target sub-agent is also waiting for a reply from you (mutual deadlock prevented). "
                            "Read its incoming message and respond, or continue with your work."
                        ),
                    }, ensure_ascii=False)

                if wait_for_reply:
                    runtime["waiting_for"] = target_id
                    runtime["peer_event"].clear()
                    me["current_activity"] = f"waiting for reply from {target_name}"

            print(f"  [subagent:{aid}->{target_id}] ({group}) {text[:100]}", flush=True)

            if not wait_for_reply:
                return json.dumps({
                    "ok": True,
                    "delivered": True,
                    "target_id": target_id,
                    "target_name": target_name,
                    "remaining_messages": remaining,
                }, ensure_ascii=False)

            try:
                duration = max(5, min(60, int(wait_seconds or 25)))
            except (TypeError, ValueError):
                duration = 25
            deadline = time.time() + duration
            received_replies = []
            target_final_output = ""
            try:
                while time.time() < deadline:
                    if runtime["stop"].is_set():
                        raise _SubAgentCancelled()
                    with self._lock:
                        matched = [
                            m for m in runtime["peer_inbox"]
                            if m.get("from_id") == target_id and int(m.get("seq") or 0) > sent_seq
                        ]
                        if matched:
                            matched_seqs = {m.get("seq") for m in matched}
                            runtime["peer_inbox"] = [
                                m for m in runtime["peer_inbox"] if m.get("seq") not in matched_seqs
                            ]
                            received_replies = matched
                            break
                        target_cur = self._agents.get(target_id)
                        if not target_cur or target_cur.get("status") not in ACTIVE_STATUSES:
                            target_final_output = _truncate((target_cur or {}).get("output", ""), 1500)
                            break
                        if self._has_wait_cycle_locked(aid, target_id):
                            break
                    runtime["peer_event"].wait(0.25)
                    runtime["peer_event"].clear()
            finally:
                with self._lock:
                    runtime["waiting_for"] = None
                    if self._agents[aid].get("status") == "running":
                        self._agents[aid]["current_activity"] = "continuing work"

            if received_replies:
                return json.dumps({
                    "ok": True,
                    "delivered": True,
                    "target_id": target_id,
                    "target_name": target_name,
                    "reply_received": True,
                    "replies": [{"time": m["time"], "type": m["type"], "message": m["message"]} for m in received_replies],
                    "remaining_messages": remaining,
                }, ensure_ascii=False)
            if target_final_output:
                return json.dumps({
                    "ok": True,
                    "delivered": True,
                    "target_id": target_id,
                    "target_name": target_name,
                    "reply_received": False,
                    "target_completed": True,
                    "target_final_output": target_final_output,
                    "remaining_messages": remaining,
                }, ensure_ascii=False)
            return json.dumps({
                "ok": True,
                "delivered": True,
                "target_id": target_id,
                "target_name": target_name,
                "reply_received": False,
                "remaining_messages": remaining,
                "note": (
                    f"Message delivered, but no reply arrived within {duration}s; "
                    "continue your own work and check `discussion_board(action='read')` later."
                ),
            }, ensure_ascii=False)

        def discussion_board(action: str = "read", message: str = "") -> str:
            """Read from or post to the shared discussion board for all communication-enabled peers in this group.
            - action: 'read' (read the shared group transcript) or 'write' (broadcast a finding/argument/conclusion).
            - message: Substantive content to share when `action='write'`."""
            op = (action or "read").strip().lower()
            if runtime["stop"].is_set():
                raise _SubAgentCancelled()

            if op == "read":
                with self._lock:
                    me = self._agents[aid]
                    group = me["group"]
                    stream = list(self._rooms.get(group) or [])[-40:]
                    participants = [
                        {"agent_id": rec["id"], "name": rec["name"], "status": rec["status"]}
                        for rec in self._agents.values()
                        if rec.get("allow_communication") and rec.get("group") == group
                    ]
                return json.dumps({
                    "ok": True,
                    "group": group,
                    "participants": participants,
                    "message_count": len(stream),
                    "messages": [
                        {
                            "seq": m.get("seq"),
                            "time": m.get("time"),
                            "type": m.get("type"),
                            "from": f"{m.get('from_name')} ({m.get('from_id')})",
                            "to": "all peers" if m.get("type") == "board" else f"{m.get('to_name')} ({m.get('to_id')})",
                            "message": m.get("message"),
                        }
                        for m in stream
                    ],
                }, ensure_ascii=False)

            if op == "write":
                text = (message or "").strip()
                if not text:
                    return json.dumps({"ok": False, "error": "board message cannot be empty."}, ensure_ascii=False)
                with self._lock:
                    me = self._agents[aid]
                    group = me["group"]
                    limit = int((me.get("parameters") or {}).get("max_messages", DEFAULT_MAX_MESSAGES))
                    if me.get("sent_messages", 0) >= limit:
                        return json.dumps({
                            "ok": False,
                            "error": (
                                f"You reached the inter-agent message limit ({limit}). "
                                "Write your final report and finish."
                            ),
                        }, ensure_ascii=False)
                    now_ts = time.time()
                    msg_record = {
                        "time": _now_text(),
                        "timestamp": now_ts,
                        "type": "board",
                        "group": group,
                        "from_id": aid,
                        "from_name": me["name"],
                        "to_id": "*",
                        "to_name": "all peers",
                        "message": _truncate(text, 2500),
                    }
                    self._append_room_message_locked(group, msg_record)
                    me["sent_messages"] = me.get("sent_messages", 0) + 1
                    me["message_history"].append(msg_record)
                    me["updated_at"] = now_ts

                    notified = []
                    for peer_id, peer_rec in self._agents.items():
                        if peer_id == aid or not peer_rec.get("allow_communication") or peer_rec.get("group") != group:
                            continue
                        if peer_rec.get("status") in ACTIVE_STATUSES:
                            peer_rec["received_messages"] = peer_rec.get("received_messages", 0) + 1
                            peer_rec["message_history"].append(msg_record)
                            peer_rt = self._runtime.get(peer_id)
                            if peer_rt:
                                peer_rt["peer_inbox"].append(msg_record)
                                peer_rt["peer_event"].set()
                            notified.append(peer_rec["name"])
                    self._save_state_locked()
                    self._write_log(me)
                    remaining = max(0, limit - me["sent_messages"])
                print(f"  [subagent:{aid}->board:{group}] {text[:100]}", flush=True)
                return json.dumps({
                    "ok": True,
                    "group": group,
                    "message_seq": msg_record["seq"],
                    "notified_active_peers": notified,
                    "remaining_messages": remaining,
                }, ensure_ascii=False)

            return json.dumps(
                {"ok": False, "error": f"unknown board action: {action!r}. Valid values: read, write"},
                ensure_ascii=False,
            )

        return [list_peers, message_peer, discussion_board]

    def get_discussion(self, group: str = "") -> dict:
        """Inspect inter-agent discussion rooms and chronological transcripts."""
        target_group = (group or "").strip()
        with self._lock:
            if target_group:
                resolved_name = None
                for room_name in self._rooms:
                    if room_name == target_group or _normalize_text(room_name) == _normalize_text(target_group):
                        resolved_name = room_name
                        break
                participants = [
                    {
                        "id": rec["id"],
                        "name": rec["name"],
                        "status": rec["status"],
                        "model": rec["model"],
                        "sent_messages": rec.get("sent_messages", 0),
                        "received_messages": rec.get("received_messages", 0),
                    }
                    for rec in self._agents.values()
                    if rec.get("allow_communication") and _normalize_text(rec.get("group", "")) == _normalize_text(target_group)
                ]
                messages = list(self._rooms.get(resolved_name, [])) if resolved_name else []
                return {
                    "ok": True,
                    "group": resolved_name or target_group,
                    "participants": participants,
                    "message_count": len(messages),
                    "messages": [
                        {
                            "seq": m.get("seq"),
                            "time": m.get("time"),
                            "type": m.get("type"),
                            "from": f"{m.get('from_name')} ({m.get('from_id')})",
                            "to": "all peers" if m.get("type") == "board" else f"{m.get('to_name')} ({m.get('to_id')})",
                            "message": m.get("message"),
                        }
                        for m in messages[-50:]
                    ],
                }
            room_names = sorted(
                set(self._rooms.keys())
                | {rec["group"] for rec in self._agents.values() if rec.get("allow_communication") and rec.get("group")}
            )
            rooms_summary = []
            for room in room_names:
                msgs = self._rooms.get(room) or []
                members = [
                    {"id": rec["id"], "name": rec["name"], "status": rec["status"]}
                    for rec in self._agents.values()
                    if rec.get("allow_communication") and rec.get("group") == room
                ]
                rooms_summary.append({
                    "group": room,
                    "participants": members,
                    "message_count": len(msgs),
                    "recent_messages": [
                        {
                            "seq": m.get("seq"),
                            "time": m.get("time"),
                            "from": m.get("from_name"),
                            "to": "all peers" if m.get("type") == "board" else m.get("to_name"),
                            "message": _truncate(m.get("message", ""), 260),
                        }
                        for m in msgs[-5:]
                    ],
                })
            return {"ok": True, "room_count": len(rooms_summary), "rooms": rooms_summary}

    def _resolve_tools_arg(self, tools) -> tuple[list[str], list[str]]:
        allowed = self.allowed_tool_map()
        if tools is None:
            return [], []
        if isinstance(tools, str):
            raw = tools.strip()
            if not raw:
                return [], []
            if _normalize_text(raw) in ("all", "*"):
                return sorted(allowed.keys()), []
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, list):
                    items = [str(x).strip() for x in parsed if str(x).strip()]
                else:
                    items = [x.strip() for x in raw.replace("\n", ",").split(",") if x.strip()]
            except Exception:
                items = [x.strip() for x in raw.replace("\n", ",").split(",") if x.strip()]
        elif isinstance(tools, (list, tuple, set)):
            items = [str(x).strip() for x in tools if str(x).strip()]
        else:
            items = []

        if any(_normalize_text(item) in ("all", "*") for item in items):
            return sorted(allowed.keys()), []

        granted, rejected = [], []
        for name in items:
            if name in allowed and name not in granted:
                granted.append(name)
            elif name not in granted and name not in rejected:
                rejected.append(name)
        return sorted(granted), rejected

    def start_agent(
        self,
        *,
        task: str,
        name: str = "",
        model: str = DEFAULT_SUBAGENT_MODEL,
        system_prompt: str = "",
        tools=None,
        thinking: str = "medium",
        temperature=None,
        top_p=None,
        top_k=None,
        max_output_tokens=None,
        seed=None,
        stop_sequences=None,
        max_steps: int = DEFAULT_MAX_STEPS,
        allow_communication: bool = False,
        group: str = "",
        max_messages: int = DEFAULT_MAX_MESSAGES,
        chat_id: str = "",
    ) -> dict:
        """Start a new background sub-agent with explicit model, thinking, tool, and communication controls."""
        clean_task = (task or "").strip()
        if not clean_task:
            return {"ok": False, "error": "task (user prompt) cannot be empty."}

        selected_model = resolve_model(model)
        if not selected_model:
            return {
                "ok": False,
                "error": f"invalid model: {model!r}. Choices: {', '.join(SUBAGENT_MODELS.keys())}",
                "models": self.list_models()["models"],
            }
        model_info = SUBAGENT_MODELS[selected_model]

        thinking_key = (thinking or "medium").strip().lower()
        if thinking_key not in THINKING_LEVEL_MAP:
            return {
                "ok": False,
                "error": f"invalid thinking level: {thinking!r}. Values: minimal, low, medium, high",
            }
        thinking_warning = ""
        if thinking_key not in model_info["thinking_levels"]:
            previous = thinking_key
            thinking_key = "low"
            thinking_warning = (
                f"Model {selected_model} adjusted thinking level from '{previous}' to '{thinking_key}'."
            )

        temp_val = None
        if temperature is not None and str(temperature).strip() != "":
            try:
                temp_val = round(max(0.0, min(2.0, float(temperature))), 3)
            except (TypeError, ValueError):
                return {"ok": False, "error": f"invalid temperature: {temperature!r}"}

        top_p_val = None
        if top_p is not None and str(top_p).strip() != "":
            try:
                top_p_val = round(max(0.0, min(1.0, float(top_p))), 3)
            except (TypeError, ValueError):
                return {"ok": False, "error": f"invalid top_p: {top_p!r}"}

        top_k_val = None
        if top_k is not None and str(top_k).strip() != "":
            try:
                top_k_val = max(1, min(100, int(top_k)))
            except (TypeError, ValueError):
                return {"ok": False, "error": f"invalid top_k: {top_k!r}"}

        max_tok_val = DEFAULT_MAX_OUTPUT_TOKENS
        if max_output_tokens is not None and str(max_output_tokens).strip() != "":
            try:
                max_tok_val = max(128, min(MAX_ALLOWED_OUTPUT_TOKENS, int(max_output_tokens)))
            except (TypeError, ValueError):
                return {"ok": False, "error": f"invalid max_output_tokens: {max_output_tokens!r}"}

        seed_val = None
        if seed is not None and str(seed).strip() != "":
            try:
                seed_val = int(seed)
            except (TypeError, ValueError):
                return {"ok": False, "error": f"invalid seed: {seed!r}"}

        stop_list = []
        if stop_sequences:
            if isinstance(stop_sequences, str):
                try:
                    parsed_stops = json.loads(stop_sequences)
                    stop_list = (
                        [str(s) for s in parsed_stops if str(s)]
                        if isinstance(parsed_stops, list)
                        else [s for s in stop_sequences.split(",") if s]
                    )
                except Exception:
                    stop_list = [s for s in stop_sequences.split(",") if s]
            elif isinstance(stop_sequences, (list, tuple)):
                stop_list = [str(s) for s in stop_sequences if str(s)]
            stop_list = stop_list[:5]

        try:
            step_limit = max(1, min(MAX_ALLOWED_STEPS, int(max_steps)))
        except (TypeError, ValueError):
            step_limit = DEFAULT_MAX_STEPS

        comm_enabled = bool(allow_communication)
        room_name = _normalize_group(group) if comm_enabled else ""
        try:
            msg_limit = max(1, min(MAX_ALLOWED_MESSAGES, int(max_messages)))
        except (TypeError, ValueError):
            msg_limit = DEFAULT_MAX_MESSAGES

        granted_tools, rejected_tools = self._resolve_tools_arg(tools)
        if rejected_tools:
            return {
                "ok": False,
                "error": f"Tool(s) blocked or unrecognized for sub-agents: {', '.join(rejected_tools)}",
                "blocked_tools": sorted(SUBAGENT_BLOCKED_TOOLS),
            }

        with self._lock:
            active = [rec for rec in self._agents.values() if rec.get("status") in ACTIVE_STATUSES]
            if len(active) >= MAX_CONCURRENT_SUBAGENTS:
                return {
                    "ok": False,
                    "error": (
                        f"At most {MAX_CONCURRENT_SUBAGENTS} sub-agents can run concurrently. "
                        "Wait for one to finish or cancel an active one first."
                    ),
                    "active_agents": [
                        {"id": a["id"], "name": a["name"], "status": a["status"], "model": a["model"]}
                        for a in active
                    ],
                }

            aid = f"sub-{uuid.uuid4().hex[:6]}"
            clean_name = " ".join((name or "").split()).strip()[:60] or aid
            now_ts = time.time()
            if self.log_dir:
                display_log = (
                    f"{self._log_display_dir}/{aid}.md"
                    if self._log_display_dir
                    else os.path.join(self.log_dir, f"{aid}.md")
                )
            else:
                display_log = ""

            record = {
                "id": aid,
                "name": clean_name,
                "status": "running",
                "model": selected_model,
                "model_tier": model_info["tier"],
                "allow_communication": comm_enabled,
                "group": room_name,
                "sent_messages": 0,
                "received_messages": 0,
                "message_history": [],
                "parameters": {
                    "model": selected_model,
                    "system_prompt": (system_prompt or "").strip(),
                    "task": clean_task,
                    "tools": granted_tools,
                    "thinking": thinking_key,
                    "temperature": temp_val,
                    "top_p": top_p_val,
                    "top_k": top_k_val,
                    "max_output_tokens": max_tok_val,
                    "seed": seed_val,
                    "stop_sequences": stop_list,
                    "max_steps": step_limit,
                    "allow_communication": comm_enabled,
                    "group": room_name,
                    "max_messages": msg_limit if comm_enabled else 0,
                },
                "started_at": now_ts,
                "started_text": _now_text(),
                "updated_at": now_ts,
                "finished_at": None,
                "finished_text": "",
                "turn": 0,
                "step_count": 0,
                "current_activity": "starting",
                "thoughts": [],
                "steps": [],
                "intermediate_outputs": [],
                "question_history": [],
                "pending_question": None,
                "output": "",
                "error": "",
                "cache_enabled": True,
                "active_endpoint": "",
                "tokens": {
                    "input": 0,
                    "cached": 0,
                    "cache_hits": 0,
                    "cache_hit_rate": 0.0,
                    "thinking": 0,
                    "output": 0,
                    "total": 0,
                    "call_count": 0,
                },
                "log_file": display_log,
                "chat_id": str(chat_id or ""),
            }
            runtime = {
                "stop": threading.Event(),
                "reply_event": threading.Event(),
                "reply_text": "",
                "parent_inbox": [],
                "peer_inbox": [],
                "peer_event": threading.Event(),
                "waiting_for": None,
                "active_endpoint": "",
                "thread": None,
            }
            self._agents[aid] = record
            self._runtime[aid] = runtime
            if comm_enabled:
                self._rooms.setdefault(room_name, [])
            self._save_state_locked()
            self._write_log(record)

            worker = threading.Thread(target=self._run_worker, args=(aid,), name=f"subagent-{aid}", daemon=True)
            runtime["thread"] = worker
            worker.start()

        result = {
            "ok": True,
            "agent_id": aid,
            "name": clean_name,
            "model": selected_model,
            "model_tier": model_info["tier"],
            "status": "running",
            "allow_communication": comm_enabled,
            "group": room_name or None,
            "authorized_tool_count": len(granted_tools),
            "authorized_tools": granted_tools,
            "thinking": thinking_key,
            "temperature": temp_val,
            "max_steps": step_limit,
            "cache_enabled": True,
            "log_file": display_log,
            "note": (
                f"Sub-agent started in discussion group '{room_name}' with peer communication enabled "
                "(`list_peers`, `message_peer`, `discussion_board` active). "
                "Inspect peer conversations anytime with `subagent(action='discussion', group=...)`."
                if comm_enabled
                else (
                    "Sub-agent started in isolated background mode. You will be notified automatically "
                    "when it finishes or asks a question; inspect live thoughts, steps, and outputs anytime "
                    "with `subagent(action='status', agent_id=...)`."
                )
            ),
        }
        if thinking_warning:
            result["warning"] = thinking_warning
        return result

    def list_agents(self) -> dict:
        """List all tracked sub-agents ordered newest-first."""
        with self._lock:
            now = time.time()
            items = []
            for record in sorted(self._agents.values(), key=lambda r: float(r.get("started_at") or 0), reverse=True):
                end_ts = record.get("finished_at") or now
                duration = max(0, int(end_ts - float(record.get("started_at") or now)))
                p = record.get("parameters") or {}
                item = {
                    "id": record["id"],
                    "name": record["name"],
                    "status": record["status"],
                    "model": record["model"],
                    "model_tier": record.get("model_tier", ""),
                    "allow_communication": bool(record.get("allow_communication")),
                    "group": record.get("group") or None,
                    "duration_s": duration,
                    "turn": record.get("turn", 0),
                    "step_count": record.get("step_count", 0),
                    "current_activity": record.get("current_activity", ""),
                    "thought_count": len(record.get("thoughts") or []),
                    "tool_count": len(p.get("tools") or []),
                    "thinking": p.get("thinking"),
                    "temperature": p.get("temperature"),
                    "total_tokens": (record.get("tokens") or {}).get("total", 0),
                    "cache_enabled": bool(record.get("cache_enabled", True)),
                    "cache_hit_rate": (record.get("tokens") or {}).get("cache_hit_rate", 0.0),
                    "active_endpoint": record.get("active_endpoint") or None,
                    "used_model": record.get("used_model") or record["model"],
                }
                if record.get("allow_communication"):
                    item["message_count"] = record.get("sent_messages", 0) + record.get("received_messages", 0)
                if record.get("pending_question"):
                    item["pending_question"] = _truncate(record["pending_question"].get("question", ""), 200)
                if record.get("output"):
                    item["output_summary"] = _truncate(record["output"], 220)
                if record.get("error"):
                    item["error"] = _truncate(record["error"], 200)
                items.append(item)
            active_count = sum(1 for item in items if item["status"] in ACTIVE_STATUSES)
            return {
                "ok": True,
                "active_count": active_count,
                "max_concurrent": MAX_CONCURRENT_SUBAGENTS,
                "agents": items,
            }

    def get_status(self, agent_id: str, detail: str = "full") -> dict:
        """Return detailed or summarized status, thoughts, steps, and outputs for a sub-agent."""
        aid = (agent_id or "").strip()
        if not aid:
            return self.list_agents()
        with self._lock:
            record = self._agents.get(aid)
            if not record:
                return {"ok": False, "error": f"Sub-agent not found: {aid}"}
            now = time.time()
            end_ts = record.get("finished_at") or now
            duration = max(0, int(end_ts - float(record.get("started_at") or now)))
            full_mode = (detail or "full").strip().lower() != "summary"
            group = record.get("group") or ""
            out = {
                "ok": True,
                "id": record["id"],
                "name": record["name"],
                "status": record["status"],
                "model": record["model"],
                "model_tier": record.get("model_tier", ""),
                "allow_communication": bool(record.get("allow_communication")),
                "group": group or None,
                "sent_messages": record.get("sent_messages", 0),
                "received_messages": record.get("received_messages", 0),
                "started_at": record.get("started_text"),
                "finished_at": record.get("finished_text") or None,
                "duration_s": duration,
                "turn": record.get("turn", 0),
                "step_count": record.get("step_count", 0),
                "current_activity": record.get("current_activity", ""),
                "parameters": dict(record.get("parameters") or {}),
                "cache_enabled": bool(record.get("cache_enabled", True)),
                "active_endpoint": record.get("active_endpoint") or None,
                "used_model": record.get("used_model") or record["model"],
                "tokens": dict(record.get("tokens") or {}),
                "pending_question": record.get("pending_question"),
                "question_history": list(record.get("question_history") or []),
                "log_file": record.get("log_file", ""),
            }
            if record.get("allow_communication"):
                out["room_message_count"] = len(self._rooms.get(group) or [])
                out["message_history"] = [
                    {
                        "seq": m.get("seq"),
                        "time": m.get("time"),
                        "type": m.get("type"),
                        "from": f"{m.get('from_name')} ({m.get('from_id')})",
                        "to": "all peers" if m.get("type") == "board" else f"{m.get('to_name')} ({m.get('to_id')})",
                        "message": _truncate(m.get("message", ""), 800),
                    }
                    for m in (record.get("message_history") or [])[-20:]
                ]
            if full_mode:
                out["thoughts"] = [
                    {"turn": th["turn"], "time": th["time"], "text": _truncate(th["text"], 2500)}
                    for th in (record.get("thoughts") or [])[-12:]
                ]
                out["steps"] = [
                    {
                        "step": st["step"],
                        "turn": st["turn"],
                        "tool": st["tool"],
                        "args": _truncate(st.get("args", ""), 400),
                        "result": _truncate(st.get("result", ""), 900),
                        "duration_s": st.get("duration_s", 0),
                    }
                    for st in (record.get("steps") or [])[-20:]
                ]
                out["intermediate_outputs"] = [
                    {"turn": c["turn"], "text": _truncate(c["text"], 1000)}
                    for c in (record.get("intermediate_outputs") or [])[-10:]
                ]
                out["output"] = _truncate(record.get("output", ""), 8000)
            else:
                out["thought_count"] = len(record.get("thoughts") or [])
                out["latest_thought"] = (
                    _truncate((record.get("thoughts") or [{}])[-1].get("text", ""), 600)
                    if record.get("thoughts")
                    else ""
                )
                out["recent_steps"] = [
                    {"step": st["step"], "tool": st["tool"], "duration_s": st.get("duration_s", 0)}
                    for st in (record.get("steps") or [])[-5:]
                ]
                out["output"] = _truncate(record.get("output", ""), 2000)
            if record.get("error"):
                out["error"] = record["error"]
            return out

    def reply_to_agent(self, agent_id: str, message: str) -> dict:
        """Answer a sub-agent's pending question or enqueue a steering note for a running sub-agent."""
        aid = (agent_id or "").strip()
        text = (message or "").strip()
        if not aid:
            return {"ok": False, "error": "agent_id is required."}
        if not text:
            return {"ok": False, "error": "message cannot be empty."}
        with self._lock:
            record = self._agents.get(aid)
            runtime = self._runtime.get(aid)
            if not record:
                return {"ok": False, "error": f"Sub-agent not found: {aid}"}
            if record.get("status") not in ACTIVE_STATUSES or not runtime:
                return {"ok": False, "error": f"Sub-agent is no longer active (status: {record.get('status')})."}
            if record.get("status") == "asking" and record.get("pending_question"):
                runtime["reply_text"] = text
                if record["question_history"]:
                    record["question_history"][-1]["reply"] = text
                    record["question_history"][-1]["replied_at"] = _now_text()
                record["pending_question"] = None
                record["status"] = "running"
                record["current_activity"] = "resuming with Sigil's reply"
                record["updated_at"] = time.time()
                self._save_state_locked()
                self._write_log(record)
                runtime["reply_event"].set()
                return {
                    "ok": True,
                    "agent_id": aid,
                    "status": "running",
                    "note": "Answered the sub-agent's pending question; it has resumed execution.",
                }
            runtime["parent_inbox"].append({"time": _now_text(), "message": text})
            record["updated_at"] = time.time()
            self._save_state_locked()
            return {
                "ok": True,
                "agent_id": aid,
                "status": record["status"],
                "note": "Steering note queued for the sub-agent's next step.",
            }

    def cancel_agent(self, agent_id: str) -> dict:
        """Cancel a running or waiting sub-agent and wake any peers waiting on it."""
        aid = (agent_id or "").strip()
        if not aid:
            return {"ok": False, "error": "agent_id is required."}
        with self._lock:
            record = self._agents.get(aid)
            runtime = self._runtime.get(aid)
            if not record:
                return {"ok": False, "error": f"Sub-agent not found: {aid}"}
            if record.get("status") not in ACTIVE_STATUSES:
                return {"ok": False, "error": f"Sub-agent already finished (status: {record.get('status')})."}
            if runtime:
                runtime["stop"].set()
                runtime["reply_event"].set()
                runtime["peer_event"].set()
            record["status"] = "cancelled"
            record["pending_question"] = None
            record["current_activity"] = "cancelled by Sigil"
            record["finished_at"] = time.time()
            record["finished_text"] = _now_text()
            record["updated_at"] = record["finished_at"]
            self._save_state_locked()
            self._write_log(record)
            for other_rt in self._runtime.values():
                if other_rt.get("waiting_for") == aid:
                    other_rt["peer_event"].set()
            return {"ok": True, "agent_id": aid, "name": record["name"], "status": "cancelled"}

    def _build_system_instruction(self, record: dict) -> str:
        """Build a fully static system instruction for optimal automatic prefix caching.
        Dynamic metadata such as timestamps, random agent IDs, and group names go into the first user turn."""
        p = record["parameters"]
        custom = (p.get("system_prompt") or "").strip()
        header = (
            "You are a background sub-agent launched by Sigil.\n"
            "Operating rules:\n"
            "- You cannot communicate directly with the user; all outputs, intermediate notes, and questions go only to Sigil.\n"
            "- Use `ask_parent` only for genuinely important decisions, critical ambiguity, missing information, or required approval; do not ask about minor details you can resolve yourself.\n"
            "- If you create any file, image, or artifact, include its full `/workspace/...` path in your report (nothing is sent directly to the user; Sigil decides what to share).\n"
            "- When your task is complete, summarize your findings, actions taken, and any open issues in a clear, concise report.\n"
        )
        if record.get("allow_communication"):
            header += (
                "\nInter-agent communication and discussion are ENABLED:\n"
                "- Call `list_peers` to inspect other communication-enabled sub-agents in your group (siblings may take a few seconds to appear at startup).\n"
                "- Use `message_peer` to send direct findings, critiques, or questions to a specific peer (set `wait_for_reply=True` when you need a direct answer), and use `discussion_board` (`action='write'` / `'read'`) to share with the whole group or read the full thread.\n"
                "- Keep discussion productive: send messages only for concrete arguments, counterpoints, verification, questions, or consensus; skip filler acknowledgements. Once discussion converges, write your clear final report and finish.\n"
            )
        if custom:
            return f"{header}\n<sigil_instructions>\n{custom}\n</sigil_instructions>"
        return header

    def _build_initial_task_text(self, record: dict) -> str:
        """Place dynamic startup context in the first user message so the system prompt remains cache-stable."""
        p = record["parameters"]
        sections = []
        if self._time_label_provider:
            try:
                ts_label = str(self._time_label_provider() or "").strip()
                if ts_label:
                    sections.append(ts_label)
            except Exception:
                pass
        meta = [f"name: {record['name']}", f"id: {record['id']}"]
        if record.get("allow_communication"):
            meta.append(f"group: {record.get('group', 'general')}")
            meta.append(f"message_quota: {p.get('max_messages', DEFAULT_MAX_MESSAGES)}")
        sections.append(f"[SUB-AGENT IDENTITY | {' | '.join(meta)}]")
        sections.append(p["task"])
        return "\n\n".join(sections)

    def _build_ask_parent_tool(self, aid: str, runtime: dict):
        def ask_parent(question: str, urgency: str = "normal", options: str = "") -> str:
            """Ask the parent coordinator Sigil a question when facing a major decision, critical ambiguity, or missing requirement.
            Execution pauses until Sigil replies; do not use for minor details you can solve independently.
            - question: Clear, specific question for Sigil including why the decision is needed.
            - urgency: 'normal' or 'high'.
            - options: Optional comma-separated candidate choices (e.g. 'option A, option B')."""
            q_text = (question or "").strip()
            if not q_text:
                return "error: question cannot be empty."
            if runtime["stop"].is_set():
                raise _SubAgentCancelled()
            urg = (urgency or "normal").strip().lower()
            urg = "high" if urg in ("high", "urgent") else "normal"
            opts = (options or "").strip()

            with self._lock:
                record = self._agents[aid]
                qid = f"q{len(record['question_history']) + 1}"
                q_record = {
                    "question_id": qid,
                    "time": _now_text(),
                    "question": q_text,
                    "urgency": urg,
                    "options": opts,
                    "reply": None,
                    "replied_at": None,
                }
                record["question_history"].append(q_record)
                record["pending_question"] = q_record
                record["status"] = "asking"
                record["current_activity"] = f"awaiting Sigil's reply: {_truncate(q_text, 90)}"
                record["updated_at"] = time.time()
                runtime["reply_text"] = ""
                runtime["reply_event"].clear()
                self._save_state_locked()
                self._write_log(record)
                chat_id = record.get("chat_id", "")
                name = record["name"]

            print(f"  [subagent:{aid}] ask_parent ({urg}): {q_text[:120]}", flush=True)
            self._push_event({
                "type": "question",
                "agent_id": aid,
                "name": name,
                "chat_id": chat_id,
                "question_id": qid,
                "question": q_text,
                "urgency": urg,
                "options": opts,
            })

            deadline = time.time() + QUESTION_TIMEOUT_SECONDS
            while not runtime["reply_event"].wait(0.5):
                if runtime["stop"].is_set():
                    raise _SubAgentCancelled()
                if time.time() >= deadline:
                    with self._lock:
                        record = self._agents[aid]
                        record["pending_question"] = None
                        record["status"] = "running"
                        record["current_activity"] = "question timed out, continuing"
                        self._save_state_locked()
                    return (
                        "No reply arrived from Sigil before timeout. "
                        "Proceed with the safest reasonable assumption or summarize your findings and finish."
                    )

            if runtime["stop"].is_set():
                raise _SubAgentCancelled()
            return f"Sigil's reply: {runtime['reply_text']}"

        return ask_parent

    def _build_model_config(self, record: dict, tool_list: list | None) -> types.GenerateContentConfig:
        p = record["parameters"]
        cfg_kwargs = {
            "system_instruction": self._build_system_instruction(record),
            "thinking_config": _build_thinking_config(p["thinking"]),
            "max_output_tokens": p["max_output_tokens"],
            "automatic_function_calling": types.AutomaticFunctionCallingConfig(disable=True),
        }
        if tool_list is not None:
            cfg_kwargs["tools"] = tool_list
        if p.get("temperature") is not None:
            cfg_kwargs["temperature"] = p["temperature"]
        if p.get("top_p") is not None:
            cfg_kwargs["top_p"] = p["top_p"]
        if p.get("top_k") is not None:
            cfg_kwargs["top_k"] = p["top_k"]
        if p.get("seed") is not None:
            cfg_kwargs["seed"] = p["seed"]
        if p.get("stop_sequences"):
            cfg_kwargs["stop_sequences"] = p["stop_sequences"]
        return types.GenerateContentConfig(**cfg_kwargs)

    def _process_response_metrics(self, record: dict, response, turn_no: int) -> tuple[str, list[str]]:
        thoughts, texts = [], []
        if response.candidates and response.candidates[0].content and response.candidates[0].content.parts:
            for part in response.candidates[0].content.parts:
                if getattr(part, "thought", False) and part.text:
                    thoughts.append(part.text)
                elif not getattr(part, "thought", False) and part.text:
                    texts.append(part.text)
        merged_thought = "\n".join(thoughts).strip()
        merged_text = "\n".join(texts).strip()
        usage = getattr(response, "usage_metadata", None)
        with self._lock:
            record["turn"] = turn_no
            record["updated_at"] = time.time()
            if merged_thought:
                record["thoughts"].append({"turn": turn_no, "time": _now_text(), "text": merged_thought})
            if usage:
                tk = record["tokens"]
                prompt_toks = int(getattr(usage, "prompt_token_count", 0) or 0)
                cached_toks = int(getattr(usage, "cached_content_token_count", 0) or 0)
                tk["input"] += prompt_toks
                tk["cached"] += cached_toks
                if cached_toks > 0:
                    tk["cache_hits"] = int(tk.get("cache_hits", 0)) + 1
                tk["thinking"] += int(getattr(usage, "thoughts_token_count", 0) or 0)
                tk["output"] += int(getattr(usage, "candidates_token_count", 0) or 0)
                tk["total"] += int(getattr(usage, "total_token_count", 0) or 0)
                tk["call_count"] += 1
                tk["cache_hit_rate"] = round(100.0 * tk["cached"] / tk["input"], 1) if tk["input"] > 0 else 0.0
        return merged_text, thoughts

    def _collect_incoming_notes_locked(self, runtime: dict) -> list[types.Part]:
        parts = []
        if runtime["parent_inbox"]:
            notes = "\n".join(f"[{n['time']}] {n['message']}" for n in runtime["parent_inbox"])
            runtime["parent_inbox"].clear()
            parts.append(types.Part.from_text(text=f"[NEW STEERING NOTE FROM SIGIL]\n{notes}"))
        if runtime["peer_inbox"]:
            lines = []
            for m in runtime["peer_inbox"]:
                label = "DISCUSSION BOARD" if m.get("type") == "board" else "DIRECT MESSAGE"
                lines.append(f"[{label} | {m['time']} | from: {m['from_name']} ({m['from_id']})]\n{m['message']}")
            runtime["peer_inbox"].clear()
            parts.append(types.Part.from_text(text="[INCOMING MESSAGES FROM PEER SUB-AGENTS]\n" + "\n\n".join(lines)))
        return parts

    def _wake_waiting_peers(self, finished_id: str):
        with self._lock:
            for other_rt in self._runtime.values():
                if other_rt.get("waiting_for") == finished_id:
                    other_rt["peer_event"].set()

    def _run_worker(self, aid: str):
        with self._lock:
            record = self._agents[aid]
            runtime = self._runtime[aid]
            p = dict(record["parameters"])
            selected_model = record["model"]
            comm_enabled = bool(record.get("allow_communication"))
        stop = runtime["stop"]

        try:
            allowed_map = self.allowed_tool_map()
            ask_tool = self._build_ask_parent_tool(aid, runtime)
            tool_map = {"ask_parent": ask_tool}
            tool_list = [ask_tool]
            if comm_enabled:
                for peer_tool in self._build_peer_tools(aid, runtime):
                    tool_map[peer_tool.__name__] = peer_tool
                    tool_list.append(peer_tool)
            for tool_name in p["tools"]:
                if tool_name in allowed_map:
                    tool_map[tool_name] = allowed_map[tool_name]
                    tool_list.append(allowed_map[tool_name])

            config = self._build_model_config(record, tool_list)
            contents = [types.UserContent(parts=[types.Part.from_text(text=self._build_initial_task_text(record))])]
            turn_no = 0
            steps_used = 0
            peer_extra_turns = 0
            final_text = ""

            while True:
                if stop.is_set():
                    raise _SubAgentCancelled()
                turn_no += 1
                with self._lock:
                    record["current_activity"] = f"thinking (turn {turn_no})"
                    record["updated_at"] = time.time()

                response, used_ep, used_model = self._call_model(
                    runtime.get("active_model") or selected_model,
                    contents,
                    config,
                    stop,
                    preferred_endpoint=runtime.get("active_endpoint", ""),
                )
                if used_ep:
                    runtime["active_endpoint"] = used_ep
                    runtime["active_model"] = used_model
                    with self._lock:
                        record["active_endpoint"] = used_ep
                        if used_model != selected_model:
                            record["used_model"] = used_model
                if stop.is_set():
                    raise _SubAgentCancelled()

                if response.candidates and response.candidates[0].content:
                    contents.append(response.candidates[0].content)

                text_output, _ = self._process_response_metrics(record, response, turn_no)
                calls = response.function_calls or []

                if not calls:
                    with self._lock:
                        pending_notes = (
                            self._collect_incoming_notes_locked(runtime)
                            if (steps_used < p["max_steps"] and peer_extra_turns < 3)
                            else []
                        )
                    if pending_notes:
                        peer_extra_turns += 1
                        if text_output:
                            with self._lock:
                                record["intermediate_outputs"].append({"turn": turn_no, "text": text_output})
                        pending_notes.append(types.Part.from_text(
                            text="Take the incoming messages above into account; respond if needed or update your final report and finish."
                        ))
                        contents.append(types.UserContent(parts=pending_notes))
                        continue
                    final_text = text_output
                    break

                if text_output:
                    with self._lock:
                        record["intermediate_outputs"].append({"turn": turn_no, "text": text_output})

                if steps_used >= p["max_steps"]:
                    with self._lock:
                        record["current_activity"] = "step limit reached, writing final report"
                    summary_config = config.model_copy(update={
                        "tool_config": types.ToolConfig(
                            function_calling_config=types.FunctionCallingConfig(mode="NONE")
                        )
                    })
                    contents.append(types.UserContent(parts=[types.Part.from_text(
                        text=(
                            "You reached the tool step limit. Without calling any more tools, "
                            "summarize all findings obtained so far and any remaining gaps for Sigil."
                        )
                    )]))
                    final_resp, used_ep, used_model = self._call_model(
                        runtime.get("active_model") or selected_model,
                        contents,
                        summary_config,
                        stop,
                        preferred_endpoint=runtime.get("active_endpoint", ""),
                    )
                    if used_ep:
                        runtime["active_endpoint"] = used_ep
                        runtime["active_model"] = used_model
                        with self._lock:
                            record["active_endpoint"] = used_ep
                            if used_model != selected_model:
                                record["used_model"] = used_model
                    final_text, _ = self._process_response_metrics(record, final_resp, turn_no + 1)
                    break

                response_parts = []
                for call in calls:
                    if stop.is_set():
                        raise _SubAgentCancelled()
                    steps_used += 1
                    tool_name = call.name
                    args = _extra_utils.convert_number_values_for_dict_function_call_args(call.args or {})
                    with self._lock:
                        record["step_count"] = steps_used
                        if tool_name != "ask_parent":
                            record["current_activity"] = f"running tool: {tool_name}"
                        record["updated_at"] = time.time()
                    t0 = time.monotonic()
                    if tool_name not in tool_map:
                        resp_dict = {"error": f"This sub-agent is not authorized to call tool '{tool_name}'."}
                    else:
                        try:
                            val = _extra_utils.invoke_function_from_dict_args(args, tool_map[tool_name])
                            resp_dict = {"result": val}
                        except _SubAgentCancelled:
                            raise
                        except Exception as e:
                            resp_dict = {"error": str(e)}
                    duration_s = round(time.monotonic() - t0, 2)
                    preview = resp_dict.get("result") if "result" in resp_dict else f"ERROR: {resp_dict.get('error')}"
                    with self._lock:
                        record["steps"].append({
                            "step": steps_used,
                            "turn": turn_no,
                            "tool": tool_name,
                            "args": json.dumps(args, ensure_ascii=False)[:600],
                            "result": _truncate(str(preview), 1500),
                            "duration_s": duration_s,
                        })
                        self._save_state_locked()
                        self._write_log(record)

                    part = types.Part.from_function_response(name=tool_name, response=resp_dict)
                    if self._media_attacher:
                        try:
                            self._media_attacher(part)
                        except Exception as e:
                            print(f"[subagent:{aid}] media attachment warning: {e}", flush=True)
                    response_parts.append(part)

                with self._lock:
                    user_parts = self._collect_incoming_notes_locked(runtime)
                step_limit_reached = steps_used >= p["max_steps"]
                if step_limit_reached:
                    user_parts.append(types.Part.from_text(
                        text=(
                            "You reached the tool step limit. Do not call any more tools; "
                            "summarize all results obtained so far for Sigil."
                        )
                    ))
                user_parts.extend(response_parts)
                contents.append(types.UserContent(parts=user_parts))

                if step_limit_reached:
                    with self._lock:
                        record["current_activity"] = "step limit reached, preparing final summary"
                    summary_config = config.model_copy(update={
                        "tool_config": types.ToolConfig(
                            function_calling_config=types.FunctionCallingConfig(mode="NONE")
                        )
                    })
                    final_resp, used_ep, used_model = self._call_model(
                        runtime.get("active_model") or selected_model,
                        contents,
                        summary_config,
                        stop,
                        preferred_endpoint=runtime.get("active_endpoint", ""),
                    )
                    if used_ep:
                        runtime["active_endpoint"] = used_ep
                        runtime["active_model"] = used_model
                        with self._lock:
                            record["active_endpoint"] = used_ep
                            if used_model != selected_model:
                                record["used_model"] = used_model
                    final_text, _ = self._process_response_metrics(record, final_resp, turn_no + 1)
                    break

            with self._lock:
                if record["status"] == "cancelled":
                    return
                record["status"] = "completed"
                record["output"] = final_text or "(empty output)"
                record["pending_question"] = None
                record["current_activity"] = "completed"
                record["finished_at"] = time.time()
                record["finished_text"] = _now_text()
                record["updated_at"] = record["finished_at"]
                elapsed = max(0, int(record["finished_at"] - record["started_at"]))
                total_toks = record["tokens"]["total"]
                cached_toks = record["tokens"].get("cached", 0)
                cache_rate = record["tokens"].get("cache_hit_rate", 0.0)
                final_ep = record.get("active_endpoint") or "-"
                thought_count = len(record["thoughts"])
                log_path = record["log_file"]
                chat_id = record["chat_id"]
                name = record["name"]
                step_count = record["step_count"]
                model_tier = record["model_tier"]
                group_name = record.get("group", "")
                total_msgs = record.get("sent_messages", 0) + record.get("received_messages", 0)
                self._save_state_locked()
                self._write_log(record)

            self._wake_waiting_peers(aid)
            actual_model = record.get("used_model") or selected_model
            model_label = f"{selected_model}->{actual_model}" if actual_model != selected_model else selected_model
            print(
                f"  [subagent:{aid}] completed ({model_label}@{final_ep}, {elapsed}s, {step_count} steps, "
                f"{total_toks} tok, cache={cached_toks}/{cache_rate}%)",
                flush=True,
            )
            self._push_event({
                "type": "finished",
                "agent_id": aid,
                "name": name,
                "model": selected_model,
                "model_tier": model_tier,
                "allow_communication": comm_enabled,
                "group": group_name,
                "message_count": total_msgs,
                "chat_id": chat_id,
                "status": "completed",
                "duration_s": elapsed,
                "step_count": step_count,
                "thought_count": thought_count,
                "total_tokens": total_toks,
                "cached_tokens": cached_toks,
                "cache_hit_rate": cache_rate,
                "active_endpoint": final_ep,
                "log_file": log_path,
                "output": _truncate(final_text or "(empty output)", 4000),
            })

        except _SubAgentCancelled:
            with self._lock:
                record = self._agents.get(aid)
                if record and record["status"] != "cancelled":
                    record["status"] = "cancelled"
                    record["pending_question"] = None
                    record["current_activity"] = "cancelled"
                    record["finished_at"] = time.time()
                    record["finished_text"] = _now_text()
                    self._save_state_locked()
                    self._write_log(record)
            self._wake_waiting_peers(aid)
            print(f"  [subagent:{aid}] cancelled", flush=True)

        except Exception as e:
            err_text = str(e)
            with self._lock:
                record = self._agents[aid]
                if record["status"] == "cancelled":
                    return
                record["status"] = "failed"
                record["error"] = err_text
                record["pending_question"] = None
                record["current_activity"] = f"error: {_truncate(err_text, 90)}"
                record["finished_at"] = time.time()
                record["finished_text"] = _now_text()
                record["updated_at"] = record["finished_at"]
                elapsed = max(0, int(record["finished_at"] - record["started_at"]))
                chat_id = record["chat_id"]
                name = record["name"]
                log_path = record["log_file"]
                self._save_state_locked()
                self._write_log(record)
            self._wake_waiting_peers(aid)
            print(f"  [subagent:{aid}] failed: {err_text}", flush=True)
            self._push_event({
                "type": "finished",
                "agent_id": aid,
                "name": name,
                "model": selected_model,
                "chat_id": chat_id,
                "status": "failed",
                "duration_s": elapsed,
                "error": _truncate(err_text, 1000),
                "log_file": log_path,
            })


def format_event_for_sigil(event: dict) -> str:
    """Format a sub-agent question or completion event into a structured notification for Sigil."""
    if event.get("type") == "question":
        lines = [
            f"[SUB-AGENT QUESTION | id: {event['agent_id']} | name: {event['name']} | urgency: {event.get('urgency', 'normal')}]",
            f"Question: {event.get('question', '')}",
        ]
        if event.get("options"):
            lines.append(f"Suggested options: {event['options']}")
        lines.append(
            "The sub-agent is waiting for your reply. If you can answer directly, call "
            "`subagent(action='reply', agent_id=..., message=...)` without interrupting the user "
            "(you can end the turn silently with `.`). If the user's decision is needed, ask the user "
            "(optionally with `ask_options`) and forward their answer to the sub-agent."
        )
        return "\n".join(lines)

    if event.get("status") == "failed":
        return (
            f"[SUB-AGENT FAILED | id: {event['agent_id']} | name: {event['name']} | "
            f"model: {event.get('model', '')} | duration: {event.get('duration_s', 0)}s]\n"
            f"Error: {event.get('error', '')}\n"
            f"Full log: {event.get('log_file', '')}\n"
            "Inspect details with `subagent(action='status', agent_id=...)`; inform the user or restart if needed."
        )

    group_part = ""
    if event.get("allow_communication"):
        group_part = f" | group: {event.get('group', 'general')} | messages: {event.get('message_count', 0)}"
    discussion_hint = (
        f" You can read the full peer discussion with `subagent(action='discussion', group='{event.get('group', 'general')}')`."
        if event.get("allow_communication")
        else ""
    )
    return (
        f"[SUB-AGENT COMPLETED | id: {event['agent_id']} | name: {event['name']} | "
        f"model: {event.get('model', '')} ({event.get('model_tier', '')}){group_part} | "
        f"duration: {event.get('duration_s', 0)}s | steps: {event.get('step_count', 0)} | "
        f"thoughts: {event.get('thought_count', 0)} | tokens: {event.get('total_tokens', 0)} | "
        f"cache: {event.get('cache_hit_rate', 0.0)}%]\n"
        f"Full log: {event.get('log_file', '')}\n"
        f"Output:\n{event.get('output', '')}\n\n"
        f"If needed, inspect full thoughts and tool steps with `subagent(action='status', agent_id=...)`.{discussion_hint} "
        "Summarize the result for the user in your own voice, or end the turn silently with `.` if no message is needed."
    )
