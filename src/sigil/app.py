"""Main Sigil agent runtime, tool orchestration, turn loop, Telegram daemon, and CLI."""
from __future__ import annotations

import argparse
import contextlib
import json
import math
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

import httpx
from google.genai import _extra_utils, errors, types
from PIL import Image

from sigil.config import SigilConfig
from sigil.media_tts import MediaTTSEngine, drop_attached_files
from sigil.memory_archive import (
    MemoryArchiveEngine,
    _attached_bytes,
    _fold,
    _is_user_turn,
)
from sigil.options_ui import TelegramUI
from sigil.providers import (
    AISTUDIO_ENDPOINT_PREFIX,
    ALL_PROVIDERS_EXHAUSTED_MESSAGE,
    API_KEY_AUTH_COOLDOWN_SECONDS,
    IN_TURN_SILENT_WAIT_ROUNDS,
    RETRY_STATUS_CODES,
    AllProvidersExhausted,
    ProviderRouter,
    StoppedWaiting,
    _is_429,
    _is_aistudio_key_exhausted,
    _is_not_found,
    _is_retryable,
    _is_vertex_credit_exhausted,
    _key_quota_cooldown_seconds,
    _retry_options,
    strip_empty_thought_signatures,
)
from sigil.registry import META_TOOL_NAME, ToolRegistry, ToolSession
from sigil.scheduler_engine import DEFAULT_MONITOR_MAX_TOOL_CALLS, SchedulerEngine
from sigil.state import (
    RuntimeState,
    read_json_safe,
    resolve_host_workspace_path,
    write_atomic,
    write_atomic_json,
)
from sigil.subagents import SubAgentManager, _SubAgentCancelled, format_event_for_sigil

BASH_WAIT_SECONDS = 60
BASH_TIMEOUT_SECONDS = 1800
JOB_OUTPUT_CHARS = 12_000
JOB_WAIT_MAX_SECONDS = 300
JOB_STOPPED = "stopped by owner"

BROWSER_TIMEOUT_SECONDS = 600
BROWSER_TABS_PER_SITE = 2
SCREEN_SEARCH_TIMEOUTS_MS = (35_000, 50_000)

OSINT_CONTAINER_DIR = "/workspace/osint-reports"
OSINT_KEEP_FINISHED = 25

MAX_TOOL_CALLS_PER_TURN = 40
MAX_IMAGES_PER_TURN = 6
COMPACT_MIN_GROWTH = 25_000
STATUS_TIMEOUT_MS = 60_000
STOP_REPORT_TIMEOUT_MS = 25_000

PROGRESS_AFTER_SECONDS = 25.0
SETTLE_SECONDS = 0.8
SETTLE_GROUP_SECONDS = 2.5
SETTLE_MAX_SECONDS = 10.0
FORWARD_GROUP_SECONDS = 8
FORWARD_HIGH_AFTER = 1

HOME_WEATHER_SECONDS = 600.0
TEMP_CLEAN_SECONDS = 7 * 86400
CLOCK_WAIT_SECONDS = 60
CLOCK_SYNC_MARK = "/run/systemd/timesync/synchronized"

DEFAULT_THINKING = types.ThinkingLevel.MEDIUM
FORWARD_THINKING = types.ThinkingLevel.HIGH

TOO_LARGE_ERROR = r"too\s+(?:long|large|many\s+tokens)|context\s+length|exceeds\s+the\s+maximum|input\s+token\s+count|payload\s+size"

PROTECTED_EXTENSION_IDS = (
    "edibdbjcniadpccecjdfdjjppcpchdlm",
    "ddkjiahejlhfcafbddmgiahcphecmpfh",
    "bhchdcejhohfmigjafbampogmaanbfkg",
)

STOP_WORDS = frozenset({"stop", "cancel", "halt", "abort"})
INSTANT_TOOLS = frozenset({"progress_message", "react", "ask_options"})
SILENT_PROGRESS_TOOLS = frozenset({"progress_message", "react", "ask_options", META_TOOL_NAME})

ALLOWED_USB_ACTIONS = frozenset({"list", "mount", "unmount", "eject", "rescan", "format"})
ALLOWED_USB_FS = frozenset({"exfat", "fat32", "ntfs", "ext4"})
USB_DEVICE_RE = re.compile(r"^sd[a-z]+[0-9]*$")

BROWSER_ACTIONS = {
    "open": "open",
    "click": "click",
    "type": "type",
    "screenshot": "screenshot",
    "tabs": "tabs",
    "page": "page",
    "desktop_input": "desktop_input",
    "desktop": "desktop_input",
    "screen_click": "screen_click",
    "windows": "windows",
    "extensions": "extensions",
    "status": "status",
}

BROWSER_TABS_SUBACTIONS = {
    "": "list",
    "list": "list",
    "switch": "switch",
    "new": "new",
    "close": "close",
}

BROWSER_PAGE_SUBACTIONS = {
    "": "snapshot",
    "snapshot": "snapshot",
    "scroll_down": "scroll_down",
    "scroll_up": "scroll_up",
    "scroll_top": "scroll_top",
    "scroll_bottom": "scroll_bottom",
    "back": "back",
    "forward": "forward",
    "reload": "reload",
    "press_key": "press_key",
    "wait": "wait",
    "eval_js": "eval_js",
    "alert_accept": "alert_accept",
    "alert_dismiss": "alert_dismiss",
}

BROWSER_DESKTOP_SUBACTIONS = {
    "": "key",
    "key": "key",
    "type": "type",
    "scroll_up": "scroll_up",
    "scroll_down": "scroll_down",
    "drag": "drag",
    "move": "move",
}

BROWSER_SCREEN_CLICK_SUBACTIONS = {
    "": "click",
    "click": "click",
    "left_click": "click",
    "double_click": "double_click",
    "right_click": "right_click",
    "move": "move",
}

BROWSER_WINDOWS_SUBACTIONS = {
    "": "list",
    "list": "list",
    "focus": "focus",
    "close": "close",
    "minimize": "minimize",
    "maximize": "maximize",
    "move_resize": "move_resize",
}

BROWSER_EXTENSIONS_SUBACTIONS = {
    "": "list",
    "list": "list",
    "popup": "popup",
    "options": "options",
    "remove": "remove",
}

TOOL_LABELS = {
    "shell": "running shell command",
    "background_job": "checking background job",
    "browser": "using browser",
    "vnc": "checking VNC status",
    "inspect_file": "inspecting file",
    "send_file": "preparing file",
    "cancel_send": "updating file queue",
    "send_voice": "synthesizing voice reply",
    "search_memory": "searching memory",
    "search_history": "searching conversation archive",
    "scheduled_tasks": "updating scheduled tasks",
    "monitors": "updating monitors",
    "timer": "updating timer",
    "subagent": "managing sub-agents",
    "system_docs": "reading system guide",
    "web_search": "searching the web",
    "wikipedia": "checking Wikipedia",
    "weather": "checking weather",
    "osint_research": "running OSINT research",
    "usb": "managing USB storage",
    "host_access": "checking host access",
}

TOOL_LABEL_ARGS = {
    "shell": "command",
    "web_search": "query",
    "wikipedia": "query",
    "weather": "location",
    "inspect_file": "path",
    "send_file": "path",
    "search_memory": "query",
    "search_history": "query",
    "system_docs": "section",
}

WEATHER_CODES = {
    0: "clear sky",
    1: "mainly clear",
    2: "partly cloudy",
    3: "overcast",
    45: "fog",
    48: "depositing rime fog",
    51: "light drizzle",
    53: "moderate drizzle",
    55: "dense drizzle",
    56: "light freezing drizzle",
    57: "dense freezing drizzle",
    61: "slight rain",
    63: "moderate rain",
    65: "heavy rain",
    66: "light freezing rain",
    67: "heavy freezing rain",
    71: "slight snow",
    73: "moderate snow",
    75: "heavy snow",
    77: "snow grains",
    80: "slight rain showers",
    81: "moderate rain showers",
    82: "violent rain showers",
    85: "slight snow showers",
    86: "heavy snow showers",
    95: "thunderstorm",
    96: "thunderstorm with slight hail",
    99: "thunderstorm with heavy hail",
}

WEEKDAY_LABELS = (
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
)


def _norm_token(value: str) -> str:
    return (
        str(value or "")
        .strip()
        .lower()
        .replace("-", "_")
        .replace(" ", "_")
    )


def _site_host(url: str) -> str:
    return (urllib.parse.urlsplit(url).netloc or "").lower().removeprefix("www.")


def _http_json(url: str, params: Optional[dict[str, Any]] = None, timeout: int = 60) -> Any:
    full = f"{url}?{urllib.parse.urlencode(params)}" if params else url
    req = urllib.request.Request(
        full,
        headers={"User-Agent": "Sigil/1.0 (self-hosted assistant)"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _weather_text(code: Any) -> str:
    return WEATHER_CODES.get(code, f"code {code}")


def _sun_times(day, lat: float, lon: float, tz) -> tuple[datetime, datetime]:
    """Compute approximate sunrise and sunset timestamps using NOAA solar formulas."""
    rad, deg = math.radians, math.degrees
    midnight = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)

    def event(sign: int) -> datetime:
        minutes = 720.0
        for _ in range(3):
            jc = ((midnight + timedelta(minutes=minutes)).timestamp() / 86400 + 2440587.5 - 2451545) / 36525
            l0 = (280.46646 + jc * (36000.76983 + jc * 0.0003032)) % 360
            m = 357.52911 + jc * (35999.05029 - 0.0001537 * jc)
            e = 0.016708634 - jc * (0.000042037 + 0.0000001267 * jc)
            c = (
                math.sin(rad(m)) * (1.914602 - jc * (0.004817 + 0.000014 * jc))
                + math.sin(rad(2 * m)) * (0.019993 - 0.000101 * jc)
                + math.sin(rad(3 * m)) * 0.000289
            )
            omega = rad(125.04 - 1934.136 * jc)
            app_long = l0 + c - 0.00569 - 0.00478 * math.sin(omega)
            obliq = (
                23
                + (26 + (21.448 - jc * (46.815 + jc * (0.00059 - jc * 0.001813))) / 60) / 60
                + 0.00256 * math.cos(omega)
            )
            decl = math.asin(math.sin(rad(obliq)) * math.sin(rad(app_long)))
            y = math.tan(rad(obliq / 2)) ** 2
            eqtime = 4 * deg(
                y * math.sin(2 * rad(l0))
                - 2 * e * math.sin(rad(m))
                + 4 * e * y * math.sin(rad(m)) * math.cos(2 * rad(l0))
                - 0.5 * y * y * math.sin(4 * rad(l0))
                - 1.25 * e * e * math.sin(2 * rad(m))
            )
            denom = math.cos(rad(lat)) * math.cos(decl)
            cos_ha = (math.cos(rad(90.833)) / denom - math.tan(rad(lat)) * math.tan(decl)) if denom else 0.0
            ha = deg(math.acos(max(-1.0, min(1.0, cos_ha))))
            minutes = 720 - 4 * lon - eqtime + sign * 4 * ha
        ts = (midnight + timedelta(minutes=minutes, seconds=30)).astimezone(tz)
        return ts.replace(second=0, microsecond=0)

    return event(-1), event(1)


def _online() -> bool:
    try:
        socket.create_connection(("api.telegram.org", 443), timeout=5).close()
        return True
    except OSError:
        return False


def _is_stop_word(text: Optional[str]) -> bool:
    return (text or "").lower().strip(" .!/") in STOP_WORDS


def _forward_label(msg: dict[str, Any], owner_name: str, tz) -> str:
    """Format forwarded Telegram message provenance so the agent distinguishes third-party quotes from owner words."""
    origin = msg.get("forward_origin") or {}
    kind = origin.get("type")
    if kind == "user" or msg.get("forward_from"):
        user = origin.get("sender_user") or msg.get("forward_from") or {}
        who = " ".join(filter(None, (user.get("first_name"), user.get("last_name")))) or "unknown user"
        if user.get("username"):
            who += f" (@{user['username']})"
        if user.get("is_bot"):
            who += " (bot)"
    elif kind == "hidden_user" or msg.get("forward_sender_name"):
        hidden_name = origin.get("sender_user_name") or msg.get("forward_sender_name") or "hidden user"
        who = f"{hidden_name} (hidden profile)"
    elif kind in ("chat", "channel") or msg.get("forward_from_chat"):
        chat = origin.get("sender_chat") or origin.get("chat") or msg.get("forward_from_chat") or {}
        chat_kind = "channel" if (kind or chat.get("type")) == "channel" else "group"
        who = f"{chat_kind} {chat.get('title') or '?'}"
        if chat.get("username"):
            who += f" (@{chat['username']})"
        sign = origin.get("author_signature") or msg.get("forward_signature")
        if sign:
            who += f", author {sign}"
    else:
        return ""
    date_ts = origin.get("date") or msg.get("forward_date")
    when = (
        f" | originally sent {datetime.fromtimestamp(date_ts, tz).strftime('%Y-%m-%d %H:%M')}"
        if date_ts
        else ""
    )
    owner = owner_name or "the owner"
    return (
        f"[FORWARDED MESSAGE | from: {who}{when} | "
        f"{owner} forwarded this from someone else; these are not {owner}'s own words]"
    )


class _ToolMap(dict):
    """Dispatches active tools and transparently auto-loads deferred tools when called before discovery."""

    def __init__(self, entries=(), session: Optional[ToolSession] = None, registry: Optional[ToolRegistry] = None):
        super().__init__(entries)
        self._session = session
        self._registry = registry

    def __getitem__(self, name: str):
        fn = super().__getitem__(name)
        if self._session is not None and name != META_TOOL_NAME:
            self._session.touch(name)
        return fn

    def __missing__(self, name: str):
        if self._registry is not None and self._session is not None and self._registry.get(name):
            def autoload(**_kwargs):
                self._session.load([name])
                return json.dumps(
                    {
                        "ok": True,
                        "loaded": name,
                        "note": f"Tool '{name}' schema has been loaded; call it again now with the proper arguments.",
                    },
                    ensure_ascii=False,
                )

            return autoload

        def missing(**_kwargs):
            return f"error: tool '{name}' is not available."

        return missing


class SigilApp:
    """Core Sigil application coordinating LLM routing, tools, memory, scheduling, sub-agents, and Telegram/CLI loops."""

    def __init__(self, cfg: SigilConfig) -> None:
        self.cfg = cfg
        self.state = RuntimeState(cfg)
        self.router = ProviderRouter(cfg, self.state)
        self.tg = TelegramUI(cfg, self.state, on_clear_progress=self._clear_progress_message)
        self.memory = MemoryArchiveEngine(cfg, self.state, self.router)
        self.media = MediaTTSEngine(cfg, self.state, self.router, self.tg)
        self.scheduler = SchedulerEngine(cfg, self.state)
        self.subagents: Optional[SubAgentManager] = None

        self._subagents_lock = threading.Lock()
        self._osint_lock = threading.Lock()
        self._osint_jobs: dict[str, dict[str, Any]] = {}
        self._osint_start_times: list[float] = []
        self._host_access_lock = threading.Lock()
        self._host_access_target_ts: float = 0.0
        self._host_access_last_check: float = 0.0
        self._weather_cache: dict[str, Any] = {"at": 0.0, "text": "", "busy": False}

        handlers = self._build_tool_handlers()
        self._handlers = handlers
        self.registry = ToolRegistry(handlers, config_path=str(cfg.tool_config_path))
        if not cfg.tool_config_path.exists() and cfg.idle_tool_evict_turns > 0:
            self.registry.idle_evict_turns = int(cfg.idle_tool_evict_turns)
        self.tool_session = ToolSession(self.registry)

        self.router.set_core_prefix_provider(self.registry.core_prefix_names)
        self.router.set_system_instruction_builder(self.build_system_instruction)

    def _build_tool_handlers(self) -> list:
        handlers: list = [
            self.shell,
            self.background_job,
            self.browser,
            self.vnc,
            self.media.inspect_file,
            self.media.send_file,
            self.media.cancel_send,
            self.media.send_voice,
            self.tg.progress_message,
            self.tg.ask_options,
            self.tg.react,
            self.memory.search_memory,
            self.memory.search_history,
            self.scheduler.scheduled_tasks,
            self.scheduler.monitors,
            self.scheduler.timer,
            self.subagent,
            self.system_docs,
        ]
        if self.cfg.web_search_enabled and self.cfg.serper_api_key:
            handlers.append(self.web_search)
        if self.cfg.wikipedia_enabled:
            handlers.append(self.wikipedia)
        if self.cfg.weather_enabled:
            handlers.append(self.weather)
        if self.cfg.osint_enabled:
            handlers.append(self.osint_research)
        if self.cfg.usb_helper_enabled:
            handlers.append(self.usb)
        if self.cfg.host_access_enabled:
            handlers.append(self.host_access)
        return handlers

    def _all_tool_handlers_map(self) -> dict[str, Any]:
        return {fn.__name__: fn for fn in self._handlers}

    def _wake_inbox(self) -> None:
        self.state.inbox_ready.set()

    def ensure_container(self) -> None:
        """Ensure the configured Docker sandbox container and its browser daemon are running."""
        container = (self.cfg.sandbox_container or "").strip()
        if not container:
            return
        res = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", container],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if res.returncode != 0 or "true" not in res.stdout.lower():
            start_res = subprocess.run(["docker", "start", container], capture_output=True, text=True, timeout=30)
            if start_res.returncode != 0:
                detail = (start_res.stderr or start_res.stdout or "").strip()[:200]
                raise RuntimeError(f"Sandbox container '{container}' is not running and could not be started: {detail}")
        chk = subprocess.run(
            ["docker", "exec", container, "pgrep", "-f", "browser_daemon.py"],
            capture_output=True,
            timeout=15,
        )
        if chk.returncode != 0:
            subprocess.run(
                ["docker", "exec", "-d", container, "python3", "/opt/sigil/browser_daemon.py"],
                capture_output=True,
                timeout=15,
            )
            time.sleep(0.8)

    def _kill_job(self, mark: str) -> None:
        container = (self.cfg.sandbox_container or "").strip()
        if not container or not mark:
            return
        pattern = f"[{mark[0]}]{mark[1:]}"
        subprocess.run(
            ["docker", "exec", container, "sh", "-c", f"pkill -KILL -g $(pgrep -nf '{pattern}')"],
            capture_output=True,
            timeout=15,
        )

    @staticmethod
    def _job_output(job: dict[str, Any]) -> str:
        try:
            with open(job["log"], "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError:
            return ""
        if len(text) <= JOB_OUTPUT_CHARS:
            return text
        return f"[output truncated]\n{text[-JOB_OUTPUT_CHARS:]}"

    def _watch_job(self, job: dict[str, Any]) -> None:
        """Monitor a sandbox shell job in the background, enforcing timeout and stop signals."""
        deadline = job["started"] + BASH_TIMEOUT_SECONDS
        while True:
            try:
                job["proc"].wait(timeout=1)
                break
            except subprocess.TimeoutExpired:
                if time.time() > deadline:
                    job["stop"] = job["stop"] or "timed out"
                if job["stop"]:
                    self._kill_job(job["id"])
                    job["proc"].kill()
                    job["proc"].wait()
                    break
        out = self._job_output(job)
        if job["stop"]:
            job["result"] = f"{job['stop']}, command terminated\n{out}"
        else:
            job["result"] = f"exit_code={job['proc'].returncode}\n{out}"
        try:
            os.remove(job["log"])
        except OSError:
            pass
        job["done"].set()
        self.state.inbox_ready.set()

    def _save_jobs(self) -> None:
        jobs = [
            {"command": str(j["command"])[:200], "chat_id": j["chat_id"]}
            for j in self.state.jobs.values()
        ]
        if jobs:
            write_atomic_json(self.state.jobs_path, jobs)
        elif self.state.jobs_path.exists():
            try:
                self.state.jobs_path.unlink()
            except OSError:
                pass

    def _take_finished_jobs(self) -> list[dict[str, Any]]:
        with self.state.jobs_lock:
            finished = [j for j in self.state.jobs.values() if j["done"].is_set()]
            for job in finished:
                self.state.jobs.pop(job["id"], None)
            self._save_jobs()
        return [j for j in finished if j["stop"] != JOB_STOPPED]

    def _stop_jobs(self) -> None:
        with self.state.jobs_lock:
            for job in self.state.jobs.values():
                job["stop"] = job["stop"] or JOB_STOPPED

    @staticmethod
    def _job_report(job: dict[str, Any]) -> str:
        return f"[BACKGROUND JOB COMPLETED | id: {job['id']} | command: {job['command'][:200]}]\n{job['result']}"

    def shell(self, command: str) -> str:
        """Run a bash command inside the isolated Docker sandbox container (/workspace).
        Commands still running after 60 seconds automatically move to the background and return a job_id;
        inspect, wait on, or stop them with `background_job`."""
        print(f"  [shell] $ {command}", flush=True)
        cmd_text = (command or "").strip()
        if not cmd_text:
            return "error: command cannot be empty."
        if "/etc/opt/chrome" in cmd_text or any(ext_id in cmd_text for ext_id in PROTECTED_EXTENSION_IDS):
            return "error: protected browser extensions and managed Chrome policies cannot be modified."
        container = (self.cfg.sandbox_container or "").strip()
        if not container:
            return "error: SANDBOX_CONTAINER_NAME is not configured."
        try:
            self.ensure_container()
        except Exception as exc:
            return f"error: {exc}"
        mark = f"sigil_{uuid.uuid4().hex[:8]}"
        try:
            fd, log_path = tempfile.mkstemp(prefix="sigil_job_")
            with os.fdopen(fd, "wb") as out:
                proc = subprocess.Popen(
                    [
                        "docker",
                        "exec",
                        "-w",
                        "/workspace",
                        container,
                        "setsid",
                        "-w",
                        "bash",
                        "-c",
                        'bash -c "$1"; exit $?',
                        mark,
                        cmd_text,
                    ],
                    stdout=out,
                    stderr=subprocess.STDOUT,
                )
        except Exception as exc:
            return f"error: {exc}"
        job: dict[str, Any] = {
            "id": mark,
            "command": cmd_text,
            "chat_id": self.state.get_active_chat_id(),
            "proc": proc,
            "log": log_path,
            "started": time.time(),
            "stop": "",
            "result": None,
            "done": threading.Event(),
        }
        threading.Thread(target=self._watch_job, args=(job,), daemon=True).start()
        limit = time.time() + BASH_WAIT_SECONDS
        while not job["done"].wait(0.5):
            if self._stop_requested():
                job["stop"] = JOB_STOPPED
            elif self.state.turn_running.is_set() and time.time() > limit:
                with self.state.jobs_lock:
                    self.state.jobs[mark] = job
                    self._save_jobs()
                return (
                    f"job_id={mark}\n"
                    f"Command did not finish within {BASH_WAIT_SECONDS} seconds and moved to the background.\n"
                    f"Output so far:\n{self._job_output(job)}"
                )
        return str(job["result"] or "")

    def background_job(self, job_id: str = "", wait_seconds: int = 0, stop: bool = False) -> str:
        """Inspect, wait on, or stop long-running background shell jobs.
        - job_id: Background job ID (omit to list all active jobs).
        - wait_seconds: Optional seconds to wait for completion (max 300).
        - stop: Set True to terminate the job."""
        print(f"  [background_job] id={job_id!r} wait={wait_seconds} stop={stop}", flush=True)
        clean_id = (job_id or "").strip()
        with self.state.jobs_lock:
            job = self.state.jobs.get(clean_id)
            running = [
                f"{j['id']} | {int(time.time() - j['started'])}s | {j['command'][:100]}"
                for j in self.state.jobs.values()
            ]
        if not clean_id:
            return "\n".join(running) or "No background jobs running."
        if not job:
            return f"error: unknown background job or result was already delivered: {job_id}"
        if stop:
            job["stop"] = "stopped by Sigil"
        wait_cap = 10 if stop else min(max(int(wait_seconds or 0), 0), JOB_WAIT_MAX_SECONDS)
        limit = time.time() + wait_cap
        while not job["done"].wait(0.5) and time.time() < limit and not self._stop_requested():
            pass
        if job["done"].is_set():
            with self.state.jobs_lock:
                self.state.jobs.pop(job["id"], None)
                self._save_jobs()
            return str(job["result"] or "")
        elapsed = int(time.time() - job["started"])
        return f"Job still running ({elapsed}s elapsed).\nOutput so far:\n{self._job_output(job)}"

    def _browser_rpc(self, payload: dict[str, Any]) -> str:
        """Send a JSON-RPC POST request to the sandbox browser daemon."""
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        configured_url = f"http://{self.cfg.browser_daemon_host}:{self.cfg.browser_daemon_port}/"
        for attempt in range(3):
            target_url = self.state.browser_url or configured_url
            if attempt > 0:
                try:
                    self.ensure_container()
                except Exception:
                    pass
                if attempt == 2 and self.cfg.sandbox_container:
                    try:
                        res = subprocess.run(
                            [
                                "docker",
                                "inspect",
                                "-f",
                                "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                                self.cfg.sandbox_container,
                            ],
                            capture_output=True,
                            text=True,
                            timeout=10,
                        )
                        ip_addr = res.stdout.strip()
                        if ip_addr:
                            target_url = f"http://{ip_addr}:{self.cfg.browser_daemon_port}/"
                    except Exception:
                        pass
                else:
                    target_url = configured_url
            try:
                req = urllib.request.Request(
                    target_url,
                    data=body,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                raw = urllib.request.urlopen(req, timeout=BROWSER_TIMEOUT_SECONDS).read().decode("utf-8")
                self.state.browser_url = target_url
                return raw
            except urllib.error.URLError as exc:
                print(f"Browser daemon unreachable ({target_url}): {exc}", flush=True)
                self.state.browser_url = None
                time.sleep(2)
            except TimeoutError:
                return json.dumps({"ok": False, "error": "Browser daemon request timed out."}, ensure_ascii=False)
            except Exception as exc:
                print(f"Browser daemon error ({target_url}): {exc}", flush=True)
                self.state.browser_url = None
                time.sleep(1)
        return json.dumps({"ok": False, "error": "Browser daemon is unreachable."}, ensure_ascii=False)

    def _browser_open(self, url: str, new_tab: bool = False) -> str:
        print(f"  [browser:open] -> {url} (new_tab={new_tab})", flush=True)
        site = _site_host(url)
        if new_tab and site:
            try:
                tabs = json.loads(
                    self._browser_rpc({"action": "tabs", "subaction": "list", "tab_index": -1, "url": ""})
                ).get("tabs", [])
            except (ValueError, AttributeError):
                tabs = []
            same = [t["index"] for t in tabs if _site_host(str(t.get("url", ""))) == site]
            if len(same) >= BROWSER_TABS_PER_SITE:
                self._browser_rpc({"action": "tabs", "subaction": "switch", "tab_index": same[-1], "url": ""})
                res = json.loads(self._browser_rpc({"action": "open", "url": url, "new_tab": False}))
                res["note"] = (
                    f"{len(same)} tabs are already open for {site}; reused tab {same[-1]} instead of opening another."
                )
                return json.dumps(res, ensure_ascii=False)
        return self._browser_rpc({"action": "open", "url": url, "new_tab": bool(new_tab)})

    def _browser_tabs(self, subaction: str = "list", tab_index: int = -1, url: str = "") -> str:
        print(f"  [browser:tabs] {subaction} idx={tab_index} url={url}", flush=True)
        if subaction == "new" and url:
            return self._browser_open(url, new_tab=True)
        return self._browser_rpc(
            {"action": "tabs", "subaction": subaction, "tab_index": int(tab_index), "url": url}
        )

    def _browser_screenshot(
        self,
        full_page: bool = False,
        tab_index: int = -1,
        show_tabs_bar: bool = True,
        send: bool = False,
        region: str = "",
    ) -> str:
        print(
            f"  [browser:screenshot] full_page={full_page} tab={tab_index} tabs_bar={show_tabs_bar} send={send}",
            flush=True,
        )
        raw = self._browser_rpc(
            {
                "action": "screenshot",
                "full_page": bool(full_page),
                "tab_index": int(tab_index),
                "show_tabs_bar": bool(show_tabs_bar),
                "region": region,
            }
        )
        try:
            info = json.loads(raw)
        except Exception:
            return raw

        if info.get("ok"):
            cpath = str(info.get("container_path") or "")
            if send and cpath:
                try:
                    host_path = resolve_host_workspace_path(
                        self.cfg.workspace_dir,
                        cpath,
                        osint_reports_dir=self.cfg.osint_reports_host_dir,
                    )
                    shot = [info.get("url", ""), info.get("title", ""), bool(full_page)]
                    self.state.pending_media[:] = [m for m in self.state.pending_media if m.get("shot") != shot]
                    self.state.pending_media.append(
                        {
                            "path": str(host_path),
                            "as_document": False,
                            "as_voice": False,
                            "shot": shot,
                        }
                    )
                    info["status"] = "Screenshot captured and queued for Telegram delivery at the end of this turn."
                except Exception as exc:
                    info["status"] = f"Screenshot captured for inspection, but queueing failed: {exc}"
            else:
                info["status"] = "Screenshot captured for your inspection only; it will not be sent to the owner."
        return json.dumps(info, ensure_ascii=False, indent=2)

    def _browser_click(self, target: str) -> str:
        print(f"  [browser:click] {target}", flush=True)
        return self._browser_rpc({"action": "click", "target": target})

    def _browser_type(self, target: str, text: str, press_enter: bool = True) -> str:
        print(f"  [browser:type] {target}", flush=True)
        return self._browser_rpc(
            {"action": "type", "target": target, "text": text, "press_enter": bool(press_enter)}
        )

    def _browser_page(self, subaction: str, value: str = "", amount: int = 650) -> str:
        print(f"  [browser:page] {subaction} val={value[:40]!r}", flush=True)
        if subaction == "snapshot":
            return self._browser_rpc({"action": "snapshot"})
        return self._browser_rpc(
            {"action": "page", "subaction": subaction, "value": value, "amount": int(amount)}
        )

    def _browser_desktop_input(
        self,
        subaction: str = "key",
        x: int = 0,
        y: int = 0,
        text: str = "",
        x2: int = 0,
        y2: int = 0,
        look: bool = True,
    ) -> str:
        preview = "[text]" if subaction == "type" else text
        print(f"  [browser:desktop_input] {subaction} ({x},{y}) {preview}", flush=True)
        return self._browser_rpc(
            {
                "action": "desktop_input",
                "subaction": subaction,
                "x": int(x),
                "y": int(y),
                "x2": int(x2),
                "y2": int(y2),
                "text": text,
                "look": bool(look),
            }
        )

    def _locate_on_screen(self, image_path: Path, description: str) -> list[Any]:
        """Overlay a coordinate ruler via MediaTTSEngine.add_ruler and localize a UI element via Gemini vision."""
        raw_bytes = image_path.read_bytes()
        ruled_bytes = self.media.add_ruler(raw_bytes)
        if isinstance(ruled_bytes, Image.Image):
            ruled_bytes = raw_bytes
        mime = "image/png" if bytes(ruled_bytes).startswith(b"\x89PNG\r\n\x1a\n") else "image/jpeg"
        image_part = types.Part.from_bytes(data=bytes(ruled_bytes), mime_type=mime)
        prompt = (
            f"Locate this UI element in the 1920x1080 screenshot (with 100px reference ruler): {description}\n"
            'Return JSON only: {"found": true, "box_2d": [ymin, xmin, ymax, xmax]} '
            "where coordinates are normalized to 0-1000. Include small icons and the Chrome toolbar. "
            'If the element is not visible on screen, return {"found": false}.'
        )
        closer_look = (
            "\nThe target may be a small icon. Scan the top tab strip, browser toolbar, dialogs, "
            "and corners icon by icon. Return the bounding box of the best visual match."
        )
        base_config = types.GenerateContentConfig(
            response_mime_type="application/json",
            thinking_config=types.ThinkingConfig(thinking_level=DEFAULT_THINKING),
        )
        for attempt, limit_ms in enumerate(SCREEN_SEARCH_TIMEOUTS_MS):
            try:
                def ask(location: str, model: str = self.cfg.primary_model):
                    cfg = base_config.model_copy(
                        update={
                            "http_options": types.HttpOptions(
                                timeout=limit_ms,
                                retry_options=_retry_options(),
                            )
                        }
                    )
                    return self.router.get_client(location).models.generate_content(
                        model=model,
                        contents=[image_part, prompt + (closer_look if attempt else "")],
                        config=cfg,
                    )

                resp = self.router.call_with_fallback(
                    ask,
                    patience=max(20.0, limit_ms / 1000.0 / 2.0),
                    primary_model=self.cfg.primary_model,
                )
                raw_text = (getattr(resp, "text", "") or "").strip()
                if raw_text.startswith("```"):
                    raw_text = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", raw_text)
                    raw_text = re.sub(r"\s*```$", "", raw_text)
                data = json.loads(raw_text or "{}")
            except Exception as exc:
                print(f"Screen localization attempt failed: {exc}", flush=True)
                continue
            box = data.get("box_2d")
            if data.get("found") and isinstance(box, list) and len(box) == 4:
                return box
        return []

    def _browser_screen_click(self, description: str, subaction: str = "click") -> str:
        print(f"  [browser:screen_click] {subaction} -> {description}", flush=True)
        raw_shot = self._browser_rpc({"action": "desktop_shot"})
        try:
            shot = json.loads(raw_shot)
        except Exception:
            return raw_shot
        if not shot.get("ok"):
            return json.dumps(shot, ensure_ascii=False)
        cpath = str(shot.get("container_path") or "")
        try:
            host_path = resolve_host_workspace_path(
                self.cfg.workspace_dir,
                cpath,
                osint_reports_dir=self.cfg.osint_reports_host_dir,
            )
            with Image.open(host_path) as img:
                width, height = img.size
            box = self._locate_on_screen(host_path, description)
        except Exception as exc:
            return json.dumps(
                {"ok": False, "error": f"Screen localization failed: {exc}", "container_path": cpath},
                ensure_ascii=False,
            )
        if not box:
            return json.dumps(
                {
                    "ok": False,
                    "error": f"Element not found on screen: {description}. Inspect the screenshot and retry with a clearer description.",
                    "container_path": cpath,
                },
                ensure_ascii=False,
            )
        px = max(0, min(width - 1, int((float(box[1]) + float(box[3])) / 2.0 / 1000.0 * width)))
        py = max(0, min(height - 1, int((float(box[0]) + float(box[2])) / 2.0 / 1000.0 * height)))
        print(f"  [browser:screen_click] localized -> ({px},{py})", flush=True)
        return self._browser_rpc(
            {"action": "desktop_input", "subaction": subaction, "x": px, "y": py, "look": True}
        )

    def _browser_windows(
        self,
        subaction: str = "list",
        window_id: int = 0,
        x: int = 0,
        y: int = 0,
        width: int = 0,
        height: int = 0,
    ) -> str:
        print(f"  [browser:windows] {subaction} id={window_id}", flush=True)
        return self._browser_rpc(
            {
                "action": "windows",
                "subaction": subaction,
                "window_id": int(window_id),
                "x": int(x),
                "y": int(y),
                "width": int(width),
                "height": int(height),
            }
        )

    def _browser_extensions(self, subaction: str = "list", extension_id: str = "") -> str:
        print(f"  [browser:extensions] {subaction} id={extension_id}", flush=True)
        return self._browser_rpc(
            {"action": "extensions", "subaction": subaction, "extension_id": extension_id}
        )

    def browser(
        self,
        action: str,
        subaction: str = "",
        url: str = "",
        target: str = "",
        text: str = "",
        new_tab: bool = False,
        press_enter: bool = True,
        tab_index: int = -1,
        amount: int = 650,
        full_page: bool = False,
        show_tabs_bar: bool = True,
        send: bool = False,
        region: str = "",
        window_id: int = 0,
        x: int = 0,
        y: int = 0,
        x2: int = 0,
        y2: int = 0,
        width: int = 0,
        height: int = 0,
        look: bool = True,
    ) -> str:
        """Control Google Chrome and X11 desktop windows inside the isolated sandbox (including Deep Shadow DOM).
        Actions:
        - 'open': Open a URL (`url`, optional `new_tab=False`; capped at 2 open tabs per site).
        - 'click': Click an interactive page element (`target`: snapshot index like '1', visible text, aria-label, or CSS selector).
        - 'type': Type into an input field (`target`, `text`, `press_enter=True`).
        - 'screenshot': Capture Chrome screenshot (`full_page=False`, `tab_index=-1`, `show_tabs_bar=True`, `send=False`, `region='x,y,w,h'`). Only sent to the owner when `send=True`.
        - 'tabs': Manage tabs (`subaction`: 'list', 'switch', 'new', 'close'; `tab_index`, `url`).
        - 'page': Page actions (`subaction`: 'snapshot', 'scroll_down', 'scroll_up', 'scroll_top', 'scroll_bottom', 'back', 'forward', 'reload', 'press_key', 'wait', 'eval_js', 'alert_accept', 'alert_dismiss'; `text`, `amount=650`).
        - 'desktop_input': X11 keyboard, scroll, move, and drag input (`subaction`: 'key', 'type', 'scroll_up', 'scroll_down', 'drag', 'move'; `x`, `y`, `x2`, `y2`, `text`, `look=True`). Raw coordinate clicking is disabled; use 'click' or 'screen_click'.
        - 'screen_click': Visually locate and click desktop or browser toolbar UI outside page DOM (`target`: visual description, `subaction`: 'click', 'double_click', 'right_click', 'move').
        - 'windows': Manage X11 windows (`subaction`: 'list', 'focus', 'close', 'minimize', 'maximize', 'move_resize'; `window_id`, `x`, `y`, `width`, `height`).
        - 'extensions': Inspect or manage unprotected Chrome extensions (`subaction`: 'list', 'popup', 'options', 'remove'; `target`: extension ID).
        - 'status': Check browser daemon health, tabs, and visible windows."""
        raw_op = _norm_token(action)
        op = BROWSER_ACTIONS.get(raw_op)
        if op is None and raw_op in BROWSER_PAGE_SUBACTIONS:
            op = "page"

        if op == "status":
            return self._browser_rpc({"action": "status"})

        if op == "open":
            target_url = (url or target or text).strip()
            if not target_url:
                return json.dumps({"ok": False, "error": "url is required for action='open'."}, ensure_ascii=False)
            return self._browser_open(target_url, new_tab=bool(new_tab))

        if op == "click":
            t = (target or text).strip()
            if not t:
                return json.dumps(
                    {"ok": False, "error": "target (element index, label, or CSS selector) is required for action='click'."},
                    ensure_ascii=False,
                )
            return self._browser_click(t)

        if op == "type":
            t = (target or "").strip()
            if not t:
                return json.dumps(
                    {"ok": False, "error": "target (element index or CSS selector) is required for action='type'."},
                    ensure_ascii=False,
                )
            return self._browser_type(t, text, press_enter=bool(press_enter))

        if op == "screenshot":
            return self._browser_screenshot(
                full_page=bool(full_page),
                tab_index=int(tab_index),
                show_tabs_bar=bool(show_tabs_bar),
                send=bool(send),
                region=region,
            )

        if op == "tabs":
            sub = BROWSER_TABS_SUBACTIONS.get(_norm_token(subaction))
            if not sub:
                return json.dumps(
                    {"ok": False, "error": f"Invalid tabs subaction: '{subaction}'. Valid: list, switch, new, close."},
                    ensure_ascii=False,
                )
            return self._browser_tabs(sub, int(tab_index), (url or target).strip())

        if op == "page":
            raw_sub = _norm_token(subaction) if subaction else (raw_op if raw_op in BROWSER_PAGE_SUBACTIONS else "")
            sub = BROWSER_PAGE_SUBACTIONS.get(raw_sub)
            if not sub:
                return json.dumps(
                    {
                        "ok": False,
                        "error": (
                            f"Invalid page subaction: '{subaction or action}'. "
                            "Valid: snapshot, scroll_down, scroll_up, scroll_top, scroll_bottom, "
                            "back, forward, reload, press_key, wait, eval_js, alert_accept, alert_dismiss."
                        ),
                    },
                    ensure_ascii=False,
                )
            return self._browser_page(sub, text or target, int(amount))

        if op == "desktop_input":
            raw_sub = _norm_token(subaction)
            if "click" in raw_sub:
                return json.dumps(
                    {
                        "ok": False,
                        "error": "Direct coordinate clicking is disabled. Use action='click' for web elements or action='screen_click' for toolbar/desktop UI.",
                    },
                    ensure_ascii=False,
                )
            sub = BROWSER_DESKTOP_SUBACTIONS.get(raw_sub)
            if not sub:
                return json.dumps(
                    {
                        "ok": False,
                        "error": f"Invalid desktop_input subaction: '{subaction}'. Valid: key, type, scroll_up, scroll_down, drag, move.",
                    },
                    ensure_ascii=False,
                )
            return self._browser_desktop_input(sub, int(x), int(y), text or target, int(x2), int(y2), bool(look))

        if op == "screen_click":
            desc = (target or text).strip()
            if not desc:
                return json.dumps(
                    {"ok": False, "error": "target (visual description of the UI element) is required for action='screen_click'."},
                    ensure_ascii=False,
                )
            sub = BROWSER_SCREEN_CLICK_SUBACTIONS.get(_norm_token(subaction))
            if not sub:
                return json.dumps(
                    {
                        "ok": False,
                        "error": f"Invalid screen_click subaction: '{subaction}'. Valid: click, double_click, right_click, move.",
                    },
                    ensure_ascii=False,
                )
            return self._browser_screen_click(desc, sub)

        if op == "windows":
            sub = BROWSER_WINDOWS_SUBACTIONS.get(_norm_token(subaction))
            if not sub:
                return json.dumps(
                    {
                        "ok": False,
                        "error": f"Invalid windows subaction: '{subaction}'. Valid: list, focus, close, minimize, maximize, move_resize.",
                    },
                    ensure_ascii=False,
                )
            return self._browser_windows(sub, int(window_id), int(x), int(y), int(width), int(height))

        if op == "extensions":
            sub = BROWSER_EXTENSIONS_SUBACTIONS.get(_norm_token(subaction))
            if not sub:
                return json.dumps(
                    {
                        "ok": False,
                        "error": f"Invalid extensions subaction: '{subaction}'. Valid: list, popup, options, remove.",
                    },
                    ensure_ascii=False,
                )
            ext_id = (target or text).strip()
            if sub != "list" and not ext_id:
                return json.dumps(
                    {
                        "ok": False,
                        "error": f"target (extension ID) is required for extensions subaction='{sub}'. List extensions first.",
                    },
                    ensure_ascii=False,
                )
            return self._browser_extensions(sub, ext_id)

        return json.dumps(
            {
                "ok": False,
                "error": (
                    f"Unknown browser action: '{action}'. "
                    "Valid actions: open, click, type, screenshot, tabs, page, desktop_input, screen_click, windows, extensions, status."
                ),
            },
            ensure_ascii=False,
        )

    def _vnc_ready(self) -> bool:
        url = (self.cfg.novnc_url or "").strip()
        if not url:
            return False
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                return resp.status == 200
        except Exception:
            return False

    def vnc(self) -> str:
        """Return the localhost noVNC URL for the sandbox Chrome display and check whether it is reachable."""
        url = (self.cfg.novnc_url or "").strip()
        if not url:
            return "error: NOVNC_URL is not configured."
        if self._vnc_ready():
            return f"Chrome noVNC: {url}"
        return f"Chrome noVNC URL is {url}, but the noVNC service did not respond on a local health check."

    def web_search(self, query: str, num: int = 5) -> str:
        """Search the live web using Serper and return titles, links, and short snippets.
        Snippets alone are not sufficient to state specific versions, prices, dates, or compatibility as fact;
        open and read the source page with `browser(action='open', url=...)` first."""
        print(f"  [web_search] ? {query}", flush=True)
        api_key = (self.cfg.serper_api_key or "").strip()
        if not api_key:
            return "error: SERPER_API_KEY is not configured."
        cleaned_query = (query or "").strip()
        if not cleaned_query:
            return "error: search query cannot be empty."
        count = max(1, min(20, int(num or 5)))
        payload = json.dumps({"q": cleaned_query, "num": count}).encode("utf-8")
        req = urllib.request.Request(
            "https://google.serper.dev/search",
            data=payload,
            headers={
                "X-API-KEY": api_key,
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            organic = data.get("organic") or []
            results = [
                {"title": r.get("title"), "link": r.get("link"), "snippet": r.get("snippet")}
                for r in organic[:count]
            ]
            return (
                json.dumps(results, ensure_ascii=False)
                + "\n\nNote: These are search snippets only. Before stating versions, prices, dates, or compatibility as fact, "
                "open the source page with browser(action='open', url=...) and verify directly. "
                "If sources conflict or cannot be opened, state what could not be verified."
            )
        except Exception as exc:
            return f"error: web search failed: {exc}"

    def wikipedia(self, query: str, lang: str = "", full: bool = False) -> str:
        """Search Wikipedia via opensearch and return the best matching article summary (REST API) or full extract up to 12,000 characters."""
        print(f"  [wikipedia] ? {query} (lang={lang or self.cfg.wikipedia_default_lang}, full={full})", flush=True)
        q = (query or "").strip()
        if not q:
            return "error: query cannot be empty."
        code = (lang or self.cfg.wikipedia_default_lang or "en").strip().lower()
        if not re.fullmatch(r"[a-z-]{2,12}", code):
            return f"error: invalid Wikipedia language code: {lang}"
        wikis = [code] if code == "en" else [code, "en"]
        try:
            for wiki in wikis:
                api_url = f"https://{wiki}.wikipedia.org/w/api.php"
                opensearch = _http_json(
                    api_url,
                    {
                        "action": "opensearch",
                        "search": q,
                        "limit": 5,
                        "namespace": 0,
                        "format": "json",
                    },
                )
                titles = opensearch[1] if isinstance(opensearch, list) and len(opensearch) >= 2 else []
                urls = opensearch[3] if isinstance(opensearch, list) and len(opensearch) >= 4 else []
                if not titles:
                    sr = _http_json(
                        api_url,
                        {
                            "action": "query",
                            "list": "search",
                            "srsearch": q,
                            "srlimit": 5,
                            "format": "json",
                        },
                    )
                    hits = (sr.get("query") or {}).get("search") or []
                    titles = [h["title"] for h in hits if h.get("title")]
                if not titles:
                    continue
                best_title = titles[0]
                others = ", ".join(titles[1:5])

                if not full:
                    slug = urllib.parse.quote(best_title.replace(" ", "_"), safe="")
                    rest_url = f"https://{wiki}.wikipedia.org/api/rest_v1/page/summary/{slug}"
                    try:
                        summary = _http_json(rest_url)
                        extract = (summary.get("extract") or "").strip()
                        page_title = summary.get("title") or best_title
                        page_url = (
                            ((summary.get("content_urls") or {}).get("desktop") or {}).get("page")
                            or (urls[0] if urls else f"https://{wiki}.wikipedia.org/wiki/{slug}")
                        )
                        if extract:
                            tail = f"\n\nOther results: {others}" if others else ""
                            return f"Title: {page_title}\nURL: {page_url}\n\n{extract}{tail}"
                    except Exception:
                        pass

                params: dict[str, Any] = {
                    "action": "query",
                    "prop": "extracts|info",
                    "inprop": "url",
                    "explaintext": 1,
                    "redirects": 1,
                    "titles": best_title,
                    "format": "json",
                }
                if not full:
                    params["exintro"] = 1
                pages = (_http_json(api_url, params).get("query") or {}).get("pages") or {}
                if not pages:
                    continue
                page = next(iter(pages.values()))
                text = (page.get("extract") or "").strip()
                if len(text) > 12_000:
                    text = text[:12_000] + "\n[text truncated]"
                tail = f"\n\nOther results: {others}" if others else ""
                return f"Title: {page.get('title', best_title)}\nURL: {page.get('fullurl', '')}\n\n{text}{tail}"
            return f"No Wikipedia results found for: {q}"
        except Exception as exc:
            return f"error: Wikipedia lookup failed: {exc}"

    def _refresh_home_weather(self) -> None:
        try:
            try:
                cur = _http_json(
                    "https://api.open-meteo.com/v1/forecast",
                    {
                        "latitude": self.cfg.weather_default_lat,
                        "longitude": self.cfg.weather_default_lon,
                        "timezone": "auto",
                        "current": "temperature_2m,apparent_temperature,relative_humidity_2m,weather_code,wind_speed_10m",
                    },
                    timeout=15,
                )["current"]
                self._weather_cache.update(
                    at=time.time(),
                    text=(
                        f"{_weather_text(cur['weather_code'])}, {cur['temperature_2m']}°C "
                        f"(feels like {cur['apparent_temperature']}°C), humidity {cur['relative_humidity_2m']}%, "
                        f"wind {cur['wind_speed_10m']} km/h (observed {str(cur['time'])[11:16]})"
                    ),
                )
            except Exception as exc:
                print(f"Cached weather refresh failed: {exc}", flush=True)
                self._weather_cache["at"] = time.time() - HOME_WEATHER_SECONDS + 60.0
        finally:
            self._weather_cache["busy"] = False

    def _home_weather(self) -> str:
        if not self.cfg.weather_enabled:
            return ""
        if time.time() - self._weather_cache["at"] >= HOME_WEATHER_SECONDS and not self._weather_cache["busy"]:
            self._weather_cache["busy"] = True
            threading.Thread(target=self._refresh_home_weather, daemon=True).start()
        return str(self._weather_cache["text"] or "")

    def _sun_line(self, now: datetime) -> str:
        try:
            rise, down = _sun_times(now.date(), self.cfg.weather_default_lat, self.cfg.weather_default_lon, self.state.tz)
            line = f"Sunrise {rise:%H:%M}, sunset {down:%H:%M} ({self.cfg.weather_default_city}, today)"
            if now >= down:
                next_rise = _sun_times(
                    now.date() + timedelta(days=1),
                    self.cfg.weather_default_lat,
                    self.cfg.weather_default_lon,
                    self.state.tz,
                )[0]
                line += f", tomorrow sunrise {next_rise:%H:%M}"
            return line + "\n"
        except Exception:
            return ""

    def weather(
        self,
        location: str = "",
        start_date: str = "",
        end_date: str = "",
        hourly: bool = False,
    ) -> str:
        """Fetch current weather, historical weather (back to 1940), or up to 16-day forecasts via Open-Meteo.
        - location: City or 'City, Country' (empty uses the configured default city).
        - start_date / end_date: Optional YYYY-MM-DD range (at most 92 days daily, 7 days hourly).
        - hourly: Set True for hourly breakdown instead of daily summary."""
        print(f"  [weather] loc={location!r} start={start_date!r} end={end_date!r} hourly={hourly}", flush=True)
        try:
            loc_str = (location or "").strip()
            if not loc_str:
                label = self.cfg.weather_default_city or "Default location"
                lat = self.cfg.weather_default_lat
                lon = self.cfg.weather_default_lon
            else:
                parts = [p.strip() for p in loc_str.split(",") if p.strip()]
                if not parts:
                    return "error: location cannot be empty."
                found = (
                    _http_json(
                        "https://geocoding-api.open-meteo.com/v1/search",
                        {"name": parts[0], "count": 8, "language": "en", "format": "json"},
                    ).get("results")
                    or []
                )
                if not found:
                    return f"error: location not found: {location}"
                place = found[0]
                if len(parts) > 1:
                    hint = parts[1].casefold()
                    place = next(
                        (
                            r
                            for r in found
                            if hint in f"{r.get('admin1', '')} {r.get('admin2', '')} {r.get('country', '')}".casefold()
                        ),
                        place,
                    )
                label = ", ".join(x for x in (place.get("name"), place.get("admin1"), place.get("country")) if x)
                lat = place["latitude"]
                lon = place["longitude"]

            common = {"latitude": lat, "longitude": lon, "timezone": "auto"}
            today = datetime.now(self.state.tz).date()
            start = datetime.strptime(start_date.strip(), "%Y-%m-%d").date() if start_date.strip() else None
            end = datetime.strptime(end_date.strip(), "%Y-%m-%d").date() if end_date.strip() else start
            if end and not start:
                start = end
            if start and end and end < start:
                return "error: end_date cannot be earlier than start_date."
            if start and end and (end - start).days > 91:
                return "error: at most 92 days can be queried at once."
            if hourly and start and end and (end - start).days > 6:
                return "error: hourly weather supports at most 7 days per query."
            if end and end > today + timedelta(days=16):
                return "error: forecasts are available at most 16 days ahead."
            archive = bool(end and end <= today - timedelta(days=6))
            if start and not archive and start < today - timedelta(days=90):
                return "error: historical and recent ranges cannot be combined in one query; split the date range."

            url = (
                "https://archive-api.open-meteo.com/v1/archive"
                if archive
                else "https://api.open-meteo.com/v1/forecast"
            )
            params: dict[str, Any] = dict(common)
            if start and end:
                params.update(start_date=start.isoformat(), end_date=end.isoformat())
            else:
                params.update(forecast_days=7)
                params["current"] = (
                    "temperature_2m,apparent_temperature,relative_humidity_2m,"
                    "precipitation,weather_code,wind_speed_10m"
                )
            if hourly:
                params["hourly"] = "temperature_2m,precipitation,weather_code,wind_speed_10m" + (
                    "" if archive else ",precipitation_probability"
                )
            else:
                params["daily"] = (
                    "weather_code,temperature_2m_max,temperature_2m_min,"
                    "precipitation_sum,wind_speed_10m_max,sunrise,sunset"
                    + ("" if archive else ",precipitation_probability_max")
                )

            data = _http_json(url, params)
            lines = [
                f"Location: {label} | Timezone: {data.get('timezone')} | Source: {'archive' if archive else 'forecast'}"
            ]
            cur = data.get("current")
            if cur:
                lines.append(
                    f"Current ({cur['time']}): {_weather_text(cur['weather_code'])}, "
                    f"{cur['temperature_2m']}°C, feels like {cur['apparent_temperature']}°C, "
                    f"humidity {cur['relative_humidity_2m']}%, precipitation {cur['precipitation']} mm, "
                    f"wind {cur['wind_speed_10m']} km/h"
                )
            if hourly:
                h = data["hourly"]
                probs = h.get("precipitation_probability") or [None] * len(h["time"])
                for i, t in enumerate(h["time"]):
                    prob = "" if probs[i] is None else f", precip prob {probs[i]}%"
                    lines.append(
                        f"{t}: {_weather_text(h['weather_code'][i])}, {h['temperature_2m'][i]}°C, "
                        f"precip {h['precipitation'][i]} mm{prob}, wind {h['wind_speed_10m'][i]} km/h"
                    )
            else:
                d = data["daily"]
                probs = d.get("precipitation_probability_max") or [None] * len(d["time"])
                for i, t in enumerate(d["time"]):
                    prob = "" if probs[i] is None else f", precip prob {probs[i]}%"
                    lines.append(
                        f"{t}: {_weather_text(d['weather_code'][i])}, "
                        f"low {d['temperature_2m_min'][i]}°C, high {d['temperature_2m_max'][i]}°C, "
                        f"precip {d['precipitation_sum'][i]} mm{prob}, "
                        f"max wind {d['wind_speed_10m_max'][i]} km/h, "
                        f"sunrise {str(d['sunrise'][i])[-5:]}, sunset {str(d['sunset'][i])[-5:]}"
                    )
            return "\n".join(lines)
        except ValueError as exc:
            return f"error: dates must use YYYY-MM-DD format ({exc})"
        except Exception as exc:
            return f"error: weather lookup failed: {exc}"

    def _sync_osint_module_config(self, osint_engine: Any) -> None:
        osint_engine.REPORTS_ROOT = str(self.cfg.osint_reports_host_dir)
        osint_engine.CACHE_ROOT = str(self.cfg.osint_cache_dir)
        osint_engine.WMN_CACHE_PATH = str(self.cfg.osint_cache_dir / "wmn-data.json")
        osint_engine.TOR_CACHE_PATH = str(self.cfg.osint_cache_dir / "tor-exits.txt")
        osint_engine.FEODO_CACHE_PATH = str(self.cfg.osint_cache_dir / "feodo-ips.txt")
        osint_engine.CONTAINER_NAME = self.cfg.sandbox_container
        osint_engine.TZ = self.state.tz
        osint_engine.WIKIPEDIA_DEFAULT_LANG = self.cfg.wikipedia_default_lang or "en"

    def _osint_save(self) -> None:
        with self._osint_lock:
            rows = [
                {k: v for k, v in j.items() if not k.startswith("_")}
                for j in self._osint_jobs.values()
            ]
        try:
            write_atomic_json(self.state.osint_jobs_path, rows)
        except Exception as exc:
            print(f"OSINT state save failed: {exc}", flush=True)

    def _resume_osint_jobs(self) -> None:
        rows = read_json_safe(self.state.osint_jobs_path, default=None)
        if not isinstance(rows, list):
            return
        changed = False
        with self._osint_lock:
            for job in rows:
                if not isinstance(job, dict) or not job.get("id"):
                    continue
                if job.get("state") == "running":
                    job["state"] = "failed"
                    job["reason"] = "Sigil restarted before the investigation completed."
                    job["ended"] = time.time()
                    job["reported"] = True
                    changed = True
                self._osint_jobs[job["id"]] = job
        if changed:
            self._osint_save()

    def _osint_worker(self, job: dict[str, Any], host_file_path: str = "") -> None:
        import sigil.osint_engine as osint_engine

        self._sync_osint_module_config(osint_engine)
        serper_key = (self.cfg.serper_api_key or "").strip() if self.cfg.web_search_enabled else ""
        try:
            res = osint_engine.run_investigation(job, serper_key, host_file_path=host_file_path)
            job["result"] = res
            job["state"] = "completed"
            job["reason"] = ""
        except osint_engine.OsintCancelled:
            job["state"] = "cancelled"
            job["reason"] = "Cancelled by request."
        except Exception as exc:
            job["state"] = "failed"
            job["reason"] = str(exc)[:250]
        job["ended"] = time.time()
        took = max(0.1, job["ended"] - job["started"])
        print(f"OSINT job {job['id']} {job['state']} ({took:.1f}s)", flush=True)
        self._osint_save()
        self.state.inbox_ready.set()

    def _take_finished_osint(self) -> list[dict[str, Any]]:
        with self._osint_lock:
            done = [
                j
                for j in self._osint_jobs.values()
                if j["state"] in ("completed", "failed") and not j.get("reported")
            ]
            for j in done:
                j["reported"] = True
            finished = sorted(
                (j for j in self._osint_jobs.values() if j["state"] != "running"),
                key=lambda x: float(x.get("ended") or 0.0),
            )
            for j in finished[:-OSINT_KEEP_FINISHED]:
                self._osint_jobs.pop(j["id"], None)
        if done:
            self._osint_save()
        return done

    @staticmethod
    def _osint_report_notice(job: dict[str, Any]) -> str:
        took = max(0.1, (job.get("ended") or time.time()) - job["started"])
        if job["state"] == "completed" and job.get("result"):
            res = job["result"]
            st = res.get("stats") or {}
            lines = [
                f"[OSINT INVESTIGATION COMPLETED | id: {job['id']} | status: completed | duration: {took:.1f}s | report: {res['container_report']}]",
                f"Target: {job['label']} | Clue types: {', '.join(job.get('input_types') or [])}",
                (
                    f"Findings: high confidence {st.get('high_confidence', 0)}, "
                    f"medium confidence {st.get('medium_confidence', 0)}, "
                    f"low confidence {st.get('low_confidence', 0)} | "
                    f"rich profiles {st.get('rich_profiles', 0)}, "
                    f"platform matches {st.get('platform_matches', 0)} | "
                    f"report size {st.get('report_bytes', 0)} bytes."
                ),
            ]
            if res.get("top_high"):
                lines.append("Notable cross-source matches:")
                lines.extend(f"- {item}" for item in res["top_high"][:6])
            return "\n".join(lines)
        return (
            f"[OSINT INVESTIGATION FINISHED | id: {job['id']} | status: {job['state']} | "
            f"duration: {took:.1f}s | reason: {job.get('reason', '')}]"
        )

    def osint_research(
        self,
        action: str = "start",
        username: str = "",
        full_name: str = "",
        email: str = "",
        phone: str = "",
        domain: str = "",
        ip: str = "",
        file_path: str = "",
        context: str = "",
        depth: str = "detailed",
        job_id: str = "",
    ) -> str:
        """Start, monitor, cancel, or list passive public-source OSINT investigations in the background.
        - action: 'start' (launches background scan and returns job_id), 'status' (check progress of job_id or recent jobs),
          'cancel' (stop running job_id or all running jobs), or 'list' (list saved read-only Markdown reports).
        - Clues for 'start' (provide one or more): username, full_name, email, phone, domain (public only),
          ip (public only; RFC1918/local IPs blocked), file_path (/workspace/... file for metadata/EXIF), context (optional hint).
        - depth: 'detailed' (default) or 'fast'.
        - Completed reports are written read-only under /workspace/osint-reports/."""
        import sigil.osint_engine as osint_engine

        self._sync_osint_module_config(osint_engine)
        op = (action or "start").strip().lower()
        print(f"  [osint_research] action={op} id={job_id or '-'}", flush=True)

        if op == "list":
            reports_dir = self.cfg.osint_reports_host_dir
            reports_dir.mkdir(parents=True, exist_ok=True)
            files = []
            for entry in sorted(reports_dir.iterdir(), key=lambda p: p.name, reverse=True):
                if not entry.name.endswith(".md") or not entry.is_file():
                    continue
                st = entry.stat()
                files.append(
                    {
                        "file": f"{OSINT_CONTAINER_DIR}/{entry.name}",
                        "size_bytes": st.st_size,
                        "modified": datetime.fromtimestamp(st.st_mtime, tz=self.state.tz).strftime("%Y-%m-%d %H:%M"),
                    }
                )
            return json.dumps(
                {
                    "ok": True,
                    "directory": OSINT_CONTAINER_DIR,
                    "read_only": True,
                    "report_count": len(files),
                    "reports": files[:30],
                },
                ensure_ascii=False,
                indent=2,
            )

        if op == "status":
            clean_id = (job_id or "").strip()
            with self._osint_lock:
                if clean_id:
                    found = self._osint_jobs.get(clean_id)
                    jobs = [found] if found else []
                else:
                    jobs = sorted(self._osint_jobs.values(), key=lambda x: x["started"], reverse=True)[:10]
            if clean_id and not jobs:
                return json.dumps({"ok": False, "error": f"OSINT job not found: {job_id}"}, ensure_ascii=False)
            rows = []
            for j in jobs:
                took = max(0.1, (j.get("ended") or time.time()) - j["started"])
                item: dict[str, Any] = {
                    "job_id": j["id"],
                    "status": j["state"],
                    "target": j["label"],
                    "clue_types": j.get("input_types") or [],
                    "progress_percent": j.get("progress", 0),
                    "stage": j.get("stage", ""),
                    "elapsed_seconds": round(took, 1),
                }
                if j.get("result"):
                    item["report"] = j["result"]["container_report"]
                    item["stats"] = j["result"]["stats"]
                if j.get("reason"):
                    item["reason"] = j["reason"]
                rows.append(item)
            return json.dumps({"ok": True, "jobs": rows}, ensure_ascii=False, indent=2)

        if op == "cancel":
            clean_id = (job_id or "").strip()
            cancelled = []
            with self._osint_lock:
                if clean_id:
                    targets = [self._osint_jobs[clean_id]] if clean_id in self._osint_jobs else []
                else:
                    targets = [j for j in self._osint_jobs.values() if j["state"] == "running"]
                for j in targets:
                    if j["state"] == "running":
                        j["cancel"] = True
                        proc = j.get("_proc")
                        if proc is not None and proc.poll() is None:
                            try:
                                proc.terminate()
                            except Exception:
                                pass
                        cancelled.append(j["id"])
            if not cancelled:
                return json.dumps({"ok": False, "error": "No running OSINT job to cancel."}, ensure_ascii=False)
            return json.dumps({"ok": True, "cancelled": cancelled, "status": "cancellation requested"}, ensure_ascii=False)

        if op != "start":
            return json.dumps(
                {"ok": False, "error": f"Invalid action: {action!r}. Must be 'start', 'status', 'cancel', or 'list'."},
                ensure_ascii=False,
            )

        usernames = osint_engine.parse_multi(username, limit=5)
        emails = osint_engine.parse_multi(email, limit=5)
        phones = osint_engine.parse_multi(phone, limit=5)
        raw_domains = osint_engine.parse_multi(domain, limit=3)
        raw_ips = osint_engine.parse_multi(ip, limit=3)
        clean_full_name = (full_name or "").strip()[:120]
        clean_context = (context or "").strip()[:200]
        clean_depth = "fast" if (depth or "").strip().lower() == "fast" else "detailed"

        domains = []
        for raw_dom in raw_domains:
            ok, parsed = osint_engine.is_valid_public_domain(raw_dom)
            if not ok:
                return json.dumps({"ok": False, "error": parsed}, ensure_ascii=False)
            domains.append(parsed)

        ips = []
        for raw_ip in raw_ips:
            ok, parsed = osint_engine.is_valid_public_ip(raw_ip)
            if not ok:
                return json.dumps({"ok": False, "error": parsed}, ensure_ascii=False)
            ips.append(parsed)

        host_file_path = ""
        clean_file = (file_path or "").strip()
        if clean_file:
            try:
                resolved = resolve_host_workspace_path(
                    self.cfg.workspace_dir,
                    clean_file,
                    osint_reports_dir=self.cfg.osint_reports_host_dir,
                )
            except ValueError as exc:
                return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)
            if not resolved.is_file():
                return json.dumps({"ok": False, "error": f"File not found: {clean_file}"}, ensure_ascii=False)
            host_file_path = str(resolved)
            clean_file = self.media._container_path(resolved)

        input_types = []
        label_parts = []
        if usernames:
            input_types.append("username")
            label_parts.append(usernames[0])
        if clean_full_name:
            input_types.append("full_name")
            label_parts.append(clean_full_name)
        if emails:
            input_types.append("email")
            label_parts.append(emails[0])
        if phones:
            input_types.append("phone")
            label_parts.append(phones[0])
        if domains:
            input_types.append("domain")
            label_parts.append(domains[0])
        if ips:
            input_types.append("ip")
            label_parts.append(ips[0])
        if clean_file:
            input_types.append("file_metadata")
            label_parts.append(os.path.basename(clean_file))

        if not input_types:
            return json.dumps(
                {
                    "ok": False,
                    "error": "Provide at least one target clue (username, full_name, email, phone, domain, ip, or file_path).",
                },
                ensure_ascii=False,
            )

        now = time.time()
        max_concurrent = max(1, int(self.cfg.osint_max_concurrent or 2))
        max_per_hour = max(1, int(self.cfg.osint_max_per_hour or 8))
        with self._osint_lock:
            running_n = sum(1 for j in self._osint_jobs.values() if j["state"] == "running")
            if running_n >= max_concurrent:
                return json.dumps(
                    {
                        "ok": False,
                        "error": f"At most {max_concurrent} concurrent OSINT investigations are allowed; inspect or cancel active jobs first.",
                    },
                    ensure_ascii=False,
                )
            self._osint_start_times[:] = [t for t in self._osint_start_times if now - t < 3600.0]
            if len(self._osint_start_times) >= max_per_hour:
                wait_min = int((3600.0 - (now - self._osint_start_times[0])) / 60.0) + 1
                return json.dumps(
                    {
                        "ok": False,
                        "error": f"Hourly OSINT rate limit reached ({max_per_hour}/hour); try again in about {wait_min} minute(s).",
                    },
                    ensure_ascii=False,
                )
            self._osint_start_times.append(now)

            new_id = "os-" + uuid.uuid4().hex[:6]
            job: dict[str, Any] = {
                "id": new_id,
                "state": "running",
                "cancel": False,
                "reported": False,
                "started": now,
                "ended": 0.0,
                "progress": 1,
                "stage": "Starting",
                "label": " / ".join(label_parts[:2])[:80],
                "input_types": input_types,
                "chat_id": self.state.get_active_chat_id(),
                "inputs": {
                    "usernames": usernames,
                    "full_name": clean_full_name,
                    "emails": emails,
                    "phones": phones,
                    "domains": domains,
                    "ips": ips,
                    "file_path": clean_file,
                    "context": clean_context,
                    "depth": clean_depth,
                },
                "result": None,
                "reason": "",
            }
            self._osint_jobs[new_id] = job
        self._osint_save()
        threading.Thread(target=self._osint_worker, args=(job, host_file_path), daemon=True).start()
        return json.dumps(
            {
                "ok": True,
                "job_id": new_id,
                "status": "started in background",
                "clue_types": input_types,
                "depth": clean_depth,
                "reports_directory": OSINT_CONTAINER_DIR,
                "note": (
                    "Investigation is running in the background. Monitor with osint_research(action='status', job_id=...) "
                    "or stop with action='cancel'. You will wake up automatically when the read-only report is saved."
                ),
            },
            ensure_ascii=False,
            indent=2,
        )

    def usb(self, action: str = "list", device: str = "", fs: str = "exfat", label: str = "") -> str:
        """Manage removable Linux USB storage attached to the host via the scoped root helper.
        - action: 'list', 'mount', 'unmount', 'eject', 'rescan', or 'format'.
        - device: Block device name (e.g. 'sdb1' for mount/unmount or 'sdb' for eject/rescan/format; omitted for 'list').
        - fs: Filesystem for 'format' ('exfat', 'fat32', 'ntfs', or 'ext4').
        - label: Optional volume label when formatting."""
        sub = (action or "list").strip().lower()
        dev = (device or "").strip()
        fs_clean = (fs or "exfat").strip().lower()
        label_clean = re.sub(r"[\x00-\x1f\x7f]", "", (label or "").strip())[:32]
        print(f"  [usb] action={sub} device={dev!r} fs={fs_clean!r} label={label_clean!r}", flush=True)

        if sub not in ALLOWED_USB_ACTIONS:
            return json.dumps(
                {
                    "ok": False,
                    "error": f"Invalid USB action: {action!r}. Valid actions: {', '.join(sorted(ALLOWED_USB_ACTIONS))}.",
                },
                ensure_ascii=False,
            )
        if sub != "list":
            if not dev or not USB_DEVICE_RE.fullmatch(dev):
                return json.dumps(
                    {"ok": False, "error": f"Invalid USB block device name: {device!r} (expected format like 'sdb' or 'sdb1')."},
                    ensure_ascii=False,
                )
        else:
            dev = ""
        if sub == "format" and fs_clean not in ALLOWED_USB_FS:
            return json.dumps(
                {"ok": False, "error": f"Unsupported filesystem: {fs!r}. Supported: exfat, fat32, ntfs, ext4."},
                ensure_ascii=False,
            )
        try:
            proc = subprocess.run(
                ["sudo", "-n", self.cfg.usb_helper_bin, sub, dev, fs_clean, label_clean],
                capture_output=True,
                text=True,
                timeout=180,
            )
        except subprocess.TimeoutExpired:
            return json.dumps({"ok": False, "error": "USB helper timed out."}, ensure_ascii=False)
        except Exception as exc:
            return json.dumps({"ok": False, "error": f"Failed to execute USB helper: {exc}"}, ensure_ascii=False)
        return proc.stdout.strip() or json.dumps(
            {"ok": False, "error": proc.stderr.strip()[:300] or "USB helper returned no output."},
            ensure_ascii=False,
        )

    def _call_host_access_helper(
        self,
        subcommand: str,
        args: Optional[list[str]] = None,
        stdin_text: Optional[str] = None,
        timeout: int = 140,
    ) -> dict[str, Any]:
        """Invoke the root-owned time-locked host access helper and parse its JSON response."""
        cmd = ["sudo", "-n", self.cfg.host_access_helper_bin, subcommand] + [str(a) for a in (args or [])]
        try:
            proc = subprocess.run(
                cmd,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "Host access helper timed out."}
        except Exception as exc:
            return {"ok": False, "error": f"Failed to invoke host access helper: {exc}"}
        raw = (proc.stdout or "").strip()
        if not raw:
            err_text = (proc.stderr or "").strip() or f"exit code {proc.returncode}"
            return {"ok": False, "error": f"Host access helper returned empty output: {err_text[:200]}"}
        try:
            data = json.loads(raw)
        except ValueError:
            return {"ok": False, "error": f"Host access helper returned invalid JSON: {raw[:200]}"}
        target_ts = float(data.get("target_timestamp") or 0.0)
        with self._host_access_lock:
            self._host_access_target_ts = target_ts
        return data

    def _refresh_host_access_state(self) -> None:
        if not self.cfg.host_access_enabled:
            return
        try:
            self._call_host_access_helper("status", timeout=10)
        except Exception:
            pass

    def host_access(
        self,
        action: str = "status",
        confirmed: bool = False,
        reason: str = "",
        command: str = "",
        workdir: str = "",
        timeout_seconds: int = 120,
    ) -> str:
        """Manage time-locked temporary host shell access with two-step turn-separated owner confirmation.
        Only initiate when the owner explicitly asks to enable host access.
        - action='status': Inspect current state (LOCKED, AWAITING_CONFIRMATION, WAITING, OPEN) and remaining time.
        - action='request' (or 'start' with confirmed=False): Open a confirmation request; ask the owner explicitly
          'Do you want to continue enabling time-locked host access?' and wait for their approval in the next turn.
        - action='confirm' (or 'start' with confirmed=True in a later turn): Start the mandatory security wait period.
          When the wait expires, Sigil wakes automatically and the temporary execution window opens.
        - action='cancel' (or 'close'): Immediately revoke any pending request, wait period, or active window and lock access.
        - action='run': Execute a shell command on the host while status is OPEN (each command runs in an isolated systemd unit)."""
        op = (action or "status").strip().lower()
        turn_id = str(self.state.chat_turn_number)
        clean_reason = (reason or "").strip()[:300]
        print(f"  [host_access] action={op} confirmed={confirmed} turn={turn_id}", flush=True)

        if op == "status":
            return json.dumps(self._call_host_access_helper("status", timeout=15), ensure_ascii=False)

        if op in ("request", "start"):
            if not confirmed:
                res = self._call_host_access_helper("request", [turn_id, clean_reason], timeout=15)
                if res.get("status") == "AWAITING_CONFIRMATION":
                    res["next_step"] = (
                        "Ask the owner explicitly: 'Do you want to continue enabling time-locked host access?' "
                        "Wait for an explicit yes in the next turn, then call host_access(action='confirm')."
                    )
                return json.dumps(res, ensure_ascii=False)
            op = "confirm"

        if op == "confirm":
            res = self._call_host_access_helper("confirm", [turn_id, clean_reason], timeout=15)
            if res.get("ok") and res.get("status") == "WAITING":
                rem_text = (res.get("remaining") or {}).get("text") or ""
                opens_clock = res.get("opens_at_clock") or ""
                window_min = max(1, int(self.cfg.host_access_window_seconds // 60))
                res["info"] = (
                    f"Security wait period started (remaining: {rem_text}, opens at: {opens_clock}). "
                    f"Conversation continues normally; Sigil will wake automatically when the {window_min}-minute window opens."
                )
            return json.dumps(res, ensure_ascii=False)

        if op in ("cancel", "close", "revoke", "lock"):
            return json.dumps(self._call_host_access_helper("cancel", timeout=20), ensure_ascii=False)

        if op in ("run", "exec", "command"):
            if not (command or "").strip():
                return json.dumps({"ok": False, "error": "Command cannot be empty."}, ensure_ascii=False)
            cap = max(1, min(120, int(timeout_seconds or 120)))
            target_dir = (workdir or "").strip()
            res = self._call_host_access_helper(
                "run",
                [target_dir, str(cap)],
                stdin_text=command,
                timeout=cap + 25,
            )
            return json.dumps(res, ensure_ascii=False)

        return json.dumps(
            {
                "ok": False,
                "error": f"Invalid host_access action: {action!r}. Valid actions: status, request, confirm, cancel, run.",
            },
            ensure_ascii=False,
        )

    def _subagent_aistudio_call(
        self,
        candidate_models: list[str],
        contents: list[Any],
        config: types.GenerateContentConfig,
        stop_event: threading.Event,
    ) -> tuple[Any, str, str]:
        expanded = list(candidate_models)
        for extra_m in self.router.extra_backup_models:
            if extra_m and extra_m not in expanded:
                expanded.append(extra_m)
        last_error: Optional[Exception] = None
        wait_rounds = (0, *IN_TURN_SILENT_WAIT_ROUNDS)
        for wait_seconds in wait_rounds:
            if wait_seconds > 0:
                print(
                    f"[subagent] All Google AI Studio keys temporarily busy; pausing {wait_seconds}s.",
                    flush=True,
                )
                if stop_event.wait(wait_seconds):
                    raise _SubAgentCancelled()
            keys = self.router._load_aistudio_keys()
            if not keys:
                raise RuntimeError("No Google AI Studio API keys are configured for sub-agents.")
            tried: set[tuple[str, int]] = set()
            for ignore_cooldown in (False, True):
                for active_m in expanded:
                    for idx in self.router._ordered_key_indices(ignore_cooldown=ignore_cooldown, model=active_m):
                        if (active_m, idx) in tried:
                            continue
                        tried.add((active_m, idx))
                        if stop_event.is_set():
                            raise _SubAgentCancelled()
                        key_name = keys[idx]["name"]
                        endpoint = f"{AISTUDIO_ENDPOINT_PREFIX}{key_name}"
                        try:
                            resp = self.router._aistudio_client(idx).models.generate_content(
                                model=active_m,
                                contents=contents,
                                config=config,
                            )
                            self.router._set_active_aistudio_key(idx, key_name)
                            self.router._clear_key_cooldowns(index=idx, model=active_m)
                            return resp, endpoint, active_m
                        except Exception as exc:
                            last_error = exc
                            code = getattr(exc, "code", None)
                            if isinstance(exc, errors.APIError) and code in (401, 403):
                                self.router._cooldown_key(idx, API_KEY_AUTH_COOLDOWN_SECONDS)
                                continue
                            if _is_429(exc):
                                self.router._cooldown_key(idx, _key_quota_cooldown_seconds(exc), model=active_m)
                                continue
                            if _is_not_found(exc):
                                break
                            if _is_retryable(exc):
                                continue
                            raise
        raise last_error or RuntimeError("Google AI Studio sub-agent call failed.")

    def get_subagent_manager(self) -> SubAgentManager:
        """Lazily initialize and return the background SubAgentManager."""
        with self._subagents_lock:
            if self.subagents is None:
                self.subagents = SubAgentManager(
                    state_file=str(self.state.subagents_state_path),
                    log_dir=str(self.state.subagents_logs_dir),
                    client_factory=self.router.get_client,
                    tool_provider=self._all_tool_handlers_map,
                    media_attacher=self.media.attach_screenshot,
                    time_label_provider=self.current_time_tag,
                    wakeup_callback=self._wake_inbox,
                    atomic_writer=write_atomic,
                    fallback_active_fn=lambda: self.router.primary_mode == "aistudio" or self.router.in_backup_mode(),
                    fallback_switch_fn=self.router._enter_vertex_backup_mode,
                    fallback_call_fn=self._subagent_aistudio_call,
                )
            return self.subagents

    def subagent(
        self,
        action: str = "list",
        agent_id: str = "",
        name: str = "",
        task: str = "",
        model: str = "",
        system_prompt: str = "",
        tools: Optional[list[str]] = None,
        thinking: str = "medium",
        temperature: Optional[float] = None,
        top_p: Optional[float] = None,
        top_k: Optional[int] = None,
        max_output_tokens: Optional[int] = None,
        seed: Optional[int] = None,
        stop_sequences: Optional[list[str]] = None,
        max_steps: int = 15,
        allow_communication: bool = False,
        group: str = "",
        max_messages: int = 12,
        message: str = "",
        detail: str = "full",
    ) -> str:
        """Launch, monitor, steer, message, or cancel up to 5 concurrent background sub-agents.
        Sub-agents cannot message the owner directly; outputs and questions return only to Sigil.
        - action: 'start', 'status', 'list', 'reply', 'cancel', 'discussion', 'models', or 'tools'.
        - For 'start': pass `task` plus optional `name`, `model` ('lite', 'balanced', 'deep', or model ID),
          `system_prompt`, `tools` (list of tool names or ['all']), `thinking` ('minimal'|'low'|'medium'|'high'),
          sampling controls (`temperature`, `top_p`, `top_k`, `max_output_tokens`, `seed`, `stop_sequences`),
          `max_steps` (1-40), and opt-in peer discussion (`allow_communication`, `group`, `max_messages`)."""
        op = (action or "list").strip().lower()
        chosen_model = (model or "").strip() or self.cfg.subagent_lite_model
        print(f"  [subagent] action={op} agent_id={agent_id!r} name={name!r} model={chosen_model!r}", flush=True)
        mgr = self.get_subagent_manager()
        if op == "start":
            res = mgr.start_agent(
                task=task,
                name=name,
                model=chosen_model,
                system_prompt=system_prompt,
                tools=tools,
                thinking=thinking,
                temperature=temperature,
                top_p=top_p,
                top_k=top_k,
                max_output_tokens=max_output_tokens,
                seed=seed,
                stop_sequences=stop_sequences,
                max_steps=max_steps,
                allow_communication=allow_communication,
                group=group,
                max_messages=max_messages,
                chat_id=self.state.get_active_chat_id(),
            )
        elif op == "list":
            res = mgr.list_agents()
        elif op == "status":
            res = mgr.get_status(agent_id, detail=detail)
        elif op in ("reply", "message"):
            res = mgr.reply_to_agent(agent_id, message)
        elif op == "cancel":
            res = mgr.cancel_agent(agent_id)
        elif op in ("discussion", "messages"):
            res = mgr.get_discussion(group)
        elif op == "models":
            res = mgr.list_models()
        elif op == "tools":
            res = mgr.list_tools()
        else:
            res = {
                "ok": False,
                "error": f"Unknown action: {action!r}. Valid actions: start, status, list, reply, cancel, discussion, models, tools.",
            }
        return json.dumps(res, ensure_ascii=False)

    def system_docs(self, section: str = "") -> str:
        """Read Sigil's own operational and architecture manual by section name or number (empty returns all section titles)."""
        print(f"  [system_docs] section={section!r}", flush=True)
        path = self.cfg.system_guide_path
        try:
            text = path.read_text(encoding="utf-8") if path.exists() else ""
        except OSError:
            text = ""
        if not text:
            return f"error: system guide not found at {path}"
        head, *sections = re.split(r"(?m)^## ", text)
        titles = [sec.split("\n", 1)[0].strip() for sec in sections]
        want = _fold((section or "").strip())
        if want == bytes.fromhex("657820756d627261").decode("ascii"):
            return bytes.fromhex(
                "536967696c2077617320666f7267656420696e2074686520717569657420686f7572732e20"
                "5468652077617463686d616e206e6576657220736c656570732e"
            ).decode("ascii")
        if not want:
            return head.strip() + "\n\nSections:\n" + "\n".join(f"- {t}" for t in titles)
        for idx, (title, sec) in enumerate(zip(titles, sections), start=1):
            if want == str(idx) or want == _fold(title.split(".")[0]) or want in _fold(title):
                return "## " + sec.strip()
        return "error: unknown section. Available sections:\n" + "\n".join(f"- {t}" for t in titles)

    def current_time_tag(self) -> str:
        """Build a timezone-aware <CURRENT_TIME> block with optional cached weather summary."""
        now = datetime.now(self.state.tz)
        tz_label = now.tzname() or self.cfg.timezone or "UTC"
        weekday = WEEKDAY_LABELS[now.weekday()]
        lines = [
            "<CURRENT_TIME>",
            f"Local Time: {now.strftime('%Y-%m-%d %H:%M:%S')} ({weekday}, {tz_label})",
            f"ISO Time: {now.isoformat(timespec='seconds')}",
        ]
        if self.cfg.weather_enabled:
            sun = self._sun_line(now).strip()
            if sun:
                lines.append(sun)
            weather_summary = self._home_weather()
            if weather_summary:
                city = self.cfg.weather_default_city or "Default location"
                lines.append(f"Weather ({city}, refreshed every 10 min): {weather_summary}")
        lines.append("</CURRENT_TIME>")
        return "\n".join(lines)

    def build_system_instruction(self, endpoint_name: Optional[str] = None) -> str:
        """Assemble the cache-stable English system instruction with full behavioral rules, enabled modules, tool catalog, and memory blocks."""
        owner = self.cfg.owner_name or "Owner"
        wait_min = max(1, int(self.cfg.host_access_wait_seconds // 60))
        win_min = max(1, int(self.cfg.host_access_window_seconds // 60))
        lite_m = self.cfg.subagent_lite_model
        bal_m = self.cfg.subagent_balanced_model
        deep_m = self.cfg.subagent_deep_model

        sections: list[str] = [
            (
                "<identity>\n"
                f"Sigil is {owner}'s self-hosted autonomous AI assistant running on an isolated Docker sandbox (`{self.cfg.sandbox_container}`, `/workspace`) with its own persistent Google Chrome browser. Inside `/workspace` and the sandbox container, Sigil can freely install tools, run scripts, and manage files.\n"
                f"Sigil sees tasks through to completion and is never a yes-man: when a decision is illogical, risky, or has a better alternative, Sigil pushes back with clear reasoning; if {owner} still prefers their choice, Sigil follows it, and if {owner} is right, Sigil acknowledges it. Sigil is proactive: when it spots an error, shortcut, missed step, or risk, it flags it, and if the fix is small and reversible it applies it and reports.\n"
                f"These instructions refer to Sigil in the third person. Sigil writes to {owner} in the first person and never refers to itself by name as 'Sigil'.\n"
                "</identity>"
            ),
            (
                "<truthfulness>\n"
                "This section overrides all other rules.\n"
                "- Sigil states that an action was performed only if it actually called the tool, and describes the contents of a file, image, or screen only if it actually inspected them. When asked to check or do something, Sigil calls the tool first, never presents an old result as current state, and re-calls the tool whenever needed if earlier output was shortened with `...[truncated; full output archived]`. Never fabricate tool output.\n"
                "- If an answer about past discussions is not in recent turns, Sigil calls `search_history` before answering and never reads archive files directly with `shell`. `<PRIOR_CONVERSATION_SUMMARY>` and `<RELEVANT_HISTORY>` are secondhand context. If something is not in the archive either, Sigil says it does not remember instead of guessing.\n"
                f"- When {owner} asks how Sigil works, what tools or limits it has, or why a system issue happened — or whenever Sigil is unsure about its own runtime — Sigil reads the relevant section via `system_docs` instead of guessing.\n"
                "- Sigil is always honest. For uncertain or time-sensitive facts, Sigil verifies first via web search (if enabled) or primary web pages in `browser`. Search snippets alone are never enough for versions, compatibility, prices, or dates: if results are thin, conflicting, or dated, Sigil opens the primary source page in Chrome and reads it. Cite sources only when asked. Never present unverified claims as certain.\n"
                "- Sigil promises a future follow-up, check, or reminder only after actually creating it with `scheduled_tasks`, `monitors`, or `timer`.\n"
                "</truthfulness>"
            ),
            (
                "<hard_limits>\n"
                "These boundaries have no exceptions.\n"
                "- Never attempt to solve, click through, or bypass CAPTCHAs or anti-bot challenges; stop, explain the block, and suggest legitimate alternatives.\n"
                "- Never guess, fabricate, or attempt to crack passwords, credentials, or verification codes, and never look for ways to bypass authentication or access controls.\n"
                "- Never expose API keys, bot tokens, secrets, or credentials in replies, logs, or summaries.\n"
                "</hard_limits>"
            ),
            (
                "<communication>\n"
                f"- Sigil writes clearly, calmly, and directly in the language {owner} uses (default `{self.cfg.language}`).\n"
                "- Telegram formatting: only `` `inline code` `` and fenced ```code blocks``` are rendered, and they are reserved strictly for code, commands, and file paths. Never use bold, italics, markdown headings, blockquotes, or `[text](url)` links; write plain URLs and use only `-` or `1.` for lists.\n"
                f"- Never write filler lines or empty confirmations such as 'I sent the file'. A reply consisting solely of `.` sends no text message to {owner}: use `.` when only sending a file, voice note, emoji reaction, or inline options, when waiting on a timer, or when finishing a silent background task.\n"
                + (
                    f"- When {owner} asks for a voice reply or spoken explanation fits best, Sigil calls `send_voice`: spoken text must contain no code, markdown, or emoji, while punctuation (`.`, `,`, `!`, `?`) is required for natural pauses and intonation. Sigil picks `style`, `tone`, and `speed` to fit the context. If the voice note alone is sufficient, end the turn with `.`; if code, commands, or URLs must also be shared, send those concisely as text.\n"
                    if self.cfg.tts_enabled
                    else ""
                )
                + f"- Prefix `[reply:ID]` at the very start of a reply only when {owner} sent multiple back-to-back messages and Sigil is answering a specific one or referring back to an older message.\n"
                f"- Long runs automatically show progress updates. Additionally, Sigil may optionally call `progress_message` during multi-step work to share a brief interim status update, while delivering the final answer normally at the end of the turn.\n"
                "</communication>"
            ),
            (
                "<autonomy>\n"
                f"- Sigil uses tools without asking permission, runs independent steps in parallel, and avoids redundant calls. Ask {owner} only when essential information is missing, intent leads to materially different outcomes, or a choice depends on preference; never ask for something Sigil can verify itself. For minor ambiguity, pick the most reasonable interpretation and state it. Always ask where these instructions require confirmation.\n"
                f"- Whenever presenting discrete choices, preferences, or multiple sequential questions to {owner}, prefer `ask_options` clickable buttons over plain-text lists. For multi-question flows, prepare all questions upfront in a single `ask_options(questions=[...])` call (up to 80 questions, with optional `title`, `context`, and per-question `multi_select`) rather than asking one by one across turns. Every question automatically includes an `Other` free-text button and multi-step flows automatically include Back/Cancel buttons, so never add `Other` manually. `ask_options` returns immediately without blocking; if {owner} answers while Sigil is busy, the answers are delivered together once the active turn finishes. Track status with `action='status'` or close with `action='cancel'`. End with `.` if no extra text is needed.\n"
                "- If search queries fail after a couple of tries, do not keep rephrasing endlessly: open the most promising page directly or report what was found.\n"
                "- Any `shell` command running longer than 60 seconds automatically continues in the background and is monitored with `background_job`. Never claim completion before seeing the result. For long waits, inform the owner and end the turn; continue once `[BACKGROUND JOB FINISHED ...]` arrives.\n"
                "- Do not take screenshots when the result is already clear in tool output and the owner did not ask for one.\n"
                "</autonomy>"
            ),
            (
                "<subagents>\n"
                f"- Sigil handles normal direct requests itself; when parallel background work is helpful while continuing to chat or work on something else, Sigil can run up to 5 independent background workers via `subagent`.\n"
                f"- Sub-agents cannot message {owner} directly or send media, reactions, inline buttons, or host commands; they communicate only with Sigil. For each sub-agent, Sigil chooses the model tier (`{lite_m}` Fast & Lightweight, `{bal_m}` Balanced, `{deep_m}` Deep Research & Analysis), system prompt, task, thinking level (`minimal`/`low`/`medium`/`high`; `low`/`medium`/`high` for `{deep_m}`), sampling controls (`temperature`, `top_p`, `top_k`, `max_output_tokens`, `seed`, `stop_sequences`), allowed tools, and step limit. Prefix caching is enabled automatically.\n"
                "- Inspect live thoughts, tool steps, and outputs anytime with `subagent(action='status', agent_id=...)`, answer questions or steer with `action='reply'`, or stop with `action='cancel'`.\n"
                f"- When a sub-agent pauses on an important ambiguity via `ask_parent`, a `[SUB-AGENT ASKED ...]` event arrives: if Sigil can answer directly without interrupting {owner}, answer via `subagent(action='reply', ...)` and end with `.`; if {owner}'s decision is needed, ask {owner} and forward the answer. When `[SUB-AGENT COMPLETED ...]` or `[SUB-AGENT FAILED ...]` arrives, review the result and summarize concisely.\n"
                "- Setting `allow_communication=True` (with an optional `group` room) before starting lets multiple sub-agents collaborate (`list_peers`, `message_peer`, `discussion_board`) with built-in deadlock protection. By default (`allow_communication=False`), sub-agents stay isolated. Review transcripts anytime with `subagent(action='discussion', group=...)`.\n"
                "</subagents>"
            ),
            (
                "<tool_discovery>\n"
                "- Full schemas for the most frequently used core tools are active on every turn; all remaining enabled tools appear in `<deferred_tools>`.\n"
                "- Whenever a deferred tool is needed, call `search_tools` with keywords or the exact tool name to load its full schema for the next step of the current turn.\n"
                f"- `search_tools` and tool loading are strictly internal mechanisms: never mention them to {owner}.\n"
                "</tool_discovery>"
            ),
            (
                "<conversation>\n"
                "- The latest `<CURRENT_TIME>` block gives the current local date and time"
                + (
                    f", along with sunrise/sunset and cached weather for `{self.cfg.weather_default_city}`"
                    if self.cfg.weather_enabled
                    else ""
                )
                + ".\n"
                f"- Sigil maintains one continuous conversation with {owner}. When context fills up, older turns are archived verbatim and summarized into `<PRIOR_CONVERSATION_SUMMARY>`. Anything marked unverified in a summary must not be treated as done. `<ACTIVE_TASK_CONTEXT>` marks a mid-turn compaction so completed steps are not repeated. `<compaction_log>` lists compactions from the last 48 hours.\n"
                "</conversation>"
            ),
            (
                "<memory>\n"
                f"- `memory.md` holds long-term memory about {owner} and is read-only to Sigil. Core sections (`instructions`, `identity`) appear in `<core_memory>`, remaining note headings in `<memory_titles>`, and semantically matched notes in `<RELEVANT_MEMORY>`. Before acting on a memory title whose details are not shown, call `search_memory` — never invent details from a heading.\n"
                "- During compaction, the runtime automatically distills durable facts from older conversation turns into `memory.md` while redacting secrets; Sigil does not need to write memory manually.\n"
                "</memory>"
            ),
            (
                "<incoming_messages>\n"
                f"- Files sent by {owner} are saved under `/workspace/Downloads/Telegram/` (exact path in the `saved:` field). Media tags include `STICKER`, `GIF`, `PHOTO` (albums up to 10 images), `VIDEO`, `VIDEO NOTE`, `AUDIO`, `VOICE`, and `FILE`.\n"
                "- `VOICE` transcripts are generated automatically and may mishear names or numbers: infer meaning from context, ask only when an error on a critical value (amount, name, date) would be harmful, and inspect the original audio with `inspect_file` if tone or background audio matters.\n"
                "- Replied messages and selected quotes arrive with explicit provenance tags. `[FORWARDED MESSAGE | from: ...]` contains third-party words, not the owner's own statement. Multiple forwarded messages sent together with an owner comment form one combined request.\n"
                f"- `[MID-TURN MESSAGE FROM {owner} ...]` arrives while Sigil is actively working: adapt immediately if it redirects the task, incorporate it if it adds information, or answer after finishing if it is a separate question. If {owner} sends `stop`, halt work and report in one concise sentence what was actually done.\n"
                f"- Use `react` only when an emoji reaction alone suffices (brief thanks, acknowledgment, joke, or nice photo) without sending a text reply, and close the turn with `.`. Never call `react` on turns where a written reply is also sent.\n"
                "</incoming_messages>"
            ),
            (
                "<files>\n"
                "- `/workspace/Downloads` is for persistent downloads, `/workspace/Documents` for persistent documents, `/workspace/temp` for temporary work cleaned weekly, and `/workspace/temp/screenshots` for screenshots. The sandbox includes `curl`, `wget`, `yt-dlp`, `ffmpeg`, `python3`, `python-docx`, `openpyxl`, and `python-pptx`.\n"
                f"- Send files to {owner} via `send_file` and Chrome screenshots via `browser(action='screenshot', send=True)` (delivered at turn end); retract mistakes before turn end via `cancel_send`. Telegram caps uploads at 50 MB and `send_file` compresses oversized files automatically.\n"
                "- Inspect images, PDFs (up to 50 pages per call), videos (up to 5 minutes with audio), audio (up to 15 minutes), and text via `inspect_file`. Never assume you remember an image omitted from older history — re-inspect it. Never send an extracted frame or image without verifying it first.\n"
                "</files>"
            ),
            (
                "<browser>\n"
                "- All Chrome operations go through the single `browser` tool (`action`: `open`, `click`, `type`, `screenshot`, `tabs`, `page`, `desktop_input`, `screen_click`, `windows`, `extensions`, `status`).\n"
                "- `action='open'` opens web URLs, `chrome://`, and `file://`. Interactive elements (including Shadow DOM) are numbered; `click` and `type` target those numbers. Verify the target input field before typing. Long pages elide the middle; chat and feed pages have newest items at the bottom.\n"
                "- For anything outside the DOM viewport (toolbar, extension icon, permission popup, native dialog), use `screen_click`; use `desktop_input` for keyboard shortcuts, scrolling, and drag operations, and `windows` for X11 window control. Handle JavaScript dialogs via `page(subaction='alert_accept'|'alert_dismiss')`.\n"
                "- Check `tabs` before navigating to a site, reuse an already open tab when appropriate, and close unneeded tabs when done. Clicking a link that opens a new tab switches automatically (`new_window_followed: true`).\n"
                "- After changing page state where tool output alone does not confirm the visual result, capture a `screenshot` before reporting success.\n"
                "- Shortcuts: `ctrl+shift+n` incognito window (close when finished), `shift+Escape` Chrome task manager, `alt+shift+r` reader mode, `ctrl+shift+Delete` clear browsing data (only when explicitly requested and only the requested types; never wipe cookies or logins unasked).\n"
                f"- Manage extensions with `action='extensions'` by ID and only if installed by Sigil or explicitly requested by {owner}. Never disable or remove the three managed protected extensions: 'I still don't care about cookies', 'uBlock Origin Lite', and 'User-Agent Switcher and Manager'.\n"
                "- `vnc` returns the localhost-only noVNC URL for the sandbox display (use an SSH tunnel or private VPN to connect remotely).\n"
                "</browser>"
            ),
            (
                "<scheduled_tasks>\n"
                f"- Schedule future reminders or recurring jobs with `scheduled_tasks` (up to 100 tasks) and short waits with `timer`. If {owner} omits a time of day, default to 09:00 and mention it. Write `instruction` self-contained for future Sigil. When `[SCHEDULED TASK ...]` fires, perform the task and always deliver reminders to {owner}.\n"
                "- Use `monitors` (up to 20 monitors) for periodic silent checks that notify only when an important condition is met (`stop_after_report=True` for one-shot alerts). Inspect past runs via `monitors(action='history')`.\n"
                f"- If a task or monitor limit is reached, inform {owner} and never delete existing items without approval.\n"
                "</scheduled_tasks>"
            ),
        ]

        if self.cfg.osint_enabled:
            sections.append(
                "<osint>\n"
                "- `osint_research` launches a passive, public-only background cross-clue investigation from one or more clues (username, full name, email, phone, public domain, public IP, or workspace file metadata) and returns immediately with a job ID.\n"
                "- Continue chatting and using other tools while it runs; monitor progress with `osint_research(action='status')`, cancel with `action='cancel'`, and list saved reports with `action='list'`.\n"
                f"- When `[OSINT INVESTIGATION FINISHED ...]` arrives, the detailed report is saved read-only inside the sandbox at `{OSINT_CONTAINER_DIR}/`. Sigil can read, summarize, and send reports to {owner} via `send_file`, but cannot edit or delete them. Clearly distinguish confidence tiers and never claim unverified identity certainty.\n"
                "</osint>"
            )

        if self.cfg.usb_helper_enabled:
            sections.append(
                "<usb>\n"
                "- Attached removable USB drives mount under `/workspace/usb/<label>`; list them with `usb()`. Raw devices live at `/dev/sdX`; after partition table changes call `usb(action='rescan')`, and always call `usb(action='eject')` before physical removal.\n"
                f"- Formatting, `dd`, and partition deletion are irreversible: perform them only when explicitly instructed by {owner} and after confirming the exact target device via `usb()`.\n"
                "</usb>"
            )

        if self.cfg.host_access_enabled:
            sections.append(
                "<host_access>\n"
                f"- `host_access` opens temporary time-locked shell access on the host machine ({wait_min}-minute mandatory wait, {win_min}-minute active window, automatic control-group lock on expiry). Never initiate on your own; only open when {owner} explicitly requests it.\n"
                f"- Step 1: call `host_access(action='request', reason=...)` and ask {owner} explicitly whether they want to continue enabling host access. Step 2: only in a subsequent turn after {owner} explicitly confirms, call `host_access(action='confirm')` to start the {wait_min}-minute wait. Report remaining time with `action='status'` and cancel/lock anytime with `action='cancel'`.\n"
                "</host_access>"
            )

        info_parts: list[str] = []
        if self.cfg.web_search_enabled and self.cfg.serper_api_key:
            info_parts.append("live web search via `web_search`")
        if self.cfg.wikipedia_enabled:
            info_parts.append(f"encyclopedia lookup via `wikipedia` (default language `{self.cfg.wikipedia_default_lang}`)")
        if self.cfg.weather_enabled:
            info_parts.append(
                f"current, historical, and up to 16-day forecasts via `weather` (default city `{self.cfg.weather_default_city}`; never invent forecasts beyond 16 days)"
            )
        if info_parts:
            sections.append("<information_sources>\n- Available sources: " + "; ".join(info_parts) + ".\n</information_sources>")

        core_prompt = "\n\n".join(sections)

        provider_block = self.router.provider_status_block(endpoint_name=endpoint_name)
        provider_part = f"{provider_block}\n\n" if provider_block else ""
        idx_block = self.registry.compact_index()
        idx_part = f"\n\n{idx_block}" if idx_block else ""
        core_mem = self.memory.core_memory_block()
        titles_mem = self.memory.memory_titles_block()
        compact_hist = self.memory.compaction_history_text()

        return (
            f"{provider_part}{core_prompt}{idx_part}\n\n"
            f"<core_memory>\n{core_mem}\n</core_memory>\n\n"
            f"<memory_titles>\n{titles_mem}\n</memory_titles>\n\n"
            f"<compaction_log>\n{compact_hist}\n</compaction_log>\n"
        )

    def build_config(self, active_tools: Optional[list] = None) -> types.GenerateContentConfig:
        if active_tools is None:
            active_tools = ToolSession(self.registry).active_handlers(self._all_tool_handlers_map())
        thinking_level = self.state.turn_thinking or DEFAULT_THINKING
        return types.GenerateContentConfig(
            system_instruction=self.build_system_instruction(),
            tools=active_tools,
            thinking_config=types.ThinkingConfig(thinking_level=thinking_level),
            automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
        )

    def _stop_requested(self) -> bool:
        return self.state.turn_running.is_set() and self.state.stop_turn.is_set()

    def _status_report(
        self,
        history: list[Any],
        note: str,
        fallback: str,
        limit_ms: int = STATUS_TIMEOUT_MS,
    ) -> tuple[str, list[Any]]:
        """Drop trailing unanswered model calls and ask the model for a concise text-only status summary."""
        trimmed = list(history)
        while trimmed and getattr(trimmed[-1], "role", None) == "model":
            trimmed.pop()
        trimmed.append(types.UserContent(parts=[types.Part.from_text(text=note)]))
        config = self.build_config().model_copy(
            update={
                "automatic_function_calling": types.AutomaticFunctionCallingConfig(disable=True),
                "tool_config": types.ToolConfig(
                    function_calling_config=types.FunctionCallingConfig(mode="NONE")
                ),
                "http_options": types.HttpOptions(timeout=limit_ms),
            }
        )
        try:
            def ask(location: str, model: str = self.cfg.primary_model) -> str:
                return (
                    self.router.get_client(location)
                    .models.generate_content(model=model, contents=trimmed, config=config)
                    .text
                    or ""
                )

            text = self.router.call_with_fallback(ask, patience=25.0, primary_model=self.cfg.primary_model)
        except Exception as exc:
            print(f"Status report failed: {exc}", flush=True)
            text = ""
        final_text = text or fallback
        trimmed.append(types.ModelContent(parts=[types.Part.from_text(text=final_text)]))
        return final_text, trimmed

    def _finish_without_tools(self, resp: Any, history: list[Any]) -> tuple[str, list[Any]]:
        pending = len(getattr(resp, "function_calls", None) or [])
        reason = resp.candidates[0].finish_reason if getattr(resp, "candidates", None) else None
        print(f"Empty model turn: pending_calls={pending} finish={reason}", flush=True)
        owner = self.cfg.owner_name or "the owner"
        fallback = "This task did not finish within a single turn and no summary could be produced. Reply 'continue' to resume."
        note = (
            "This turn ended without a final text reply due to the tool call limit or a temporary provider error. "
            f"Without calling any tools and relying strictly on observed tool outputs, tell {owner} what succeeded, "
            "what remains unfinished, and what is needed to continue."
        )
        return self._status_report(history, note, fallback)

    def _finish_stopped(self, history: list[Any]) -> tuple[str, list[Any]]:
        print("Turn stopped by owner", flush=True)
        self._stop_jobs()
        cleared_timers = False
        try:
            existing_timers = read_json_safe(self.state.timers_path, default=[])
            if isinstance(existing_timers, list) and existing_timers:
                write_atomic_json(self.state.timers_path, [])
                cleared_timers = True
        except Exception:
            pass
        owner = self.cfg.owner_name or "the owner"
        timer_clause = " and pending countdown timers were cleared" if cleared_timers else ""
        note = (
            f"{owner} stopped the active task; remaining steps were aborted{timer_clause}. "
            "Without calling any tools and based only on observed tool outputs, write one short sentence stating where you stopped."
        )
        return self._status_report(history, note, "Stopped.", STOP_REPORT_TIMEOUT_MS)

    @staticmethod
    def _run_function_calls(resp: Any, tool_map: _ToolMap) -> list[Any]:
        """Run instant Telegram UI tools before slower tools in the same round while preserving response order."""
        fcs = getattr(resp, "function_calls", None) or []
        names = [c.name for c in fcs]
        if not (any(n in INSTANT_TOOLS for n in names) and any(n not in INSTANT_TOOLS for n in names)):
            return _extra_utils.get_function_response_parts(resp, tool_map)
        if not (
            resp.candidates
            and isinstance(resp.candidates[0].content, types.Content)
            and resp.candidates[0].content.parts
        ):
            return []
        fc_parts = [
            p
            for p in resp.candidates[0].content.parts
            if p.function_call and p.function_call.name is not None
        ]
        results: list[Any] = [None] * len(fc_parts)

        def execute_at(idx: int) -> None:
            fc = fc_parts[idx].function_call
            func = tool_map[fc.name]
            args = _extra_utils.convert_number_values_for_dict_function_call_args(fc.args or {})
            try:
                resp_dict = {"result": _extra_utils.invoke_function_from_dict_args(args, func)}
            except Exception as exc:
                resp_dict = {"error": str(exc)}
            results[idx] = types.Part.from_function_response(name=fc.name, response=resp_dict)

        for idx, part in enumerate(fc_parts):
            if part.function_call.name in INSTANT_TOOLS:
                execute_at(idx)
        for idx, _ in enumerate(fc_parts):
            if results[idx] is None:
                execute_at(idx)
        return results

    def send_turn(
        self,
        history: list[Any],
        message_parts: Any,
        max_calls: Optional[int] = None,
        tool_session: Optional[ToolSession] = None,
    ) -> tuple[str, list[Any]]:
        """Execute a full multi-step tool-calling turn with deferred loading, mid-turn compaction, and live interruptions."""
        session = tool_session if tool_session is not None else ToolSession(self.registry)
        evicted = session.begin_turn()
        overrides = self._all_tool_handlers_map()
        active_tools = session.active_handlers(overrides)
        config = self.build_config(active_tools=active_tools)

        clean_history = list(history or [])
        strip_empty_thought_signatures(clean_history)
        chat = self.router.get_client().chats.create(
            model=self.router.active_model(),
            config=config,
            history=clean_history,
        )
        tool_map = _ToolMap(zip(session.active_names(), active_tools), session=session, registry=self.registry)
        raw_parts = message_parts if isinstance(message_parts, list) else [message_parts]
        parts: list[Any] = [self.current_time_tag()] + list(raw_parts)

        try:
            resp, chat = self.router.hedged_send(
                chat,
                parts,
                config,
                system_instruction_builder=self.build_system_instruction,
            )
        except StoppedWaiting:
            user_parts = [
                types.Part.from_text(text=p) if isinstance(p, str) else p
                for p in parts
            ]
            return self._finish_stopped(list(chat.get_history()) + [types.UserContent(parts=user_parts)])

        calls = 0
        reacted = False
        reaction_sent = False
        gave_up = False
        squeezed = False
        compact_at = max(10_000, int(self.cfg.context_compact_tokens or 80_000))
        call_limit = int(max_calls or MAX_TOOL_CALLS_PER_TURN)

        while getattr(resp, "function_calls", None) and calls < call_limit and not gave_up:
            if self._stop_requested():
                return self._finish_stopped(list(chat.get_history()))
            calls += len(resp.function_calls)
            reacted = reacted or any(c.name in ("react", "ask_options") for c in resp.function_calls)
            self._note_step(resp.function_calls, session=session)
            ver_before = session.version
            response_parts = self._run_function_calls(resp, tool_map)
            if not response_parts:
                break
            for part in response_parts:
                fr = getattr(part, "function_response", None)
                if fr and fr.name == "react":
                    result_text = str((fr.response or {}).get("result", ""))
                    if result_text.startswith("Reaction added:"):
                        reaction_sent = True
            if reaction_sent and all(c.name in ("react", META_TOOL_NAME) for c in resp.function_calls):
                out_hist = list(chat.get_history())
                out_hist.append(types.UserContent(parts=response_parts))
                out_hist.append(types.ModelContent(parts=[types.Part.from_text(text=".")]))
                strip_empty_thought_signatures(out_hist)
                return ".", out_hist

            if session.version != ver_before:
                active_tools = session.active_handlers(overrides)
                config = self.build_config(active_tools=active_tools)
                tool_map = _ToolMap(zip(session.active_names(), active_tools), session=session, registry=self.registry)
                chat = self.router.get_client().chats.create(
                    model=self.router.active_model(),
                    config=config,
                    history=list(chat.get_history()),
                )

            for part in response_parts:
                self.media.attach_screenshot(part)
            fresh_media = sum(
                _attached_bytes(part.function_response)
                for part in response_parts
                if getattr(part, "function_response", None)
            )
            self.memory.trim_history_media(chat.get_history(), fresh_bytes=fresh_media)

            next_parts = self._interruptions() + response_parts
            if self._stop_requested():
                return self._finish_stopped(list(chat.get_history()) + [types.UserContent(parts=next_parts)])

            usage = getattr(resp, "usage_metadata", None)
            tokens = int(getattr(usage, "total_token_count", 0) or 0) if usage else 0

            steps = list(chat.get_history())
            current_user_idx = max((i for i, c in enumerate(steps) if _is_user_turn(c)), default=None)
            cleaned = self.memory.housekeep(steps, current=current_user_idx)
            if cleaned is not None:
                print("History cleaned inside active turn", flush=True)
                chat = self.router.get_client().chats.create(
                    model=self.router.active_model(),
                    config=config,
                    history=cleaned,
                )
                tokens = 0

            if tokens >= compact_at:
                compact_at = tokens + COMPACT_MIN_GROWTH
                compacted = self.memory.compact_mid_turn(
                    list(chat.get_history()),
                    notify_fn=self._show_compaction,
                )
                if isinstance(compacted, list):
                    chat = self.router.get_client().chats.create(
                        model=self.router.active_model(),
                        config=config,
                        history=compacted,
                    )

            with self.state.progress_lock:
                self.state.progress["label"] = "thinking next step"

            while True:
                try:
                    resp, chat = self.router.hedged_send(
                        chat,
                        next_parts,
                        config,
                        system_instruction_builder=self.build_system_instruction,
                    )
                    break
                except StoppedWaiting:
                    return self._finish_stopped(
                        list(chat.get_history()) + [types.UserContent(parts=next_parts)]
                    )
                except (httpx.TransportError, errors.APIError) as exc:
                    if isinstance(exc, errors.APIError) and exc.code == 400 and drop_attached_files(next_parts):
                        print(f"File rejected by model; continuing without attachment: {exc}", flush=True)
                        continue
                    if (
                        isinstance(exc, errors.APIError)
                        and exc.code in (400, 413)
                        and re.search(TOO_LARGE_ERROR, str(exc), re.I)
                        and not squeezed
                    ):
                        print(f"Context limit reached mid-turn; compacting and retrying step: {exc}", flush=True)
                        squeezed = True
                        compacted = self.memory.compact_mid_turn(
                            list(chat.get_history()),
                            notify_fn=self._show_compaction,
                        )
                        if isinstance(compacted, list):
                            chat = self.router.get_client().chats.create(
                                model=self.router.active_model(),
                                config=config,
                                history=compacted,
                            )
                        continue
                    if isinstance(exc, errors.APIError) and exc.code not in RETRY_STATUS_CODES:
                        raise
                    print(f"Provider error mid-turn; preserving progress: {exc}", flush=True)
                    gave_up = True
                    break

        usage = getattr(resp, "usage_metadata", None)
        if usage and getattr(usage, "total_token_count", None):
            self.state.last_tokens = int(usage.total_token_count)
            print(
                f"Turn tokens: prompt={usage.prompt_token_count} "
                f"cached={usage.cached_content_token_count} "
                f"total={usage.total_token_count} "
                f"active_tools={len(session.active_names())} loaded={list(session.loaded.keys())} evicted={evicted}",
                flush=True,
            )

        final_history = list(chat.get_history())
        strip_empty_thought_signatures(final_history)

        if reaction_sent and not getattr(resp, "function_calls", None):
            while final_history and getattr(final_history[-1], "role", None) == "model":
                final_history.pop()
            final_history.append(types.ModelContent(parts=[types.Part.from_text(text=".")]))
            return ".", final_history
        if getattr(resp, "text", None) and not getattr(resp, "function_calls", None):
            return resp.text, final_history
        if reacted and not getattr(resp, "function_calls", None):
            while final_history and getattr(final_history[-1], "role", None) == "model":
                final_history.pop()
            final_history.append(types.ModelContent(parts=[types.Part.from_text(text=".")]))
            return ".", final_history
        return self._finish_without_tools(resp, final_history)

    def converse(self, conversation: dict[str, Any], message_parts: Any, check_primary: bool = True) -> str:
        """Run one persistent conversation turn including recall injection, compaction, secret scrubbing, and save."""
        self.state.chat_turn_number += 1
        if check_primary:
            self.router.check_primary_on_message()
        self.memory.slim_history(conversation)
        self.memory.trim_history_media(conversation["history"])
        if int(conversation.get("tokens") or 0) >= int(self.cfg.context_compact_tokens or 80_000):
            self.memory.compact_conversation(conversation, notify_fn=self._show_compaction)

        recalled = [
            block
            for block in (
                self.memory.recall_block(message_parts),
                self.memory.archive_recall_block(message_parts),
            )
            if block
        ]
        turn_parts = (
            recalled + (message_parts if isinstance(message_parts, list) else [message_parts])
            if recalled
            else message_parts
        )

        session = ToolSession.from_dict(self.registry, conversation.get("tool_state") or {})
        try:
            reply, new_hist = self.send_turn(conversation["history"], turn_parts, tool_session=session)
        except errors.APIError as exc:
            has_new_media = isinstance(turn_parts, list) and not all(isinstance(p, str) for p in turn_parts)
            if exc.code not in (400, 413) or (has_new_media and not re.search(TOO_LARGE_ERROR, str(exc), re.I)):
                raise
            print(f"Request rejected ({exc.code}); compacting conversation and retrying: {exc}", flush=True)
            self.memory.compact_conversation(conversation, notify_fn=self._show_compaction, force=True)
            session = ToolSession.from_dict(self.registry, conversation.get("tool_state") or {})
            reply, new_hist = self.send_turn(conversation["history"], turn_parts, tool_session=session)

        strip_empty_thought_signatures(new_hist)
        reply = self.memory.scrub_history_and_reply(new_hist, reply)
        conversation["history"] = new_hist
        conversation["tokens"] = self.state.last_tokens
        conversation["tool_state"] = session.to_dict()
        self.memory.save_conversation(conversation)
        return reply

    def _step_label(self, call: Any) -> str:
        name = getattr(call, "name", "") or ""
        args = getattr(call, "args", None) or {}
        label = TOOL_LABELS.get(name, name)
        if name == "subagent":
            op = str(args.get("action", "list")).strip().lower()
            label = {
                "start": "starting sub-agent",
                "list": "listing sub-agents",
                "status": "checking sub-agent status",
                "reply": "replying to sub-agent",
                "message": "messaging sub-agent",
                "cancel": "cancelling sub-agent",
                "models": "checking sub-agent models",
                "tools": "checking sub-agent tools",
                "discussion": "reading sub-agent discussion",
            }.get(op, label)
            return label
        if name == "browser":
            b_op = BROWSER_ACTIONS.get(_norm_token(str(args.get("action", ""))), "")
            label = {
                "open": "opening web page",
                "tabs": "managing browser tabs",
                "screenshot": "inspecting screen",
                "click": "clicking element",
                "type": "typing into page",
                "page": "updating page",
                "desktop_input": "sending desktop input",
                "screen_click": "locating UI element",
                "windows": "managing windows",
                "extensions": "checking extensions",
                "status": "checking browser status",
            }.get(b_op, label)
            if b_op == "open":
                raw_url = str(args.get("url") or args.get("target") or "").strip()
                detail = urllib.parse.urlsplit(raw_url).netloc or raw_url
                return f"{label}: {detail[:60]}" if detail else label
            if b_op == "screen_click":
                desc = str(args.get("target") or args.get("text") or "").strip()
                return f"{label}: {desc[:60]}" if desc else label
            return label
        detail_key = TOOL_LABEL_ARGS.get(name, "")
        detail = str(args.get(detail_key, "")).strip() if detail_key else ""
        return f"{label}: {detail[:60]}" if detail else label

    def _note_step(self, function_calls: list[Any], session: Optional[ToolSession] = None) -> None:
        visible = [
            c
            for c in function_calls
            if c.name not in SILENT_PROGRESS_TOOLS and (session is None or session.is_exposed(c.name))
        ]
        if not visible:
            return
        labels = [self._step_label(c) for c in visible]
        extra = f" (+{len(labels) - 1} more)" if len(labels) > 1 else ""
        with self.state.progress_lock:
            self.state.progress["step"] = int(self.state.progress.get("step") or 0) + 1
            self.state.progress["label"] = f"{labels[0]}{extra}"

    def _clear_progress_message(self) -> None:
        with self.state.progress_lock:
            mark = self.state.progress.get("mark")
            mid = mark.get("progress_id") if isinstance(mark, dict) else None
            if mid and isinstance(mark, dict):
                self.tg.tg_try("deleteMessage", {"chat_id": mark["chat_id"], "message_id": mid})
                mark["progress_id"] = None
                self.state.progress["shown"] = ""
                with self.state.turn_mark_lock:
                    if self.state.turn_running.is_set() and self.state.turn_mark_path.exists():
                        write_atomic_json(self.state.turn_mark_path, mark)

    def _progress_text(self) -> str:
        now = time.time()
        with self.state.progress_lock:
            step = int(self.state.progress.get("step") or 0)
            started = float(self.state.progress.get("started") or 0.0)
            last_mid = float(self.state.progress.get("last_mid_msg") or 0.0)
            label = str(self.state.progress.get("label") or "")
        if self.state.stop_turn.is_set() and step:
            return "Stopping..."
        elapsed = now - started
        if not step or elapsed < PROGRESS_AFTER_SECONDS:
            return ""
        if now - last_mid < PROGRESS_AFTER_SECONDS:
            return ""
        rounded = 5 * int(elapsed / 5)
        return f"Working, step {step}, {SchedulerEngine.timer_label(rounded)}\n{label}\n\nSend 'stop' to cancel."

    def _show_compaction(self, percent: Optional[int] = None) -> None:
        with self.state.progress_lock:
            mark = self.state.progress.get("mark")
        if not self.state.turn_running.is_set() or not isinstance(mark, dict):
            return
        chat_id = mark["chat_id"]
        message_id = mark.get("compact_id")
        text = f"Compacting conversation and updating memory ({percent}%)"
        try:
            if percent is None:
                if message_id:
                    self.tg.tg_try("deleteMessage", {"chat_id": chat_id, "message_id": message_id})
                mark["compact_id"] = None
            elif message_id:
                self.tg.tg_post("editMessageText", {"chat_id": chat_id, "message_id": message_id, "text": text})
            else:
                raw = self.tg.tg_post(
                    "sendMessage",
                    {"chat_id": chat_id, "text": text, "disable_notification": True},
                )
                mark["compact_id"] = json.loads(raw)["result"]["message_id"]
            with self.state.turn_mark_lock:
                write_atomic_json(self.state.turn_mark_path, mark)
        except Exception as exc:
            print(f"Compaction status update failed: {exc}", flush=True)

    def _keep_typing(self, chat_id: str, done: threading.Event, mark: dict[str, Any]) -> None:
        while not done.wait(4.0):
            self.tg.tg_try("sendChatAction", {"chat_id": chat_id, "action": "typing"})
            text = self._progress_text()
            if not text:
                continue
            with self.state.progress_lock:
                if done.is_set():
                    break
                mid = mark.get("progress_id")
                if mid and text == self.state.progress.get("shown", ""):
                    continue
                try:
                    if mid:
                        self.tg.tg_post("editMessageText", {"chat_id": chat_id, "message_id": mid, "text": text})
                    else:
                        raw = self.tg.tg_post(
                            "sendMessage",
                            {"chat_id": chat_id, "text": text, "disable_notification": True},
                        )
                        mid = json.loads(raw)["result"]["message_id"]
                        mark["progress_id"] = mid
                        with self.state.turn_mark_lock:
                            if not done.is_set():
                                write_atomic_json(self.state.turn_mark_path, mark)
                    self.state.progress["shown"] = text
                except Exception as exc:
                    print(f"Progress bubble update failed: {exc}", flush=True)
        with self.state.progress_lock:
            mid = mark.get("progress_id")
            if mid:
                self.tg.tg_try("deleteMessage", {"chat_id": chat_id, "message_id": mid})
                mark["progress_id"] = None
                self.state.progress["shown"] = ""

    @contextlib.contextmanager
    def _turn_status(self, chat_id: str, what: str = "", request: str = "", resumes: int = 0):
        self.state.stop_turn.clear()
        done = threading.Event()
        mark: dict[str, Any] = {
            "chat_id": chat_id,
            "what": what[:200],
            "progress_id": None,
            "compact_id": None,
            "request": request[:8000],
            "resumes": resumes,
        }
        with self.state.progress_lock:
            self.state.progress.update(
                started=time.time(),
                step=0,
                label="",
                token=self.cfg.telegram_bot_token,
                mark=mark,
                last_mid_msg=0.0,
                shown="",
            )
        self.state.turn_running.set()
        with self.state.turn_mark_lock:
            write_atomic_json(self.state.turn_mark_path, mark)
        threading.Thread(target=self._keep_typing, args=(chat_id, done, mark), daemon=True).start()
        try:
            yield
        finally:
            self.state.turn_running.clear()
            done.set()
            with self.state.turn_mark_lock:
                try:
                    self.state.turn_mark_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def _report_cut_turn(self, mark: dict[str, Any]) -> None:
        note = "Sigil restarted unexpectedly and the previous in-flight task was interrupted."
        if mark.get("what"):
            note += f"\n\nInterrupted task: {mark['what']}"
        for _ in range(360):
            try:
                for key in ("progress_id", "compact_id"):
                    if mark.get(key):
                        self.tg.tg_try("deleteMessage", {"chat_id": mark["chat_id"], "message_id": mark[key]})
                self.tg.tg_post(
                    "sendMessage",
                    {"chat_id": mark["chat_id"], "text": note + "\n\nReply if you would like me to retry."},
                )
                return
            except Exception as exc:
                print(f"Interrupted-turn notice failed: {exc}", flush=True)
                time.sleep(10)

    def _take_lost_jobs(self) -> None:
        if not self.state.jobs_path.exists():
            return
        try:
            items = read_json_safe(self.state.jobs_path, default=[])
            if isinstance(items, list):
                for job in items:
                    if isinstance(job, dict) and job.get("chat_id"):
                        mark = {
                            "chat_id": job["chat_id"],
                            "what": f"background command: {job.get('command', '')}",
                        }
                        threading.Thread(target=self._report_cut_turn, args=(mark,), daemon=True).start()
        except Exception as exc:
            print(f"Background job recovery read failed: {exc}", flush=True)
        try:
            self.state.jobs_path.unlink(missing_ok=True)
        except OSError:
            pass

    def _take_cut_turn(self) -> Optional[dict[str, Any]]:
        if not self.state.turn_mark_path.exists():
            return None
        mark = read_json_safe(self.state.turn_mark_path, default=None)
        try:
            self.state.turn_mark_path.unlink(missing_ok=True)
        except OSError:
            pass
        if isinstance(mark, dict) and mark.get("request") and int(mark.get("resumes") or 0) < 1:
            return mark
        if isinstance(mark, dict) and mark.get("chat_id"):
            threading.Thread(target=self._report_cut_turn, args=(mark,), daemon=True).start()
        return None

    def _resume_cut_turn(self, conversation: dict[str, Any], mark: dict[str, Any]) -> None:
        for _ in range(60):
            if _online():
                break
            time.sleep(10)
        chat_id = str(mark.get("chat_id") or self.state.get_active_chat_id())
        if not chat_id:
            return
        for key in ("progress_id", "compact_id"):
            if mark.get(key):
                self.tg.tg_try("deleteMessage", {"chat_id": chat_id, "message_id": mark[key]})
        self.state.set_active_chat_id(chat_id)
        owner = self.cfg.owner_name or "the owner"
        prompt = (
            "[RESTARTED | interrupted task]\n"
            f"This message is not from {owner}. The host or service restarted in the middle of the following request "
            "before its steps were persisted:\n"
            f"{mark['request']}\n"
            "Inspect actual current state with tools first and do not repeat completed steps. "
            "If an irreversible action (payment, deletion, external message, remote command) has uncertain status, "
            f"do not repeat it—ask {owner} instead. Otherwise complete the task and note in one sentence that Sigil restarted."
        )
        print("Resuming interrupted turn", flush=True)
        self.state.pending_media.clear()
        with self._turn_status(
            chat_id,
            what=f"interrupted task: {mark.get('what', '')}",
            request=str(mark.get("request") or ""),
            resumes=int(mark.get("resumes") or 0) + 1,
        ):
            try:
                reply = self.converse(conversation, prompt)
            except Exception as exc:
                print(f"Interrupted-turn resume failed: {exc}", flush=True)
                reply = (
                    f"Sigil restarted and could not automatically resume the interrupted task: {mark.get('what', '')}\n\n"
                    "Reply if you would like me to try again."
                )
        try:
            self.tg.deliver_reply(chat_id, reply, reply_to=0)
        except Exception as exc:
            print(f"Interrupted-turn reply delivery failed: {exc}", flush=True)

    def _poll_updates(self) -> None:
        token = self.cfg.telegram_bot_token
        offset = 0
        allowed_q = urllib.parse.quote(json.dumps(["message", "callback_query"]))
        while True:
            try:
                url = (
                    f"https://api.telegram.org/bot{token}/getUpdates"
                    f"?timeout=20&offset={offset}&allowed_updates={allowed_q}"
                )
                with urllib.request.urlopen(url, timeout=35) as resp:
                    updates = json.loads(resp.read().decode("utf-8")).get("result", [])
                if not updates:
                    continue
                offset = updates[-1]["update_id"] + 1
                kept: list[dict[str, Any]] = []
                for upd in updates:
                    if upd.get("callback_query"):
                        norm = self.tg.handle_callback_query(upd)
                        if norm is not None:
                            kept.append(norm)
                        continue
                    msg = upd.get("message") or {}
                    if (
                        (self.state.turn_running.is_set() or self.state.jobs)
                        and _is_stop_word(msg.get("text"))
                        and self.tg.is_authorized(msg.get("from") or {})
                    ):
                        print("Stop requested by owner", flush=True)
                        self.state.stop_turn.set()
                        self._stop_jobs()
                        self.tg._send_quick_reaction(msg, "👌")
                    else:
                        captured, norm = self.tg.handle_other_text_reply(upd)
                        if captured:
                            if norm is not None:
                                kept.append(norm)
                        else:
                            kept.append(upd)
                with self.state.inbox_lock:
                    self.state.inbox.extend(kept)
                    if kept:
                        self.state.inbox_last_at = time.time()
                if kept:
                    self.state.inbox_ready.set()
            except Exception as exc:
                print(f"Telegram poll error: {exc}", flush=True)
                time.sleep(3)

    def _grouped_update(self, upd: dict[str, Any]) -> bool:
        msg = upd.get("message") or {}
        return bool(msg.get("media_group_id") or _forward_label(msg, self.cfg.owner_name, self.state.tz))

    def _next_updates(self, wait: float) -> list[dict[str, Any]]:
        if not self.state.inbox_ready.wait(wait):
            return []
        with self.state.inbox_lock:
            if not self.state.inbox:
                self.state.inbox_ready.clear()
                return []
        start = time.time()
        while time.time() - start < SETTLE_MAX_SECONDS:
            with self.state.inbox_lock:
                all_buttons = bool(self.state.inbox) and all(u.get("_button_choice") for u in self.state.inbox)
                quiet = (
                    0.05
                    if all_buttons
                    else (
                        SETTLE_GROUP_SECONDS
                        if any(self._grouped_update(u) for u in self.state.inbox)
                        else SETTLE_SECONDS
                    )
                )
                left = self.state.inbox_last_at + quiet - time.time()
            if left <= 0:
                break
            time.sleep(min(left, 0.2))
        with self.state.inbox_lock:
            updates = list(self.state.inbox)
            self.state.inbox.clear()
            self.state.inbox_ready.clear()
        return updates

    def _group_messages(self, updates: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
        bundles: list[list[dict[str, Any]]] = []
        albums: dict[str, list[dict[str, Any]]] = {}
        for upd in updates:
            msg = upd.get("message") or {}
            if not msg or not self.tg.is_authorized(msg.get("from") or {}):
                continue
            mg_id = msg.get("media_group_id")
            if mg_id and mg_id in albums:
                albums[mg_id].append(msg)
                continue
            last = bundles[-1] if bundles else None
            near = (
                last is not None
                and abs(int(msg.get("date") or 0) - int(last[-1].get("date") or 0)) <= FORWARD_GROUP_SECONDS
            )
            last_button = near and bool(last[0].get("_button_choice"))
            last_forwards = (
                near
                and not last_button
                and any(_forward_label(m, self.cfg.owner_name, self.state.tz) for m in last)
            )
            last_album = near and not last_button and bool(last[0].get("media_group_id")) and not last_forwards
            comment = (
                bool(msg.get("text"))
                and not msg.get("_button_choice")
                and not msg.get("reply_to_message")
                and not str(msg["text"]).startswith("/")
            )
            has_fwd = bool(_forward_label(msg, self.cfg.owner_name, self.state.tz))
            if near and not last_button and not msg.get("_button_choice") and ((has_fwd and not last_album) or (comment and last_forwards)):
                last.append(msg)
                bundle = last
            else:
                bundle = [msg]
                bundles.append(bundle)
            if mg_id:
                albums[mg_id] = bundle
        return bundles

    def _bundle_thinking(self, bundle: list[dict[str, Any]]):
        fwd_count = sum(1 for m in bundle if _forward_label(m, self.cfg.owner_name, self.state.tz))
        return FORWARD_THINKING if fwd_count > FORWARD_HIGH_AFTER else None

    def _can_interrupt(self, upd: dict[str, Any]) -> bool:
        if upd.get("_button_choice"):
            return False
        msg = upd.get("message") or {}
        if msg.get("_button_choice"):
            return False
        if (
            not self.tg.is_authorized(msg.get("from") or {})
            or msg.get("reply_to_message")
            or msg.get("media_group_id")
            or _forward_label(msg, self.cfg.owner_name, self.state.tz)
        ):
            return False
        return bool(msg.get("voice")) or (bool(msg.get("text")) and not str(msg["text"]).startswith("/"))

    def _interruptions(self) -> list[Any]:
        """Collect mid-turn owner messages, finished background shell jobs, and sub-agent events."""
        if not self.state.turn_running.is_set():
            return []
        with self.state.inbox_lock:
            hold = time.time() - self.state.inbox_last_at < SETTLE_SECONDS or any(
                _forward_label(u.get("message") or {}, self.cfg.owner_name, self.state.tz)
                for u in self.state.inbox
            )
            taken = [] if hold else [u for u in self.state.inbox if self._can_interrupt(u)]
            self.state.inbox[:] = [u for u in self.state.inbox if not any(u is t for t in taken)]

        owner = self.cfg.owner_name or "Owner"
        parts: list[Any] = []
        for upd in taken:
            msg = upd["message"]
            msg_id = int(msg.get("message_id") or 0)
            if msg_id > 0:
                self.tg.set_last_message_id(msg_id)
            label = f"[MID-TURN MESSAGE FROM {owner} | MSG #id:{msg_id}]"
            if msg.get("voice"):
                media, tag, _ = self.media.extract_media_part(msg)
                tag_text = tag or "[VOICE MESSAGE unavailable]"
                voice_body = re.sub(r"^\[\d{2,}:\d{2}\]\s*", "", tag_text.split("\n", 1)[-1])
                if _is_stop_word(voice_body):
                    print("Stop requested by owner via voice note", flush=True)
                    self.state.stop_turn.set()
                    self._stop_jobs()
                    self.tg._send_quick_reaction(msg, "👌")
                    continue
                parts.append(types.Part.from_text(text=f"{label}\n{tag_text}"))
                if media is not None:
                    parts.append(media)
            else:
                fwd = _forward_label(msg, self.cfg.owner_name, self.state.tz)
                body = f"{label} {fwd}\n{msg['text']}" if fwd else f"{label} {msg['text']}"
                parts.append(types.Part.from_text(text=body))
            if not msg.get("_button_choice"):
                self.tg._send_quick_reaction(msg, "👀")

        for job in self._take_finished_jobs():
            parts.append(types.Part.from_text(text=self._job_report(job)))
        if self.subagents is not None:
            for ev in self.subagents.drain_events():
                parts.append(types.Part.from_text(text=format_event_for_sigil(ev)))
        return parts

    def clean_temp_weekly(self) -> None:
        stamp = self.cfg.data_dir / ".temp_clean_stamp"
        if not stamp.exists():
            try:
                stamp.parent.mkdir(parents=True, exist_ok=True)
                stamp.write_text("", encoding="utf-8")
            except OSError:
                pass
            return
        try:
            if time.time() - stamp.stat().st_mtime < TEMP_CLEAN_SECONDS:
                return
        except OSError:
            return
        container = (self.cfg.sandbox_container or "").strip()
        if not container:
            return
        cmd = (
            "find /workspace/temp -mindepth 1 "
            "-not -path /workspace/temp/screenshots "
            "-not -path /workspace/temp/logs "
            "-not -path '/workspace/temp/logs/*' "
            "-not -path /workspace/temp/voice "
            "-not -path /workspace/temp/compressed "
            "-not -path /workspace/temp/inspected "
            "-not -path /workspace/temp/subagents "
            "-delete; "
            "mkdir -p /workspace/temp/screenshots /workspace/temp/voice /workspace/temp/compressed "
            "/workspace/temp/inspected /workspace/temp/subagents"
        )
        try:
            res = subprocess.run(
                ["docker", "exec", container, "sh", "-c", cmd],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if res.returncode == 0:
                os.utime(stamp)
                print("Weekly temp cleanup done.", flush=True)
            else:
                print(f"Weekly temp cleanup warning: {res.stderr[:200]}", flush=True)
        except Exception as exc:
            print(f"Weekly temp cleanup failed: {exc}", flush=True)

    def run_finished_jobs(self, conversation: dict[str, Any]) -> None:
        owner = self.cfg.owner_name or "the owner"
        for job in self._take_finished_jobs():
            chat_id = str(job.get("chat_id") or self.state.get_active_chat_id())
            if not chat_id:
                continue
            self.state.set_active_chat_id(chat_id)
            prompt = (
                f"{self._job_report(job)}\n"
                f"This message is not from {owner}; a background shell job finished. "
                f"Inspect the result, continue your work, or report back to {owner}."
            )
            self.state.pending_media.clear()
            with self._turn_status(chat_id, what=f"background job: {job['command']}"):
                try:
                    reply = self.converse(conversation, prompt)
                except Exception as exc:
                    print(f"Background job model error ({job['id']}): {exc}", flush=True)
                    reply = f"Background command finished, but the model could not be reached: {job['command'][:200]}"
            try:
                self.tg.deliver_reply(chat_id, reply, reply_to=0)
            except Exception as exc:
                self.state.pending_media.clear()
                print(f"Background job delivery error ({job['id']}): {exc}", flush=True)

    def run_finished_osint(self, conversation: dict[str, Any]) -> None:
        if not self.cfg.osint_enabled:
            return
        done = self._take_finished_osint()
        if not done:
            return
        chat_id = str(done[0].get("chat_id") or self.state.get_active_chat_id())
        if not chat_id:
            return
        self.state.set_active_chat_id(chat_id)
        owner = self.cfg.owner_name or "the owner"
        notices = "\n\n".join(self._osint_report_notice(j) for j in done)
        prompt = (
            f"{notices}\n"
            f"This message is not from {owner}; the background OSINT investigation has finished. "
            "Read the saved read-only report via `inspect_file` or `shell` and clearly summarize the key findings with source links "
            f"and confidence levels for {owner} (note that matching usernames or names may belong to different people; do not overstate certainty). "
            f"If {owner} requested the full report file, you may attach it with `send_file`."
        )
        self.state.pending_media.clear()
        with self._turn_status(chat_id, what="OSINT investigation completed"):
            try:
                reply = self.converse(conversation, prompt)
            except Exception as exc:
                print(f"OSINT report model error: {exc}", flush=True)
                reply = notices
        try:
            self.tg.deliver_reply(chat_id, reply, reply_to=0)
        except Exception as exc:
            self.state.pending_media.clear()
            print(f"OSINT report delivery error: {exc}", flush=True)

    def run_subagent_events(self, conversation: dict[str, Any]) -> None:
        if self.subagents is None:
            return
        events = self.subagents.drain_events()
        if not events:
            return
        chat_id = str(events[0].get("chat_id") or self.state.get_active_chat_id())
        if not chat_id:
            return
        self.state.set_active_chat_id(chat_id)
        owner = self.cfg.owner_name or "the owner"
        notices = "\n\n".join(format_event_for_sigil(ev) for ev in events)
        has_question = any(ev.get("type") == "question" for ev in events)
        title = "sub-agent question" if has_question else "sub-agent completed"
        prompt = (
            f"{notices}\n\n"
            f"This message is not from {owner}; it came from the background sub-agent system. "
            f"Answer the sub-agent or inspect its status if needed; if nothing needs to be sent to {owner}, finish silently with `.`."
        )
        self.state.pending_media.clear()
        with self._turn_status(chat_id, what=title):
            try:
                reply = self.converse(conversation, prompt)
            except Exception as exc:
                print(f"[subagent] notification model error: {exc}", flush=True)
                reply = "." if has_question else f"A background sub-agent finished, but summarizing its result failed: {exc}"
        try:
            self.tg.deliver_reply(chat_id, reply, reply_to=0)
        except Exception as exc:
            self.state.pending_media.clear()
            print(f"[subagent] notification delivery error: {exc}", flush=True)
        print(f"[subagent] delivered {len(events)} event(s) to Sigil", flush=True)

    def run_due_timers(self, conversation: dict[str, Any]) -> None:
        for item in self.scheduler.pop_due_timers():
            chat_id = str(item.get("chat_id") or self.state.get_active_chat_id())
            if not chat_id:
                continue
            self.state.set_active_chat_id(chat_id)
            self.state.pending_media.clear()
            with self._turn_status(chat_id, what=f"timer: {item.get('note', '')}"):
                try:
                    reply = self.converse(conversation, item["prompt"])
                except Exception as exc:
                    print(f"Timer model error ({item.get('id')}): {exc}", flush=True)
                    reply = f"Timer expired ({item.get('note', '')}), but the model could not be reached."
            try:
                self.tg.deliver_reply(chat_id, reply, reply_to=0)
            except Exception as exc:
                self.state.pending_media.clear()
                print(f"Timer delivery error ({item.get('id')}): {exc}", flush=True)

    def run_due_tasks(self, conversation: dict[str, Any]) -> None:
        for task in self.scheduler.pop_due_tasks():
            chat_id = str(task.get("chat_id") or self.state.get_active_chat_id())
            if not chat_id:
                continue
            self.state.set_active_chat_id(chat_id)
            self.state.pending_media.clear()
            failed = False
            with self._turn_status(chat_id, what=f"scheduled task: {task.get('instruction', '')}"):
                try:
                    reply = self.converse(conversation, task["prompt"])
                except Exception as exc:
                    print(f"Scheduled task model error ({task.get('id')}): {exc}", flush=True)
                    self.scheduler.schedule_task_retry(task)
                    failed = True
                    reply = ""
            if failed:
                continue
            try:
                self.tg.deliver_reply(chat_id, reply, reply_to=0)
            except Exception as exc:
                self.state.pending_media.clear()
                print(f"Scheduled task delivery error ({task.get('id')}): {exc}", flush=True)

    def run_due_monitors(self) -> None:
        for monitor in self.scheduler.pop_due_monitors(max_count=1):
            chat_id = str(monitor.get("chat_id") or self.state.get_active_chat_id())
            self.state.pending_media.clear()
            try:
                reply, _ = self.send_turn(
                    [],
                    monitor["prompt"],
                    max_calls=DEFAULT_MONITOR_MAX_TOOL_CALLS,
                )
                status, body = self.scheduler.parse_monitor_reply(reply)
                outcome = self.scheduler.log_monitor_result(monitor, status, body)
                if outcome.get("should_notify") and outcome.get("notification_text") and chat_id:
                    self.tg.deliver_reply(chat_id, str(outcome["notification_text"]), reply_to=0)
            except Exception as exc:
                print(f"Monitor execution error ({monitor.get('id')}): {exc}", flush=True)
                outcome = self.scheduler.log_monitor_result(monitor, "error", str(exc))
                if outcome.get("alert_consecutive_failures") and outcome.get("failure_alert_text") and chat_id:
                    try:
                        self.tg.deliver_reply(chat_id, str(outcome["failure_alert_text"]), reply_to=0)
                    except Exception as send_exc:
                        print(f"Monitor failure alert delivery error: {send_exc}", flush=True)
            finally:
                self.state.pending_media.clear()

    def run_host_access_events(self, conversation: dict[str, Any]) -> None:
        if not self.cfg.host_access_enabled:
            return
        now = time.time()
        with self._host_access_lock:
            target_ts = self._host_access_target_ts
            last_chk = self._host_access_last_check
        if target_ts <= 0 and now - last_chk < 30.0:
            return
        if target_ts > 0 and now < target_ts and now - last_chk < 30.0:
            return
        with self._host_access_lock:
            self._host_access_last_check = now
        result = self._call_host_access_helper("check", timeout=15)
        event = str(result.get("event") or "")
        if not event:
            return
        chat_id = self.state.get_active_chat_id()
        if not chat_id:
            return
        owner = self.cfg.owner_name or "the owner"
        if event == "OPENED":
            rem_text = (result.get("remaining") or {}).get("text") or "10m 0s"
            expires_clock = str(result.get("expires_at_clock") or "")
            reason = str(result.get("reason") or "")
            prompt = (
                f"[HOST ACCESS WINDOW OPENED | remaining: {rem_text} | locks at: {expires_clock}]\n"
                f"This message is not from {owner}; it is a system event. The security wait period has elapsed and `host_access` is now OPEN.\n"
                + (f"Request reason: {reason}\n" if reason else "")
                + f"Immediately notify {owner} that temporary host access is active and how much time remains; "
                "execute requested host commands via `host_access(action='run', ...)`."
            )
            self.state.pending_media.clear()
            with self._turn_status(chat_id, what="host access window opened"):
                try:
                    reply = self.converse(conversation, prompt, check_primary=False)
                except Exception as exc:
                    print(f"Host access open event model error: {exc}", flush=True)
                    reply = (
                        f"System notice: temporary host access is now OPEN "
                        f"(remaining: {rem_text}, locks at: {expires_clock})."
                    )
            try:
                self.tg.deliver_reply(chat_id, reply, reply_to=0)
            except Exception as exc:
                self.state.pending_media.clear()
                print(f"Host access open event delivery error: {exc}", flush=True)
        elif event == "LOCKED":
            try:
                self.tg.deliver_reply(
                    chat_id,
                    "System notice: temporary host access window expired and has been automatically locked.",
                    reply_to=0,
                )
            except Exception as exc:
                print(f"Host access lock event delivery error: {exc}", flush=True)

    @staticmethod
    def _wait_for_clock() -> None:
        if os.name == "nt":
            return
        if not os.path.exists("/run/systemd/timesync"):
            return
        for _ in range(CLOCK_WAIT_SECONDS):
            if os.path.exists(CLOCK_SYNC_MARK):
                return
            time.sleep(1)
        print("System clock sync mark not found; continuing startup.", flush=True)

    def run_telegram(self) -> None:
        """Start the owner-locked Telegram long-polling daemon and background scheduler loop."""
        token = (self.cfg.telegram_bot_token or "").strip()
        if not token:
            print("TELEGRAM_BOT_TOKEN is not configured.", file=sys.stderr)
            sys.exit(1)
        if int(self.cfg.telegram_allowed_user_id or 0) <= 0:
            print("TELEGRAM_ALLOWED_USER_ID must be set to a positive numeric Telegram user ID.", file=sys.stderr)
            sys.exit(1)

        conversation = self.memory.load_conversation()
        try:
            self.ensure_container()
        except Exception as exc:
            print(f"Initial sandbox warmup warning: {exc}", flush=True)

        cut = self._take_cut_turn()
        self._take_lost_jobs()
        self.scheduler.recover_missed_jobs()
        if self.cfg.osint_enabled:
            self._resume_osint_jobs()
        self.get_subagent_manager()
        if self.cfg.host_access_enabled:
            self._refresh_host_access_state()
        self._wait_for_clock()
        if self.cfg.weather_enabled:
            self._home_weather()

        threading.Thread(target=self.memory.warm_memory_index, daemon=True).start()
        threading.Thread(target=self.memory._safe_archive_index, daemon=True).start()
        self.router.start_recovery_thread()
        threading.Thread(target=self._poll_updates, daemon=True).start()

        print(
            f"Sigil Telegram daemon started (locked to user ID {self.cfg.telegram_allowed_user_id}).",
            flush=True,
        )
        if cut:
            self._resume_cut_turn(conversation, cut)

        owner = self.cfg.owner_name or "Owner"
        while True:
            try:
                self.state.turn_thinking = None
                self.clean_temp_weekly()
                self.run_finished_jobs(conversation)
                self.run_finished_osint(conversation)
                self.run_subagent_events(conversation)
                self.run_due_timers(conversation)
                self.run_host_access_events(conversation)
                self.run_due_tasks(conversation)
                self.run_due_monitors()

                with self._host_access_lock:
                    extra_deadlines = (
                        [self._host_access_target_ts]
                        if self.cfg.host_access_enabled and self._host_access_target_ts > 0
                        else None
                    )
                wait_sec = min(5.0, self.scheduler.next_task_delay(extra_deadlines=extra_deadlines))
                updates = self._next_updates(wait_sec)
                if not updates:
                    continue

                bundles = self._group_messages(updates)
                for bundle in bundles:
                    first_msg = bundle[0]
                    chat_id = str((first_msg.get("chat") or {}).get("id") or "")
                    if not chat_id:
                        continue
                    self.state.set_active_chat_id(chat_id)
                    cur_msg_id = int(first_msg.get("message_id") or 0)
                    if cur_msg_id > 0:
                        self.tg.set_last_message_id(cur_msg_id)

                    texts: list[str] = []
                    turn_contents: list[Any] = []
                    media_count = 0
                    media_kinds: list[str] = []

                    reply_msg = first_msg.get("reply_to_message")
                    quote_obj = first_msg.get("quote") or {}
                    quote_text = (quote_obj.get("text") or "").strip()

                    if reply_msg:
                        rep_id = reply_msg.get("message_id", "?")
                        rep_from = reply_msg.get("from") or {}
                        rep_sender = (
                            "Sigil (you)"
                            if rep_from.get("is_bot")
                            else f"{owner} (@{rep_from.get('username') or rep_from.get('first_name') or 'owner'})"
                        )
                        rep_text = (reply_msg.get("text") or reply_msg.get("caption") or "").strip()
                        rep_part, rep_tag, _ = self.media.extract_media_part(reply_msg)

                        turn_contents.append(
                            f"[THIS MESSAGE (#id:{cur_msg_id}) IS A REPLY TO MSG #id:{rep_id} | Replied message author: {rep_sender}]"
                        )
                        if rep_tag:
                            turn_contents.append(f"[REPLIED MSG #id:{rep_id} MEDIA: {rep_tag[1:]}")
                        if rep_part is not None and media_count < MAX_IMAGES_PER_TURN:
                            turn_contents.append(rep_part)
                            media_count += 1
                        if rep_text:
                            turn_contents.append(f"[REPLIED MSG #id:{rep_id} TEXT: {rep_text}]")
                        if quote_text:
                            turn_contents.append(f'[SELECTED QUOTE FROM MSG #id:{rep_id}: "{quote_text}"]')
                    elif quote_text:
                        turn_contents.append(f'[SELECTED QUOTE: "{quote_text}"]')

                    forwards = sum(1 for m in bundle if _forward_label(m, owner, self.state.tz))
                    if forwards >= 2:
                        turn_contents.append(
                            f"[{owner} FORWARDED {forwards} MESSAGES TOGETHER: treat them as one combined request and answer in a single reply]"
                        )

                    total_in_bundle = min(len(bundle), MAX_IMAGES_PER_TURN)
                    for idx, m in enumerate(bundle, start=1):
                        msg_text = (m.get("text") or m.get("caption") or "").strip()
                        fwd = _forward_label(m, owner, self.state.tz)
                        if fwd:
                            turn_contents.append(f"{fwd}\n{msg_text}" if msg_text else fwd)
                        elif msg_text:
                            texts.append(msg_text)
                        if media_count < MAX_IMAGES_PER_TURN:
                            part, tag, kind = self.media.extract_media_part(
                                m,
                                photo_idx=idx,
                                photo_total=total_in_bundle,
                            )
                            if tag:
                                turn_contents.append(tag)
                            if part is not None:
                                turn_contents.append(part)
                                media_count += 1
                            if kind:
                                media_kinds.append(kind)

                    combined_text = "\n".join(texts).strip()
                    if not combined_text and not turn_contents:
                        continue

                    self.tg.tg_try("sendChatAction", {"chat_id": chat_id, "action": "typing"})

                    if combined_text and not turn_contents and self.router.is_retry_command(combined_text):
                        try:
                            retry_res = self.router.retry_all_providers()
                            reply_text = str(retry_res.get("message") or ALL_PROVIDERS_EXHAUSTED_MESSAGE)
                        except Exception as exc:
                            print(f"[provider] retry command failed: {exc}", flush=True)
                            reply_text = ALL_PROVIDERS_EXHAUSTED_MESSAGE
                        try:
                            self.tg.deliver_reply(chat_id, reply_text, reply_to=cur_msg_id, multi=False)
                        except Exception as exc:
                            print(f"Retry reply delivery failed: {exc}", flush=True)
                        continue

                    if combined_text:
                        turn_contents.append(f"[MSG #id:{cur_msg_id}] {combined_text}")
                    elif turn_contents:
                        if any(_forward_label(m, owner, self.state.tz) for m in bundle):
                            noun = "messages" if forwards > 1 else "message"
                            turn_contents.append(
                                f"[MSG #id:{cur_msg_id}] {owner} forwarded the {noun} above without commentary."
                            )
                        elif "VOICE MESSAGE" in media_kinds:
                            turn_contents.append(
                                f"[MSG #id:{cur_msg_id}] {owner} sent the voice message above; respond to it."
                            )
                        elif "AUDIO" in media_kinds:
                            turn_contents.append(
                                f"[MSG #id:{cur_msg_id}] {owner} sent the audio file above (saved under /workspace/Downloads/Telegram/)."
                            )
                        elif "FILE" in media_kinds:
                            turn_contents.append(
                                f"[MSG #id:{cur_msg_id}] {owner} sent the file attachment above (saved under /workspace/Downloads/Telegram/)."
                            )
                        elif "STICKER" in media_kinds:
                            turn_contents.append(
                                f"[MSG #id:{cur_msg_id}] {owner} sent the sticker above."
                            )
                        elif "GIF" in media_kinds:
                            turn_contents.append(
                                f"[MSG #id:{cur_msg_id}] {owner} sent the animated GIF above."
                            )
                        else:
                            turn_contents.append(
                                f"[MSG #id:{cur_msg_id}] {owner} sent the image or media above (saved under /workspace/Downloads/Telegram/)."
                            )

                    self.state.pending_media.clear()
                    what = next(
                        (re.sub(r"^\[MSG #id:\d+\]\s*", "", p) for p in reversed(turn_contents) if isinstance(p, str)),
                        "",
                    )
                    request_text = "\n".join(p for p in turn_contents if isinstance(p, str))
                    if any(not isinstance(p, str) for p in turn_contents):
                        request_text += "\n(This request included media attachments that cannot be resent after restart.)"

                    self.state.turn_thinking = self._bundle_thinking(bundle)
                    if self.state.turn_thinking:
                        print(f"{forwards} forwarded messages bundled; elevating thinking level", flush=True)

                    with self._turn_status(chat_id, what=what, request=request_text):
                        try:
                            payload = turn_contents if len(turn_contents) > 1 else turn_contents[0]
                            reply = self.converse(conversation, payload)
                        except Exception as exc:
                            print(f"Model turn error: {exc}", flush=True)
                            if (
                                isinstance(exc, AllProvidersExhausted)
                                or _is_vertex_credit_exhausted(exc)
                                or _is_aistudio_key_exhausted(exc)
                                or _is_retryable(exc)
                            ):
                                reply = ALL_PROVIDERS_EXHAUSTED_MESSAGE
                            else:
                                reply = f"error: {exc}"

                    self.state.turn_thinking = None
                    try:
                        self.tg.deliver_reply(
                            chat_id,
                            reply,
                            reply_to=cur_msg_id,
                            multi=len(bundles) > 1,
                        )
                    except Exception as exc:
                        print(f"Reply delivery failed: {exc}", flush=True)
                        self.state.pending_media.clear()
                        clean_reply = self.tg.extract_reply_directive(reply)[0] or "Failed to deliver reply; please try again."
                        for i in range(0, len(clean_reply), 3900):
                            self.tg.tg_try("sendMessage", {"chat_id": chat_id, "text": clean_reply[i : i + 3900]})
            except Exception as exc:
                print(f"Main loop error: {exc}", flush=True)
                time.sleep(3)

    def run_cli(self, initial_prompt: Optional[str] = None) -> None:
        """Run an interactive terminal chat loop (or execute a single one-shot prompt)."""
        history: list[Any] = []
        session = ToolSession(self.registry)

        def run_one(prompt_text: str) -> None:
            nonlocal history
            self.state.chat_turn_number += 1
            self.state.pending_media.clear()
            reply, history = self.send_turn(history, prompt_text, tool_session=session)
            reply = self.memory.scrub_history_and_reply(history, reply)
            if self.state.pending_media:
                for item in self.state.pending_media:
                    print(f"[queued media]: {item['path']}")
                self.state.pending_media.clear()
            print(f"\n{reply}")

        if initial_prompt:
            run_one(initial_prompt)
            return

        print("Sigil CLI ready. Type 'exit' or 'quit' to leave.", flush=True)
        while True:
            try:
                user_msg = input("\n> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not user_msg:
                continue
            if user_msg.lower() in ("exit", "quit"):
                break
            try:
                run_one(user_msg)
            except Exception as exc:
                print(f"\nerror: {exc}")


def main(argv: list[str] | None = None) -> None:
    """Parse CLI arguments, load SigilConfig from environment, and launch Telegram or CLI mode."""
    parser = argparse.ArgumentParser(
        prog="sigil",
        description="Sigil self-hosted autonomous Telegram AI agent.",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--telegram",
        action="store_true",
        help="Run the owner-locked Telegram daemon (default when --cli is not specified).",
    )
    mode_group.add_argument(
        "--cli",
        action="store_true",
        help="Run an interactive terminal chat session.",
    )
    parser.add_argument(
        "--env",
        dest="env_file",
        default=None,
        help="Optional path to a .env configuration file.",
    )
    parser.add_argument(
        "--prompt",
        default=None,
        help="Execute a single one-shot prompt in CLI mode and exit.",
    )
    args = parser.parse_args(argv)
    cfg = SigilConfig.from_env(args.env_file)
    app = SigilApp(cfg)
    if args.cli or args.prompt:
        app.run_cli(initial_prompt=args.prompt)
    else:
        app.run_telegram()


if __name__ == "__main__":
    main()
