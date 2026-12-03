from __future__ import annotations

from dataclasses import dataclass, field
import inspect
import json
import math
import os
import re
from typing import Callable

TOKEN_RE = re.compile(r"[a-z0-9]+")
META_TOOL_NAME = "search_tools"

DEFAULT_CONFIG = {
    "deferred_enabled": True,
    "core_tools": [
        "shell",
        "web_search",
        "browser",
        "progress_message",
        "send_voice",
    ],
    "idle_evict_turns": 7,
    "max_search_results": 5,
}

TOOL_METADATA = {
    "shell": (
        "Sandbox",
        "Run bash commands inside the isolated Docker container",
        ("bash", "terminal", "command", "linux", "script", "files", "install", "exec"),
    ),
    "background_job": (
        "Sandbox",
        "Inspect, wait on, or stop long-running background shell jobs",
        ("background", "job", "async", "status", "cancel", "output", "process"),
    ),
    "usb": (
        "Hardware",
        "List, mount, unmount, format, rescan, or safely eject Linux USB drives",
        ("disk", "drive", "flash", "mount", "unmount", "eject", "rescan", "storage"),
    ),
    "vnc": (
        "Sandbox",
        "Return the localhost noVNC URL for the sandbox Chrome display",
        ("remote", "screen", "novnc", "display", "desktop"),
    ),
    "browser": (
        "Browser",
        "Navigate Chrome, click, type, capture screenshots, manage tabs, windows, and extensions",
        (
            "chrome",
            "web",
            "url",
            "site",
            "page",
            "tab",
            "tabs",
            "click",
            "type",
            "form",
            "screenshot",
            "scroll",
            "keyboard",
            "shortcut",
            "window",
            "extension",
            "alert",
        ),
    ),
    "web_search": (
        "Web & Research",
        "Search the live web using the user's Serper API key",
        ("google", "search", "internet", "news", "serper", "lookup"),
    ),
    "wikipedia": (
        "Web & Research",
        "Search and retrieve concise Wikipedia encyclopedia articles",
        ("wiki", "encyclopedia", "article", "summary", "biography"),
    ),
    "osint_research": (
        "Web & Research",
        "Run passive multi-clue public OSINT and WHOIS/RDAP investigations in the background",
        ("osint", "whois", "rdap", "domain", "username", "ip", "report", "passive", "dns"),
    ),
    "weather": (
        "Utility",
        "Fetch current, historical, or up to 16-day weather forecasts via Open-Meteo",
        ("forecast", "temperature", "rain", "wind", "climate", "meteo"),
    ),
    "inspect_file": (
        "Files & Media",
        "Inspect images, PDFs, videos, audio files, or text files under /workspace",
        ("read", "view", "listen", "pdf", "video", "audio", "photo", "image", "file"),
    ),
    "send_file": (
        "Files & Media",
        "Send a local file or media item to the owner on Telegram",
        ("upload", "download", "media", "document", "photo", "video", "audio", "share"),
    ),
    "cancel_send": (
        "Files & Media",
        "Remove queued outgoing files before the turn completes",
        ("cancel", "undo", "queue", "abort"),
    ),
    "send_voice": (
        "Files & Media",
        "Synthesize text into an OGG/OPUS voice message and send it via Telegram",
        ("voice", "tts", "audio", "speak", "speech"),
    ),
    "react": (
        "Telegram UI",
        "Leave an emoji reaction on the owner's message without sending text",
        ("emoji", "reaction", "like", "acknowledge"),
    ),
    "progress_message": (
        "Telegram UI",
        "Send an optional short mid-turn status update to Telegram",
        ("status", "update", "progress", "notify", "message"),
    ),
    "ask_options": (
        "Telegram UI",
        "Present single or multi-question clickable inline option flows up to 80 questions",
        ("options", "buttons", "poll", "choice", "question", "decision", "keyboard", "wizard", "form"),
    ),
    "host_access": (
        "Host Security",
        "Request time-locked temporary host shell access with two-step turn-separated approval",
        ("host", "timelock", "maintenance", "system", "admin", "privileged"),
    ),
    "scheduled_tasks": (
        "Automation",
        "Create, inspect, or delete one-shot and recurring scheduled tasks",
        ("reminder", "alarm", "schedule", "cron", "calendar", "recurring"),
    ),
    "monitors": (
        "Automation",
        "Periodically check a condition and notify the owner when something changes",
        ("watch", "monitor", "poll", "stock", "price", "alert", "check"),
    ),
    "timer": (
        "Automation",
        "Set a short countdown timer that wakes Sigil in the same conversation",
        ("countdown", "wait", "minutes", "seconds", "alarm"),
    ),
    "subagent": (
        "Orchestration",
        "Launch, inspect, message, or cancel up to 5 parallel background sub-agents",
        ("agent", "subagent", "background", "parallel", "worker", "delegate", "discussion", "group"),
    ),
    "search_history": (
        "Memory & System",
        "Search archived past conversation transcripts by keyword",
        ("archive", "chat", "history", "conversation", "past", "transcript"),
    ),
    "search_memory": (
        "Memory & System",
        "Perform semantic search over long-term memory entries",
        ("memory", "recall", "notes", "facts", "preferences"),
    ),
    "system_docs": (
        "Memory & System",
        "Read Sigil's own operational and architecture documentation by section",
        ("docs", "manual", "guide", "architecture", "maintenance", "limits"),
    ),
}


def fold_text(text: str) -> str:
    return (text or "").lower()


def tokenize(text: str) -> list[str]:
    return TOKEN_RE.findall(fold_text(text))


def extract_schema(handler: Callable) -> dict:
    try:
        from google.genai import _extra_utils, types

        try:
            decl = types.FunctionDeclaration.from_callable_with_api_option(
                callable=handler,
                api_option="VERTEX_AI",
                use_json_schema=True,
            )
        except TypeError:
            decl = _extra_utils.function_declaration_from_callable(callable=handler)
        return decl.model_dump(mode="json", exclude_none=True)
    except Exception:
        sig = inspect.signature(handler)
        doc = inspect.getdoc(handler) or ""
        type_map = {
            str: "string",
            int: "integer",
            float: "number",
            bool: "boolean",
            list: "array",
            dict: "object",
        }
        properties = {}
        required = []
        for param_name, param in sig.parameters.items():
            properties[param_name] = {"type": type_map.get(param.annotation, "string")}
            if param.default is inspect.Parameter.empty:
                required.append(param_name)
        return {
            "name": handler.__name__,
            "description": doc,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required,
            },
        }


@dataclass(frozen=True)
class ToolEntry:
    name: str
    category: str
    description: str
    handler: Callable
    schema: dict
    keywords: tuple = field(default_factory=tuple)


def load_tool_config(config_path: str) -> dict:
    cfg = dict(DEFAULT_CONFIG)
    if config_path and os.path.exists(config_path):
        with open(config_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            if "deferred_enabled" in raw:
                cfg["deferred_enabled"] = bool(raw["deferred_enabled"])
            if isinstance(raw.get("core_tools"), list) and raw["core_tools"]:
                cfg["core_tools"] = [str(x).strip() for x in raw["core_tools"] if str(x).strip()]
            if isinstance(raw.get("idle_evict_turns"), int) and raw["idle_evict_turns"] > 0:
                cfg["idle_evict_turns"] = raw["idle_evict_turns"]
            if isinstance(raw.get("max_search_results"), int) and raw["max_search_results"] > 0:
                cfg["max_search_results"] = raw["max_search_results"]
    return cfg


class ToolRegistry:
    """Single source of truth for Sigil tools, BM25 discovery, and compact deferred index."""

    def __init__(self, handlers: list, config_path: str = "", metadata: dict | None = None):
        self.config_path = config_path
        self.config = load_tool_config(config_path)
        self.deferred_enabled = bool(self.config.get("deferred_enabled", True))
        meta = metadata if metadata is not None else TOOL_METADATA
        self._entries: dict[str, ToolEntry] = {}
        for fn in handlers:
            name = fn.__name__
            if name not in meta:
                raise KeyError(f"Tool '{name}' missing from TOOL_METADATA in registry.py")
            cat, desc, kws = meta[name]
            self._entries[name] = ToolEntry(
                name=name,
                category=cat,
                description=desc,
                handler=fn,
                schema=extract_schema(fn),
                keywords=tuple(kws),
            )
        seen = set()
        self.core_names: list[str] = []
        for n in self.config["core_tools"]:
            if n in self._entries and n not in seen:
                self.core_names.append(n)
                seen.add(n)
        self.core_set = frozenset(self.core_names)
        self.idle_evict_turns = int(self.config["idle_evict_turns"])
        self.max_search_results = int(self.config["max_search_results"])
        self._bm25 = self._build_bm25_index()
        self._compact_index_cache = self._render_compact_index() if self.deferred_enabled else ""

    def get(self, name: str) -> ToolEntry | None:
        return self._entries.get(name)

    def all_entries(self) -> list[ToolEntry]:
        return list(self._entries.values())

    def core_entries(self) -> list[ToolEntry]:
        return [self._entries[n] for n in self.core_names]

    def deferred_entries(self) -> list[ToolEntry]:
        return [e for e in self._entries.values() if e.name not in self.core_set]

    def core_prefix_names(self) -> list[str]:
        if not self.deferred_enabled:
            return list(self._entries.keys())
        return list(self.core_names) + [META_TOOL_NAME]

    def compact_index(self) -> str:
        return self._compact_index_cache

    def _render_compact_index(self) -> str:
        grouped: dict[str, list[ToolEntry]] = {}
        for entry in self.deferred_entries():
            grouped.setdefault(entry.category, []).append(entry)
        lines = ["<deferred_tools>"]
        for cat in sorted(grouped.keys()):
            lines.append(f"[{cat}]")
            for entry in sorted(grouped[cat], key=lambda e: e.name):
                lines.append(f"- {entry.name}: {entry.description}")
        lines.append("</deferred_tools>")
        return "\n".join(lines)

    def _build_bm25_index(self) -> dict:
        docs = {}
        df: dict[str, int] = {}
        total_len = 0
        for name, entry in self._entries.items():
            name_toks = tokenize(name.replace("_", " "))
            cat_toks = tokenize(entry.category)
            desc_toks = tokenize(entry.description)
            kw_toks = tokenize(" ".join(entry.keywords))
            toks = (name_toks * 4) + (cat_toks * 2) + (desc_toks * 2) + (kw_toks * 2)
            tf: dict[str, int] = {}
            for t in toks:
                tf[t] = tf.get(t, 0) + 1
            for t in tf:
                df[t] = df.get(t, 0) + 1
            docs[name] = (tf, len(toks), fold_text(name), set(name_toks + kw_toks + desc_toks + cat_toks))
            total_len += len(toks)
        n_docs = max(1, len(docs))
        avgdl = total_len / n_docs
        return {"docs": docs, "df": df, "n": n_docs, "avgdl": avgdl}

    def search(self, query: str, max_results: int = 5, include_core: bool = False) -> list[ToolEntry]:
        cap = max(1, min(15, int(max_results or self.max_search_results)))
        q_fold = fold_text(query or "").strip()
        q_toks = tokenize(query or "")
        if not q_toks:
            return []
        idx = self._bm25
        docs, df, n_docs, avgdl = idx["docs"], idx["df"], idx["n"], idx["avgdl"]
        k1, b = 1.5, 0.75
        scored = []
        for name, (tf, dl, name_fold, vocab) in docs.items():
            if not include_core and name in self.core_set:
                continue
            score = 0.0
            for qt in q_toks:
                if qt in tf:
                    idf = math.log((n_docs - df[qt] + 0.5) / (df[qt] + 0.5) + 1.0)
                    f = tf[qt]
                    score += idf * (f * (k1 + 1.0)) / (f + k1 * (1.0 - b + b * dl / avgdl))
                elif len(qt) >= 3:
                    if any(v.startswith(qt) or (len(v) >= 4 and qt.startswith(v)) for v in vocab):
                        score += 1.2
            if q_fold == name_fold:
                score += 20.0
            elif q_fold.replace(" ", "_") == name_fold:
                score += 18.0
            elif len(q_fold) >= 3 and q_fold in name_fold:
                score += 5.0
            if score > 0:
                scored.append((score, name))
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [self._entries[name] for _, name in scored[:cap]]


class ToolSession:
    """Session-scoped deferred tool loader preserving core prefix stability and idle eviction."""

    def __init__(self, registry: ToolRegistry, turn: int = 0, loaded: dict | None = None):
        self.registry = registry
        self.turn = int(turn or 0)
        self.loaded: dict[str, int] = {}
        if registry.deferred_enabled:
            for k, v in (loaded or {}).items():
                if registry.get(k) and k not in registry.core_set:
                    self.loaded[k] = int(v)
        self.version = 0
        self._meta_handler = self._make_search_tools()

    def begin_turn(self) -> list[str]:
        self.turn += 1
        if not self.registry.deferred_enabled:
            return []
        limit = self.registry.idle_evict_turns
        evicted = [
            name for name, last_turn in list(self.loaded.items())
            if (self.turn - last_turn) >= limit
        ]
        for name in evicted:
            self.loaded.pop(name, None)
        if evicted:
            self.version += 1
        return evicted

    def load(self, names: list[str]) -> list[str]:
        if not self.registry.deferred_enabled:
            return []
        added = []
        for name in names:
            if not self.registry.get(name) or name in self.registry.core_set:
                continue
            if name not in self.loaded:
                self.loaded[name] = self.turn
                added.append(name)
            else:
                self.loaded[name] = self.turn
        if added:
            self.version += 1
        return added

    def touch(self, name: str) -> None:
        if name in self.loaded:
            self.loaded[name] = self.turn

    def is_exposed(self, name: str) -> bool:
        if not self.registry.deferred_enabled:
            return self.registry.get(name) is not None
        return name == META_TOOL_NAME or name in self.registry.core_set or name in self.loaded

    def has_extra_loaded(self) -> bool:
        return bool(self.registry.deferred_enabled and self.loaded)

    def active_names(self) -> list[str]:
        if not self.registry.deferred_enabled:
            return [e.name for e in self.registry.all_entries()]
        return list(self.registry.core_names) + [META_TOOL_NAME] + list(self.loaded.keys())

    def active_handlers(self, overrides: dict | None = None) -> list[Callable]:
        ov = overrides or {}
        out = []
        for name in self.active_names():
            if name == META_TOOL_NAME:
                out.append(self._meta_handler)
            elif name in ov:
                out.append(ov[name])
            else:
                entry = self.registry.get(name)
                if entry:
                    out.append(entry.handler)
        return out

    def active_schemas(self) -> list[dict]:
        out = []
        for name in self.active_names():
            if name == META_TOOL_NAME:
                out.append(extract_schema(self._meta_handler))
            else:
                entry = self.registry.get(name)
                if entry:
                    out.append(entry.schema)
        return out

    def _make_search_tools(self) -> Callable:
        session = self

        def search_tools(query: str, max_results: int = 5) -> str:
            """Discover and load deferred tools via BM25 keyword search over name, category, and description.
            Matched tools become active on the next reasoning step of the current turn.
            - query: Keywords or exact tool name describing the needed capability (e.g. 'osint whois', 'weather forecast', 'schedule timer').
            - max_results: Maximum number of tools to load (default 5, max 10)."""
            cap = max(1, min(10, int(max_results or session.registry.max_search_results)))
            matches = session.registry.search(query, max_results=cap, include_core=False)
            if not matches:
                core_matches = session.registry.search(query, max_results=cap, include_core=True)
                if core_matches:
                    return json.dumps(
                        {
                            "ok": True,
                            "matches": [
                                {
                                    "name": e.name,
                                    "category": e.category,
                                    "description": e.description,
                                    "status": "already_loaded",
                                }
                                for e in core_matches
                            ],
                        },
                        ensure_ascii=False,
                    )
                return json.dumps(
                    {
                        "ok": True,
                        "matches": [],
                        "note": "No matching deferred tools found. Try different keywords or pass an exact tool name from <deferred_tools>.",
                    },
                    ensure_ascii=False,
                )
            added = session.load([e.name for e in matches])
            return json.dumps(
                {
                    "ok": True,
                    "matches": [
                        {
                            "name": e.name,
                            "category": e.category,
                            "description": e.description,
                            "status": "loaded" if e.name in added else "already_loaded",
                        }
                        for e in matches
                    ],
                    "note": "Full schemas for matched tools are now active and callable on the next step.",
                },
                ensure_ascii=False,
            )

        return search_tools

    def to_dict(self) -> dict:
        return {"turn": self.turn, "loaded": dict(self.loaded)}

    @classmethod
    def from_dict(cls, registry: ToolRegistry, data: dict) -> "ToolSession":
        if not isinstance(data, dict):
            return cls(registry)
        return cls(registry, turn=data.get("turn", 0), loaded=data.get("loaded") or {})
