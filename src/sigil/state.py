from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from sigil.config import SigilConfig


def write_atomic(path: str | Path, text: str, mode: int = 0o600) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp")
    if os.name == "nt":
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
    else:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
    os.replace(tmp, target)


def write_atomic_json(path: str | Path, data: Any, mode: int = 0o600) -> None:
    write_atomic(path, json.dumps(data, ensure_ascii=False, indent=2), mode=mode)


def read_json_safe(path: str | Path, default: Any = None) -> Any:
    p = Path(path)
    if not p.exists():
        return default
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def resolve_host_workspace_path(workspace_dir: Path, raw_path: str, osint_reports_dir: Path | None = None) -> Path:
    ws = workspace_dir.resolve()
    cleaned = (raw_path or "").strip().replace("\\", "/")
    if cleaned.startswith("/workspace/osint-reports/") and osint_reports_dir is not None:
        rel = cleaned[len("/workspace/osint-reports/"):].lstrip("/")
        candidate = (osint_reports_dir.resolve() / rel).resolve()
        root = osint_reports_dir.resolve()
        if candidate == root or root in candidate.parents:
            return candidate
        raise ValueError("Path escapes OSINT reports directory.")
    if cleaned == "/workspace":
        return ws
    if cleaned.startswith("/workspace/"):
        rel = cleaned[len("/workspace/"):].lstrip("/")
    elif cleaned.startswith("/"):
        raise ValueError(f"Absolute path outside /workspace is not permitted: {raw_path}")
    else:
        rel = cleaned
    candidate = (ws / rel).resolve()
    if candidate != ws and ws not in candidate.parents:
        raise ValueError(f"Path escapes workspace directory: {raw_path}")
    return candidate


@dataclass
class RuntimeState:
    cfg: SigilConfig
    tz: ZoneInfo = field(init=False)
    active_chat_id: str = ""
    pending_media: list[dict[str, Any]] = field(default_factory=list)
    last_tokens: int = 0
    browser_url: str | None = None
    inbox: list[dict[str, Any]] = field(default_factory=list)
    inbox_lock: threading.Lock = field(default_factory=threading.Lock)
    inbox_ready: threading.Event = field(default_factory=threading.Event)
    inbox_last_at: float = 0.0
    turn_mark_lock: threading.Lock = field(default_factory=threading.Lock)
    memory_lock: threading.Lock = field(default_factory=threading.Lock)
    jobs: dict[str, dict[str, Any]] = field(default_factory=dict)
    jobs_lock: threading.Lock = field(default_factory=threading.Lock)
    turn_running: threading.Event = field(default_factory=threading.Event)
    stop_turn: threading.Event = field(default_factory=threading.Event)
    turn_thinking: Any = None
    chat_turn_number: int = 0
    seen_secrets: set[str] = field(default_factory=set)
    progress: dict[str, Any] = field(
        default_factory=lambda: {
            "started": 0.0,
            "step": 0,
            "label": "",
            "token": "",
            "mark": None,
            "last_mid_msg": 0.0,
            "shown": "",
        }
    )
    progress_lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        self.tz = ZoneInfo(self.cfg.timezone or "UTC")
        self.cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.secrets_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.workspace_dir.mkdir(parents=True, exist_ok=True)
        (self.cfg.workspace_dir / "Downloads" / "Telegram").mkdir(parents=True, exist_ok=True)
        (self.cfg.workspace_dir / "Documents").mkdir(parents=True, exist_ok=True)
        (self.cfg.workspace_dir / "temp" / "screenshots").mkdir(parents=True, exist_ok=True)
        (self.cfg.workspace_dir / "temp" / "voice").mkdir(parents=True, exist_ok=True)
        (self.cfg.workspace_dir / "temp" / "compressed").mkdir(parents=True, exist_ok=True)
        (self.cfg.workspace_dir / "temp" / "inspected").mkdir(parents=True, exist_ok=True)
        if self.cfg.telegram_allowed_user_id:
            self.active_chat_id = str(self.cfg.telegram_allowed_user_id)

    @property
    def last_chat_id_path(self) -> Path:
        return self.cfg.secrets_dir / "last_chat_id.txt"

    @property
    def history_path(self) -> Path:
        return self.cfg.secrets_dir / "conversation_history.json"

    @property
    def archive_dir(self) -> Path:
        return self.cfg.workspace_dir / ".conversation_archive"

    @property
    def archive_index_path(self) -> Path:
        return self.cfg.secrets_dir / "archive_index.json"

    @property
    def archive_vectors_path(self) -> Path:
        return self.cfg.secrets_dir / "archive_index.f32"

    @property
    def compaction_log_path(self) -> Path:
        return self.cfg.data_dir / "compaction_log.jsonl"

    @property
    def memory_path(self) -> Path:
        return self.cfg.data_dir / "memory.md"

    @property
    def memory_index_path(self) -> Path:
        return self.cfg.secrets_dir / "memory_index.json"

    @property
    def memory_update_state_path(self) -> Path:
        return self.cfg.secrets_dir / "memory_update_state.json"

    @property
    def memory_update_log_path(self) -> Path:
        return self.cfg.data_dir / "memory_changes.jsonl"

    @property
    def schedule_path(self) -> Path:
        return self.cfg.data_dir / "scheduled_tasks.json"

    @property
    def monitors_path(self) -> Path:
        return self.cfg.data_dir / "monitors.json"

    @property
    def monitors_log_path(self) -> Path:
        return self.cfg.data_dir / "monitor_history.jsonl"

    @property
    def timers_path(self) -> Path:
        return self.cfg.data_dir / "timers.json"

    @property
    def turn_mark_path(self) -> Path:
        return self.cfg.secrets_dir / "active_turn.json"

    @property
    def jobs_path(self) -> Path:
        return self.cfg.secrets_dir / "background_jobs.json"

    @property
    def endpoint_path(self) -> Path:
        return self.cfg.secrets_dir / "preferred_endpoint.txt"

    @property
    def options_path(self) -> Path:
        return self.cfg.secrets_dir / "option_flows.json"

    @property
    def subagents_state_path(self) -> Path:
        return self.cfg.secrets_dir / "subagents.json"

    @property
    def subagents_logs_dir(self) -> Path:
        return self.cfg.workspace_dir / "temp" / "subagents"

    @property
    def osint_jobs_path(self) -> Path:
        return self.cfg.secrets_dir / "osint_jobs.json"

    def get_active_chat_id(self) -> str:
        if self.active_chat_id:
            return str(self.active_chat_id)
        if self.last_chat_id_path.exists():
            try:
                val = self.last_chat_id_path.read_text(encoding="utf-8").strip()
                if val:
                    self.active_chat_id = val
                    return val
            except OSError:
                pass
        if self.cfg.telegram_allowed_user_id:
            return str(self.cfg.telegram_allowed_user_id)
        return ""

    def set_active_chat_id(self, chat_id: str | int) -> None:
        if chat_id:
            self.active_chat_id = str(chat_id)
            try:
                write_atomic(self.last_chat_id_path, self.active_chat_id)
            except OSError:
                pass
