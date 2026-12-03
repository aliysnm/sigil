from __future__ import annotations

import calendar
import json
import re
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sigil.config import SigilConfig
from sigil.state import (
    RuntimeState,
    read_json_safe,
    write_atomic,
    write_atomic_json,
)

MAX_SCHEDULED_TASKS = 100
MAX_MONITORS = 20
MAX_REPEAT_INTERVAL = 120
MONITOR_LOG_MAX_BYTES = 3_000_000
MONITOR_LOG_KEEP_ENTRIES = 2000
DEFAULT_MONITOR_MAX_TOOL_CALLS = 15
LATE_TASK_THRESHOLD_SECONDS = 300
DEFAULT_RETRY_DELAY_SECONDS = 60
MONITOR_CONSECUTIVE_FAIL_ALERT = 3
DEFAULT_POLL_WAIT_SECONDS = 25.0
MIN_POLL_WAIT_SECONDS = 1.0
MONITOR_DONE_MARKER = "MONITOR_DONE"

WEEKDAY_NAMES: tuple[str, ...] = (
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
)

WEEKDAY_ALIASES: dict[str, int] = {
    "mon": 0,
    "monday": 0,
    "tue": 1,
    "tues": 1,
    "tuesday": 1,
    "wed": 2,
    "wednesday": 2,
    "thu": 3,
    "thur": 3,
    "thurs": 3,
    "thursday": 3,
    "fri": 4,
    "friday": 4,
    "sat": 5,
    "saturday": 5,
    "sun": 6,
    "sunday": 6,
}

REPEAT_UNIT_SINGULAR: dict[str, str] = {
    "hourly": "hour",
    "daily": "day",
    "weekly": "week",
    "monthly": "month",
    "yearly": "year",
}

REPEAT_UNIT_PLURAL: dict[str, str] = {
    "hourly": "hours",
    "daily": "days",
    "weekly": "weeks",
    "monthly": "months",
    "yearly": "years",
}

REPEAT_UNIT_ALIASES: dict[str, str] = {
    "hour": "hourly",
    "hours": "hourly",
    "hr": "hourly",
    "hrs": "hourly",
    "hourly": "hourly",
    "every hour": "hourly",
    "day": "daily",
    "days": "daily",
    "daily": "daily",
    "every day": "daily",
    "week": "weekly",
    "weeks": "weekly",
    "wk": "weekly",
    "wks": "weekly",
    "weekly": "weekly",
    "every week": "weekly",
    "month": "monthly",
    "months": "monthly",
    "mo": "monthly",
    "mos": "monthly",
    "monthly": "monthly",
    "every month": "monthly",
    "year": "yearly",
    "years": "yearly",
    "yr": "yearly",
    "yrs": "yearly",
    "yearly": "yearly",
    "annual": "yearly",
    "annually": "yearly",
    "every year": "yearly",
}

_EVERY_N_RE = re.compile(
    r"^every\s+(\d+)\s+(hour|hours|hr|hrs|day|days|week|weeks|wk|wks|month|months|mo|mos|year|years|yr|yrs)$"
)

_MONITOR_REPLY_RE = re.compile(
    r"\W*(UNIMPORTANT|NOT[ _]IMPORTANT|IMPORTANT)\b"
)

_TRANSIENT_KEYS = frozenset({"prompt", "delayed"})


def add_months(base: datetime, months: int) -> datetime:
    """Add calendar months to a datetime, clamping day to the target month's length."""
    index = base.year * 12 + base.month - 1 + months
    year, month = index // 12, index % 12 + 1
    return base.replace(
        year=year,
        month=month,
        day=min(base.day, calendar.monthrange(year, month)[1]),
    )


class SchedulerEngine:
    """Manages persistent scheduled tasks, periodic monitors, and countdown timers."""

    def __init__(self, cfg: SigilConfig, state: RuntimeState) -> None:
        self.cfg = cfg
        self.state = state
        self._lock = threading.RLock()

    @staticmethod
    def add_months(base: datetime, months: int) -> datetime:
        """Add calendar months to a datetime, clamping day to the target month's length."""
        return add_months(base, months)

    def _load_list(self, path: Path) -> list[dict[str, Any]]:
        data = read_json_safe(path, default=[])
        if isinstance(data, list):
            return [dict(item) for item in data if isinstance(item, dict)]
        return []

    def _save_list(self, path: Path, items: list[dict[str, Any]]) -> None:
        write_atomic_json(path, items)

    def _resolve_now(self, now: datetime | None = None) -> datetime:
        if now is None:
            return datetime.now(timezone.utc)
        return self._ensure_aware(now).astimezone(timezone.utc)

    def _ensure_aware(self, dt: datetime) -> datetime:
        if dt.tzinfo is None:
            return dt.replace(tzinfo=self.state.tz)
        return dt

    def _parse_iso_utc(self, iso_text: str) -> datetime:
        return self.parse_task_time(iso_text).astimezone(timezone.utc)

    def _parse_iso_local(self, iso_text: str) -> datetime:
        return self.parse_task_time(iso_text).astimezone(self.state.tz)

    def format_task_time(self, iso_time: str) -> str:
        """Format an ISO 8601 timestamp in the configured timezone."""
        dt = self._parse_iso_local(iso_time)
        tz_label = dt.tzname() or self.cfg.timezone or "UTC"
        return f"{dt.strftime('%Y-%m-%d %H:%M')} ({tz_label})"

    def parse_task_time(self, text: str) -> datetime:
        """Parse an ISO 8601 date or datetime string, defaulting naive values to state.tz."""
        cleaned = (text or "").strip()
        if not cleaned:
            raise ValueError("Timestamp cannot be empty.")
        if cleaned.endswith(("Z", "z")):
            cleaned = cleaned[:-1] + "+00:00"
        when = datetime.fromisoformat(cleaned)
        return self._ensure_aware(when)

    @staticmethod
    def parse_repeat_days(
        text: str | list[str] | list[int] | tuple[int, ...] | None,
    ) -> list[int]:
        """Parse English weekday names into sorted weekday indices (0=monday..6=sunday)."""
        if not text:
            return []
        if isinstance(text, (list, tuple)):
            indices: set[int] = set()
            for item in text:
                if isinstance(item, int) and not isinstance(item, bool):
                    if not 0 <= item <= 6:
                        raise ValueError("Weekday index must be between 0 (monday) and 6 (sunday).")
                    indices.add(item)
                else:
                    name = str(item).strip().lower()
                    if not name:
                        continue
                    if name not in WEEKDAY_ALIASES:
                        raise ValueError(
                            "repeat_days only accepts English weekday names: "
                            "monday, tuesday, wednesday, thursday, friday, saturday, sunday."
                        )
                    indices.add(WEEKDAY_ALIASES[name])
            return sorted(indices)
        cleaned = str(text).strip().lower()
        if cleaned in ("", "none", "-"):
            return []
        names = [part.strip() for part in cleaned.split(",") if part.strip()]
        if any(name not in WEEKDAY_ALIASES for name in names):
            raise ValueError(
                "repeat_days only accepts English weekday names: "
                "monday, tuesday, wednesday, thursday, friday, saturday, sunday."
            )
        return sorted({WEEKDAY_ALIASES[name] for name in names})

    @staticmethod
    def parse_repeat_spec(repeat: str, repeat_interval: int = 1) -> tuple[str, int]:
        """Parse a repeat unit and interval, supporting both unit names and 'every N units'."""
        raw = " ".join((repeat or "").strip().lower().split())
        if raw in ("", "none", "once", "one-time", "onetime"):
            return "", 1
        interval = int(repeat_interval)
        every_match = _EVERY_N_RE.match(raw)
        if every_match:
            parsed_n = int(every_match.group(1))
            unit = REPEAT_UNIT_ALIASES[every_match.group(2)]
            if interval != 1 and interval != parsed_n:
                raise ValueError(
                    "Specify repeat interval either in repeat text or via repeat_interval, not both."
                )
            interval = parsed_n
        elif raw in REPEAT_UNIT_ALIASES:
            unit = REPEAT_UNIT_ALIASES[raw]
        else:
            raise ValueError(
                "repeat must be hourly, daily, weekly, monthly, yearly, or 'every N hours/days/weeks/months/years'."
            )
        if not 1 <= interval <= MAX_REPEAT_INTERVAL:
            raise ValueError(f"repeat_interval must be between 1 and {MAX_REPEAT_INTERVAL}.")
        return unit, interval

    def next_occurrence(self, task: dict[str, Any], after: datetime) -> datetime:
        """Compute the next recurrence datetime strictly after the given timestamp."""
        anchor_raw = task.get("anchor") or task.get("run_at")
        if not anchor_raw:
            raise ValueError("Task is missing anchor and run_at timestamps.")
        anchor = self._parse_iso_local(str(anchor_raw))
        after_local = self._ensure_aware(after).astimezone(self.state.tz)
        after_utc = after_local.astimezone(timezone.utc)
        unit = str(task.get("repeat") or "").strip().lower()
        if unit not in REPEAT_UNIT_SINGULAR:
            raise ValueError(f"Unsupported repeat unit: {unit}")
        n = int(task.get("repeat_interval") or 1)
        if n < 1:
            raise ValueError("repeat_interval must be at least 1.")
        days = task.get("repeat_days") or []
        if days:
            week_start = (anchor - timedelta(days=anchor.weekday())).date()
            probe = max(anchor, after_local).replace(
                hour=anchor.hour,
                minute=anchor.minute,
                second=anchor.second,
                microsecond=anchor.microsecond,
            )
            for offset in range(7 * n + 8):
                cand = probe + timedelta(days=offset)
                weeks = (cand.date() - week_start).days // 7
                if (
                    cand.astimezone(timezone.utc) > after_utc
                    and cand.weekday() in days
                    and weeks % n == 0
                ):
                    return cand
            raise ValueError("Could not compute the next matching weekday occurrence.")
        if unit == "hourly":
            anchor_utc = anchor.astimezone(timezone.utc)
            step = timedelta(hours=n)
            if after_utc < anchor_utc:
                return anchor
            cand_utc = anchor_utc + step * (((after_utc - anchor_utc) // step) + 1)
            return cand_utc.astimezone(self.state.tz)
        if unit in ("daily", "weekly"):
            step = timedelta(days=n * (7 if unit == "weekly" else 1))
            if after_utc < anchor.astimezone(timezone.utc):
                return anchor
            if after_local < anchor:
                cand = anchor
            else:
                cand = anchor + step * (((after_local - anchor) // step) + 1)
            while cand.astimezone(timezone.utc) <= after_utc:
                cand = cand + step
            return cand
        months = n * (12 if unit == "yearly" else 1)
        k = max(
            0,
            ((after_local.year - anchor.year) * 12 + after_local.month - anchor.month) // months - 1,
        )
        while True:
            cand = self.add_months(anchor, k * months)
            if cand.astimezone(timezone.utc) > after_utc:
                return cand
            k += 1

    def _advance_task_in_list(
        self,
        tasks: list[dict[str, Any]],
        task_id: str,
        now_utc: datetime,
    ) -> dict[str, Any] | None:
        updated: dict[str, Any] | None = None
        for task in list(tasks):
            if task.get("id") != task_id:
                continue
            task["runs"] = int(task.get("runs") or 0) + 1
            task.pop("retry_after", None)
            finished = not task.get("repeat")
            if not finished:
                try:
                    nxt = self.next_occurrence(task, now_utc)
                except ValueError:
                    task["paused"] = True
                    updated = dict(task)
                    continue
                limit = int(task.get("repeat_count") or 0)
                finished = bool(limit and task["runs"] >= limit)
                if task.get("repeat_until") and nxt.astimezone(timezone.utc) > self._parse_iso_utc(
                    str(task["repeat_until"])
                ):
                    finished = True
                task["run_at"] = nxt.astimezone(timezone.utc).isoformat()
            if finished:
                tasks.remove(task)
                updated = None
            else:
                updated = dict(task)
        return updated

    def advance_task(self, task_id: str, now: datetime | None = None) -> dict[str, Any] | None:
        """Advance a scheduled task after execution, or remove it if finished."""
        with self._lock:
            tasks = self._load_list(self.state.schedule_path)
            now_utc = self._resolve_now(now)
            updated = self._advance_task_in_list(tasks, task_id.strip(), now_utc)
            self._save_list(self.state.schedule_path, tasks)
            return updated

    def repeat_label(self, task: dict[str, Any]) -> str:
        """Return a human-readable recurrence description for a task or monitor."""
        unit = str(task.get("repeat") or "").strip().lower()
        if not unit:
            return "one-time"
        interval = int(task.get("repeat_interval") or 1)
        if interval == 1:
            unit_name = REPEAT_UNIT_SINGULAR.get(unit, unit)
            label = f"every {unit_name}"
        else:
            unit_name = REPEAT_UNIT_PLURAL.get(unit, unit)
            label = f"every {interval} {unit_name}"
        days = task.get("repeat_days") or []
        if days:
            day_names = [WEEKDAY_NAMES[d] for d in days if isinstance(d, int) and 0 <= d <= 6]
            if day_names:
                label += " (" + ",".join(day_names) + ")"
        if task.get("repeat_until"):
            label += f", until {self.format_task_time(str(task['repeat_until']))}"
        if task.get("repeat_count"):
            label += f", {task.get('runs') or 0}/{task['repeat_count']} runs"
        return label

    def _apply_repeat(
        self,
        task: dict[str, Any],
        repeat: str,
        repeat_interval: int,
        repeat_days: str | list[int],
        repeat_until: str,
        repeat_count: int,
        require_repeat: bool = False,
    ) -> None:
        unit, interval = self.parse_repeat_spec(repeat, repeat_interval)
        if not unit:
            if require_repeat:
                raise ValueError(
                    "repeat is required (hourly, daily, weekly, monthly, yearly, or 'every N hours/days')."
                )
            raw_repeat = (repeat or "").strip().lower()
            if raw_repeat not in ("none", "once", "one-time", "onetime") and self.parse_repeat_days(repeat_days):
                raise ValueError("repeat_days can only be used with weekly schedules.")
            task.update(
                repeat="",
                repeat_interval=1,
                repeat_days=[],
                repeat_until="",
                repeat_count=0,
            )
            return
        days = self.parse_repeat_days(repeat_days)
        if days and unit != "weekly":
            raise ValueError("repeat_days can only be used with weekly schedules.")
        count = int(repeat_count)
        if count < 0:
            raise ValueError("repeat_count cannot be negative.")
        until = ""
        cleaned_until = (repeat_until or "").strip()
        if cleaned_until and cleaned_until.lower() not in ("none", "-"):
            parsed = self.parse_task_time(cleaned_until)
            if len(cleaned_until) == 10:
                parsed = parsed.replace(hour=23, minute=59, second=59)
            until = parsed.astimezone(timezone.utc).isoformat()
        task.update(
            repeat=unit,
            repeat_interval=interval,
            repeat_days=days,
            repeat_until=until,
            repeat_count=count,
        )

    def _align_first_run(self, task: dict[str, Any]) -> None:
        if task.get("repeat_days"):
            anchor_raw = task.get("anchor") or task.get("run_at")
            if not anchor_raw:
                return
            first = self._parse_iso_local(str(anchor_raw))
            if first.weekday() not in task["repeat_days"]:
                task["run_at"] = (
                    self.next_occurrence(task, first).astimezone(timezone.utc).isoformat()
                )

    def scheduled_tasks(
        self,
        action: str = "list",
        instruction: str = "",
        run_at: str = "",
        delay_minutes: int = 0,
        task_id: str = "",
        repeat: str = "",
        repeat_interval: int = 1,
        repeat_days: str = "",
        repeat_until: str = "",
        repeat_count: int = 0,
    ) -> str:
        """Manage persistent scheduled tasks (max 100) that wake Sigil at a future time. action: 'list', 'add' (requires instruction plus run_at or delay_minutes), 'update', 'delete' (or 'cancel'), 'pause', 'resume', or 'run_now' (require task_id). run_at: ISO 8601 datetime such as 2028-11-01T09:00:00Z (no offset uses the configured timezone). delay_minutes: minutes from now. repeat: empty or 'none' for one-time, or hourly, daily, weekly, monthly, yearly, or 'every N hours/days/weeks/months/years'. repeat_interval: every N units (1-120). repeat_days: for weekly only, comma-separated English weekday names (monday..sunday). repeat_until: optional end date or datetime. repeat_count: optional max run count."""
        with self._lock:
            sub = (action or "list").strip().lower()
            tasks = self._load_list(self.state.schedule_path)
            now = datetime.now(self.state.tz)
            now_utc = now.astimezone(timezone.utc)

            if sub == "list":
                if not tasks:
                    return f"No pending scheduled tasks. (0/{MAX_SCHEDULED_TASKS})"
                lines = [f"Scheduled tasks: {len(tasks)}/{MAX_SCHEDULED_TASKS}"]
                for t in sorted(tasks, key=lambda item: str(item.get("run_at") or "")):
                    paused_tag = " | PAUSED" if t.get("paused") else ""
                    lines.append(
                        f"{t['id']} | {self.format_task_time(t['run_at'])} | "
                        f"{self.repeat_label(t)}{paused_tag} | {t['instruction']}"
                    )
                return "\n".join(lines)

            when: datetime | None = None
            if sub in ("add", "update"):
                if delay_minutes and run_at.strip():
                    return "error: run_at and delay_minutes cannot both be provided."
                if delay_minutes:
                    when = now + timedelta(minutes=int(delay_minutes))
                elif run_at.strip():
                    try:
                        when = self.parse_task_time(run_at)
                    except ValueError:
                        return "error: run_at must be ISO 8601 format, e.g. 2028-11-01T09:00:00Z"
                if when is not None and when.astimezone(timezone.utc) <= now_utc:
                    return f"error: scheduled time is in the past: {when.isoformat()}"

            if sub == "add":
                if len(tasks) >= MAX_SCHEDULED_TASKS:
                    return (
                        f"error: scheduled task limit reached ({MAX_SCHEDULED_TASKS}/{MAX_SCHEDULED_TASKS}). "
                        "Delete an existing task before adding a new one."
                    )
                if not instruction.strip():
                    return "error: instruction cannot be empty."
                if when is None:
                    return "error: run_at or delay_minutes is required."
                chat_id = self.state.get_active_chat_id()
                if not chat_id:
                    return "error: active chat ID is unknown."
                iso_when = when.astimezone(timezone.utc).isoformat()
                task: dict[str, Any] = {
                    "id": uuid.uuid4().hex[:8],
                    "run_at": iso_when,
                    "anchor": iso_when,
                    "instruction": instruction.strip(),
                    "chat_id": chat_id,
                    "created_at": now_utc.isoformat(),
                    "runs": 0,
                }
                try:
                    self._apply_repeat(
                        task,
                        repeat,
                        repeat_interval,
                        repeat_days,
                        repeat_until,
                        repeat_count,
                    )
                except ValueError as exc:
                    return f"error: {exc}"
                self._align_first_run(task)
                if task.get("repeat_until") and self._parse_iso_utc(task["run_at"]) > self._parse_iso_utc(
                    task["repeat_until"]
                ):
                    return "error: repeat_until cannot be earlier than the first scheduled run."
                tasks.append(task)
                self._save_list(self.state.schedule_path, tasks)
                return (
                    f"Scheduled: {task['id']} | {self.format_task_time(task['run_at'])} | "
                    f"{self.repeat_label(task)} | {len(tasks)}/{MAX_SCHEDULED_TASKS}"
                )

            known_task_actions = ("delete", "cancel", "pause", "resume", "run_now", "update")
            if sub not in known_task_actions:
                return f"error: unknown action: {action}"

            target_id = task_id.strip()
            task = next((t for t in tasks if t.get("id") == target_id), None)
            if task is None:
                return f"error: unknown task: {task_id}"

            if sub in ("delete", "cancel"):
                self._save_list(self.state.schedule_path, [t for t in tasks if t is not task])
                return f"Deleted scheduled task: {task['id']}"

            if sub == "pause":
                task["paused"] = True
            elif sub == "resume":
                task["paused"] = False
                if task.get("repeat") and self._parse_iso_utc(task["run_at"]) <= now_utc:
                    nxt = self.next_occurrence(task, now_utc)
                    if task.get("repeat_until") and nxt.astimezone(timezone.utc) > self._parse_iso_utc(
                        str(task["repeat_until"])
                    ):
                        return (
                            "error: task repeat_until has already passed; "
                            "update repeat_until or delete the task."
                        )
                    task["run_at"] = nxt.astimezone(timezone.utc).isoformat()
            elif sub == "run_now":
                task["paused"] = False
                task["retry_after"] = now_utc.isoformat()
            elif sub == "update":
                if instruction.strip():
                    task["instruction"] = instruction.strip()
                if when is not None:
                    iso_when = when.astimezone(timezone.utc).isoformat()
                    task["run_at"] = iso_when
                    task["anchor"] = iso_when
                    task.pop("retry_after", None)
                repeat_changed = bool(
                    repeat.strip()
                    or repeat_days.strip()
                    or repeat_until.strip()
                    or repeat_count != 0
                    or repeat_interval != 1
                )
                if repeat_changed:
                    effective_repeat = repeat.strip() or str(task.get("repeat") or "")
                    if repeat.strip():
                        effective_interval = int(repeat_interval)
                    else:
                        effective_interval = (
                            int(repeat_interval)
                            if repeat_interval != 1
                            else int(task.get("repeat_interval") or 1)
                        )
                    try:
                        parsed_unit, _ = self.parse_repeat_spec(effective_repeat, effective_interval)
                    except ValueError as exc:
                        return f"error: {exc}"
                    if repeat_days.strip():
                        effective_days: str | list[int] = repeat_days
                    elif parsed_unit == "weekly":
                        effective_days = list(task.get("repeat_days") or [])
                    else:
                        effective_days = ""
                    if repeat_until.strip():
                        effective_until = repeat_until
                    else:
                        effective_until = str(task.get("repeat_until") or "")
                    effective_count = (
                        int(repeat_count)
                        if repeat_count != 0
                        else int(task.get("repeat_count") or 0)
                    )
                    try:
                        self._apply_repeat(
                            task,
                            effective_repeat,
                            effective_interval,
                            effective_days,
                            effective_until,
                            effective_count,
                        )
                    except ValueError as exc:
                        return f"error: {exc}"
                task.setdefault("anchor", task["run_at"])
                self._align_first_run(task)
                if task.get("repeat_until") and self._parse_iso_utc(task["run_at"]) > self._parse_iso_utc(
                    str(task["repeat_until"])
                ):
                    return "error: repeat_until cannot be earlier than the next scheduled run."

            self._save_list(self.state.schedule_path, tasks)
            return (
                f"{sub}: {task['id']} | {self.format_task_time(task['run_at'])} | "
                f"{self.repeat_label(task)}"
            )

    def is_task_delayed(self, task: dict[str, Any], now: datetime | None = None) -> bool:
        """Return True if a task is running significantly past its scheduled run_at time."""
        run_raw = task.get("run_at")
        if not run_raw:
            return False
        now_utc = self._resolve_now(now)
        try:
            planned = self._parse_iso_utc(str(run_raw))
        except ValueError:
            return False
        return (now_utc - planned).total_seconds() > LATE_TASK_THRESHOLD_SECONDS

    def build_task_prompt(self, task: dict[str, Any], now: datetime | None = None) -> str:
        """Build the wake-up prompt delivered to the agent when a scheduled task fires."""
        owner = self.cfg.owner_name or "the owner"
        planned = self.format_task_time(str(task["run_at"]))
        late = self.is_task_delayed(task, now=now)
        late_note = (
            " | server was offline at scheduled time; task is running delayed"
            if late
            else ""
        )
        return (
            f"[SCHEDULED TASK TRIGGERED | id: {task['id']} | scheduled: {planned} | "
            f"{self.repeat_label(task)}{late_note}]\n"
            f"This message is not from {owner}; it is a scheduled task you previously left for yourself:\n"
            f"{task['instruction']}"
        )

    def pop_due_tasks(
        self,
        now: datetime | None = None,
        auto_advance: bool = True,
    ) -> list[dict[str, Any]]:
        """Return all due non-paused scheduled tasks, advancing or removing them atomically."""
        with self._lock:
            now_utc = self._resolve_now(now)
            tasks = self._load_list(self.state.schedule_path)
            due_tasks: list[dict[str, Any]] = []
            for task in sorted(tasks, key=lambda item: str(item.get("run_at") or "")):
                if task.get("paused"):
                    continue
                due_raw = task.get("retry_after") or task.get("run_at")
                if not due_raw:
                    continue
                try:
                    due_at = self._parse_iso_utc(str(due_raw))
                except ValueError:
                    continue
                if due_at > now_utc:
                    continue
                snapshot = dict(task)
                snapshot["delayed"] = self.is_task_delayed(task, now=now_utc)
                snapshot["prompt"] = self.build_task_prompt(task, now=now_utc)
                due_tasks.append(snapshot)
            if auto_advance and due_tasks:
                for popped in due_tasks:
                    self._advance_task_in_list(tasks, str(popped["id"]), now_utc)
                self._save_list(self.state.schedule_path, tasks)
            return due_tasks

    def schedule_task_retry(
        self,
        task: dict[str, Any],
        delay_seconds: int = DEFAULT_RETRY_DELAY_SECONDS,
        now: datetime | None = None,
    ) -> None:
        """Requeue a popped or pending task to retry after delivery failure."""
        with self._lock:
            now_utc = self._resolve_now(now)
            retry_at = (now_utc + timedelta(seconds=max(1, int(delay_seconds)))).isoformat()
            tasks = self._load_list(self.state.schedule_path)
            task_id = str(task.get("id") or "")
            existing = next((t for t in tasks if t.get("id") == task_id), None)
            cleaned = {k: v for k, v in task.items() if k not in _TRANSIENT_KEYS}
            cleaned["retry_after"] = retry_at
            if existing is not None:
                if "run_at" in cleaned:
                    existing["run_at"] = cleaned["run_at"]
                existing["runs"] = int(cleaned.get("runs") or 0)
                existing["retry_after"] = retry_at
            else:
                tasks.append(cleaned)
            self._save_list(self.state.schedule_path, tasks)

    @staticmethod
    def timer_label(seconds: int) -> str:
        """Format a timer duration in seconds as a concise English string."""
        minutes, rest = divmod(max(0, int(seconds)), 60)
        if minutes and rest:
            return f"{minutes} min {rest} sec"
        return f"{minutes} min" if minutes else f"{rest} sec"

    def timer_clock(self, iso_time: str) -> str:
        """Format an ISO 8601 timestamp as local HH:MM:SS in state.tz."""
        return self._parse_iso_local(iso_time).strftime("%H:%M:%S")

    def timer(
        self,
        action: str = "set",
        seconds: int = 0,
        minutes: int = 0,
        note: str = "",
        timer_id: str = "",
    ) -> str:
        """Set or manage short countdown timers that resume the main conversation upon expiry. action: 'set' (requires seconds or minutes, plus note), 'list', or 'cancel' (requires timer_id). Timers fire after the current turn ends and survive restarts."""
        with self._lock:
            sub = (action or "set").strip().lower()
            timers = self._load_list(self.state.timers_path)

            if sub == "list":
                if not timers:
                    return "No active timers."
                return "\n".join(
                    f"{t['id']} | {self.timer_clock(t['run_at'])} | {t['note']}"
                    for t in sorted(timers, key=lambda item: str(item.get("run_at") or ""))
                )

            if sub in ("cancel", "delete"):
                target_id = timer_id.strip()
                left = [t for t in timers if t.get("id") != target_id]
                if len(left) == len(timers):
                    return f"error: unknown timer: {timer_id}"
                self._save_list(self.state.timers_path, left)
                return f"Cancelled timer: {target_id}"

            if sub not in ("set", "add"):
                return f"error: unknown action: {action}"

            if int(seconds) < 0 or int(minutes) < 0:
                return "error: seconds and minutes cannot be negative."
            total = int(seconds) + int(minutes) * 60
            if total < 1:
                return "error: seconds or minutes must be at least 1 second total."
            if not note.strip():
                return "error: note cannot be empty."
            chat_id = self.state.get_active_chat_id()
            if not chat_id:
                return "error: active chat ID is unknown."
            run_at = (datetime.now(timezone.utc) + timedelta(seconds=total)).isoformat()
            item: dict[str, Any] = {
                "id": uuid.uuid4().hex[:8],
                "run_at": run_at,
                "seconds": total,
                "note": note.strip(),
                "chat_id": chat_id,
            }
            self._save_list(self.state.timers_path, timers + [item])
            return (
                f"Timer set: {item['id']} | in {self.timer_label(total)}, at {self.timer_clock(run_at)}. "
                "Finish your current reply now; you will wake up when the timer expires."
            )

    def build_timer_prompt(self, timer: dict[str, Any]) -> str:
        """Build the wake-up prompt delivered to the agent when a countdown timer expires."""
        owner = self.cfg.owner_name or "the owner"
        duration = self.timer_label(int(timer.get("seconds") or 0))
        return (
            f"[TIMER EXPIRED | id: {timer['id']} | duration: {duration}]\n"
            f"This message is not from {owner}; it is a countdown timer you set for yourself. "
            f"Your note: {timer['note']}\n"
            "Inspect the actual current state using tools first, then decide what to do."
        )

    def pop_due_timers(self, now: datetime | None = None) -> list[dict[str, Any]]:
        """Remove and return all expired timers sorted by fire time."""
        with self._lock:
            now_utc = self._resolve_now(now)
            timers = self._load_list(self.state.timers_path)
            due: list[dict[str, Any]] = []
            remaining: list[dict[str, Any]] = []
            for item in sorted(timers, key=lambda t: str(t.get("run_at") or "")):
                run_raw = item.get("run_at")
                if not run_raw:
                    continue
                try:
                    due_at = self._parse_iso_utc(str(run_raw))
                except ValueError:
                    continue
                if due_at <= now_utc:
                    snapshot = dict(item)
                    snapshot["prompt"] = self.build_timer_prompt(item)
                    due.append(snapshot)
                else:
                    remaining.append(item)
            if due:
                self._save_list(self.state.timers_path, remaining)
            return due

    def get_monitor_history(self, monitor_id: str = "", limit: int = 10) -> list[dict[str, Any]]:
        """Read recent monitor execution records from the JSONL history log."""
        with self._lock:
            path = self.state.monitors_log_path
            if not path.exists():
                return []
            entries: list[dict[str, Any]] = []
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    for line in handle:
                        stripped = line.strip()
                        if not stripped:
                            continue
                        try:
                            parsed = json.loads(stripped)
                        except ValueError:
                            continue
                        if isinstance(parsed, dict):
                            entries.append(parsed)
            except OSError:
                return []
            target = monitor_id.strip()
            filtered = [e for e in entries if not target or e.get("id") == target]
            clamped = max(1, int(limit or 10))
            return filtered[-clamped:]

    def monitors(
        self,
        action: str = "list",
        instruction: str = "",
        report_when: str = "",
        repeat: str = "",
        repeat_interval: int = 1,
        repeat_days: str = "",
        run_at: str = "",
        monitor_id: str = "",
        limit: int = 10,
        stop_after_report: bool = False,
    ) -> str:
        """Manage recurring silent background monitors (max 20) that notify the owner only when an important condition is met. Set stop_after_report=True to remove the monitor automatically after its first important report. action: 'list', 'history' (optional monitor_id and limit), 'add' (requires instruction, report_when, and repeat), 'update', 'delete' (or 'cancel'), 'pause', 'resume', or 'run_now' (require monitor_id). repeat: hourly, daily, weekly, monthly, yearly, or 'every N hours/days/weeks/months/years'. repeat_days: for weekly, comma-separated English weekday names (monday..sunday). run_at: optional first run ISO 8601 timestamp (empty means in 1 minute)."""
        with self._lock:
            sub = (action or "list").strip().lower()
            items = self._load_list(self.state.monitors_path)
            now = datetime.now(self.state.tz)
            now_utc = now.astimezone(timezone.utc)

            if sub == "list":
                if not items:
                    return f"No active monitors. (0/{MAX_MONITORS})"
                lines = [f"Monitors: {len(items)}/{MAX_MONITORS}"]
                for m in items:
                    if m.get("last_run"):
                        last = f"last: {self.format_task_time(m['last_run'])} {m.get('last_status')}"
                    else:
                        last = "never run"
                    paused_tag = " | PAUSED" if m.get("paused") else ""
                    one_shot_tag = " | stop_after_report" if m.get("stop_after_report") else ""
                    lines.append(
                        f"{m['id']} | next {self.format_task_time(m['run_at'])} | "
                        f"{self.repeat_label(m)} | {last}{paused_tag}{one_shot_tag} | "
                        f"{m['instruction']} | report when: {m['report_when']}"
                    )
                return "\n".join(lines)

            if sub == "history":
                clamped_limit = max(1, min(int(limit or 10), 100))
                entries = self.get_monitor_history(monitor_id.strip(), clamped_limit)
                if not entries:
                    return "No entries in monitor history."
                return "\n".join(
                    f"{self.format_task_time(str(e['time']))} | {e.get('id', '')} | "
                    f"{e.get('status', '')} | {str(e.get('instruction', ''))[:80]} | "
                    f"{str(e.get('summary', ''))[:300]}"
                    for e in entries
                )

            if sub == "add":
                if len(items) >= MAX_MONITORS:
                    return (
                        f"error: monitor limit reached ({MAX_MONITORS}/{MAX_MONITORS}). "
                        "Delete an existing monitor before adding a new one."
                    )
                if not instruction.strip() or not report_when.strip():
                    return "error: instruction and report_when are required."
                if not repeat.strip():
                    return (
                        "error: repeat is required "
                        "(hourly, daily, weekly, monthly, yearly, or 'every N hours/days')."
                    )
                chat_id = self.state.get_active_chat_id()
                if not chat_id:
                    return "error: active chat ID is unknown."
                try:
                    when = self.parse_task_time(run_at) if run_at.strip() else now + timedelta(minutes=1)
                except ValueError:
                    return "error: run_at must be ISO 8601 format, e.g. 2028-11-01T09:00:00Z"
                iso_when = when.astimezone(timezone.utc).isoformat()
                monitor: dict[str, Any] = {
                    "id": uuid.uuid4().hex[:8],
                    "run_at": iso_when,
                    "anchor": iso_when,
                    "instruction": instruction.strip(),
                    "report_when": report_when.strip(),
                    "chat_id": chat_id,
                    "created_at": now_utc.isoformat(),
                    "runs": 0,
                    "stop_after_report": bool(stop_after_report),
                }
                try:
                    self._apply_repeat(
                        monitor,
                        repeat,
                        repeat_interval,
                        repeat_days,
                        "",
                        0,
                        require_repeat=True,
                    )
                except ValueError as exc:
                    return f"error: {exc}"
                self._align_first_run(monitor)
                items.append(monitor)
                self._save_list(self.state.monitors_path, items)
                return (
                    f"Monitor added: {monitor['id']} | first run {self.format_task_time(monitor['run_at'])} | "
                    f"{self.repeat_label(monitor)} | {len(items)}/{MAX_MONITORS}"
                )

            known_monitor_actions = ("delete", "cancel", "pause", "resume", "run_now", "update")
            if sub not in known_monitor_actions:
                return f"error: unknown action: {action}"

            target_id = monitor_id.strip()
            monitor = next((m for m in items if m.get("id") == target_id), None)
            if monitor is None:
                return f"error: unknown monitor: {monitor_id}"

            if sub in ("delete", "cancel"):
                self._save_list(self.state.monitors_path, [m for m in items if m is not monitor])
                return f"Monitor deleted: {monitor['id']} (history log preserved)"

            if sub == "pause":
                monitor["paused"] = True
            elif sub == "resume":
                monitor["paused"] = False
                if self._parse_iso_utc(monitor["run_at"]) <= now_utc:
                    monitor["run_at"] = (
                        self.next_occurrence(monitor, now_utc).astimezone(timezone.utc).isoformat()
                    )
            elif sub == "run_now":
                monitor["paused"] = False
                monitor["run_at"] = now_utc.isoformat()
            elif sub == "update":
                if instruction.strip():
                    monitor["instruction"] = instruction.strip()
                if report_when.strip():
                    monitor["report_when"] = report_when.strip()
                if stop_after_report:
                    monitor["stop_after_report"] = True
                if run_at.strip():
                    try:
                        iso_when = self.parse_task_time(run_at).astimezone(timezone.utc).isoformat()
                    except ValueError:
                        return "error: run_at must be ISO 8601 format, e.g. 2028-11-01T09:00:00Z"
                    monitor["run_at"] = iso_when
                    monitor["anchor"] = iso_when
                if repeat.strip() or repeat_days.strip() or repeat_interval != 1:
                    effective_repeat = repeat.strip() or str(monitor.get("repeat") or "")
                    if repeat.strip():
                        effective_interval = int(repeat_interval)
                    else:
                        effective_interval = (
                            int(repeat_interval)
                            if repeat_interval != 1
                            else int(monitor.get("repeat_interval") or 1)
                        )
                    try:
                        parsed_unit, _ = self.parse_repeat_spec(effective_repeat, effective_interval)
                    except ValueError as exc:
                        return f"error: {exc}"
                    if repeat_days.strip():
                        effective_days: str | list[int] = repeat_days
                    elif parsed_unit == "weekly":
                        effective_days = list(monitor.get("repeat_days") or [])
                    else:
                        effective_days = ""
                    try:
                        self._apply_repeat(
                            monitor,
                            effective_repeat,
                            effective_interval,
                            effective_days,
                            "",
                            0,
                            require_repeat=True,
                        )
                    except ValueError as exc:
                        return f"error: {exc}"
                monitor.setdefault("anchor", monitor["run_at"])
                self._align_first_run(monitor)

            self._save_list(self.state.monitors_path, items)
            return (
                f"{sub}: {monitor['id']} | next {self.format_task_time(monitor['run_at'])} | "
                f"{self.repeat_label(monitor)}"
            )

    def build_monitor_prompt(self, monitor: dict[str, Any]) -> str:
        """Build the isolated execution prompt for a periodic monitor run."""
        owner = self.cfg.owner_name or "the owner"
        reported = [
            e
            for e in self.get_monitor_history(str(monitor["id"]), 200)
            if e.get("status") == "important"
        ][-5:]
        known = (
            "\n".join(
                f"- {self.format_task_time(str(e['time']))}: {str(e.get('summary', ''))[:300]}"
                for e in reported
            )
            or "none"
        )
        return (
            f"[MONITOR RUNNING | id: {monitor['id']} | {self.repeat_label(monitor)}]\n"
            f"This message is not from {owner}; it is an automated background monitor separate from the main chat. "
            "Work quickly and concisely. If you need the browser, open a new tab and close it when finished. "
            f"Do not write to memory, do not add tasks, monitors, or timers, and do not send media to {owner}.\n"
            f"What to check: {monitor['instruction']}\n"
            f"Report to {owner} when: {monitor['report_when']}\n"
            f"Previously reported to {owner}:\n{known}\n"
            "Do not treat previously reported findings as important again; only report genuinely new developments.\n"
            "On the first line of your reply, write ONLY IMPORTANT or UNIMPORTANT. "
            f"If IMPORTANT, write the message to send to {owner} on the following lines. "
            "If UNIMPORTANT, write a single sentence summarizing what you checked and what you found.\n"
            "If the one-time condition this monitor was waiting for has now occurred and further checks are pointless "
            "(for example, service is back online, package delivered, item back in stock), "
            f"append a separate final line containing ONLY {MONITOR_DONE_MARKER} after your IMPORTANT message. "
            "Do not include it for ongoing tracking (such as every new release or every new post)."
        )

    @staticmethod
    def parse_monitor_reply(text: str) -> tuple[str, str]:
        """Classify a monitor model reply into ('important'|'unimportant'|'uncertain', body)."""
        cleaned = (text or "").strip()
        lines = cleaned.splitlines()
        first = lines[0].upper() if lines else ""
        body = "\n".join(lines[1:]).strip()
        match = _MONITOR_REPLY_RE.match(first)
        if not match:
            return "uncertain", cleaned
        token = match.group(1)
        status = "important" if token == "IMPORTANT" else "unimportant"
        return status, body or cleaned

    def pop_due_monitors(
        self,
        now: datetime | None = None,
        max_count: int = 1,
    ) -> list[dict[str, Any]]:
        """Pop due non-paused monitors (default one per pass) and advance their next run time."""
        with self._lock:
            now_utc = self._resolve_now(now)
            monitors = self._load_list(self.state.monitors_path)
            due: list[dict[str, Any]] = []
            for monitor in sorted(monitors, key=lambda item: str(item.get("run_at") or "")):
                if monitor.get("paused"):
                    continue
                run_raw = monitor.get("run_at")
                if not run_raw:
                    continue
                try:
                    due_at = self._parse_iso_utc(str(run_raw))
                except ValueError:
                    continue
                if due_at <= now_utc:
                    due.append(monitor)
            if not due:
                return []
            selected = due[:max_count] if max_count is not None and max_count > 0 else due
            snapshots: list[dict[str, Any]] = []
            for monitor in selected:
                snapshot = dict(monitor)
                snapshot["prompt"] = self.build_monitor_prompt(monitor)
                snapshots.append(snapshot)
                try:
                    monitor["run_at"] = (
                        self.next_occurrence(monitor, now_utc).astimezone(timezone.utc).isoformat()
                    )
                except ValueError:
                    monitor["paused"] = True
            self._save_list(self.state.monitors_path, monitors)
            return snapshots

    def log_monitor_result(
        self,
        monitor: dict[str, Any] | str,
        status: str,
        summary: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Record a monitor run to history, update failure/run counters, and handle auto-stop."""
        with self._lock:
            now_utc = self._resolve_now(now)
            monitors = self._load_list(self.state.monitors_path)
            if isinstance(monitor, str):
                monitor_id = monitor.strip()
                monitor_dict: dict[str, Any] = next(
                    (m for m in monitors if m.get("id") == monitor_id),
                    {"id": monitor_id, "instruction": ""},
                )
            else:
                monitor_dict = dict(monitor)
                monitor_id = str(monitor_dict.get("id") or "").strip()

            live = next((m for m in monitors if m.get("id") == monitor_id), None)
            instruction = str((live or monitor_dict).get("instruction") or "")

            raw_status = (status or "").strip().lower()
            if raw_status == "important":
                normalized_status = "important"
            elif raw_status in ("unimportant", "not_important", "not important"):
                normalized_status = "unimportant"
            elif raw_status == "error":
                normalized_status = "error"
            else:
                normalized_status = "uncertain"

            raw_summary = (summary or "").strip()
            has_done_marker = any(
                line.strip(" \t`*_-").upper() == MONITOR_DONE_MARKER
                for line in raw_summary.splitlines()
            )
            cleaned_summary = "\n".join(
                line
                for line in raw_summary.splitlines()
                if line.strip(" \t`*_-").upper() != MONITOR_DONE_MARKER
            ).strip()
            effective_summary = cleaned_summary or raw_summary

            log_path = self.state.monitors_log_path
            log_path.parent.mkdir(parents=True, exist_ok=True)
            entry = {
                "id": monitor_id,
                "time": now_utc.isoformat(),
                "status": normalized_status,
                "instruction": instruction,
                "summary": effective_summary[:1500],
            }
            with open(log_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
            if log_path.exists() and log_path.stat().st_size > MONITOR_LOG_MAX_BYTES:
                keep = self.get_monitor_history(limit=MONITOR_LOG_KEEP_ENTRIES)
                write_atomic(
                    log_path,
                    "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in keep),
                )

            stop_after_report = bool((live or monitor_dict).get("stop_after_report"))
            finished = normalized_status == "important" and (stop_after_report or has_done_marker)
            fails = 0
            removed = False

            if live is not None:
                live["runs"] = int(live.get("runs") or 0) + 1
                live["last_run"] = now_utc.isoformat()
                live["last_status"] = normalized_status
                fails = int(live.get("fails") or 0) + 1 if normalized_status == "error" else 0
                live["fails"] = fails
                if finished:
                    monitors = [m for m in monitors if m.get("id") != monitor_id]
                    removed = True
                else:
                    try:
                        if self._parse_iso_utc(str(live["run_at"])) <= now_utc:
                            live["run_at"] = (
                                self.next_occurrence(live, now_utc)
                                .astimezone(timezone.utc)
                                .isoformat()
                            )
                    except ValueError:
                        live["paused"] = True
                self._save_list(self.state.monitors_path, monitors)

            notification_text = ""
            if normalized_status == "important":
                notification_text = effective_summary
                if finished:
                    notification_text += "\n\n(This monitor has finished and was removed.)"

            alert_failures = fails == MONITOR_CONSECUTIVE_FAIL_ALERT
            failure_alert_text = (
                f"This monitor has failed {MONITOR_CONSECUTIVE_FAIL_ALERT} times in a row: {instruction[:200]}"
                if alert_failures
                else ""
            )
            return {
                "id": monitor_id,
                "status": normalized_status,
                "summary": effective_summary,
                "finished": finished,
                "removed": removed,
                "fails": fails,
                "should_notify": normalized_status == "important",
                "notification_text": notification_text,
                "alert_consecutive_failures": alert_failures,
                "failure_alert_text": failure_alert_text,
            }

    def recover_missed_jobs(self, now: datetime | None = None) -> dict[str, Any]:
        """Inspect and repair persisted schedules on startup, reporting overdue items."""
        with self._lock:
            now_utc = self._resolve_now(now)
            repaired = 0

            tasks = self._load_list(self.state.schedule_path)
            tasks_dirty = False
            overdue_tasks: list[str] = []
            for task in tasks:
                if not task.get("anchor") and task.get("run_at"):
                    task["anchor"] = task["run_at"]
                    tasks_dirty = True
                    repaired += 1
                if task.get("paused"):
                    continue
                due_raw = task.get("retry_after") or task.get("run_at")
                if not due_raw:
                    continue
                try:
                    if self._parse_iso_utc(str(due_raw)) <= now_utc:
                        overdue_tasks.append(str(task.get("id") or ""))
                except ValueError:
                    task["paused"] = True
                    tasks_dirty = True
                    repaired += 1
            if tasks_dirty:
                self._save_list(self.state.schedule_path, tasks)

            monitors = self._load_list(self.state.monitors_path)
            monitors_dirty = False
            overdue_monitors: list[str] = []
            for monitor in monitors:
                if not monitor.get("anchor") and monitor.get("run_at"):
                    monitor["anchor"] = monitor["run_at"]
                    monitors_dirty = True
                    repaired += 1
                if monitor.get("paused"):
                    continue
                run_raw = monitor.get("run_at")
                if not run_raw:
                    continue
                try:
                    if self._parse_iso_utc(str(run_raw)) <= now_utc:
                        overdue_monitors.append(str(monitor.get("id") or ""))
                except ValueError:
                    monitor["paused"] = True
                    monitors_dirty = True
                    repaired += 1
            if monitors_dirty:
                self._save_list(self.state.monitors_path, monitors)

            timers = self._load_list(self.state.timers_path)
            overdue_timers: list[str] = []
            for item in timers:
                run_raw = item.get("run_at")
                if not run_raw:
                    continue
                try:
                    if self._parse_iso_utc(str(run_raw)) <= now_utc:
                        overdue_timers.append(str(item.get("id") or ""))
                except ValueError:
                    continue

            return {
                "overdue_tasks": overdue_tasks,
                "overdue_monitors": overdue_monitors,
                "overdue_timers": overdue_timers,
                "repaired": repaired,
            }

    def next_task_delay(
        self,
        now: datetime | None = None,
        max_wait: float = DEFAULT_POLL_WAIT_SECONDS,
        extra_deadlines: tuple[float, ...] | list[float] | None = None,
    ) -> float:
        """Compute optimal sleep interval in seconds until the next due item or deadline."""
        with self._lock:
            cap = float(max_wait)
            try:
                all_items = (
                    self._load_list(self.state.schedule_path)
                    + self._load_list(self.state.monitors_path)
                    + self._load_list(self.state.timers_path)
                )
            except Exception:
                return cap
            now_ts = self._resolve_now(now).timestamp()
            wait = cap
            for item in all_items:
                if item.get("paused"):
                    continue
                due_raw = item.get("retry_after") or item.get("run_at")
                if not due_raw:
                    continue
                try:
                    due_ts = self._parse_iso_utc(str(due_raw)).timestamp()
                except ValueError:
                    continue
                wait = min(wait, due_ts - now_ts)
            if extra_deadlines:
                for deadline in extra_deadlines:
                    if deadline and deadline > 0:
                        wait = min(wait, float(deadline) - now_ts)
            return max(MIN_POLL_WAIT_SECONDS, min(cap, wait))
