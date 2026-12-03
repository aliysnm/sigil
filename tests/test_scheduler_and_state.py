from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from google.genai import types

from sigil.config import SigilConfig
from sigil.memory_archive import MemoryArchiveEngine
from sigil.providers import ProviderRouter, SKIP_THOUGHT_SIGNATURE, strip_empty_thought_signatures
from sigil.scheduler_engine import SchedulerEngine
from sigil.state import RuntimeState, resolve_host_workspace_path, write_atomic_json


def _make_cfg(tmp_path: Path) -> SigilConfig:
    return SigilConfig(
        telegram_allowed_user_id=123456,
        data_dir=tmp_path / "data",
        secrets_dir=tmp_path / "secrets",
        workspace_dir=tmp_path / "workspace",
        tool_config_path=tmp_path / "tools.json",
        system_guide_path=tmp_path / "guide.md",
        gemini_api_key="test-key-1",
        gemini_backup_api_keys=("test-key-2",),
        timezone="UTC",
    )


def test_workspace_path_traversal_guard(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True)
    ok_path = resolve_host_workspace_path(ws, "/workspace/notes/a.txt")
    assert ws in ok_path.parents

    with pytest.raises(ValueError):
        resolve_host_workspace_path(ws, "/workspace/../../etc/passwd")

    with pytest.raises(ValueError):
        resolve_host_workspace_path(ws, "/etc/shadow")


def test_strip_empty_thought_signatures() -> None:
    short_text_part = types.Part(text="hi", thought_signature=b"short")
    short_fc_part = types.Part(
        function_call=types.FunctionCall(name="shell", args={"command": "ls"}),
        thought_signature=b"short",
    )
    long_sig = b"x" * 240
    valid_part = types.Part(text="keep", thought_signature=long_sig)
    history = [types.Content(role="model", parts=[short_text_part, short_fc_part, valid_part])]

    removed = strip_empty_thought_signatures(history)
    assert removed == 2
    assert short_text_part.thought_signature is None
    assert short_fc_part.thought_signature == SKIP_THOUGHT_SIGNATURE
    assert valid_part.thought_signature == long_sig


def test_scheduler_tasks_timers_and_monitors(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    state = RuntimeState(cfg)
    sched = SchedulerEngine(cfg, state)

    res_timer = sched.timer(action="set", minutes=1, note="Brew tea")
    assert "Timer set:" in res_timer
    now = datetime.now(timezone.utc)
    assert sched.pop_due_timers(now=now - timedelta(seconds=5)) == []
    due_now = sched.pop_due_timers(now=now + timedelta(seconds=120))
    assert len(due_now) == 1
    assert "Brew tea" in due_now[0]["prompt"]

    res_mon = sched.monitors(
        action="add",
        instruction="Check if v1.0 is released",
        report_when="v1.0 appears",
        repeat="hourly",
    )
    assert "Monitor added:" in str(res_mon)
    assert "v1.0 is released" in sched.monitors(action="list")


def test_memory_initialization_and_lexical_search(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    state = RuntimeState(cfg)
    mem = MemoryArchiveEngine(cfg, state, router=None)
    mem.ensure_memory_initialized()
    assert state.memory_path.exists()
    state.memory_path.write_text(
        "# Sigil Memory\n\n## Identity\n- Autonomous assistant.\n\n## Projects\n- Working on Sigil open-source release.\n",
        encoding="utf-8",
    )
    assert "Autonomous assistant" in mem.core_memory_block()
    found = mem.search_memory("open-source release")
    assert "Sigil" in found


def test_provider_router_initializes_with_gemini3_defaults(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    state = RuntimeState(cfg)
    router = ProviderRouter(cfg, state)
    assert router.active_model().startswith("gemini-3")
    status = router.provider_status()
    assert isinstance(status, dict)
    write_atomic_json(tmp_path / "sample.json", {"ok": True})
    assert (tmp_path / "sample.json").exists()
