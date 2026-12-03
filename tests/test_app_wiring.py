from __future__ import annotations

import json
from pathlib import Path

from sigil.app import SigilApp
from sigil.config import SigilConfig


def _base_cfg(tmp_path: Path, **overrides) -> SigilConfig:
    tool_cfg = tmp_path / "tools.json"
    tool_cfg.write_text(
        json.dumps(
            {
                "deferred_enabled": True,
                "core_tools": ["shell", "web_search", "browser", "progress_message", "send_voice"],
                "idle_evict_turns": 7,
                "max_search_results": 5,
            }
        ),
        encoding="utf-8",
    )
    guide = tmp_path / "SYSTEM_GUIDE.md"
    guide.write_text("# Sigil System Guide\n\n## Architecture\nModular runtime.\n", encoding="utf-8")
    defaults = dict(
        data_dir=tmp_path / "data",
        secrets_dir=tmp_path / "secrets",
        workspace_dir=tmp_path / "workspace",
        tool_config_path=tool_cfg,
        system_guide_path=guide,
        gemini_api_key="dummy-key",
        timezone="UTC",
        web_search_enabled=False,
        wikipedia_enabled=False,
        weather_enabled=False,
        osint_enabled=False,
        usb_helper_enabled=False,
        host_access_enabled=False,
    )
    defaults.update(overrides)
    return SigilConfig(**defaults)


def test_app_registers_only_core_tools_when_optionals_disabled(tmp_path: Path) -> None:
    app = SigilApp(_base_cfg(tmp_path))
    names = {e.name for e in app.registry.all_entries()}
    expected_core = {
        "shell",
        "background_job",
        "browser",
        "vnc",
        "inspect_file",
        "send_file",
        "cancel_send",
        "send_voice",
        "progress_message",
        "ask_options",
        "react",
        "search_memory",
        "search_history",
        "scheduled_tasks",
        "monitors",
        "timer",
        "subagent",
        "system_docs",
    }
    assert names == expected_core
    assert "web_search" not in names
    assert "wikipedia" not in names
    assert "weather" not in names
    assert "osint_research" not in names
    assert "usb" not in names
    assert "host_access" not in names


def test_app_registers_all_approved_optionals_when_enabled(tmp_path: Path) -> None:
    app = SigilApp(
        _base_cfg(
            tmp_path,
            web_search_enabled=True,
            serper_api_key="dummy-serper",
            wikipedia_enabled=True,
            weather_enabled=True,
            osint_enabled=True,
            usb_helper_enabled=True,
            host_access_enabled=True,
        )
    )
    names = {e.name for e in app.registry.all_entries()}
    for opt in ("web_search", "wikipedia", "weather", "osint_research", "usb", "host_access"):
        assert opt in names

    prompt = app.build_system_instruction()
    for tag in (
        "<identity>",
        "<truthfulness>",
        "<hard_limits>",
        "<communication>",
        "<autonomy>",
        "<subagents>",
        "<tool_discovery>",
        "<conversation>",
        "<memory>",
        "<incoming_messages>",
        "<files>",
        "<browser>",
        "<scheduled_tasks>",
        "<osint>",
        "<usb>",
        "<host_access>",
        "<information_sources>",
    ):
        assert tag in prompt
    assert app.cfg.primary_model.startswith("gemini-3")
    assert "Architecture" in app.system_docs("Architecture")
