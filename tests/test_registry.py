from __future__ import annotations

import json
from pathlib import Path

from sigil.registry import META_TOOL_NAME, ToolRegistry, ToolSession


def shell(command: str) -> str:
    """Run a sandbox command."""
    return command


def browser(action: str) -> str:
    """Control sandbox Chrome."""
    return action


def weather(location: str = "") -> str:
    """Fetch Open-Meteo weather forecast."""
    return location


def wikipedia(query: str) -> str:
    """Fetch Wikipedia summary."""
    return query


def osint_research(action: str = "start") -> str:
    """Run passive OSINT research."""
    return action


def test_registry_core_prefix_and_deferred_search(tmp_path: Path) -> None:
    cfg_path = tmp_path / "tools.json"
    cfg_path.write_text(
        json.dumps(
            {
                "deferred_enabled": True,
                "core_tools": ["shell", "browser"],
                "idle_evict_turns": 3,
                "max_search_results": 5,
            }
        ),
        encoding="utf-8",
    )
    registry = ToolRegistry([shell, browser, weather, wikipedia, osint_research], config_path=str(cfg_path))
    assert registry.core_names == ["shell", "browser"]
    assert registry.core_prefix_names() == ["shell", "browser", META_TOOL_NAME]
    assert "<deferred_tools>" in registry.compact_index()
    assert "weather" in registry.compact_index()
    assert "shell" not in registry.compact_index()

    matches = registry.search("weather forecast temperature")
    assert matches
    assert matches[0].name == "weather"


def test_session_load_touch_eviction_and_serialization(tmp_path: Path) -> None:
    cfg_path = tmp_path / "tools.json"
    cfg_path.write_text(
        json.dumps(
            {
                "deferred_enabled": True,
                "core_tools": ["shell"],
                "idle_evict_turns": 2,
                "max_search_results": 5,
            }
        ),
        encoding="utf-8",
    )
    registry = ToolRegistry([shell, browser, weather, wikipedia], config_path=str(cfg_path))
    session = ToolSession(registry)

    assert session.active_names() == ["shell", META_TOOL_NAME]
    search_fn = session.active_handlers()[-1]
    raw = json.loads(search_fn("wikipedia encyclopedia"))
    assert raw["ok"] is True
    assert any(m["name"] == "wikipedia" for m in raw["matches"])
    assert session.is_exposed("wikipedia")
    assert session.active_names() == ["shell", META_TOOL_NAME, "wikipedia"]

    saved = session.to_dict()
    restored = ToolSession.from_dict(registry, saved)
    assert restored.active_names() == ["shell", META_TOOL_NAME, "wikipedia"]

    evicted_t1 = restored.begin_turn()
    assert evicted_t1 == []
    evicted_t2 = restored.begin_turn()
    assert "wikipedia" in evicted_t2
    assert not restored.is_exposed("wikipedia")
