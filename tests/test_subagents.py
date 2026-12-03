from __future__ import annotations

from pathlib import Path

from sigil.subagents import (
    SUBAGENT_BLOCKED_TOOLS,
    SUBAGENT_FORCED_ARGS,
    SubAgentManager,
    resolve_model,
)


def test_model_resolution_uses_gemini3_and_aliases() -> None:
    lite = resolve_model("lite")
    balanced = resolve_model("balanced")
    deep = resolve_model("deep")

    assert lite is not None and lite.startswith("gemini-3")
    assert balanced is not None and balanced.startswith("gemini-3")
    assert deep is not None and (deep.startswith("gemini-3") or deep.startswith("gemini-4"))
    assert resolve_model("unknown-model-xyz") is None


def test_blocked_tools_prevent_direct_owner_contact_and_host_elevation() -> None:
    required_blocked = {
        "progress_message",
        "ask_options",
        "react",
        "send_file",
        "cancel_send",
        "send_voice",
        "subagent",
        "search_tools",
        "host_access",
    }
    assert required_blocked.issubset(SUBAGENT_BLOCKED_TOOLS)
    assert SUBAGENT_FORCED_ARGS.get("browser", {}).get("send") is False


def test_subagent_manager_allowed_tool_filtering(tmp_path: Path) -> None:
    def web_search(query: str) -> str:
        return query

    def host_access(action: str) -> str:
        return action

    def browser(action: str, send: bool = False) -> dict:
        return {"action": action, "send": send}

    mgr = SubAgentManager(
        state_file=str(tmp_path / "subagents.json"),
        log_dir=str(tmp_path / "logs"),
        client_factory=lambda location: None,
        tool_provider=lambda: {"web_search": web_search, "host_access": host_access, "browser": browser},
    )
    allowed = mgr.allowed_tool_map()
    assert "web_search" in allowed
    assert "browser" in allowed
    assert "host_access" not in allowed
    assert allowed["browser"]("screenshot", send=True)["send"] is False
