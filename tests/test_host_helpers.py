from __future__ import annotations

import importlib.machinery
import importlib.util
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_script(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_sandbox_osint_scan_ssrf_and_workspace_guards() -> None:
    mod = _load_script("sandbox_osint_scan_test", REPO_ROOT / "sandbox" / "osint_scan.py")

    assert mod._is_disallowed_ip("127.0.0.1") is True
    assert mod._is_disallowed_ip("10.1.2.3") is True
    assert mod._is_disallowed_ip("192.168.0.1") is True
    assert mod._is_disallowed_ip("100.64.0.5") is True
    assert mod._is_disallowed_ip("8.8.8.8") is False

    with pytest.raises(ValueError):
        mod._assert_public_domain("localhost")
    with pytest.raises(ValueError):
        mod._assert_public_domain("printer.local")

    title, desc = mod._extract_meta("<html><head><title>Sigil Test</title><meta name='description' content='Clean description'></head></html>")
    assert title == "Sigil Test"
    assert desc == "Clean description"
    assert mod._looks_generic_redirect("https://example.com/alice", "https://example.com/login") is True


def test_host_access_state_machine_transitions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if "fcntl" not in sys.modules:
        class DummyFcntl:
            LOCK_EX = 2
            LOCK_UN = 8

            @staticmethod
            def flock(_fd, _op) -> None:
                return None

        monkeypatch.setitem(sys.modules, "fcntl", DummyFcntl)
    mod = _load_script("sigil_host_access_test", REPO_ROOT / "host_helpers" / "sigil-host-access")
    monkeypatch.setattr(mod, "STATE_DIR", str(tmp_path))
    monkeypatch.setattr(mod, "STATE_PATH", str(tmp_path / "state.json"))
    monkeypatch.setattr(mod, "AUDIT_LOG_PATH", str(tmp_path / "audit.log"))
    monkeypatch.setattr(mod, "_kill_window_units", lambda: None)

    waiting = {
        "status": "WAITING",
        "opens_at": 1000.0,
        "expires_at": 0.0,
        "reason": "maintenance",
    }
    state_open, ev_open = mod._process_transitions(dict(waiting), 1005.0)
    assert state_open["status"] == "OPEN"
    assert ev_open == "OPENED"

    state_locked, ev_locked = mod._process_transitions(dict(state_open), state_open["expires_at"] + 1.0)
    assert state_locked["status"] == "LOCKED"
    assert ev_locked == "LOCKED"

    state_missed, ev_missed = mod._process_transitions(dict(waiting), 1000.0 + mod.ACTIVE_SECONDS + 50.0)
    assert state_missed["status"] == "LOCKED"
    assert ev_missed == "LOCKED"
