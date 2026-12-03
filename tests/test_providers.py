from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from google.genai import errors

from sigil.config import SigilConfig
from sigil.providers import AllProvidersExhausted, ProviderRouter
from sigil.state import RuntimeState


def _cfg(tmp_path: Path) -> SigilConfig:
    return SigilConfig(
        telegram_allowed_user_id=1001,
        data_dir=tmp_path / "data",
        secrets_dir=tmp_path / "secrets",
        workspace_dir=tmp_path / "workspace",
        tool_config_path=tmp_path / "tools.json",
        system_guide_path=tmp_path / "guide.md",
        llm_primary_mode="aistudio",
        gemini_api_key="key-one",
        gemini_backup_api_keys=("key-two",),
        primary_model="gemini-3.8-flash",
        fallback_models=("gemini-3.7-flash", "gemini-3.6-flash"),
        timezone="UTC",
    )


def _api_429(message: str = "RESOURCE_EXHAUSTED quota exceeded") -> errors.APIError:
    return errors.APIError(429, {"error": {"code": 429, "message": message, "status": "RESOURCE_EXHAUSTED"}})


def test_provider_router_fails_over_across_keys_and_models(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    state = RuntimeState(cfg)
    router = ProviderRouter(cfg, state)
    attempts: list[tuple[str, str]] = []

    def fake_call(endpoint: str, model: str):
        attempts.append((endpoint, model))
        if model == "gemini-3.8-flash":
            raise _api_429()
        return f"ok:{model}:{endpoint}"

    result = router.call_with_fallback(fake_call)
    assert result.startswith("ok:gemini-3.7-flash:")
    assert any(m == "gemini-3.8-flash" for _, m in attempts)
    assert any(m == "gemini-3.7-flash" for _, m in attempts)


def test_provider_router_raises_when_all_models_and_keys_exhausted(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    state = RuntimeState(cfg)
    router = ProviderRouter(cfg, state)

    def always_429(_endpoint: str, _model: str):
        raise _api_429("daily limit 0")

    with patch.object(router, "_silent_wait", return_value=None):
        with pytest.raises(AllProvidersExhausted):
            router.call_with_fallback(always_429)


def test_provider_router_retry_command_detection(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    state = RuntimeState(cfg)
    router = ProviderRouter(cfg, state)
    assert router.is_retry_command("retry") is True
    assert router.is_retry_command("/retry") is True
    assert router.is_retry_command("hello world") is False
