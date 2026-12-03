from __future__ import annotations

import io
from pathlib import Path
from unittest.mock import patch

from PIL import Image

from sigil.config import SigilConfig
from sigil.media_tts import MediaTTSEngine
from sigil.memory_archive import MemoryArchiveEngine
from sigil.options_ui import TelegramUI
from sigil.state import RuntimeState


def _make_runtime(tmp_path: Path) -> tuple[SigilConfig, RuntimeState]:
    cfg = SigilConfig(
        telegram_bot_token="000000:dummy",
        telegram_allowed_user_id=999999,
        data_dir=tmp_path / "data",
        secrets_dir=tmp_path / "secrets",
        workspace_dir=tmp_path / "workspace",
        tool_config_path=tmp_path / "tools.json",
        system_guide_path=tmp_path / "guide.md",
        timezone="UTC",
    )
    return cfg, RuntimeState(cfg)


def test_telegram_html_formatting_and_reply_directive(tmp_path: Path) -> None:
    cfg, state = _make_runtime(tmp_path)
    tg = TelegramUI(cfg, state)

    formatted, plain = tg.format_for_telegram("Run `ls -la` on <host>\n```python\nprint(1 < 2)\n```")
    assert "<code>ls -la</code>" in formatted
    assert "&lt;host&gt;" in formatted
    assert "<pre>" in formatted
    assert "ls -la" in plain

    cleaned, reply_id = tg.extract_reply_directive("[reply:42] Hello there", current_msg_id=10)
    assert reply_id == 42
    assert cleaned == "Hello there"


def test_ask_options_single_flow_and_callback_resolution(tmp_path: Path) -> None:
    import json

    cfg, state = _make_runtime(tmp_path)
    tg = TelegramUI(cfg, state)

    sent: list[dict] = []

    def fake_post(method: str, payload: dict | None = None, timeout: int = 30) -> str:
        sent.append({"method": method, "payload": payload})
        return json.dumps({"ok": True, "result": {"message_id": 77}})

    with patch.object(tg, "tg_post", side_effect=fake_post):
        out = tg.ask_options(
            action="present",
            question="Pick deployment mode",
            options=["Docker", "Systemd"],
        )
        assert "Pick deployment mode" in out or "ok" in out.lower() or "presented" in out.lower()
        assert any(call["method"] == "sendMessage" for call in sent)

        kb = sent[0]["payload"]["reply_markup"]["inline_keyboard"]
        first_cb_data = kb[0][0]["callback_data"]
        result = tg.handle_callback_query(
            {
                "id": "cb1",
                "from": {"id": 999999},
                "data": first_cb_data,
                "message": {"message_id": 77, "chat": {"id": 999999}},
            }
        )
        assert result is not None
        assert "Docker" in str(result)


def test_media_tts_chunking_ruler_and_inspect_file(tmp_path: Path) -> None:
    cfg, state = _make_runtime(tmp_path)
    tg = TelegramUI(cfg, state)
    media = MediaTTSEngine(cfg, state, router=None, tg=tg)

    stripped = media.strip_markdown_for_tts("**Hello** `code` [link](https://example.com) world!")
    assert "**" not in stripped
    assert "Hello" in stripped

    long_text = ("This is a clean spoken sentence for TTS testing. " * 140).strip()
    chunks = media.split_tts_chunks(long_text)
    assert len(chunks) >= 2
    assert all(len(c.encode("utf-8")) <= 3500 for c in chunks)

    sample_txt = cfg.workspace_dir / "hello.txt"
    sample_txt.write_text("line1\nline2\n", encoding="utf-8")
    res_txt = media.inspect_file("/workspace/hello.txt")
    assert "line1" in str(res_txt)

    img = Image.new("RGB", (320, 200), color=(40, 80, 120))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    ruled = media.add_ruler(buf.getvalue())
    out_img = Image.open(io.BytesIO(ruled))
    assert out_img.size == (320, 200)


def test_memory_archive_roundtrip_and_secret_scrubbing(tmp_path: Path) -> None:
    cfg, state = _make_runtime(tmp_path)
    state.seen_secrets.add("super-secret-token-999")
    mem = MemoryArchiveEngine(cfg, state, router=None)

    scrubbed = mem.hide_secrets("Header Bearer super-secret-token-999 ok")
    assert "super-secret-token-999" not in scrubbed

    mem.append_archive("Deploy Discussion", "We deployed the sandbox with Chrome CDP and noVNC.")
    found = mem.search_history("noVNC")
    assert "noVNC" in found
