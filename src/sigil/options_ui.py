from __future__ import annotations

import json
import mimetypes
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable, Optional

from pydantic import BaseModel

from sigil.config import SigilConfig
from sigil.state import (
    RuntimeState,
    read_json_safe,
    resolve_host_workspace_path,
    write_atomic_json,
)

UPLOAD_TIMEOUT_SECONDS = 180
TELEGRAM_UPLOAD_LIMIT = 50_000_000
TELEGRAM_PHOTO_LIMIT = 9_500_000
OPTIONS_MAX_QUESTIONS = 80
OPTIONS_MIN_CHOICES = 2
OPTIONS_MAX_CHOICES = 12
OPTIONS_MAX_KEEP = 80

TELEGRAM_REACTIONS: frozenset[str] = frozenset(
    {
        "👍",
        "👎",
        "❤",
        "🔥",
        "🥰",
        "👏",
        "😁",
        "🤔",
        "🤯",
        "😱",
        "🤬",
        "😢",
        "🎉",
        "🤩",
        "🤮",
        "💩",
        "🙏",
        "👌",
        "🕊",
        "🤡",
        "🥱",
        "🥴",
        "😍",
        "🐳",
        "❤‍🔥",
        "🌚",
        "🌭",
        "💯",
        "🤣",
        "⚡",
        "🍌",
        "🏆",
        "💔",
        "🤨",
        "😐",
        "🍓",
        "🍾",
        "💋",
        "🖕",
        "😈",
        "😴",
        "😭",
        "🤓",
        "👻",
        "👨‍💻",
        "👀",
        "🎃",
        "🙈",
        "😇",
        "😨",
        "🤝",
        "✍",
        "🤗",
        "🫡",
        "🎅",
        "🎄",
        "☃",
        "💅",
        "🤪",
        "🗿",
        "🆒",
        "💘",
        "🙉",
        "🦄",
        "😘",
        "💊",
        "🙊",
        "😎",
        "👾",
        "🤷‍♂",
        "🤷",
        "🤷‍♀",
        "😡",
    }
)

TELEGRAM_REACTION_LIST_TEXT = (
    "🔥 ❤ ❤‍🔥 👍 👎 😁 🤣 👏 🎉 🤔 🤯 😍 🥰 😘 😢 😭 🙏 👌 💯 🏆 🤝 👀 🗿 😎 🤩 😱 🫡 💩 🤡 😈 🤬 🤮 🖕 "
    "👻 👾 🤪 😴 🤓 🥱 🥴 🤨 😐 😡 😨 😇 🤗 🙈 🙉 🙊 👨‍💻 🤷 🤷‍♂ 🤷‍♀ 💅 🦄 🐳 🕊 🌚 🎃 🎅 🎄 ☃ ⚡ 💔 💘 💋 "
    "🍾 💊 🌭 🍌 🍓 ✍ 🆒"
)


class OptionQuestion(BaseModel):
    """Pydantic schema for a single question inside a Telegram option flow."""

    question: str
    options: list[str]
    multi_select: Optional[bool] = False
    columns: Optional[int] = 0
    context: Optional[str] = ""


class TelegramUI:
    """Telegram delivery, formatting, reactions, progress messages, and interactive option flows."""

    def __init__(
        self,
        cfg: SigilConfig,
        state: RuntimeState,
        on_clear_progress: Optional[Callable[[], None]] = None,
    ) -> None:
        self.cfg = cfg
        self.state = state
        self._on_clear_progress = on_clear_progress
        self._options_lock = threading.Lock()
        self._last_message_id = 0

    def _bot_token(self) -> str:
        return (self.cfg.telegram_bot_token or os.getenv("TELEGRAM_BOT_TOKEN", "")).strip()

    def set_last_message_id(self, message_id: int) -> None:
        """Record the most recent owner message ID for default reaction targeting."""
        if message_id and int(message_id) > 0:
            self._last_message_id = int(message_id)

    def is_authorized(self, user: Optional[dict[str, Any]]) -> bool:
        """Return True only when the Telegram user matches the configured owner ID."""
        allowed = int(self.cfg.telegram_allowed_user_id or 0)
        if allowed <= 0 or not isinstance(user, dict):
            return False
        try:
            return int(user.get("id") or 0) == allowed
        except (TypeError, ValueError):
            return False

    def tg_post(
        self,
        method: str,
        payload: Optional[dict[str, Any]] = None,
        timeout: int = 30,
    ) -> str:
        """Send a JSON POST request to the Telegram Bot API and return the raw response text."""
        token = self._bot_token()
        if not token:
            raise RuntimeError("Telegram bot token is not configured.")
        url = f"https://api.telegram.org/bot{token}/{method}"
        body = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            return urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", "replace")
            try:
                desc = json.loads(err_body).get("description") or err_body[:300]
            except Exception:
                desc = err_body[:300] or str(exc)
            print(f"Telegram {method} failed ({exc.code}): {desc}", flush=True)
            raise RuntimeError(f"HTTP {exc.code}: {desc}") from exc

    def tg_try(
        self,
        method: str,
        payload: Optional[dict[str, Any]] = None,
        timeout: int = 30,
    ) -> Optional[str]:
        """Best-effort Telegram API call that suppresses expired callbacks and unchanged edits."""
        try:
            return self.tg_post(method, payload, timeout=timeout)
        except Exception:
            return None

    def multipart_upload(
        self,
        method: str,
        field_name: str,
        chat_id: str | int,
        file_path: str | Path,
        caption: str = "",
        parse_mode: str = "",
        reply_to_message_id: int = 0,
        extra_fields: Optional[dict[str, Any]] = None,
        timeout: int = UPLOAD_TIMEOUT_SECONDS,
    ) -> dict[str, Any]:
        """Upload a local file via multipart/form-data with automatic plain-text caption fallback."""
        token = self._bot_token()
        if not token:
            raise RuntimeError("Telegram bot token is not configured.")
        path_str = str(file_path)
        boundary = f"----SigilBoundary{uuid.uuid4().hex}"
        filename = os.path.basename(path_str)
        mime_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        with open(path_str, "rb") as handle:
            file_bytes = handle.read()

        parts: list[bytes] = []

        def add_field(name: str, val: str) -> None:
            parts.append(f"--{boundary}\r\n".encode("utf-8"))
            parts.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode("utf-8"))
            parts.append(f"{val}\r\n".encode("utf-8"))

        add_field("chat_id", str(chat_id))
        if caption:
            add_field("caption", caption[:1020])
            if parse_mode:
                add_field("parse_mode", parse_mode)
        if reply_to_message_id and int(reply_to_message_id) > 0:
            add_field("reply_to_message_id", str(int(reply_to_message_id)))
            add_field("allow_sending_without_reply", "true")
        for key, val in (extra_fields or {}).items():
            if val is not None and str(val) != "":
                add_field(str(key), str(val))

        parts.append(f"--{boundary}\r\n".encode("utf-8"))
        parts.append(
            f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
            f"Content-Type: {mime_type}\r\n\r\n".encode("utf-8")
        )
        parts.append(file_bytes)
        parts.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))

        body = b"".join(parts)
        url = f"https://api.telegram.org/bot{token}/{method}"
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "Content-Length": str(len(body)),
            },
            method="POST",
        )
        try:
            resp_raw = urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8")
            return json.loads(resp_raw)
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            try:
                desc = json.loads(err_body).get("description") or err_body[:300]
            except Exception:
                desc = err_body[:300] or str(exc)
            if parse_mode and "VOICE_MESSAGES_FORBIDDEN" not in desc:
                return self.multipart_upload(
                    method,
                    field_name,
                    chat_id,
                    path_str,
                    caption=caption,
                    parse_mode="",
                    reply_to_message_id=reply_to_message_id,
                    extra_fields=extra_fields,
                    timeout=timeout,
                )
            print(f"Telegram {method} failed ({exc.code}): {desc}", flush=True)
            raise RuntimeError(f"HTTP {exc.code}: {desc}") from exc

    def send_album(
        self,
        chat_id: str | int,
        paths: list[str | Path],
        caption: str = "",
        parse_mode: str = "",
        reply_to_message_id: int = 0,
    ) -> bool:
        """Send 2 to 10 local photos as a Telegram media group album."""
        token = self._bot_token()
        if not token or not paths:
            return False
        media: list[dict[str, Any]] = [
            {"type": "photo", "media": f"attach://photo{i}"} for i in range(len(paths))
        ]
        if caption:
            media[0]["caption"] = caption[:1020]
            if parse_mode:
                media[0]["parse_mode"] = parse_mode
        boundary = f"----SigilBoundary{uuid.uuid4().hex}"
        fields: dict[str, str] = {
            "chat_id": str(chat_id),
            "media": json.dumps(media, ensure_ascii=False),
        }
        if reply_to_message_id and int(reply_to_message_id) > 0:
            fields["reply_to_message_id"] = str(int(reply_to_message_id))
            fields["allow_sending_without_reply"] = "true"
        parts: list[bytes] = []
        for name, val in fields.items():
            parts.append(
                f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{val}\r\n'.encode(
                    "utf-8"
                )
            )
        for i, path in enumerate(paths):
            path_str = str(path)
            filename = os.path.basename(path_str)
            mime_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
            parts.append(
                f'--{boundary}\r\nContent-Disposition: form-data; name="photo{i}"; filename="{filename}"\r\n'
                f"Content-Type: {mime_type}\r\n\r\n".encode("utf-8")
            )
            with open(path_str, "rb") as handle:
                parts.append(handle.read())
            parts.append(b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode("utf-8"))
        body = b"".join(parts)
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{token}/sendMediaGroup",
            data=body,
            headers={
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "Content-Length": str(len(body)),
            },
            method="POST",
        )
        try:
            resp = urllib.request.urlopen(req, timeout=UPLOAD_TIMEOUT_SECONDS).read().decode("utf-8")
            return bool(json.loads(resp).get("ok"))
        except Exception as exc:
            print(f"Album send failed: {exc}", flush=True)
            return False

    @staticmethod
    def _is_album_photo(item: dict[str, Any]) -> bool:
        path = str(item.get("path") or "")
        return (
            not item.get("as_document")
            and not item.get("as_voice")
            and os.path.splitext(path)[1].lower() in (".png", ".jpg", ".jpeg", ".webp")
            and os.path.exists(path)
            and os.path.getsize(path) < TELEGRAM_PHOTO_LIMIT
        )

    def send_pending_album(
        self,
        chat_id: Optional[str | int] = None,
        caption: str = "",
        plain_caption: str = "",
        reply_to_message_id: int = 0,
    ) -> bool:
        """Send queued photos as Telegram albums with the caption on the last album chunk."""
        target_chat = str(chat_id or self.state.get_active_chat_id())
        if not target_chat:
            return False
        album = [m for m in self.state.pending_media if self._is_album_photo(m)]
        if len(album) < 2:
            return False
        chunks = [album[i : i + 10] for i in range(0, len(album), 10)]
        for i, chunk in enumerate(chunks):
            is_last = i == len(chunks) - 1
            paths = [m["path"] for m in chunk]
            sent = self.send_album(
                target_chat,
                paths,
                caption=caption if is_last else "",
                parse_mode="HTML" if is_last and caption else "",
                reply_to_message_id=reply_to_message_id,
            )
            if not sent and is_last and caption:
                sent = self.send_album(
                    target_chat,
                    paths,
                    caption=plain_caption or caption,
                    parse_mode="",
                    reply_to_message_id=reply_to_message_id,
                )
            if not sent:
                return False
            self.state.pending_media[:] = [m for m in self.state.pending_media if m not in chunk]
        return True

    def _resolve_local_file(self, file_path: str | Path) -> Path:
        raw_str = str(file_path or "").strip()
        if not raw_str:
            raise ValueError("File path cannot be empty.")
        normalized = raw_str.replace("\\", "/")
        if normalized == "/workspace" or normalized.startswith("/workspace/"):
            return resolve_host_workspace_path(
                self.cfg.workspace_dir,
                normalized,
                osint_reports_dir=self.cfg.osint_reports_host_dir,
            )
        candidate = Path(raw_str)
        if candidate.is_absolute():
            return candidate
        resolved = resolve_host_workspace_path(
            self.cfg.workspace_dir,
            raw_str,
            osint_reports_dir=self.cfg.osint_reports_host_dir,
        )
        if resolved.exists():
            return resolved
        return candidate

    def _convert_voice_to_mp3(self, src_path: Path, dst_path: Path) -> bool:
        ws = self.cfg.workspace_dir.resolve()
        src_resolved = src_path.resolve()
        dst_resolved = dst_path.resolve()
        container = (self.cfg.sandbox_container or "").strip()
        if (
            container
            and ws in src_resolved.parents
            and ws in dst_resolved.parents
            and shutil.which("docker")
        ):
            rel_src = src_resolved.relative_to(ws).as_posix()
            rel_dst = dst_resolved.relative_to(ws).as_posix()
            try:
                proc = subprocess.run(
                    [
                        "docker",
                        "exec",
                        container,
                        "ffmpeg",
                        "-y",
                        "-v",
                        "error",
                        "-i",
                        f"/workspace/{rel_src}",
                        "-c:a",
                        "libmp3lame",
                        "-b:a",
                        "64k",
                        f"/workspace/{rel_dst}",
                    ],
                    capture_output=True,
                    timeout=60,
                )
                if proc.returncode == 0 and dst_resolved.exists():
                    return True
            except Exception:
                pass
        ffmpeg_bin = shutil.which("ffmpeg")
        if not ffmpeg_bin:
            return False
        try:
            proc = subprocess.run(
                [
                    ffmpeg_bin,
                    "-y",
                    "-v",
                    "error",
                    "-i",
                    str(src_resolved),
                    "-c:a",
                    "libmp3lame",
                    "-b:a",
                    "64k",
                    str(dst_resolved),
                ],
                capture_output=True,
                timeout=60,
            )
            return proc.returncode == 0 and dst_resolved.exists()
        except Exception:
            return False

    def send_local_file(
        self,
        file_path: str | Path,
        caption: str = "",
        parse_mode: str = "",
        as_document: bool = False,
        as_voice: bool = False,
        reply_to_message_id: int = 0,
        chat_id: Optional[str | int] = None,
    ) -> dict[str, Any]:
        """Deliver a local file using the appropriate Telegram media endpoint with safe fallbacks."""
        token = self._bot_token()
        target_chat = str(chat_id or self.state.get_active_chat_id())
        if not token or not target_chat:
            return {"ok": False, "error": "Active Telegram chat_id or bot token is not configured."}
        try:
            resolved_path = self._resolve_local_file(file_path)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        path_str = str(resolved_path)
        if not resolved_path.exists():
            return {"ok": False, "error": f"File not found: {path_str}"}

        ext = resolved_path.suffix.lower()
        fsize = resolved_path.stat().st_size
        if fsize > TELEGRAM_UPLOAD_LIMIT:
            return {
                "ok": False,
                "error": f"File is {fsize // 1_000_000} MB; Telegram bots can send at most 50 MB.",
            }

        if not as_document:
            if as_voice or ext == ".opus":
                self.tg_try("sendChatAction", {"chat_id": target_chat, "action": "upload_voice"})
                try:
                    res = self.multipart_upload(
                        "sendVoice",
                        "voice",
                        target_chat,
                        path_str,
                        caption=caption,
                        parse_mode=parse_mode,
                        reply_to_message_id=reply_to_message_id,
                    )
                    if res.get("ok"):
                        return {
                            "ok": True,
                            "method": "sendVoice",
                            "file": path_str,
                            "message_id": (res.get("result") or {}).get("message_id"),
                        }
                except Exception as voice_exc:
                    if "VOICE_MESSAGES_FORBIDDEN" in str(voice_exc):
                        print(
                            "Telegram VOICE_MESSAGES_FORBIDDEN: converting voice note to MP3 for sendAudio fallback",
                            flush=True,
                        )
                        try:
                            out_dir = self.cfg.workspace_dir / "temp" / "voice"
                            out_dir.mkdir(parents=True, exist_ok=True)
                            mp3_path = out_dir / f"{resolved_path.stem}.mp3"
                            if self._convert_voice_to_mp3(resolved_path, mp3_path):
                                try:
                                    res = self.multipart_upload(
                                        "sendAudio",
                                        "audio",
                                        target_chat,
                                        mp3_path,
                                        caption=caption,
                                        parse_mode=parse_mode,
                                        reply_to_message_id=reply_to_message_id,
                                        extra_fields={"title": "Sigil voice message"},
                                    )
                                    if res.get("ok"):
                                        return {
                                            "ok": True,
                                            "method": "sendAudio",
                                            "file": str(mp3_path),
                                            "message_id": (res.get("result") or {}).get("message_id"),
                                        }
                                finally:
                                    try:
                                        mp3_path.unlink(missing_ok=True)
                                    except OSError:
                                        pass
                        except Exception as audio_exc:
                            print(f"MP3 sendAudio fallback failed: {audio_exc}", flush=True)

            if ext in (".png", ".jpg", ".jpeg", ".webp") and fsize < TELEGRAM_PHOTO_LIMIT:
                self.tg_try("sendChatAction", {"chat_id": target_chat, "action": "upload_photo"})
                try:
                    res = self.multipart_upload(
                        "sendPhoto",
                        "photo",
                        target_chat,
                        path_str,
                        caption=caption,
                        parse_mode=parse_mode,
                        reply_to_message_id=reply_to_message_id,
                    )
                    if res.get("ok"):
                        return {
                            "ok": True,
                            "method": "sendPhoto",
                            "file": path_str,
                            "message_id": (res.get("result") or {}).get("message_id"),
                        }
                except Exception:
                    pass

            if ext == ".gif":
                self.tg_try("sendChatAction", {"chat_id": target_chat, "action": "upload_video"})
                try:
                    res = self.multipart_upload(
                        "sendAnimation",
                        "animation",
                        target_chat,
                        path_str,
                        caption=caption,
                        parse_mode=parse_mode,
                        reply_to_message_id=reply_to_message_id,
                    )
                    if res.get("ok"):
                        return {
                            "ok": True,
                            "method": "sendAnimation",
                            "file": path_str,
                            "message_id": (res.get("result") or {}).get("message_id"),
                        }
                except Exception:
                    pass

            if ext in (".mp4", ".mov", ".m4v", ".webm"):
                self.tg_try("sendChatAction", {"chat_id": target_chat, "action": "upload_video"})
                try:
                    res = self.multipart_upload(
                        "sendVideo",
                        "video",
                        target_chat,
                        path_str,
                        caption=caption,
                        parse_mode=parse_mode,
                        reply_to_message_id=reply_to_message_id,
                    )
                    if res.get("ok"):
                        return {
                            "ok": True,
                            "method": "sendVideo",
                            "file": path_str,
                            "message_id": (res.get("result") or {}).get("message_id"),
                        }
                except Exception:
                    pass

            if ext in (".mp3", ".m4a", ".wav", ".flac", ".aac", ".ogg", ".oga"):
                self.tg_try("sendChatAction", {"chat_id": target_chat, "action": "upload_voice"})
                try:
                    res = self.multipart_upload(
                        "sendAudio",
                        "audio",
                        target_chat,
                        path_str,
                        caption=caption,
                        parse_mode=parse_mode,
                        reply_to_message_id=reply_to_message_id,
                    )
                    if res.get("ok"):
                        return {
                            "ok": True,
                            "method": "sendAudio",
                            "file": path_str,
                            "message_id": (res.get("result") or {}).get("message_id"),
                        }
                except Exception:
                    pass

        try:
            self.tg_try("sendChatAction", {"chat_id": target_chat, "action": "upload_document"})
            res = self.multipart_upload(
                "sendDocument",
                "document",
                target_chat,
                path_str,
                caption=caption,
                parse_mode=parse_mode,
                reply_to_message_id=reply_to_message_id,
            )
            return {
                "ok": bool(res.get("ok")),
                "method": "sendDocument",
                "file": path_str,
                "message_id": (res.get("result") or {}).get("message_id"),
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def clear_progress_message(self) -> None:
        """Remove any temporary status message currently displayed during a turn."""
        if self._on_clear_progress is not None:
            try:
                self._on_clear_progress()
                return
            except Exception:
                pass
        with self.state.progress_lock:
            mark = self.state.progress.get("mark")
            self.state.progress["mark"] = None
            self.state.progress["shown"] = ""
        if not mark:
            return
        chat_id: Any = ""
        msg_id = 0
        if isinstance(mark, dict):
            chat_id = mark.get("chat_id") or self.state.get_active_chat_id()
            msg_id = int(mark.get("message_id") or 0)
        elif isinstance(mark, (tuple, list)) and len(mark) >= 2:
            chat_id = mark[0]
            msg_id = int(mark[1] or 0)
        elif isinstance(mark, int):
            chat_id = self.state.get_active_chat_id()
            msg_id = mark
        if chat_id and msg_id > 0:
            self.tg_try("deleteMessage", {"chat_id": chat_id, "message_id": msg_id})

    @staticmethod
    def _escape_html(text: str) -> str:
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    @staticmethod
    def _clean_plain_segment(seg: str) -> str:
        seg = re.sub(r"\[([^\]\n]+)\]\((https?://[^)\s]+)\)", r"\1 (\2)", seg)
        seg = re.sub(r"(?m)^[ \t]*(?:\*\*)?>+[ \t]?", "", seg)
        seg = re.sub(r"(?m)^#{1,6}\s+", "", seg)
        seg = re.sub(r"(?m)^\*\s+", "- ", seg)
        seg = re.sub(r"(?m)^[ \t]*(?:-{3,}|\*{3,}|_{3,})[ \t]*$", "", seg)
        seg = re.sub(r"\*\*(.+?)\*\*", r"\1", seg)
        seg = re.sub(r"(?<![\w/])__(?=\S)(.+?)(?<=\S)__(?!\w)", r"\1", seg)
        seg = re.sub(r"~~(.+?)~~", r"\1", seg)
        seg = re.sub(r"\|\|(.+?)\|\|", r"\1", seg)
        seg = re.sub(r"(?<![\w*])\*(?![\s*])([^*\n]+?)(?<![\s*])\*(?![\w*])", r"\1", seg)
        seg = re.sub(r"(?<![\w/_])_(?![\s_])([^_\n]+?)(?<![\s_])_(?![\w_])", r"\1", seg)
        seg = re.sub(r"(?<![\w~])~(?![\s~])([^~\n]+?)(?<![\s~])~(?![\w~])", r"\1", seg)
        return seg

    @classmethod
    def format_for_telegram(cls, text: str) -> tuple[str, str]:
        """Return (html_with_only_code_blocks, clean_plain_fallback) safe for Telegram."""
        code_blocks: list[tuple[str, str]] = []

        def _save_fenced(match: re.Match[str]) -> str:
            code = match.group(2)
            idx = len(code_blocks)
            code_blocks.append(("pre", code))
            return f"\x00CODEBLOCK{idx}\x00"

        def _save_inline(match: re.Match[str]) -> str:
            code = match.group(1)
            idx = len(code_blocks)
            code_blocks.append(("code", code))
            return f"\x00CODEBLOCK{idx}\x00"

        work = re.sub(r"```([a-zA-Z0-9_+-]*)\n?([\s\S]*?)```", _save_fenced, text or "")
        work = re.sub(r"`([^`\n]+)`", _save_inline, work)
        work_clean = cls._clean_plain_segment(work)

        plain_out = work_clean
        html_out = cls._escape_html(work_clean)

        for idx, (kind, raw_code) in enumerate(code_blocks):
            token_str = f"\x00CODEBLOCK{idx}\x00"
            esc_code = cls._escape_html(raw_code.strip("\n"))
            if kind == "pre":
                html_out = html_out.replace(token_str, f"<pre><code>{esc_code}</code></pre>")
                plain_out = plain_out.replace(token_str, f"```\n{raw_code.strip()}\n```")
            else:
                html_out = html_out.replace(token_str, f"<code>{esc_code}</code>")
                plain_out = plain_out.replace(token_str, f"`{raw_code}`")

        return html_out.strip(), plain_out.strip()

    @staticmethod
    def extract_reply_directive(text: str, current_msg_id: int = 0) -> tuple[str, int]:
        """Parse an optional leading [reply] or [reply:123] / [reply:#id:123] tag from output."""
        if not text:
            return "", 0
        match = re.match(r"^\s*\[+reply(?::(?:#?id:)?#?(\d+))?\]+\s*", text, flags=re.IGNORECASE)
        if match:
            target_id = int(match.group(1)) if match.group(1) else int(current_msg_id or 0)
            cleaned = text[match.end() :].strip()
            return (cleaned or text), target_id
        return text, 0

    @staticmethod
    def clean_substantive_reply(text: str) -> str:
        """Strip trivial media-delivery filler so captions carry only substantive commentary."""
        if not text:
            return ""
        trimmed = text.strip()
        if trimmed.lower() in (
            ".",
            "..",
            "...",
            "-",
            "--",
            "ok",
            "okay",
            "done",
            "ready",
            "sent",
            "here you go",
            "here it is",
            "all set",
        ):
            return ""

        pure_patterns = [
            r"^(?:i\s+)?(?:created\s+and\s+)?(?:downloaded\s+and\s+)?(?:sent|shared|delivered|uploaded)\s+(?:a\s+random\s+|the\s+|your\s+)?(?:file|document|audio(?:\s+file)?|song|track|music|video|image|photo|picture|screenshot|media)\.?$",
            r"^(?:i\s+)?(?:took\s+a\s+screenshot\s+and\s+)?(?:sent|shared|delivered)\s+(?:it|the\s+screenshot)\.?$",
            r"^(?:the\s+)?(?:file|media|image|photo|video|audio|screenshot)\s+(?:has\s+been\s+|was\s+)?(?:sent|delivered|uploaded|attached)\.?$",
            r"^(?:sent|delivered|uploaded|attached)\.?$",
        ]
        for pat in pure_patterns:
            if re.match(pat, trimmed, flags=re.IGNORECASE):
                return ""

        trailing_patterns = [
            r"(?im)\n*(?:i\s+)?(?:sent|shared|delivered)\s+(?:the\s+|your\s+)?(?:screenshot|file|audio(?:\s+file)?|image|photo|video|music)\.?$",
            r"(?im)\n*(?:the\s+)?(?:screenshot|file|image|video|audio)\s+(?:is\s+attached|has\s+been\s+sent|was\s+sent|sent)\.?$",
        ]
        for pat in trailing_patterns:
            trimmed = re.sub(pat, "", trimmed).strip()

        return trimmed

    def deliver_reply(
        self,
        chat_id: str | int,
        text: str,
        reply_to: Optional[int] = None,
        multi: bool = False,
    ) -> None:
        """Deliver queued media (albums and files) plus formatted text reply to Telegram."""
        target_chat = str(chat_id or self.state.get_active_chat_id())
        if not target_chat:
            return
        cur_msg_id = int(reply_to or 0)
        clean_reply, target_reply_id = self.extract_reply_directive(text, current_msg_id=cur_msg_id)
        use_reply_bubble = target_reply_id > 0 and (target_reply_id != cur_msg_id or multi)
        rep_id = int(target_reply_id) if use_reply_bubble else 0

        text_already_sent = False
        if self.state.pending_media:
            substantive = self.clean_substantive_reply(clean_reply)
            caption, plain_caption = (
                self.format_for_telegram(substantive)
                if substantive and len(substantive) <= 1000
                else ("", "")
            )
            if self.send_pending_album(
                chat_id=target_chat,
                caption=caption,
                plain_caption=plain_caption,
                reply_to_message_id=rep_id,
            ):
                text_already_sent = bool(caption) or not substantive
                if caption:
                    substantive = ""
            failed: list[str] = []
            remaining = list(self.state.pending_media)
            for idx, media_item in enumerate(remaining):
                is_last = idx == len(remaining) - 1
                with_text = is_last and bool(substantive) and len(substantive) <= 1000
                res = self.send_local_file(
                    media_item["path"],
                    caption=self.format_for_telegram(substantive)[0] if with_text else "",
                    parse_mode="HTML" if with_text else "",
                    as_document=bool(media_item.get("as_document")),
                    as_voice=bool(media_item.get("as_voice")),
                    reply_to_message_id=rep_id,
                    chat_id=target_chat,
                )
                if is_last and (with_text or not substantive):
                    text_already_sent = bool(res.get("ok"))
                if not res.get("ok"):
                    print(
                        f"Media not delivered: {media_item['path']}: {res.get('error')}",
                        flush=True,
                    )
                    failed.append(
                        f"Failed to send {os.path.basename(media_item['path'])}: {res.get('error')}"
                    )
            self.state.pending_media.clear()
            if failed:
                clean_reply = "\n\n".join(([substantive] if substantive else []) + failed)

        if not text_already_sent:
            clean_stripped = clean_reply.strip()
            if clean_stripped and clean_stripped not in (".", "..", "..."):
                html_reply, plain_reply = self.format_for_telegram(clean_reply)
                if len(html_reply) <= 3900:
                    payload: dict[str, Any] = {
                        "chat_id": target_chat,
                        "text": html_reply,
                        "parse_mode": "HTML",
                    }
                    if use_reply_bubble:
                        payload["reply_to_message_id"] = rep_id
                        payload["allow_sending_without_reply"] = True
                    try:
                        self.tg_post("sendMessage", payload, timeout=60)
                    except Exception:
                        payload.pop("parse_mode", None)
                        payload["text"] = plain_reply[:3900]
                        self.tg_post("sendMessage", payload, timeout=60)
                else:
                    for i in range(0, len(plain_reply), 3900):
                        payload = {
                            "chat_id": target_chat,
                            "text": plain_reply[i : i + 3900],
                        }
                        if i == 0 and use_reply_bubble:
                            payload["reply_to_message_id"] = rep_id
                            payload["allow_sending_without_reply"] = True
                        self.tg_post("sendMessage", payload, timeout=60)

    def react(self, emoji: str = "", message_id: Optional[int] = None) -> str:
        """Leave an emoji reaction on the owner's Telegram message without sending a text reply.
        Take message_id from the [MSG #id:...] header (or omit it to target the latest message).
        Use only when no written answer is needed; after calling react, finish the turn silently with '.'."""
        print(f"  [react] {message_id} {emoji}", flush=True)
        raw = (emoji or "").strip()
        if not raw:
            return "error: emoji cannot be empty."
        normalized = raw.replace("\ufe0f", "").strip()
        if normalized not in TELEGRAM_REACTIONS and raw not in TELEGRAM_REACTIONS:
            return (
                f"error: unsupported Telegram reaction emoji ({raw}). "
                f"Use one of the standard Telegram reaction emojis: {TELEGRAM_REACTION_LIST_TEXT}"
            )
        target_id = int(message_id) if message_id is not None else int(self._last_message_id or 0)
        if target_id <= 0:
            return "error: message_id is required."
        chat_id = self.state.get_active_chat_id()
        if not chat_id:
            return "error: active Telegram chat is unknown."
        candidates = [normalized] + ([raw] if raw != normalized else [])
        last_err: Optional[Exception] = None
        for cand in candidates:
            try:
                self.tg_post(
                    "setMessageReaction",
                    {
                        "chat_id": chat_id,
                        "message_id": target_id,
                        "reaction": [{"type": "emoji", "emoji": cand}],
                    },
                    timeout=30,
                )
                return f"Reaction added: {cand}. No text reply will be sent this turn; finish silently with '.'."
            except Exception as exc:
                last_err = exc
                if "REACTION_INVALID" not in str(exc):
                    break
        return (
            f"error: failed to add reaction ({raw}): {last_err}. "
            f"Try one of the standard Telegram reaction emojis: {TELEGRAM_REACTION_LIST_TEXT}"
        )

    def progress_message(self, text: str) -> str:
        """Send an optional short intermediate Telegram status message to the owner while working on a task.
        Never required and never used for the final answer (write your final reply normally at the end of the turn).
        Keep it concise and natural, using only inline code or code blocks for code, paths, or commands."""
        cleaned = (text or "").strip()
        print(f"  [progress_message] {cleaned[:120]}", flush=True)
        if not cleaned or cleaned in (".", "..", "..."):
            return "error: progress message cannot be empty."
        if not self.state.turn_running.is_set():
            return (
                "error: progress_message can only be sent during an active conversation turn; "
                "during background checks, write your normal result instead."
            )
        chat_id = self.state.get_active_chat_id()
        if not chat_id:
            return "error: active Telegram chat is unknown."
        clean_text, target_reply_id = self.extract_reply_directive(cleaned)
        if not clean_text or clean_text in (".", "..", "..."):
            return "error: progress message cannot be empty."
        self.clear_progress_message()
        html_reply, plain_reply = self.format_for_telegram(clean_text)
        try:
            if len(html_reply) <= 3900:
                payload: dict[str, Any] = {
                    "chat_id": chat_id,
                    "text": html_reply,
                    "parse_mode": "HTML",
                }
                if target_reply_id:
                    payload["reply_to_message_id"] = target_reply_id
                    payload["allow_sending_without_reply"] = True
                try:
                    self.tg_post("sendMessage", payload, timeout=60)
                except Exception:
                    payload.pop("parse_mode", None)
                    payload["text"] = plain_reply[:3900]
                    self.tg_post("sendMessage", payload, timeout=60)
            else:
                for i in range(0, len(plain_reply), 3900):
                    payload = {"chat_id": chat_id, "text": plain_reply[i : i + 3900]}
                    if i == 0 and target_reply_id:
                        payload["reply_to_message_id"] = target_reply_id
                        payload["allow_sending_without_reply"] = True
                    self.tg_post("sendMessage", payload, timeout=60)
        except Exception as exc:
            return f"error: failed to send progress message: {exc}"
        with self.state.progress_lock:
            self.state.progress["last_mid_msg"] = time.time()
        self.tg_try("sendChatAction", {"chat_id": chat_id, "action": "typing"})
        return "Progress message sent."

    @staticmethod
    def _is_flow_active(record: Any) -> bool:
        if not isinstance(record, dict):
            return False
        if record.get("mode") == "multi":
            return record.get("status") == "active"
        return record.get("selected") is None

    def _load_options(self) -> dict[str, Any]:
        data = read_json_safe(self.state.options_path, default={})
        return data if isinstance(data, dict) else {}

    def _save_options(self, data: dict[str, Any]) -> None:
        if len(data) > OPTIONS_MAX_KEEP:
            active = [(k, v) for k, v in data.items() if self._is_flow_active(v)]
            finished = [(k, v) for k, v in data.items() if not self._is_flow_active(v)]
            active.sort(key=lambda kv: float((kv[1] or {}).get("created_at") or 0))
            finished.sort(key=lambda kv: float((kv[1] or {}).get("created_at") or 0))
            if len(active) >= OPTIONS_MAX_KEEP:
                data = dict(active[-OPTIONS_MAX_KEEP:])
            else:
                remaining = OPTIONS_MAX_KEEP - len(active)
                data = dict(finished[-remaining:] + active)
        write_atomic_json(self.state.options_path, data, mode=0o600)

    @staticmethod
    def _is_other_option(text: str) -> bool:
        cleaned = (
            str(text or "")
            .strip()
            .lower()
            .lstrip("✏️✍✎•-–— ")
            .rstrip(".…!? ")
        )
        return cleaned in (
            "other",
            "other (write my own)",
            "other (custom)",
            "other (type answer)",
            "other (specify)",
            "custom",
            "write my own",
        )

    @classmethod
    def _clean_option_list(cls, raw: Any) -> tuple[list[str], int]:
        if isinstance(raw, str):
            try:
                parsed = json.loads(raw)
                raw = parsed if isinstance(parsed, list) else [s.strip() for s in raw.split(",") if s.strip()]
            except Exception:
                raw = [s.strip() for s in raw.split(",") if s.strip()]
        unique_raw: list[str] = []
        for item in raw or []:
            normalized = " ".join(str(item or "").split()).strip()
            if normalized and normalized not in unique_raw:
                unique_raw.append(normalized)
        filtered = [opt for opt in unique_raw if not cls._is_other_option(opt)]
        return filtered, len(unique_raw)

    @staticmethod
    def _choose_columns(options: list[str], columns: int = 0) -> int:
        try:
            cols = int(columns)
        except (TypeError, ValueError):
            cols = 0
        if 1 <= cols <= 4:
            return cols
        max_len = max((len(o) for o in options), default=0)
        if len(options) == 3 and max_len <= 11:
            return 3
        if len(options) <= 4 and max_len <= 16:
            return 2
        return 1

    @classmethod
    def _single_question_keyboard(
        cls,
        flow_id: str,
        clean_opts: list[str],
        columns: int = 0,
        awaiting_other: bool = False,
    ) -> dict[str, Any]:
        if awaiting_other:
            return {
                "inline_keyboard": [
                    [{"text": "← Back to options", "callback_data": f"opto:{flow_id}"}]
                ]
            }
        cols = cls._choose_columns(clean_opts, columns)
        buttons = [
            {
                "text": (opt[:57] + "..." if len(opt) > 60 else opt),
                "callback_data": f"opt:{flow_id}:{idx}",
            }
            for idx, opt in enumerate(clean_opts)
        ]
        rows = [buttons[i : i + cols] for i in range(0, len(buttons), cols)]
        rows.append([{"text": "✏️ Other", "callback_data": f"optd:{flow_id}"}])
        return {"inline_keyboard": rows}

    @staticmethod
    def _clear_other_waits(store: dict[str, Any], exclude_id: str = "") -> None:
        for key, value in store.items():
            if key != exclude_id and isinstance(value, dict) and value.get("awaiting_other"):
                value["awaiting_other"] = False

    def _edit_option_message(
        self,
        chat_id: str | int,
        msg_id: int,
        html_text: str,
        plain_text: str,
        markup: dict[str, Any],
    ) -> None:
        if not chat_id or not msg_id:
            return
        try:
            self.tg_post(
                "editMessageText",
                {
                    "chat_id": chat_id,
                    "message_id": msg_id,
                    "text": html_text[:3900],
                    "parse_mode": "HTML",
                    "reply_markup": markup,
                },
                timeout=30,
            )
            return
        except Exception as exc:
            if "message is not modified" in str(exc).lower():
                return
        try:
            self.tg_post(
                "editMessageText",
                {
                    "chat_id": chat_id,
                    "message_id": msg_id,
                    "text": plain_text[:3900],
                    "reply_markup": markup,
                },
                timeout=30,
            )
            return
        except Exception as exc:
            if "message is not modified" in str(exc).lower():
                return
        self.tg_try(
            "editMessageReplyMarkup",
            {
                "chat_id": chat_id,
                "message_id": msg_id,
                "reply_markup": markup,
            },
        )

    def _send_option_message(
        self,
        chat_id: str | int,
        html_text: str,
        plain_text: str,
        markup: dict[str, Any],
        reply_to: int = 0,
    ) -> int:
        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "text": html_text[:3900],
            "parse_mode": "HTML",
            "reply_markup": markup,
        }
        if reply_to:
            payload["reply_to_message_id"] = reply_to
            payload["allow_sending_without_reply"] = True
        try:
            raw_res = self.tg_post("sendMessage", payload, timeout=60)
        except Exception:
            payload.pop("parse_mode", None)
            payload["text"] = plain_text[:3900]
            raw_res = self.tg_post("sendMessage", payload, timeout=60)
        return int((json.loads(raw_res).get("result") or {}).get("message_id") or 0)

    def _answer_callback(self, cb_id: Optional[str], text: str = "") -> None:
        if not cb_id:
            return
        payload: dict[str, Any] = {"callback_query_id": cb_id}
        if text:
            payload["text"] = text[:180]
        self.tg_try("answerCallbackQuery", payload)

    def _send_quick_reaction(self, msg: dict[str, Any], emoji: str) -> None:
        chat_id = (msg.get("chat") or {}).get("id")
        msg_id = int(msg.get("message_id") or 0)
        if chat_id and msg_id > 0:
            self.tg_try(
                "setMessageReaction",
                {
                    "chat_id": chat_id,
                    "message_id": msg_id,
                    "reaction": [{"type": "emoji", "emoji": emoji}],
                },
            )

    @classmethod
    def _multi_question_view(
        cls,
        flow_id: str,
        record: dict[str, Any],
    ) -> tuple[str, str, dict[str, Any]]:
        questions = record["questions"]
        total = len(questions)
        q_idx = int(record.get("active_index") or 0)
        q_obj = questions[q_idx]
        is_multi = bool(q_obj.get("multi_select"))
        awaiting_other = bool(record.get("awaiting_other"))
        selected_indices = set(int(i) for i in (record.get("pending_multi") or []))

        q_html, q_plain = cls.format_for_telegram(q_obj["question"])
        if total > 1:
            html_text = f"{q_idx + 1}/{total}\n{q_html}"
            plain_text = f"{q_idx + 1}/{total}\n{q_plain}"
        else:
            html_text = q_html
            plain_text = q_plain

        if awaiting_other:
            html_text += "\n\n✏️ Type your answer"
            plain_text += "\n\n✏️ Type your answer"
            bottom_row: list[dict[str, str]] = [
                {"text": "← Back to options", "callback_data": f"oqo:{flow_id}:{q_idx}"}
            ]
            if total > 1:
                bottom_row.append({"text": "✕ Cancel", "callback_data": f"oqx:{flow_id}:{q_idx}"})
            return html_text, plain_text, {"inline_keyboard": [bottom_row]}

        opts = q_obj["options"]
        cols = cls._choose_columns(opts, int(q_obj.get("columns") or 0))
        buttons: list[dict[str, str]] = []
        for idx, opt in enumerate(opts):
            if is_multi:
                marker = "☑ " if idx in selected_indices else "☐ "
                label = marker + ((opt[:54] + "...") if len(opt) > 57 else opt)
            else:
                label = (opt[:57] + "...") if len(opt) > 60 else opt
            buttons.append({"text": label, "callback_data": f"oq:{flow_id}:{q_idx}:{idx}"})

        rows: list[list[dict[str, str]]] = [
            buttons[i : i + cols] for i in range(0, len(buttons), cols)
        ]
        if is_multi and selected_indices:
            rows.append(
                [
                    {
                        "text": f"✓ Done ({len(selected_indices)})",
                        "callback_data": f"oqc:{flow_id}:{q_idx}",
                    }
                ]
            )
        rows.append([{"text": "✏️ Other", "callback_data": f"oqd:{flow_id}:{q_idx}"}])
        if total > 1:
            nav_row: list[dict[str, str]] = []
            if q_idx > 0:
                nav_row.append({"text": "← Back", "callback_data": f"oqb:{flow_id}:{q_idx}"})
            nav_row.append({"text": "✕ Cancel", "callback_data": f"oqx:{flow_id}:{q_idx}"})
            rows.append(nav_row)

        return html_text, plain_text, {"inline_keyboard": rows}

    @classmethod
    def _multi_summary_view(
        cls,
        record: dict[str, Any],
        cancelled: bool = False,
        busy: bool = False,
    ) -> tuple[str, str]:
        questions = record.get("questions") or []
        answers = record.get("answers") or []
        total = len(questions)
        answered = sum(1 for ans in answers if ans is not None)
        title = (record.get("title") or "").strip()

        html_lines: list[str] = []
        plain_lines: list[str] = []
        if title:
            html_lines.append(f"<b>{cls._escape_html(title)}</b>")
            plain_lines.append(title)
        if cancelled:
            status_line = f"✕ Cancelled ({answered}/{total} answered)"
        else:
            status_line = f"✓ Completed ({total}/{total})"
        if busy:
            status_line += " — queued for delivery"
        html_lines.append(status_line)
        plain_lines.append(status_line)

        if answered:
            html_lines.append("")
            plain_lines.append("")
            added = 0
            total_len = sum(len(line) + 1 for line in html_lines)
            for i, (q_obj, ans) in enumerate(zip(questions, answers)):
                if ans is None:
                    continue
                q_short = " ".join(str(q_obj.get("question") or "").split())
                if len(q_short) > 55:
                    q_short = q_short[:52] + "..."
                a_short = str(ans)
                if len(a_short) > 70:
                    a_short = a_short[:67] + "..."
                h_line = (
                    f"{i + 1}. {cls._escape_html(q_short)} → "
                    f"<code>{cls._escape_html(a_short)}</code>"
                )
                p_line = f"{i + 1}. {q_short} → {a_short}"
                if total_len + len(h_line) + 1 > 3550:
                    remaining = answered - added
                    html_lines.append(
                        f"<i>... (+{remaining} more answers, all delivered to Sigil)</i>"
                    )
                    plain_lines.append(f"... (+{remaining} more answers, all delivered to Sigil)")
                    break
                html_lines.append(h_line)
                plain_lines.append(p_line)
                total_len += len(h_line) + 1
                added += 1

        return "\n".join(html_lines), "\n".join(plain_lines)

    @staticmethod
    def _multi_summary_text(
        flow_id: str,
        record: dict[str, Any],
        cancelled: bool = False,
    ) -> str:
        questions = record.get("questions") or []
        answers = record.get("answers") or []
        total = len(questions)
        answered = sum(1 for ans in answers if ans is not None)
        title = (record.get("title") or "").strip()
        context = (record.get("context") or "").strip()

        meta: list[str] = []
        if title:
            meta.append(f"title: {title}")
        if context:
            meta.append(f"context: {context}")
        meta.append(f"flow_id: {flow_id}")
        if cancelled:
            meta.append(f"answered: {answered}/{total}")
            header = f"[MULTI-OPTION FLOW CANCELLED | {' | '.join(meta)}]"
        else:
            meta.append(f"total: {total}/{total}")
            header = f"[MULTI-OPTION ANSWERS | {' | '.join(meta)}]"

        lines = [header]
        for i, (q_obj, ans) in enumerate(zip(questions, answers)):
            if ans is None:
                continue
            q_clean = " ".join(str(q_obj.get("question") or "").split())
            q_ctx = (q_obj.get("context") or "").strip()
            if q_ctx:
                lines.append(f"{i + 1}. {q_clean} [context: {q_ctx}] -> {ans}")
            else:
                lines.append(f"{i + 1}. {q_clean} -> {ans}")
        if cancelled and answered == 0:
            lines.append("The owner cancelled the flow without answering any questions.")
        return "\n".join(lines)

    @staticmethod
    def _structured_answers_list(record: dict[str, Any]) -> list[dict[str, Any]]:
        if record.get("mode") == "multi":
            items: list[dict[str, Any]] = []
            for i, (q_obj, ans) in enumerate(
                zip(record.get("questions") or [], record.get("answers") or [])
            ):
                if ans is None:
                    continue
                entry: dict[str, Any] = {
                    "number": i + 1,
                    "question": q_obj.get("question", ""),
                    "answer": ans,
                }
                q_ctx = (q_obj.get("context") or "").strip()
                if q_ctx:
                    entry["context"] = q_ctx
                items.append(entry)
            return items
        if record.get("selected") is not None:
            entry = {
                "number": 1,
                "question": record.get("question", ""),
                "answer": record.get("selected"),
            }
            ctx = (record.get("context") or "").strip()
            if ctx:
                entry["context"] = ctx
            return [entry]
        return []

    @staticmethod
    def _build_choice_payload(
        update_id: int,
        user: dict[str, Any],
        chat_obj: dict[str, Any],
        msg_id: int,
        text: str,
        flow_id: str = "",
        mode: str = "single",
        cancelled: bool = False,
        answers: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "update_id": int(update_id or 0),
            "_button_choice": True,
            "flow_id": flow_id,
            "mode": mode,
            "cancelled": cancelled,
            "message": {
                "message_id": int(msg_id or 0),
                "from": user,
                "chat": chat_obj,
                "date": int(time.time()),
                "text": text,
                "_button_choice": True,
            },
        }
        if answers is not None:
            payload["answers"] = answers
        return payload

    @staticmethod
    def _is_forwarded_message(msg: dict[str, Any]) -> bool:
        return bool(
            msg.get("forward_origin")
            or msg.get("forward_from")
            or msg.get("forward_from_chat")
            or msg.get("forward_sender_name")
            or msg.get("forward_date")
        )

    def ask_options(
        self,
        action: str = "present",
        question: str = "",
        options: Optional[list[str]] = None,
        columns: int = 0,
        multi_select: bool = False,
        questions: Optional[list[OptionQuestion]] = None,
        title: str = "",
        context: str = "",
        flow_id: str = "",
    ) -> str:
        """Present a single question or a sequential multi-question (1 to 80 questions) inline keyboard flow to the owner and return immediately without blocking.
        - Prepare all questions up front in `questions` instead of asking one per turn; the next question appears immediately as the owner taps each answer.
        - Every question automatically includes an `Other` button so the owner can type a custom reply; do not manually add `Other` to `options`.
        - action: 'present' (default: send a single or multi-question flow), 'status' (inspect active or specific flow progress), or 'cancel' (close an active flow and remove its keyboard).
        - Single question: pass `question` and `options` (2-12 concise choices), with optional `columns` (1-4; 0 auto-layouts for mobile) and `multi_select` (checkboxes + Done button).
        - Multi-question flow (1-80 questions): pass `questions` where each item has `question`, `options`, and optional `multi_select`, `columns`, `context`. Navigation buttons (Back, Cancel, Other) are added automatically and all answers are delivered together once completed.
        - Can be called while background jobs or subagents are running; answers never interrupt an active turn and are injected automatically when the current turn finishes. If nothing else needs to be said, end the turn with '.'."""
        op = (action or "present").strip().lower()
        if op == "send":
            op = "present"
        target_id = (flow_id or "").strip()

        if op == "status":
            with self._options_lock:
                store = self._load_options()
                if target_id:
                    record = store.get(target_id)
                    if not record:
                        return json.dumps(
                            {"ok": False, "error": f"flow_id not found: {target_id}"},
                            ensure_ascii=False,
                        )
                    if record.get("mode") == "multi":
                        q_list = record.get("questions") or []
                        a_list = record.get("answers") or []
                        answered = sum(1 for ans in a_list if ans is not None)
                        return json.dumps(
                            {
                                "ok": True,
                                "flow_id": target_id,
                                "mode": "multi",
                                "status": record.get("status", "active"),
                                "awaiting_other": bool(record.get("awaiting_other")),
                                "title": record.get("title", ""),
                                "context": record.get("context", ""),
                                "total_questions": len(q_list),
                                "answered": answered,
                                "active_question_number": (
                                    int(record.get("active_index") or 0) + 1
                                    if record.get("status") == "active"
                                    else len(q_list)
                                ),
                                "answers": self._structured_answers_list(record),
                            },
                            ensure_ascii=False,
                        )
                    return json.dumps(
                        {
                            "ok": True,
                            "flow_id": target_id,
                            "mode": "single",
                            "status": "active" if record.get("selected") is None else "completed",
                            "awaiting_other": bool(record.get("awaiting_other")),
                            "context": record.get("context", ""),
                            "question": record.get("question", ""),
                            "selected": record.get("selected"),
                        },
                        ensure_ascii=False,
                    )

                active_list: list[dict[str, Any]] = []
                recent_list: list[dict[str, Any]] = []
                ordered = sorted(
                    store.items(),
                    key=lambda kv: float((kv[1] or {}).get("created_at") or 0),
                    reverse=True,
                )
                for key, val in ordered:
                    summary: dict[str, Any] = {
                        "flow_id": key,
                        "mode": val.get("mode", "single"),
                        "status": val.get(
                            "status",
                            "active" if val.get("selected") is None else "completed",
                        ),
                        "awaiting_other": bool(val.get("awaiting_other")),
                        "title": val.get("title", "") or (val.get("question", "")[:60]),
                        "context": val.get("context", ""),
                    }
                    if val.get("mode") == "multi":
                        a_list = val.get("answers") or []
                        summary["total_questions"] = len(val.get("questions") or [])
                        summary["answered"] = sum(1 for ans in a_list if ans is not None)
                    else:
                        summary["selected"] = val.get("selected")
                    if self._is_flow_active(val):
                        active_list.append(summary)
                    elif len(recent_list) < 10:
                        recent_list.append(summary)
                return json.dumps(
                    {"ok": True, "active_flows": active_list, "recent_flows": recent_list},
                    ensure_ascii=False,
                )

        if op == "cancel":
            with self._options_lock:
                store = self._load_options()
                if not target_id:
                    open_ids = [k for k, v in store.items() if self._is_flow_active(v)]
                    if len(open_ids) == 1:
                        target_id = open_ids[0]
                    elif not open_ids:
                        return json.dumps(
                            {"ok": False, "error": "No active option flow to cancel."},
                            ensure_ascii=False,
                        )
                    else:
                        return json.dumps(
                            {
                                "ok": False,
                                "error": f"Multiple active flows exist; specify flow_id: {open_ids}",
                            },
                            ensure_ascii=False,
                        )
                record = store.get(target_id)
                if not record:
                    return json.dumps(
                        {"ok": False, "error": f"flow_id not found: {target_id}"},
                        ensure_ascii=False,
                    )
                if not self._is_flow_active(record):
                    return json.dumps(
                        {"ok": True, "flow_id": target_id, "status": "This flow is already closed."},
                        ensure_ascii=False,
                    )
                record["awaiting_other"] = False
                if record.get("mode") == "multi":
                    record["status"] = "closed_by_agent"
                    record["completed_at"] = time.time()
                    rec_title = (record.get("title") or "").strip()
                    h_txt = (
                        f"<b>{self._escape_html(rec_title)}</b>\n" if rec_title else ""
                    ) + "✕ Question flow closed."
                    p_txt = (f"{rec_title}\n" if rec_title else "") + "✕ Question flow closed."
                else:
                    record["selected"] = "[cancelled]"
                    h_txt = (
                        f"{record.get('html_question') or self._escape_html(record.get('question', ''))}"
                        "\n\n✕ <i>Options closed.</i>"
                    )
                    p_txt = (
                        f"{record.get('plain_question') or record.get('question', '')}"
                        "\n\n✕ Options closed."
                    )
                rec_chat_id = record.get("chat_id", "")
                rec_msg_id = int(record.get("message_id") or 0)
                self._save_options(store)
            self._edit_option_message(
                rec_chat_id,
                rec_msg_id,
                h_txt,
                p_txt,
                {"inline_keyboard": []},
            )
            print(f"  [options:agent_cancel] {target_id}", flush=True)
            return json.dumps(
                {
                    "ok": True,
                    "flow_id": target_id,
                    "status": "Option flow closed and inline keyboard removed.",
                },
                ensure_ascii=False,
            )

        if op != "present":
            return json.dumps(
                {
                    "ok": False,
                    "error": f"Invalid action: {op!r} (must be 'present', 'status', or 'cancel').",
                },
                ensure_ascii=False,
            )

        chat_id = self.state.get_active_chat_id()
        if not chat_id:
            return json.dumps({"ok": False, "error": "Active Telegram chat is unknown."}, ensure_ascii=False)
        clean_context = " ".join(str(context or "").split()).strip()[:120]
        clean_title = " ".join(str(title or "").split()).strip()[:140]

        raw_questions: Any = questions
        if isinstance(raw_questions, str) and raw_questions.strip():
            try:
                raw_questions = json.loads(raw_questions)
            except Exception:
                return json.dumps(
                    {"ok": False, "error": "questions is not a valid JSON list."},
                    ensure_ascii=False,
                )

        if raw_questions is None and multi_select:
            raw_questions = [
                {
                    "question": question,
                    "options": options or [],
                    "columns": columns,
                    "multi_select": True,
                    "context": "",
                }
            ]

        if raw_questions is not None:
            if not isinstance(raw_questions, list) or len(raw_questions) == 0:
                return json.dumps(
                    {"ok": False, "error": "questions must contain at least 1 question."},
                    ensure_ascii=False,
                )
            if len(raw_questions) > OPTIONS_MAX_QUESTIONS:
                return json.dumps(
                    {
                        "ok": False,
                        "error": f"At most {OPTIONS_MAX_QUESTIONS} questions are allowed (received {len(raw_questions)}).",
                    },
                    ensure_ascii=False,
                )

            prepared_questions: list[dict[str, Any]] = []
            for idx, item in enumerate(raw_questions, 1):
                if isinstance(item, BaseModel):
                    item = item.model_dump()
                if not isinstance(item, dict):
                    return json.dumps(
                        {"ok": False, "error": f"Question {idx} is not a valid object."},
                        ensure_ascii=False,
                    )
                q_text = str(item.get("question") or "").strip()
                q_text, _ = self.extract_reply_directive(q_text)
                if not q_text or q_text in (".", "..", "..."):
                    return json.dumps(
                        {"ok": False, "error": f"Question {idx} text cannot be empty."},
                        ensure_ascii=False,
                    )
                q_opts, raw_count = self._clean_option_list(item.get("options"))
                if raw_count < OPTIONS_MIN_CHOICES or len(q_opts) < 1:
                    return json.dumps(
                        {
                            "ok": False,
                            "error": f"Question {idx} requires at least {OPTIONS_MIN_CHOICES} distinct options.",
                        },
                        ensure_ascii=False,
                    )
                if len(q_opts) > OPTIONS_MAX_CHOICES:
                    return json.dumps(
                        {
                            "ok": False,
                            "error": f"Question {idx} allows at most {OPTIONS_MAX_CHOICES} options.",
                        },
                        ensure_ascii=False,
                    )
                q_cols_raw = item.get("columns") if item.get("columns") is not None else columns
                try:
                    q_cols = int(q_cols_raw)
                except (TypeError, ValueError):
                    q_cols = 0
                if q_cols < 0 or q_cols > 4:
                    q_cols = 0
                q_ctx = " ".join(str(item.get("context") or "").split()).strip()[:120]
                prepared_questions.append(
                    {
                        "question": q_text[:1200],
                        "options": q_opts,
                        "columns": q_cols,
                        "multi_select": bool(item.get("multi_select", False)),
                        "context": q_ctx,
                    }
                )

            print(
                f"  [ask_options:multi] count={len(prepared_questions)} title={clean_title!r} context={clean_context!r}",
                flush=True,
            )
            new_flow_id = uuid.uuid4().hex[:8]
            record = {
                "mode": "multi",
                "status": "active",
                "awaiting_other": False,
                "title": clean_title,
                "context": clean_context,
                "questions": prepared_questions,
                "answers": [None] * len(prepared_questions),
                "multi_selections": {},
                "pending_multi": [],
                "active_index": 0,
                "chat_id": str(chat_id),
                "message_id": 0,
                "created_at": time.time(),
            }
            first_html, first_plain, markup = self._multi_question_view(new_flow_id, record)
            if self.state.turn_running.is_set():
                self.clear_progress_message()
            reply_to = 0
            if question:
                _, reply_to = self.extract_reply_directive(str(question))
            try:
                sent_msg_id = self._send_option_message(
                    chat_id,
                    first_html,
                    first_plain,
                    markup,
                    reply_to=reply_to,
                )
            except Exception as exc:
                return json.dumps(
                    {"ok": False, "error": f"Failed to send multi-question flow: {exc}"},
                    ensure_ascii=False,
                )

            record["message_id"] = sent_msg_id
            with self._options_lock:
                store = self._load_options()
                store[new_flow_id] = record
                self._save_options(store)

            if self.state.turn_running.is_set():
                with self.state.progress_lock:
                    self.state.progress["last_mid_msg"] = time.time()
            return json.dumps(
                {
                    "ok": True,
                    "id": new_flow_id,
                    "flow_id": new_flow_id,
                    "mode": "multi",
                    "total_questions": len(prepared_questions),
                    "message_id": sent_msg_id,
                    "status": (
                        f"Sent a {len(prepared_questions)}-question interactive flow (with automatic 'Other' input on each question) to the owner. "
                        "Each answer advances immediately; all answers will be delivered together without interrupting active work. "
                        "If there is nothing else to add, finish this turn with '.'."
                    ),
                },
                ensure_ascii=False,
            )

        raw_q = (question or "").strip()
        clean_opts, raw_count = self._clean_option_list(options)
        print(
            f"  [ask_options] question={raw_q[:80]!r} opts={clean_opts} columns={columns} context={clean_context!r}",
            flush=True,
        )
        if not raw_q or raw_q in (".", "..", "..."):
            return json.dumps({"ok": False, "error": "Question text cannot be empty."}, ensure_ascii=False)
        if raw_count < OPTIONS_MIN_CHOICES or len(clean_opts) < 1:
            return json.dumps(
                {
                    "ok": False,
                    "error": f"At least {OPTIONS_MIN_CHOICES} distinct options are required.",
                },
                ensure_ascii=False,
            )
        if len(clean_opts) > OPTIONS_MAX_CHOICES:
            return json.dumps(
                {
                    "ok": False,
                    "error": f"At most {OPTIONS_MAX_CHOICES} options are allowed.",
                },
                ensure_ascii=False,
            )

        clean_q, target_reply_id = self.extract_reply_directive(raw_q)
        if not clean_q or clean_q in (".", "..", "..."):
            return json.dumps({"ok": False, "error": "Question text cannot be empty."}, ensure_ascii=False)

        new_flow_id = uuid.uuid4().hex[:8]
        try:
            cols_int = int(columns)
        except (TypeError, ValueError):
            cols_int = 0
        markup = self._single_question_keyboard(
            new_flow_id,
            clean_opts,
            cols_int,
            awaiting_other=False,
        )

        if self.state.turn_running.is_set():
            self.clear_progress_message()
        html_q, plain_q = self.format_for_telegram(clean_q)
        try:
            sent_msg_id = self._send_option_message(
                chat_id,
                html_q,
                plain_q,
                markup,
                reply_to=target_reply_id,
            )
        except Exception as exc:
            return json.dumps(
                {"ok": False, "error": f"Failed to send options: {exc}"},
                ensure_ascii=False,
            )

        with self._options_lock:
            store = self._load_options()
            store[new_flow_id] = {
                "mode": "single",
                "question": clean_q[:600],
                "plain_question": plain_q[:3500],
                "html_question": html_q[:3500],
                "options": clean_opts,
                "columns": cols_int,
                "awaiting_other": False,
                "context": clean_context,
                "chat_id": str(chat_id),
                "message_id": sent_msg_id,
                "created_at": time.time(),
                "selected": None,
            }
            self._save_options(store)

        if self.state.turn_running.is_set():
            with self.state.progress_lock:
                self.state.progress["last_mid_msg"] = time.time()
        return json.dumps(
            {
                "ok": True,
                "id": new_flow_id,
                "flow_id": new_flow_id,
                "mode": "single",
                "total_questions": 1,
                "option_count": len(clean_opts),
                "message_id": sent_msg_id,
                "status": (
                    "Interactive option message (with automatic 'Other' button) sent to the owner. "
                    "You may continue working; the owner's selection will arrive without interrupting active work. "
                    "Do not repeat the question; if nothing else needs to be added, finish this turn with '.'."
                ),
            },
            ensure_ascii=False,
        )

    def handle_other_text_reply(
        self,
        message: dict[str, Any],
        update_id: int = 0,
    ) -> tuple[bool, Optional[dict[str, Any]]]:
        """Capture the owner's next plain text message when an option flow is waiting for 'Other' input.
        Returns (captured, conversation_payload_or_None). Intermediate multi-question steps advance silently without waking the agent."""
        if not isinstance(message, dict):
            return False, None
        if "message" in message and isinstance(message["message"], dict):
            update_id = int(message.get("update_id") or update_id or 0)
            msg = message["message"]
        else:
            msg = message
        user = msg.get("from") or {}
        if not self.is_authorized(user):
            return False, None
        text = (msg.get("text") or "").strip()
        if (
            not text
            or text.startswith("/")
            or msg.get("voice")
            or msg.get("media_group_id")
            or self._is_forwarded_message(msg)
        ):
            return False, None

        busy = self.state.turn_running.is_set()
        chat_obj = msg.get("chat") or {}
        user_msg_id = int(msg.get("message_id") or 0)
        if user_msg_id > 0:
            self.set_last_message_id(user_msg_id)

        captured_kind: Optional[str] = None
        flow_id = ""
        old_msg_id = 0
        chat_id: Any = chat_obj.get("id") or ""
        old_html = ""
        old_plain = ""
        new_html = ""
        new_plain = ""
        new_markup: dict[str, Any] = {"inline_keyboard": []}
        sigil_text = ""
        payload_mode = "single"
        structured_answers: list[dict[str, Any]] = []

        with self._options_lock:
            store = self._load_options()
            target: Optional[tuple[str, dict[str, Any]]] = None
            for key, val in store.items():
                if isinstance(val, dict) and val.get("awaiting_other") and self._is_flow_active(val):
                    target = (key, val)
                    break
            if not target:
                return False, None

            flow_id, record = target
            record["awaiting_other"] = False
            if not chat_id:
                chat_id = record.get("chat_id", "")
                chat_obj = {"id": chat_id}
            old_msg_id = int(record.get("message_id") or 0)

            if record.get("mode") != "multi":
                chosen = f"Other: {text}"
                record["selected"] = chosen
                self._save_options(store)
                captured_kind = "single"
                payload_mode = "single"
                structured_answers = self._structured_answers_list(record)
                old_html = (
                    f"{record.get('html_question') or self._escape_html(record.get('question', ''))}"
                    f"\n\n✓ <code>{self._escape_html(chosen)}</code>"
                )
                old_plain = (
                    f"{record.get('plain_question') or record.get('question', '')}\n\n✓ {chosen}"
                )
                q_summary = " ".join(
                    (record.get("plain_question") or record.get("question") or "").split()
                )[:180]
                ctx = (record.get("context") or "").strip()
                ctx_suffix = f" | context: {ctx}" if ctx else ""
                sigil_text = f"[BUTTON CHOICE{ctx_suffix} | question: {q_summary}] {chosen}"
                print(
                    f"  [options:other_single] {flow_id} -> {chosen!r} (busy={busy})",
                    flush=True,
                )
            else:
                questions = record.get("questions") or []
                total = len(questions)
                q_idx = int(record.get("active_index") or 0)
                if q_idx < 0 or q_idx >= total:
                    self._save_options(store)
                    return False, None
                q_obj = questions[q_idx]
                opts = q_obj.get("options") or []
                if q_obj.get("multi_select") and record.get("pending_multi"):
                    selected = sorted(
                        set(int(i) for i in (record.get("pending_multi") or []) if 0 <= int(i) < len(opts))
                    )
                    prior_choices = [opts[i] for i in selected]
                    chosen = (
                        ", ".join(prior_choices + [f"Other: {text}"])
                        if prior_choices
                        else f"Other: {text}"
                    )
                    record.setdefault("multi_selections", {})[str(q_idx)] = selected
                else:
                    chosen = f"Other: {text}"
                record["pending_multi"] = []
                record["answers"][q_idx] = chosen

                if q_idx + 1 < total:
                    record["active_index"] = q_idx + 1
                    record["pending_multi"] = list(
                        (record.get("multi_selections") or {}).get(str(q_idx + 1), [])
                    )
                    self._save_options(store)
                    captured_kind = "multi_step"
                    short_ans = (chosen[:77] + "...") if len(chosen) > 80 else chosen
                    old_html = f"{q_idx + 1}/{total} ✓ <code>{self._escape_html(short_ans)}</code>"
                    old_plain = f"{q_idx + 1}/{total} ✓ {short_ans}"
                    new_html, new_plain, new_markup = self._multi_question_view(flow_id, record)
                    print(
                        f"  [options:other_step] {flow_id} {q_idx + 1}/{total} -> {chosen!r}",
                        flush=True,
                    )
                else:
                    record["status"] = "completed"
                    record["completed_at"] = time.time()
                    self._save_options(store)
                    captured_kind = "multi_finish"
                    payload_mode = "multi"
                    structured_answers = self._structured_answers_list(record)
                    old_html, old_plain = self._multi_summary_view(
                        record,
                        cancelled=False,
                        busy=busy,
                    )
                    sigil_text = self._multi_summary_text(flow_id, record, cancelled=False)
                    print(
                        f"  [options:other_complete] {flow_id} ({total}/{total}, busy={busy})",
                        flush=True,
                    )

        self._send_quick_reaction(msg, "👌")

        if captured_kind == "multi_step":
            new_msg_id = 0
            try:
                new_msg_id = self._send_option_message(chat_id, new_html, new_plain, new_markup)
            except Exception:
                new_msg_id = 0
            if new_msg_id:
                self._edit_option_message(
                    chat_id,
                    old_msg_id,
                    old_html,
                    old_plain,
                    {"inline_keyboard": []},
                )
                with self._options_lock:
                    store = self._load_options()
                    if flow_id in store:
                        store[flow_id]["message_id"] = new_msg_id
                        self._save_options(store)
            else:
                self._edit_option_message(chat_id, old_msg_id, new_html, new_plain, new_markup)
            return True, None

        self._edit_option_message(
            chat_id,
            old_msg_id,
            old_html,
            old_plain,
            {"inline_keyboard": []},
        )
        return True, self._build_choice_payload(
            update_id=update_id,
            user=user,
            chat_obj=chat_obj,
            msg_id=user_msg_id or old_msg_id,
            text=sigil_text,
            flow_id=flow_id,
            mode=payload_mode,
            cancelled=False,
            answers=structured_answers,
        )

    def handle_callback_query(
        self,
        callback_query: dict[str, Any],
        update_id: int = 0,
    ) -> Optional[dict[str, Any]]:
        """Handle Telegram inline button callbacks for single and multi-question (1-80) option flows.
        Updates the message in place for intermediate steps and returns a structured conversation payload when finished or cancelled."""
        if not isinstance(callback_query, dict):
            return None
        if "callback_query" in callback_query and isinstance(callback_query["callback_query"], dict):
            update_id = int(callback_query.get("update_id") or update_id or 0)
            cb = callback_query["callback_query"]
        else:
            cb = callback_query
        user = cb.get("from") or {}
        if not self.is_authorized(user):
            return None
        cb_id = cb.get("id")
        data = str(cb.get("data") or "")
        parts = data.split(":")
        if not parts:
            self._answer_callback(cb_id)
            return None

        prefix = parts[0]
        msg_obj = cb.get("message") or {}

        if prefix in ("optd", "opto") and len(parts) == 2:
            flow_id = parts[1]
            with self._options_lock:
                store = self._load_options()
                entry = store.get(flow_id)
                if not entry or entry.get("mode") == "multi":
                    self._answer_callback(cb_id, "This option is no longer valid.")
                    return None
                if entry.get("selected") is not None:
                    self._answer_callback(
                        cb_id,
                        f"Already selected: {str(entry['selected'])[:40]}",
                    )
                    return None
                open_other = prefix == "optd"
                if open_other:
                    self._clear_other_waits(store, exclude_id=flow_id)
                entry["awaiting_other"] = open_other
                self._save_options(store)
                opts = entry.get("options") or []
                cols_e = int(entry.get("columns") or 0)
                html_q = entry.get("html_question") or self._escape_html(entry.get("question", ""))
                plain_q = entry.get("plain_question") or entry.get("question", "")
                chat_id_e = (msg_obj.get("chat") or {}).get("id") or entry.get("chat_id", "")
                msg_id_e = int(msg_obj.get("message_id") or entry.get("message_id") or 0)

            toast = "Type your answer as a message now" if open_other else "Returned to options"
            self._answer_callback(cb_id, toast)
            if open_other:
                h_body = (
                    f"{html_q}\n\n✏️ <i>Type your answer as a message now "
                    "(or tap below to return to options):</i>"
                )
                p_body = (
                    f"{plain_q}\n\n✏️ Type your answer as a message now "
                    "(or tap below to return to options):"
                )
            else:
                h_body, p_body = html_q, plain_q
            self._edit_option_message(
                chat_id_e,
                msg_id_e,
                h_body,
                p_body,
                self._single_question_keyboard(flow_id, opts, cols_e, awaiting_other=open_other),
            )
            print(f"  [options:single_{'other' if open_other else 'back'}] {flow_id}", flush=True)
            return None

        if prefix == "opt" and len(parts) == 3 and parts[2].isdigit():
            flow_id, idx = parts[1], int(parts[2])
            with self._options_lock:
                store = self._load_options()
                entry = store.get(flow_id)
                if (
                    not entry
                    or entry.get("mode") == "multi"
                    or idx < 0
                    or idx >= len(entry.get("options") or [])
                ):
                    self._answer_callback(cb_id, "This option is no longer valid.")
                    return None
                if entry.get("selected") is not None:
                    self._answer_callback(
                        cb_id,
                        f"Already selected: {str(entry['selected'])[:40]}",
                    )
                    return None
                chosen = entry["options"][idx]
                entry["awaiting_other"] = False
                entry["selected"] = chosen
                self._save_options(store)
                structured_answers = self._structured_answers_list(entry)

            busy = self.state.turn_running.is_set()
            toast = (
                f"Selected: {chosen[:38]} — will be delivered when current task finishes"
                if busy
                else f"Selected: {chosen[:60]}"
            )
            self._answer_callback(cb_id, toast)

            chat_obj = msg_obj.get("chat") or {"id": entry.get("chat_id", "")}
            chat_id = chat_obj.get("id") or entry.get("chat_id", "")
            msg_id = int(msg_obj.get("message_id") or entry.get("message_id") or 0)
            html_body = (
                f"{entry.get('html_question') or self._escape_html(entry.get('question', ''))}"
                f"\n\n✓ <code>{self._escape_html(chosen)}</code>"
            )
            plain_body = (
                f"{entry.get('plain_question') or entry.get('question', '')}\n\n✓ {chosen}"
            )
            self._edit_option_message(
                chat_id,
                msg_id,
                html_body,
                plain_body,
                {"inline_keyboard": []},
            )

            q_summary = " ".join(
                (entry.get("plain_question") or entry.get("question") or "").split()
            )[:180]
            ctx = (entry.get("context") or "").strip()
            ctx_suffix = f" | context: {ctx}" if ctx else ""
            print(f"  [options:choice] {flow_id}[{idx}] -> {chosen!r} (busy={busy})", flush=True)
            return self._build_choice_payload(
                update_id=update_id,
                user=user,
                chat_obj=chat_obj,
                msg_id=msg_id,
                text=f"[BUTTON CHOICE{ctx_suffix} | question: {q_summary}] {chosen}",
                flow_id=flow_id,
                mode="single",
                cancelled=False,
                answers=structured_answers,
            )

        if prefix in ("oq", "oqc", "oqb", "oqx", "oqd", "oqo"):
            if prefix == "oq":
                if len(parts) != 4 or not parts[2].isdigit() or not parts[3].isdigit():
                    self._answer_callback(cb_id)
                    return None
                flow_id, q_idx, opt_idx = parts[1], int(parts[2]), int(parts[3])
            else:
                if len(parts) != 3 or not parts[2].isdigit():
                    self._answer_callback(cb_id)
                    return None
                flow_id, q_idx, opt_idx = parts[1], int(parts[2]), -1

            action_kind: Optional[str] = None
            toast = ""
            new_html = ""
            new_plain = ""
            new_markup: dict[str, Any] = {"inline_keyboard": []}
            sigil_text = ""
            is_cancelled = False
            multi_answers: list[dict[str, Any]] = []
            busy = self.state.turn_running.is_set()
            chat_obj = msg_obj.get("chat") or {}
            msg_id = int(msg_obj.get("message_id") or 0)

            with self._options_lock:
                store = self._load_options()
                record = store.get(flow_id)
                if not record or record.get("mode") != "multi":
                    self._answer_callback(cb_id, "This question flow is no longer valid.")
                    return None
                if record.get("status") != "active":
                    self._answer_callback(cb_id, "This question flow is already closed.")
                    return None
                active_idx = int(record.get("active_index") or 0)
                if q_idx != active_idx:
                    self._answer_callback(cb_id, "This question has already been passed.")
                    return None

                questions = record.get("questions") or []
                total = len(questions)
                if q_idx < 0 or q_idx >= total:
                    self._answer_callback(cb_id)
                    return None
                q_obj = questions[q_idx]
                opts = q_obj.get("options") or []
                if not chat_obj.get("id"):
                    chat_obj = {"id": record.get("chat_id", "")}
                if not msg_id:
                    msg_id = int(record.get("message_id") or 0)

                if prefix in ("oqd", "oqo"):
                    open_other = prefix == "oqd"
                    if open_other:
                        self._clear_other_waits(store, exclude_id=flow_id)
                    record["awaiting_other"] = open_other
                    self._save_options(store)
                    action_kind = "update"
                    toast = (
                        "Type your answer as a message now" if open_other else "Returned to options"
                    )
                    new_html, new_plain, new_markup = self._multi_question_view(flow_id, record)
                    print(
                        f"  [options:multi_{'other' if open_other else 'back'}] {flow_id} {q_idx + 1}/{total}",
                        flush=True,
                    )

                elif prefix == "oqx":
                    record["awaiting_other"] = False
                    record["status"] = "cancelled"
                    record["completed_at"] = time.time()
                    self._save_options(store)
                    action_kind = "finish"
                    is_cancelled = True
                    multi_answers = self._structured_answers_list(record)
                    toast = (
                        "Cancelled — will be delivered when current task finishes"
                        if busy
                        else "Question flow cancelled"
                    )
                    new_html, new_plain = self._multi_summary_view(
                        record,
                        cancelled=True,
                        busy=busy,
                    )
                    sigil_text = self._multi_summary_text(flow_id, record, cancelled=True)
                    print(
                        f"  [options:multi_cancel] {flow_id} ({q_idx}/{total}, busy={busy})",
                        flush=True,
                    )

                elif prefix == "oqb":
                    if q_idx <= 0:
                        self._answer_callback(cb_id, "You are on the first question.")
                        return None
                    prev_idx = q_idx - 1
                    record["awaiting_other"] = False
                    record["active_index"] = prev_idx
                    record["pending_multi"] = list(
                        (record.get("multi_selections") or {}).get(str(prev_idx), [])
                    )
                    self._save_options(store)
                    action_kind = "update"
                    toast = f"Opened question {prev_idx + 1}/{total}"
                    new_html, new_plain, new_markup = self._multi_question_view(flow_id, record)
                    print(
                        f"  [options:multi_prev] {flow_id} -> {prev_idx + 1}/{total}",
                        flush=True,
                    )

                elif prefix == "oqc":
                    if not q_obj.get("multi_select"):
                        self._answer_callback(cb_id)
                        return None
                    selected = sorted(
                        set(
                            int(i)
                            for i in (record.get("pending_multi") or [])
                            if 0 <= int(i) < len(opts)
                        )
                    )
                    if not selected:
                        self._answer_callback(cb_id, "Select at least one option.")
                        return None
                    record["awaiting_other"] = False
                    chosen_text = ", ".join(opts[i] for i in selected)
                    record["answers"][q_idx] = chosen_text
                    record.setdefault("multi_selections", {})[str(q_idx)] = selected
                    record["pending_multi"] = []
                    if q_idx + 1 < total:
                        record["active_index"] = q_idx + 1
                        record["pending_multi"] = list(
                            (record.get("multi_selections") or {}).get(str(q_idx + 1), [])
                        )
                        self._save_options(store)
                        action_kind = "update"
                        toast = f"{q_idx + 1}/{total} ✓ ({len(selected)} selected)"
                        new_html, new_plain, new_markup = self._multi_question_view(flow_id, record)
                        print(
                            f"  [options:multi_step] {flow_id} {q_idx + 1}/{total} -> {chosen_text!r}",
                            flush=True,
                        )
                    else:
                        record["status"] = "completed"
                        record["completed_at"] = time.time()
                        self._save_options(store)
                        action_kind = "finish"
                        multi_answers = self._structured_answers_list(record)
                        toast = (
                            f"Completed ({total}/{total}) — will be delivered when current task finishes"
                            if busy
                            else f"Completed ({total}/{total})"
                        )
                        new_html, new_plain = self._multi_summary_view(
                            record,
                            cancelled=False,
                            busy=busy,
                        )
                        sigil_text = self._multi_summary_text(flow_id, record, cancelled=False)
                        print(
                            f"  [options:multi_complete] {flow_id} ({total}/{total}, busy={busy})",
                            flush=True,
                        )

                elif prefix == "oq":
                    if opt_idx < 0 or opt_idx >= len(opts):
                        self._answer_callback(cb_id, "This option is not valid.")
                        return None
                    record["awaiting_other"] = False
                    if q_obj.get("multi_select"):
                        selected_set = set(
                            int(i)
                            for i in (record.get("pending_multi") or [])
                            if 0 <= int(i) < len(opts)
                        )
                        if opt_idx in selected_set:
                            selected_set.remove(opt_idx)
                            toast = f"Unchecked: {opts[opt_idx][:45]}"
                        else:
                            selected_set.add(opt_idx)
                            toast = f"Checked: {opts[opt_idx][:45]}"
                        record["pending_multi"] = sorted(selected_set)
                        self._save_options(store)
                        action_kind = "update"
                        new_html, new_plain, new_markup = self._multi_question_view(flow_id, record)
                    else:
                        chosen = opts[opt_idx]
                        record["answers"][q_idx] = chosen
                        if q_idx + 1 < total:
                            record["active_index"] = q_idx + 1
                            record["pending_multi"] = list(
                                (record.get("multi_selections") or {}).get(str(q_idx + 1), [])
                            )
                            self._save_options(store)
                            action_kind = "update"
                            toast = f"{q_idx + 1}/{total} ✓ {chosen[:45]}"
                            new_html, new_plain, new_markup = self._multi_question_view(
                                flow_id,
                                record,
                            )
                            print(
                                f"  [options:multi_step] {flow_id} {q_idx + 1}/{total} -> {chosen!r}",
                                flush=True,
                            )
                        else:
                            record["status"] = "completed"
                            record["completed_at"] = time.time()
                            self._save_options(store)
                            action_kind = "finish"
                            multi_answers = self._structured_answers_list(record)
                            toast = (
                                f"Completed ({total}/{total}) — will be delivered when current task finishes"
                                if busy
                                else f"Completed ({total}/{total})"
                            )
                            new_html, new_plain = self._multi_summary_view(
                                record,
                                cancelled=False,
                                busy=busy,
                            )
                            sigil_text = self._multi_summary_text(flow_id, record, cancelled=False)
                            print(
                                f"  [options:multi_complete] {flow_id} ({total}/{total}, busy={busy})",
                                flush=True,
                            )

            self._answer_callback(cb_id, toast)
            chat_id = chat_obj.get("id") or ""
            self._edit_option_message(chat_id, msg_id, new_html, new_plain, new_markup)
            if action_kind == "finish" and sigil_text:
                return self._build_choice_payload(
                    update_id=update_id,
                    user=user,
                    chat_obj=chat_obj,
                    msg_id=msg_id,
                    text=sigil_text,
                    flow_id=flow_id,
                    mode="multi",
                    cancelled=is_cancelled,
                    answers=multi_answers,
                )
            return None

        self._answer_callback(cb_id)
        return None
