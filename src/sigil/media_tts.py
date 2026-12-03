from __future__ import annotations

import base64
import glob
import io
import json
import mimetypes
import os
import re
import shlex
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from google import genai
from google.genai import errors, types
from PIL import Image, ImageDraw, ImageFont, ImageOps
from pypdf import PdfReader, PdfWriter

from sigil.config import SigilConfig
from sigil.state import RuntimeState, resolve_host_workspace_path

TELEGRAM_UPLOAD_LIMIT = 49_500_000
COMPRESS_TIMEOUT_SECONDS = 600
UPLOAD_TIMEOUT_SECONDS = 120
VIEW_TIMEOUT_SECONDS = 180
TTS_TIMEOUT_SECONDS = 90

VIEW_MAX_VIDEO_SECONDS = 300
VIEW_MAX_AUDIO_SECONDS = 900
VIEW_MAX_PDF_PAGES = 50
VIEW_MAX_TEXT_BYTES = 200 * 1024
VIEW_SHEET_COLUMNS = 4

MODEL_IMAGE_MAX_SIZE = (1920, 1080)
MAX_HISTORY_MEDIA_BYTES = 19_000_000
MAX_MULTI_IMAGE_COUNT = 4

TTS_MAX_BYTES = 3500
TTS_MAX_TOTAL_CHARS = 12_000
STT_MAX_SECONDS = 300
STT_RETRY_WAITS = (0, 2, 5)
RETRY_STATUS_CODES = {429, 500, 502, 503, 504}

OSINT_CONTAINER_DIR = "/workspace/osint-reports"

IMAGE_EXTENSIONS = (
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".bmp",
    ".tiff",
    ".tif",
    ".ico",
    ".heic",
    ".heif",
)
VIDEO_EXTENSIONS = (
    ".mp4",
    ".mov",
    ".webm",
    ".mkv",
    ".avi",
    ".m4v",
    ".flv",
    ".wmv",
    ".3gp",
    ".ts",
    ".mts",
    ".m2ts",
)
AUDIO_EXTENSIONS = (
    ".mp3",
    ".wav",
    ".ogg",
    ".opus",
    ".m4a",
    ".flac",
    ".aac",
    ".wma",
    ".amr",
    ".aiff",
    ".oga",
)
TEXT_DOCUMENT_EXTENSIONS = (
    ".txt",
    ".md",
    ".py",
    ".sh",
    ".json",
    ".yaml",
    ".yml",
    ".xml",
    ".html",
    ".css",
    ".js",
    ".ts",
    ".csv",
    ".log",
    ".ini",
    ".conf",
    ".env",
    ".sql",
    ".c",
    ".cpp",
    ".h",
    ".java",
    ".kt",
    ".rs",
    ".go",
    ".toml",
)
VIEW_FILE_TYPES = {
    ".pdf": "application/pdf",
    ".mp4": "video/mp4",
    ".mp3": "audio/mpeg",
    ".heic": "image/heic",
    ".heif": "image/heif",
}
IMAGE_TOOL_NAMES = {"inspect_file", "send_file", "browser"}

SPEED_PRESETS = {
    "very_slow": 0.7,
    "very slow": 0.7,
    "slow": 0.85,
    "normal": 1.0,
    "medium": 1.0,
    "fast": 1.15,
    "very_fast": 1.35,
    "very fast": 1.35,
}

_TTS_EMOJI_RE = re.compile(
    "["
    "\U0001F1E0-\U0001F1FF"
    "\U0001F300-\U0001F5FF"
    "\U0001F600-\U0001F64F"
    "\U0001F680-\U0001F6FF"
    "\U0001F700-\U0001F77F"
    "\U0001F780-\U0001F7FF"
    "\U0001F800-\U0001F8FF"
    "\U0001F900-\U0001F9FF"
    "\U0001FA00-\U0001FA6F"
    "\U0001FA70-\U0001FAFF"
    "\U0001F000-\U0001F0FF"
    "\U0001F200-\U0001F2FF"
    "\U00002600-\U000026FF"
    "\U00002700-\U000027BF"
    "\U0000231A-\U0000231B"
    "\U000023E9-\U000023FA"
    "\U000025AA-\U000025FE"
    "\U00002B05-\U00002B55"
    "\U00003030\U0000303D\U00003297\U00003299"
    "\u200d\ufe0f"
    "]+",
    flags=re.UNICODE,
)


def _load_font(size: int) -> ImageFont.ImageFont | ImageFont.FreeTypeFont:
    try:
        return ImageFont.load_default(size=size)
    except TypeError:
        return ImageFont.load_default()


def _parse_seconds(text: str) -> float:
    total = 0.0
    for piece in text.strip().split(":"):
        total = total * 60 + float(piece)
    return total


def _format_voice_duration(seconds: int) -> str:
    mins, secs = divmod(max(0, int(seconds or 0)), 60)
    return f"{mins:02d}:{secs:02d}"


def _parse_speed(speed: float | int | str) -> float:
    if isinstance(speed, str):
        key = speed.strip().lower()
        if key in SPEED_PRESETS:
            return SPEED_PRESETS[key]
        try:
            return round(max(0.5, min(2.0, float(key))), 2)
        except ValueError:
            return 1.0
    try:
        return round(max(0.5, min(2.0, float(speed))), 2)
    except (TypeError, ValueError):
        return 1.0


def _is_vertex_billing_error(exc: Exception) -> bool:
    code = getattr(exc, "code", None)
    msg = str(exc).lower()
    if code in (402, 403) and any(
        token in msg for token in ("billing", "credit", "disabled", "payment", "quota", "permission")
    ):
        return True
    return any(
        token in msg
        for token in (
            "billing account",
            "billing_disabled",
            "credit exhausted",
            "free trial",
            "payment required",
        )
    )


def strip_markdown_for_tts(text: str) -> str:
    """Remove fenced code blocks, markdown syntax, and emojis while preserving natural punctuation for speech synthesis."""
    if not text:
        return ""
    s = text.replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub(r"```[\s\S]*?```", "", s)
    s = re.sub(r"~~~[\s\S]*?~~~", "", s)
    s = re.sub(r"`([^`\n]+)`", r"\1", s)
    s = re.sub(r"</?(?:b|i|u|s|em|strong|code|pre|br|span)\b[^>]*>", "", s, flags=re.I)
    s = re.sub(r"!\[([^\]\n]*)\]\([^)\s]+\)", r"\1", s)
    s = re.sub(r"\[([^\]\n]+)\]\((?:https?://|mailto:|tel:)[^)\s]+\)", r"\1", s)
    s = re.sub(r"(?m)^[ \t]*#{1,6}[ \t]+", "", s)
    s = re.sub(r"(?m)^[ \t]*(?:\*\*)?>+[ \t]?", "", s)
    s = re.sub(r"(?m)^[ \t]*(?:-{3,}|\*{3,}|_{3,})[ \t]*$", "", s)
    s = re.sub(r"(?m)^[ \t]*[-*•◦▪▫][ \t]+", "", s)
    s = re.sub(r"\*\*(.+?)\*\*", r"\1", s, flags=re.S)
    s = re.sub(r"(?<![\w/])__(?=\S)(.+?)(?<=\S)__(?!\w)", r"\1", s, flags=re.S)
    s = re.sub(r"~~(.+?)~~", r"\1", s, flags=re.S)
    s = re.sub(r"\|\|(.+?)\|\|", r"\1", s, flags=re.S)
    s = re.sub(r"(?<![\w*])\*(?![\s*])([^*\n]+?)(?<![\s*])\*(?![\w*])", r"\1", s)
    s = re.sub(r"(?<![\w/_])_(?![\s_])([^_\n]+?)(?<![\s_])_(?![\w_])", r"\1", s)
    s = re.sub(r"(?<![\w~])~(?![\s~])([^~\n]+?)(?<![\s~])~(?![\w~])", r"\1", s)
    s = s.replace("```", "").replace("~~~", "").replace("`", "").replace("**", "").replace("~~", "").replace("||", "")
    s = s.replace("\u203c\ufe0f", "!").replace("\u203c", "!").replace("\u2049\ufe0f", "!?").replace("\u2049", "!?")
    s = re.sub(r"[0-9#*]\ufe0f?\u20e3", " ", s)
    s = re.sub(r"[\u00a9\u00ae\u2122]\ufe0f?", " ", s)
    s = _TTS_EMOJI_RE.sub(" ", s)
    s = re.sub(r"[ \t]{2,}", " ", s)
    s = re.sub(r"[ \t]+([,.;:!?\)\]])", r"\1", s)
    s = re.sub(r"([(\[])[ \t]+", r"\1", s)
    s = "\n".join(line.strip() for line in s.splitlines())
    s = re.sub(r"\n{3,}", "\n\n", s)
    return s.strip()


def split_tts_chunks(text: str, max_bytes: int = TTS_MAX_BYTES) -> list[str]:
    """Split text into UTF-8 byte-bounded chunks at paragraph, sentence, or word boundaries."""
    if len(text.encode("utf-8")) <= max_bytes:
        return [text]
    chunks: list[str] = []
    current = ""

    def flush() -> None:
        nonlocal current
        if current.strip():
            chunks.append(current.strip())
        current = ""

    def push_piece(piece: str, sep: str) -> None:
        nonlocal current
        cand = f"{current}{sep}{piece}" if current else piece
        if len(cand.encode("utf-8")) <= max_bytes:
            current = cand
            return
        flush()
        if len(piece.encode("utf-8")) <= max_bytes:
            current = piece
            return
        words = piece.split()
        buf = ""
        for word in words:
            w_cand = f"{buf} {word}" if buf else word
            if len(w_cand.encode("utf-8")) <= max_bytes:
                buf = w_cand
            else:
                if buf:
                    chunks.append(buf)
                while len(word.encode("utf-8")) > max_bytes:
                    cut_len = max(1, max_bytes // 4)
                    while cut_len < len(word) and len(word[: cut_len + 1].encode("utf-8")) <= max_bytes:
                        cut_len += 1
                    cut = word[:cut_len]
                    chunks.append(cut)
                    word = word[len(cut):]
                buf = word
        if buf:
            current = buf

    for para in re.split(r"\n{2,}", text):
        para = para.strip()
        if not para:
            continue
        if len(para.encode("utf-8")) <= max_bytes:
            push_piece(para, "\n\n")
            continue
        for sent in re.split(r"(?<=[.!?…])\s+", para):
            sent = sent.strip()
            if sent:
                push_piece(sent, " ")
    flush()
    return chunks


def concat_ogg_chunks(ogg_chunks: list[bytes]) -> bytes:
    """Concatenate one or more OGG/OPUS audio byte chunks into a single OGG stream using ffmpeg."""
    if not ogg_chunks:
        raise ValueError("No OGG chunks to concatenate.")
    if len(ogg_chunks) == 1:
        return ogg_chunks[0]
    with tempfile.TemporaryDirectory(prefix="sigil_tts_") as td:
        list_path = os.path.join(td, "list.txt")
        out_path = os.path.join(td, "merged.ogg")
        with open(list_path, "w", encoding="utf-8") as lf:
            for idx, data in enumerate(ogg_chunks):
                part_path = os.path.join(td, f"p{idx:03d}.ogg")
                with open(part_path, "wb") as pf:
                    pf.write(data)
                escaped = part_path.replace("\\", "/").replace("'", "'\\''")
                lf.write(f"file '{escaped}'\n")
        proc = subprocess.run(
            ["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", list_path, "-c", "copy", out_path],
            capture_output=True,
            timeout=30,
        )
        if proc.returncode != 0 or not os.path.exists(out_path):
            raise RuntimeError(f"Failed to merge audio chunks: {proc.stderr.decode('utf-8', 'replace')[:200]}")
        with open(out_path, "rb") as f:
            return f.read()


def composite_rgba_to_rgb(img: Image.Image) -> Image.Image:
    """Flatten an image with transparency onto a dark neutral slate background."""
    rgba = img.convert("RGBA")
    bg = Image.new("RGBA", rgba.size, (40, 42, 46, 255))
    bg.alpha_composite(rgba)
    return bg.convert("RGB")


def stitch_frames_to_png(frames: list[Image.Image]) -> bytes:
    """Stitch one or more frames horizontally into a clean PNG strip."""
    if not frames:
        raise ValueError("No frames to stitch.")
    rgb_frames = [composite_rgba_to_rgb(f) for f in frames]
    if len(rgb_frames) == 1:
        buf = io.BytesIO()
        rgb_frames[0].save(buf, format="PNG")
        return buf.getvalue()
    target_h = min(512, max(f.height for f in rgb_frames))
    resized = []
    for f in rgb_frames:
        w = max(1, int(f.width * (target_h / max(1, f.height))))
        resized.append(f.resize((w, target_h), Image.Resampling.LANCZOS))
    gap = 8
    total_w = sum(f.width for f in resized) + gap * (len(resized) - 1)
    canvas = Image.new("RGB", (total_w, target_h), (24, 25, 28))
    x = 0
    for f in resized:
        canvas.paste(f, (x, 0))
        x += f.width + gap
    buf = io.BytesIO()
    canvas.save(buf, format="PNG")
    return buf.getvalue()


def image_bytes_to_png(raw: bytes) -> bytes:
    """Convert a static or animated image to a standard PNG or 3-frame PNG strip."""
    with Image.open(io.BytesIO(raw)) as img:
        n_frames = getattr(img, "n_frames", 1) or 1
        if n_frames > 1:
            indices = sorted({0, n_frames // 2, n_frames - 1})
            frames = []
            for idx in indices:
                try:
                    img.seek(idx)
                    frames.append(img.copy())
                except Exception:
                    pass
            if frames:
                return stitch_frames_to_png(frames)
        return stitch_frames_to_png([img.copy()])


def video_bytes_to_png(raw: bytes, ext: str = ".webm") -> bytes:
    """Extract up to 3 frames from a video or video sticker via ffmpeg and stitch into a PNG strip."""
    safe_ext = ext if ext.startswith(".") else f".{ext}"
    with tempfile.TemporaryDirectory(prefix="sigil_vid_") as tmpdir:
        in_path = os.path.join(tmpdir, f"input{safe_ext}")
        with open(in_path, "wb") as f:
            f.write(raw)
        out_pattern = os.path.join(tmpdir, "frame_%02d.png")
        subprocess.run(
            ["ffmpeg", "-y", "-i", in_path, "-vf", "fps=3,scale=512:-1", "-frames:v", "3", out_pattern],
            capture_output=True,
            timeout=60,
        )
        frame_files = sorted(glob.glob(os.path.join(tmpdir, "frame_*.png")))
        if not frame_files:
            subprocess.run(
                ["ffmpeg", "-y", "-i", in_path, "-frames:v", "1", out_pattern],
                capture_output=True,
                timeout=60,
            )
            frame_files = sorted(glob.glob(os.path.join(tmpdir, "frame_*.png")))
        if not frame_files:
            raise RuntimeError("ffmpeg extracted no frames.")
        frames = []
        for fp in frame_files[:3]:
            with Image.open(fp) as im:
                frames.append(im.copy())
        return stitch_frames_to_png(frames)


def _draw_ruler_on_image(img: Image.Image) -> Image.Image:
    """Draw a 100px pixel-coordinate ruler grid onto an image in place."""
    draw = ImageDraw.Draw(img, "RGBA")
    font = _load_font(13)

    def label(x: int, y: int, text: str) -> None:
        box = draw.textbbox((x, y), text, font=font)
        draw.rectangle(box, fill=(0, 0, 0, 200))
        draw.text((x, y), text, fill=(255, 255, 0, 255), font=font)

    for x in range(100, img.width, 100):
        draw.line([(x, 0), (x, img.height)], fill=(255, 0, 255, 45))
        label(x + 2, 0, str(x))
        label(x + 2, img.height - 16, str(x))
    for y in range(100, img.height, 100):
        draw.line([(0, y), (img.width, y)], fill=(255, 0, 255, 45))
        label(0, y + 1, str(y))
        label(img.width - 36, y + 1, str(y))
    return img


def add_ruler(image_bytes: bytes | Image.Image) -> bytes | Image.Image:
    """Draw a coordinate ruler overlay on browser screenshot bytes or a PIL Image."""
    if isinstance(image_bytes, Image.Image):
        return _draw_ruler_on_image(image_bytes)
    with Image.open(io.BytesIO(image_bytes)) as src:
        fmt = (src.format or "PNG").upper()
        img = ImageOps.exif_transpose(src).convert("RGB")
    _draw_ruler_on_image(img)
    out = io.BytesIO()
    if fmt in ("JPEG", "JPG"):
        img.save(out, "JPEG", quality=85)
    else:
        img.save(out, "PNG")
    return out.getvalue()


def model_image(raw_bytes: bytes | str | Path, ruler: bool = False) -> bytes:
    """Normalize an image for model vision input with EXIF transpose, mid-grey alpha flattening, resizing, and optional 1080p ruler."""
    if isinstance(raw_bytes, (bytes, bytearray, memoryview)):
        ctx = Image.open(io.BytesIO(raw_bytes))
    else:
        ctx = Image.open(raw_bytes)
    with ctx as source:
        img = ImageOps.exif_transpose(source).convert("RGBA")
    flat = Image.new("RGB", img.size, (128, 128, 128))
    flat.paste(img, mask=img.getchannel("A"))
    flat.thumbnail(MODEL_IMAGE_MAX_SIZE)
    if ruler and flat.size == (1920, 1080):
        _draw_ruler_on_image(flat)
    out = io.BytesIO()
    flat.save(out, "JPEG", quality=80)
    return out.getvalue()


def drop_attached_files(parts: list[Any]) -> bool:
    """Strip inline tool-response attachments when the model rejects a corrupt or locked file."""
    dropped = False
    for part in parts:
        response = getattr(part, "function_response", None)
        if response and getattr(response, "parts", None):
            response.parts = None
            if isinstance(response.response, dict):
                response.response["image_error"] = "The model could not open this file; it may be corrupted or encrypted."
            dropped = True
    return dropped


def has_media(parts: list[Any]) -> bool:
    """Return True if any part in the list carries inline binary media."""
    return any(getattr(p, "inline_data", None) for p in parts)


class MediaTTSEngine:
    """Handles outbound file queuing/compression, rich file inspection, TTS voice replies, Telegram media ingestion, STT, and screenshot overlays."""

    def __init__(
        self,
        cfg: SigilConfig,
        state: RuntimeState,
        router: Any = None,
        tg: Any = None,
    ) -> None:
        self.cfg = cfg
        self.state = state
        self.router = router
        self.tg = tg
        self._tts_creds: list[Any] = [None, ""]
        self._tts_creds_lock = threading.Lock()

        self.downloads_dir = self.cfg.workspace_dir / "Downloads"
        self.incoming_dir = self.cfg.workspace_dir / "Downloads" / "Telegram"
        self.compress_dir = self.cfg.workspace_dir / "temp" / "compressed"
        self.view_dir = self.cfg.workspace_dir / "temp" / "inspected"
        self.voice_dir = self.cfg.workspace_dir / "temp" / "voice"

    strip_markdown_for_tts = staticmethod(strip_markdown_for_tts)
    split_tts_chunks = staticmethod(split_tts_chunks)
    concat_ogg_chunks = staticmethod(concat_ogg_chunks)
    composite_rgba_to_rgb = staticmethod(composite_rgba_to_rgb)
    stitch_frames_to_png = staticmethod(stitch_frames_to_png)
    image_bytes_to_png = staticmethod(image_bytes_to_png)
    video_bytes_to_png = staticmethod(video_bytes_to_png)
    add_ruler = staticmethod(add_ruler)
    model_image = staticmethod(model_image)
    drop_attached_files = staticmethod(drop_attached_files)
    has_media = staticmethod(has_media)

    def _inside_workspace(self, path: str | Path) -> bool:
        try:
            resolved = Path(path).resolve()
            ws = self.cfg.workspace_dir.resolve()
            return resolved == ws or ws in resolved.parents
        except OSError:
            return False

    def _inside_osint_reports(self, path: str | Path) -> bool:
        try:
            resolved = Path(path).resolve()
            root = self.cfg.osint_reports_host_dir.resolve()
            return resolved == root or root in resolved.parents
        except OSError:
            return False

    def _resolve_path(self, raw_path: str) -> Path:
        return resolve_host_workspace_path(
            self.cfg.workspace_dir,
            raw_path,
            osint_reports_dir=self.cfg.osint_reports_host_dir,
        )

    def _container_path(self, host_path: str | Path) -> str:
        resolved = Path(host_path).resolve()
        osint_root = self.cfg.osint_reports_host_dir.resolve()
        if resolved == osint_root or osint_root in resolved.parents:
            rel = resolved.relative_to(osint_root).as_posix()
            return OSINT_CONTAINER_DIR if rel == "." else f"{OSINT_CONTAINER_DIR}/{rel}"
        ws_root = self.cfg.workspace_dir.resolve()
        if resolved == ws_root or ws_root in resolved.parents:
            rel = resolved.relative_to(ws_root).as_posix()
            return "/workspace" if rel == "." else f"/workspace/{rel}"
        raise ValueError(f"Path is outside workspace and OSINT reports directory: {host_path}")

    def _media_target_path(self, host_path: str | Path) -> str:
        if self.cfg.sandbox_container:
            return self._container_path(host_path)
        return str(Path(host_path).resolve())

    def _open_for_write(self, host_path: str | Path):
        target = Path(host_path)
        ws_root = self.cfg.workspace_dir.resolve()
        parent_before = target.parent.resolve()
        if parent_before != ws_root and ws_root not in parent_before.parents:
            raise OSError(f"Refusing to write outside workspace: {host_path}")
        target.parent.mkdir(parents=True, exist_ok=True)
        parent = target.parent.resolve()
        if parent != ws_root and ws_root not in parent.parents:
            raise OSError(f"Refusing to write outside workspace: {host_path}")
        if target.is_symlink():
            raise OSError(f"Refusing to follow symlink for write: {host_path}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        fd = os.open(str(target), flags, 0o644)
        return os.fdopen(fd, "wb")

    def _temp_dir(self, path: Path) -> Path:
        if not self._inside_workspace(path):
            raise OSError(f"Refusing to write outside workspace: {path}")
        try:
            path.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        if not os.access(path, os.W_OK) and self.cfg.sandbox_container:
            inside = self._container_path(path)
            quoted = shlex.quote(inside)
            try:
                subprocess.run(
                    [
                        "docker",
                        "exec",
                        self.cfg.sandbox_container,
                        "sh",
                        "-c",
                        f"mkdir -p {quoted} && chmod 777 {quoted}",
                    ],
                    capture_output=True,
                    timeout=15,
                )
            except (OSError, subprocess.SubprocessError):
                pass
        return path

    def _sandbox_media(self, command: list[str]) -> list[str]:
        """Run ffmpeg/ffprobe inside the isolated sandbox container at lowered CPU priority."""
        if self.cfg.sandbox_container:
            return ["docker", "exec", self.cfg.sandbox_container, "nice", "-n", "10", *command]
        return list(command)

    def _stop_requested(self) -> bool:
        return self.state.stop_turn.is_set()

    def _media_seconds(self, path: str | Path) -> float:
        try:
            res = subprocess.run(
                self._sandbox_media(
                    [
                        "ffprobe",
                        "-v",
                        "error",
                        "-show_entries",
                        "format=duration",
                        "-of",
                        "csv=p=0",
                        self._media_target_path(path),
                    ]
                ),
                capture_output=True,
                text=True,
                timeout=30,
            )
            return float(res.stdout.strip())
        except (ValueError, OSError, subprocess.SubprocessError):
            return 0.0

    def _run_compressor(self, command: list[str], limit: int = COMPRESS_TIMEOUT_SECONDS) -> bool:
        """Run a potentially slow ffmpeg command while honoring turn cancellation and deadline timeouts."""
        try:
            proc = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            return False
        deadline = time.time() + limit
        while True:
            try:
                return proc.wait(timeout=1) == 0
            except subprocess.TimeoutExpired:
                if self._stop_requested() or time.time() > deadline:
                    if self.cfg.sandbox_container and command and command[0] == "docker":
                        try:
                            subprocess.run(
                                ["docker", "exec", self.cfg.sandbox_container, "pkill", "-f", command[-1]],
                                capture_output=True,
                                timeout=10,
                            )
                        except (OSError, subprocess.SubprocessError):
                            pass
                    proc.kill()
                    proc.wait()
                    return False

    def _zip_file(self, path: Path, out: Path, method: int) -> bool:
        try:
            with zipfile.ZipFile(out, "w", method) as zf:
                zf.write(path, path.name)
            return True
        except OSError as e:
            print(f"Zip compression failed: {e}", flush=True)
            return False

    def _shrink_file(self, path: Path) -> tuple[str, str]:
        """Compress a file below the Telegram 50 MB upload cap using standard then maximum compression."""
        name, ext = os.path.splitext(path.name)
        ext = ext.lower()
        out_dir = self._temp_dir(self.compress_dir)
        stem = out_dir / f"{name}_compressed_{uuid.uuid4().hex[:6]}"
        seconds = self._media_seconds(path) if ext in VIDEO_EXTENSIONS + AUDIO_EXTENSIONS else 0.0
        fit_kbps = int(TELEGRAM_UPLOAD_LIMIT * 0.92 * 8 / 1000 / seconds) if seconds else 0
        start = self._sandbox_media(["ffmpeg", "-y", "-i", self._media_target_path(path)])

        steps: list[tuple[str, Callable[[], bool]]]
        if ext in VIDEO_EXTENSIONS:
            out = Path(f"{stem}.mp4")
            tail = ["-movflags", "+faststart", self._media_target_path(out)]
            steps = [
                (
                    "standard",
                    lambda: self._run_compressor(
                        start
                        + [
                            "-vf",
                            "scale=-2:'min(720,ih)'",
                            "-c:v",
                            "libx264",
                            "-preset",
                            "veryfast",
                            "-crf",
                            "28",
                            "-c:a",
                            "aac",
                            "-b:a",
                            "96k",
                        ]
                        + tail
                    ),
                )
            ]
            video_kbps = fit_kbps - 48
            if video_kbps >= 60:
                height = 480 if video_kbps >= 500 else 360 if video_kbps >= 250 else 240
                steps.append(
                    (
                        "maximum",
                        lambda: self._run_compressor(
                            start
                            + [
                                "-vf",
                                f"scale=-2:'min({height},ih)'",
                                "-c:v",
                                "libx264",
                                "-preset",
                                "medium",
                                "-b:v",
                                f"{video_kbps}k",
                                "-maxrate",
                                f"{int(video_kbps * 1.3)}k",
                                "-bufsize",
                                f"{video_kbps * 2}k",
                                "-c:a",
                                "aac",
                                "-b:a",
                                "48k",
                                "-ac",
                                "1",
                            ]
                            + tail
                        ),
                    )
                )
        elif ext in AUDIO_EXTENSIONS:
            out = Path(f"{stem}.m4a")
            target_out = self._media_target_path(out)
            steps = [
                (
                    "standard",
                    lambda: self._run_compressor(start + ["-vn", "-c:a", "aac", "-b:a", "128k", target_out]),
                )
            ]
            if fit_kbps >= 16:
                capped = min(fit_kbps, 96)
                steps.append(
                    (
                        "maximum",
                        lambda: self._run_compressor(
                            start + ["-vn", "-c:a", "aac", "-b:a", f"{capped}k", "-ac", "1", target_out]
                        ),
                    )
                )
        else:
            out = Path(f"{stem}.zip")
            steps = [
                ("standard", lambda: self._zip_file(path, out, zipfile.ZIP_DEFLATED)),
                ("maximum", lambda: self._zip_file(path, out, zipfile.ZIP_LZMA)),
            ]

        if os.path.lexists(out):
            os.remove(out)
        for level, step in steps:
            print(f"Compressing {path.name}: {level}", flush=True)
            if step() and out.exists() and out.stat().st_size <= TELEGRAM_UPLOAD_LIMIT:
                return str(out), level
            if self._stop_requested():
                break
        if out.exists():
            try:
                out.unlink()
            except OSError:
                pass
        return "", ""

    def _download_url(self, url: str, filename: str, folder: Path) -> Path:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                ),
                "Accept": "*/*",
            },
        )
        with urllib.request.urlopen(req, timeout=UPLOAD_TIMEOUT_SECONDS) as resp:
            data = resp.read()
            ctype = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        chosen = filename.strip()
        if not chosen:
            parsed_path = urllib.parse.unquote(urllib.parse.urlparse(url).path)
            base = os.path.basename(parsed_path)
            if not base or "." not in base:
                ext_guess = mimetypes.guess_extension(ctype) or ".bin"
                if ext_guess == ".jpe":
                    ext_guess = ".jpg"
                base = f"download_{int(time.time())}{ext_guess}"
            chosen = base
        safe_name = re.sub(r'[\\/*?:"<>|\x00-\x1f]', "_", os.path.basename(chosen)).strip()
        if not safe_name or safe_name in (".", ".."):
            safe_name = f"download_{int(time.time())}.bin"
        host_path = folder / safe_name
        with self._open_for_write(host_path) as f:
            f.write(data)
        return host_path

    def send_file(
        self,
        path: str,
        caption: str = "",
        media_type: str = "auto",
        filename: str = "",
        as_document: bool = False,
        as_voice: bool = False,
    ) -> str:
        """Download a URL or validate a workspace/OSINT file, auto-compress if >49.5 MB, and queue for Telegram delivery."""
        mtype = (media_type or "auto").strip().lower()
        if mtype == "document":
            as_document = True
        elif mtype == "voice":
            as_voice = True

        print(f"  [media:send] {path} (type={mtype}, doc={as_document}, voice={as_voice})", flush=True)
        self.downloads_dir.mkdir(parents=True, exist_ok=True)
        target_str = (path or "").strip()
        if not target_str:
            return json.dumps({"ok": False, "error": "File path or URL is required."}, ensure_ascii=False)

        if target_str.startswith(("http://", "https://")):
            try:
                host_path = self._download_url(target_str, filename, self.downloads_dir)
            except Exception as e:
                return json.dumps({"ok": False, "error": f"Download failed: {e}"}, ensure_ascii=False)
        else:
            try:
                host_path = self._resolve_path(target_str)
            except ValueError as e:
                return json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)
            if not host_path.is_file():
                return json.dumps({"ok": False, "error": f"File not found: {target_str}"}, ensure_ascii=False)

        cpath = self._container_path(host_path)
        size = host_path.stat().st_size
        status = "File queued for Telegram delivery at the end of this turn."
        if host_path.suffix.lower() in IMAGE_EXTENSIONS:
            status = (
                "Image queued for Telegram delivery at the end of this turn. "
                "The image is attached to this tool result so you can retract it with cancel_send if it is wrong."
            )

        send_path = host_path
        if size > TELEGRAM_UPLOAD_LIMIT:
            small, level = self._shrink_file(host_path)
            if not small:
                return json.dumps(
                    {
                        "ok": False,
                        "container_path": cpath,
                        "size_bytes": size,
                        "error": (
                            f"File is {size // 1_000_000} MB and remained above 50 MB even at maximum compression; "
                            "not queued for delivery."
                        ),
                    },
                    ensure_ascii=False,
                )
            small_path = Path(small)
            status = (
                f"File was {size // 1_000_000} MB, compressed ({level}) to "
                f"{small_path.stat().st_size // 1_000_000} MB, and queued for delivery. "
                "Inform the user that quality may be reduced."
            )
            send_path = small_path

        self.state.pending_media.append(
            {
                "path": str(send_path),
                "caption": (caption or "").strip(),
                "media_type": mtype,
                "as_document": bool(as_document),
                "as_voice": bool(as_voice),
            }
        )

        result = {
            "ok": True,
            "container_path": cpath,
            "host_path": str(send_path),
            "size_bytes": send_path.stat().st_size,
            "media_type": mtype,
            "status": status,
        }
        return json.dumps(result, ensure_ascii=False, indent=2)

    def cancel_send(self, count: int | str = 0, path: str = "") -> str:
        """Remove queued outgoing files before they are delivered to Telegram."""
        if isinstance(count, str):
            stripped = count.strip()
            if stripped.isdigit():
                count = int(stripped)
            elif stripped and not path:
                path = stripped
                count = 0
            else:
                count = 0

        print(f"  [media:cancel] count={count} path={path!r}", flush=True)
        target_name = os.path.basename((path or "").strip())
        before = len(self.state.pending_media)

        if target_name:
            kept = [m for m in self.state.pending_media if os.path.basename(m.get("path", "")) != target_name]
            self.state.pending_media[:] = kept
        elif int(count or 0) > 0:
            remove_n = min(int(count), before)
            if remove_n > 0:
                del self.state.pending_media[-remove_n:]
        else:
            self.state.pending_media.clear()

        removed = before - len(self.state.pending_media)
        return json.dumps(
            {
                "ok": bool(removed),
                "removed": removed,
                "remaining": [os.path.basename(m.get("path", "")) for m in self.state.pending_media],
            },
            ensure_ascii=False,
        )

    def _view_path(self, ext: str) -> Path:
        return self._temp_dir(self.view_dir) / f"{uuid.uuid4().hex[:10]}{ext}"

    def _view_range(self, path: Path, start: str, end: str, limit: int) -> tuple[float, float, float]:
        total = self._media_seconds(path)
        begin = _parse_seconds(start) if start else 0.0
        if end:
            until = _parse_seconds(end)
        elif start or not total:
            until = begin + limit
        else:
            until = total
        return begin, min(until, total) if total else until, total

    def _video_sheet(self, path: Path, begin: float, until: float) -> dict[str, Any]:
        """Sample evenly spaced video frames into a timestamped contact sheet image."""
        cell_w, cell_h = 480, 270
        count = VIEW_SHEET_COLUMNS ** 2
        sheet = Image.new("RGB", (cell_w * VIEW_SHEET_COLUMNS, cell_h * VIEW_SHEET_COLUMNS))
        draw = ImageDraw.Draw(sheet)
        font = _load_font(24)
        shown = 0
        for i in range(count):
            if self._stop_requested():
                break
            at = begin + (until - begin) * (i + 0.5) / count
            try:
                grab = subprocess.run(
                    self._sandbox_media(
                        [
                            "ffmpeg",
                            "-v",
                            "quiet",
                            "-ss",
                            f"{at:.2f}",
                            "-i",
                            self._media_target_path(path),
                            "-frames:v",
                            "1",
                            "-vf",
                            f"scale='min({cell_w},iw)':-2",
                            "-f",
                            "image2pipe",
                            "-c:v",
                            "png",
                            "-",
                        ]
                    ),
                    capture_output=True,
                    timeout=120,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            if not grab.stdout:
                continue
            with Image.open(io.BytesIO(grab.stdout)) as frame:
                img = frame.convert("RGB")
            img.thumbnail((cell_w, cell_h))
            x = (i % VIEW_SHEET_COLUMNS) * cell_w
            y = (i // VIEW_SHEET_COLUMNS) * cell_h
            sheet.paste(img, (x, y))
            label = f"{int(at) // 60}:{int(at) % 60:02d}"
            draw.rectangle(draw.textbbox((x + 4, y + 4), label, font=font), fill=(0, 0, 0))
            draw.text((x + 4, y + 4), label, fill=(255, 255, 0), font=font)
            shown += 1
        if not shown:
            return {"ok": False, "error": "Could not extract frames from video; the file may be corrupted."}
        out = self._view_path(".jpg")
        with self._open_for_write(out) as f:
            sheet.save(f, format="JPEG", quality=80)
        return {
            "ok": True,
            "view_path": self._container_path(out),
            "status": (
                f"Showing {shown} timestamped frames from {int(begin)}s to {int(until)}s. "
                f"Pass start and end (up to {VIEW_MAX_VIDEO_SECONDS}s) to inspect a clip with audio."
            ),
        }

    def _view_video(self, path: Path, start: str, end: str) -> dict[str, Any]:
        begin, until, total = self._view_range(path, start, end, VIEW_MAX_VIDEO_SECONDS)
        if until <= begin:
            return {"ok": False, "error": f"Range is outside the video duration ({int(total)}s)."}
        if until - begin > VIEW_MAX_VIDEO_SECONDS:
            return self._video_sheet(path, begin, until)
        out = self._view_path(".mp4")
        fit = "scale='min(854,iw)':'min(854,ih)':force_original_aspect_ratio=decrease:force_divisible_by=2"
        command = self._sandbox_media(
            [
                "ffmpeg",
                "-y",
                "-ss",
                f"{begin:.2f}",
                "-t",
                f"{until - begin:.2f}",
                "-i",
                self._media_target_path(path),
                "-vf",
                f"fps=2,{fit}",
                "-c:v",
                "libx264",
                "-preset",
                "ultrafast",
                "-crf",
                "30",
                "-pix_fmt",
                "yuv420p",
                "-c:a",
                "aac",
                "-b:a",
                "32k",
                "-ac",
                "1",
                self._media_target_path(out),
            ]
        )
        if not self._run_compressor(command, VIEW_TIMEOUT_SECONDS):
            return {
                "ok": False,
                "error": "Video could not be decoded or timed out; the file may be corrupted or the range too long.",
            }
        return {
            "ok": True,
            "view_path": self._container_path(out),
            "status": f"Viewing video clip with audio from {int(begin)}s to {int(until)}s (total {int(total)}s).",
        }

    def _view_audio(self, path: Path, start: str, end: str) -> dict[str, Any]:
        begin, until, total = self._view_range(path, start, end, VIEW_MAX_AUDIO_SECONDS)
        until = min(until, begin + VIEW_MAX_AUDIO_SECONDS)
        if until <= begin:
            return {"ok": False, "error": f"Range is outside the audio duration ({int(total)}s)."}
        out = self._view_path(".mp3")
        command = self._sandbox_media(
            [
                "ffmpeg",
                "-y",
                "-ss",
                f"{begin:.2f}",
                "-t",
                f"{until - begin:.2f}",
                "-i",
                self._media_target_path(path),
                "-vn",
                "-ac",
                "1",
                "-b:a",
                "48k",
                self._media_target_path(out),
            ]
        )
        if not self._run_compressor(command, VIEW_TIMEOUT_SECONDS):
            return {"ok": False, "error": "Audio could not be decoded; the file may be corrupted."}
        return {
            "ok": True,
            "view_path": self._container_path(out),
            "status": f"Listening to audio clip from {int(begin)}s to {int(until)}s (total {int(total)}s).",
        }

    def _view_pdf(self, path: Path, start: str = "", end: str = "", pages: str = "") -> dict[str, Any]:
        p_start = (start or "").strip()
        p_end = (end or "").strip()
        p_spec = (pages or "").strip()
        if p_spec and not p_start and not p_end:
            if "-" in p_spec:
                p_start, p_end = [part.strip() for part in p_spec.split("-", 1)]
            elif ":" in p_spec:
                p_start, p_end = [part.strip() for part in p_spec.split(":", 1)]
            else:
                p_start = p_spec
                p_end = p_spec

        reader = PdfReader(str(path))
        if reader.is_encrypted and not reader.decrypt(""):
            return {"ok": False, "error": "PDF is encrypted and could not be opened."}
        total = len(reader.pages)
        first = int(p_start or 1)
        last = min(int(p_end or total), first + VIEW_MAX_PDF_PAGES - 1, total)
        if not 1 <= first <= last:
            return {"ok": False, "error": f"Page range is out of bounds; PDF has {total} pages."}
        writer = PdfWriter()
        for idx in range(first - 1, last):
            writer.add_page(reader.pages[idx])
        out = self._view_path(".pdf")
        with self._open_for_write(out) as f:
            writer.write(f)
        return {
            "ok": True,
            "view_path": self._container_path(out),
            "status": f"PDF has {total} pages; showing pages {first}-{last}.",
        }

    def _read_text(self, path: Path) -> dict[str, Any]:
        with open(path, "rb") as f:
            raw = f.read(VIEW_MAX_TEXT_BYTES + 1)
        if b"\0" in raw:
            return {}
        return {
            "ok": True,
            "text": raw[:VIEW_MAX_TEXT_BYTES].decode("utf-8", "replace"),
            "truncated": len(raw) > VIEW_MAX_TEXT_BYTES,
        }

    def _view_other(self, path: Path, start: str, end: str) -> dict[str, Any]:
        try:
            with Image.open(path) as img:
                if not getattr(img, "is_animated", False) or img.format not in ("GIF", "WEBP", "PNG"):
                    return {
                        "ok": True,
                        "view_path": self._container_path(path),
                        "status": "Image is ready for visual inspection.",
                    }
                if img.format == "GIF":
                    gif_path = path
                else:
                    gif_path = self._view_path(".gif")
                    with self._open_for_write(gif_path) as f:
                        img.save(f, format="GIF", save_all=True)
            return self._view_video(gif_path, start, end)
        except OSError:
            return self._read_text(path) or {
                "ok": False,
                "error": (
                    "This file type cannot be inspected directly. "
                    "Inspect it via sandbox Python libraries (python-docx for docx, openpyxl for xlsx, python-pptx for pptx)."
                ),
            }

    def inspect_file(self, path: str, start: str = "", end: str = "", pages: str = "") -> str:
        """Inspect an image, PDF, video, animated image, audio clip, or UTF-8 text file from workspace, OSINT reports, or URL."""
        print(f"  [inspect_file] {path} start={start!r} end={end!r} pages={pages!r}", flush=True)
        target = (path or "").strip()
        if not target:
            return json.dumps({"ok": False, "error": "File path or URL is required."}, ensure_ascii=False)
        try:
            if target.startswith(("http://", "https://")):
                host_path = self._download_url(target, "", self._temp_dir(self.view_dir))
            else:
                host_path = self._resolve_path(target).resolve()
            if not (self._inside_workspace(host_path) or self._inside_osint_reports(host_path)) or not host_path.is_file():
                return json.dumps({"ok": False, "error": f"File not found: {path}"}, ensure_ascii=False)

            ext = host_path.suffix.lower()
            if ext in VIDEO_EXTENSIONS:
                result = (ext == ".ts" and self._read_text(host_path)) or self._view_video(host_path, start, end)
            elif ext in AUDIO_EXTENSIONS:
                result = self._view_audio(host_path, start, end)
            elif ext == ".pdf":
                result = self._view_pdf(host_path, start=start, end=end, pages=pages)
            elif ext in VIEW_FILE_TYPES:
                result = {
                    "ok": True,
                    "view_path": self._container_path(host_path),
                    "status": "Media file is ready for inspection.",
                }
            else:
                result = self._view_other(host_path, start, end)
        except Exception as e:
            return json.dumps({"ok": False, "error": f"Failed to inspect file: {e}"}, ensure_ascii=False)
        return json.dumps({"file": self._container_path(host_path), **result}, ensure_ascii=False)

    def _service_account_key_path(self) -> Path | None:
        env_path = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
        if env_path and os.path.isfile(env_path):
            return Path(env_path)
        for name in ("gcp-service-account.json", "service_account.json", "vertex-key.json"):
            cand = self.cfg.secrets_dir / name
            if cand.is_file():
                return cand
        return None

    def _tts_auth_headers(self) -> dict[str, str]:
        import google.auth
        import google.auth.transport.requests
        from google.oauth2 import service_account

        with self._tts_creds_lock:
            creds, proj = self._tts_creds[0], self._tts_creds[1]
            if creds is None:
                key_path = self._service_account_key_path()
                if key_path is not None:
                    creds = service_account.Credentials.from_service_account_file(
                        str(key_path),
                        scopes=["https://www.googleapis.com/auth/cloud-platform"],
                    )
                    proj = creds.project_id or self.cfg.vertex_project_id or os.environ.get("GOOGLE_CLOUD_PROJECT", "")
                else:
                    creds, detected_proj = google.auth.default(
                        scopes=["https://www.googleapis.com/auth/cloud-platform"]
                    )
                    proj = detected_proj or self.cfg.vertex_project_id or os.environ.get("GOOGLE_CLOUD_PROJECT", "")
                self._tts_creds[0], self._tts_creds[1] = creds, proj
            if not creds.valid:
                creds.refresh(google.auth.transport.requests.Request())
            headers = {
                "Authorization": f"Bearer {creds.token}",
                "Content-Type": "application/json",
            }
            if proj:
                headers["x-goog-user-project"] = proj
            return headers

    def _tts_cloud_chunk(self, text: str, prompt: str, speed: float) -> bytes:
        payload = {
            "input": {"text": text, "prompt": prompt},
            "voice": {
                "languageCode": self.cfg.tts_language_code or "en-US",
                "name": self.cfg.tts_voice_name or "Charon",
                "modelName": self.cfg.tts_model,
            },
            "audioConfig": {
                "audioEncoding": "OGG_OPUS",
                "speakingRate": speed,
            },
        }
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        last_err: Exception | None = None
        for attempt in range(2):
            req = urllib.request.Request(
                "https://texttospeech.googleapis.com/v1/text:synthesize",
                data=data,
                headers=self._tts_auth_headers(),
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=TTS_TIMEOUT_SECONDS) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                audio_b64 = body.get("audioContent", "")
                if not audio_b64:
                    raise RuntimeError("Cloud TTS returned empty audio content.")
                return base64.b64decode(audio_b64)
            except urllib.error.HTTPError as e:
                err_text = e.read().decode("utf-8", errors="replace")[:300]
                last_err = RuntimeError(f"Cloud TTS HTTP {e.code}: {err_text}")
                if e.code in RETRY_STATUS_CODES and attempt == 0:
                    time.sleep(1.5)
                    continue
                raise last_err
            except Exception as e:
                last_err = e
                if attempt == 0:
                    time.sleep(1.5)
                    continue
                raise
        raise last_err or RuntimeError("Cloud TTS synthesis failed.")

    def _router_in_aistudio_mode(self) -> bool:
        if self.router is not None:
            for attr in ("is_backup_mode", "is_aistudio_mode"):
                fn = getattr(self.router, attr, None)
                if callable(fn):
                    try:
                        return bool(fn())
                    except Exception:
                        pass
            for attr in ("in_backup_mode", "backup_mode"):
                val = getattr(self.router, attr, None)
                if isinstance(val, bool):
                    return val
        return self.cfg.llm_primary_mode != "vertex" or not bool(self.cfg.vertex_project_id)

    def _vertex_locations(self) -> tuple[str, ...]:
        raw = [
            self.cfg.vertex_location,
            *self.cfg.vertex_backup_locations,
            "us-central1",
            "europe-west4",
        ]
        seen: list[str] = []
        for loc in raw:
            cleaned = (loc or "").strip()
            if cleaned and cleaned not in seen:
                seen.append(cleaned)
        return tuple(seen) or ("global",)

    def _vertex_client(self, location: str) -> genai.Client:
        if self.router is not None:
            for attr in ("endpoint_client", "vertex_client"):
                fn = getattr(self.router, attr, None)
                if callable(fn):
                    try:
                        client = fn(location)
                        if client is not None:
                            return client
                    except Exception:
                        pass
        return genai.Client(vertexai=True, project=self.cfg.vertex_project_id, location=location)

    def _aistudio_clients(self) -> list[tuple[str, genai.Client]]:
        if self.router is not None:
            fn = getattr(self.router, "aistudio_clients", None)
            if callable(fn):
                try:
                    clients = fn()
                    if clients:
                        return list(clients)
                except Exception:
                    pass
        return [(f"key_{idx + 1}", genai.Client(api_key=key)) for idx, key in enumerate(self.cfg.all_api_keys)]

    def _failover_to_aistudio(self, exc: Exception) -> bool:
        if not self.cfg.all_api_keys:
            return False
        if self.router is not None:
            for attr in ("switch_to_backup", "handle_vertex_error"):
                fn = getattr(self.router, attr, None)
                if callable(fn):
                    try:
                        if fn(exc):
                            return True
                    except Exception:
                        pass
        return _is_vertex_billing_error(exc)

    def _run_on_aistudio(self, fn: Callable[[genai.Client], Any], description: str) -> Any:
        def wrapped(client: genai.Client, *_args: Any, **_kwargs: Any) -> Any:
            return fn(client)

        if self.router is not None:
            for attr in ("run_aistudio", "run_backup"):
                runner = getattr(self.router, attr, None)
                if callable(runner):
                    try:
                        return runner(wrapped, description=description)
                    except TypeError:
                        return runner(wrapped)
        clients = self._aistudio_clients()
        if not clients:
            raise RuntimeError(f"No Gemini API keys available for {description}.")
        last_err: Exception | None = None
        for label, client in clients:
            try:
                return fn(client)
            except errors.APIError as e:
                last_err = e
                print(f"[aistudio] {description} failed on {label}: {e}", flush=True)
                if e.code not in RETRY_STATUS_CODES and e.code not in (401, 403):
                    raise
            except Exception as e:
                last_err = e
                print(f"[aistudio] {description} failed on {label}: {e}", flush=True)
        raise last_err or RuntimeError(f"All AI Studio keys failed for {description}.")

    def _pcm_response_to_ogg(self, resp: Any) -> bytes:
        candidates = getattr(resp, "candidates", None) or []
        parts = candidates[0].content.parts if candidates and getattr(candidates[0], "content", None) else []
        audio_parts = [p.inline_data for p in parts if getattr(p, "inline_data", None) and p.inline_data.data]
        raw_audio = b"".join(p.data for p in audio_parts)
        if not raw_audio:
            raise RuntimeError("Gemini TTS returned empty audio.")
        mime = (getattr(audio_parts[0], "mime_type", "") or "").lower()
        if "ogg" in mime or "opus" in mime:
            return raw_audio
        if any(token in mime for token in ("wav", "mpeg", "mp3", "aac", "flac")):
            cmd = [
                "ffmpeg",
                "-y",
                "-v",
                "error",
                "-i",
                "pipe:0",
                "-c:a",
                "libopus",
                "-b:a",
                "48k",
                "-ar",
                "48000",
                "-ac",
                "1",
                "-f",
                "ogg",
                "pipe:1",
            ]
        else:
            rate_match = re.search(r"rate=(\d+)", mime)
            sample_rate = rate_match.group(1) if rate_match else "24000"
            cmd = [
                "ffmpeg",
                "-y",
                "-v",
                "error",
                "-f",
                "s16le",
                "-ar",
                sample_rate,
                "-ac",
                "1",
                "-i",
                "pipe:0",
                "-c:a",
                "libopus",
                "-b:a",
                "48k",
                "-ar",
                "48000",
                "-ac",
                "1",
                "-f",
                "ogg",
                "pipe:1",
            ]
        proc = subprocess.run(cmd, input=raw_audio, capture_output=True, timeout=30)
        if proc.returncode != 0 or not proc.stdout:
            raise RuntimeError(f"ffmpeg opus conversion failed: {proc.stderr.decode('utf-8', 'replace')[:200]}")
        return proc.stdout

    def _tts_gemini_chunk(self, text: str, prompt: str, speed: float) -> bytes:
        """Synthesize a speech chunk via Gemini TTS model and encode PCM output to OGG/OPUS."""
        speed_hint = ""
        if speed <= 0.75:
            speed_hint = " Speak very slowly and clearly."
        elif speed <= 0.9:
            speed_hint = " Speak slightly slowly."
        elif speed >= 1.3:
            speed_hint = " Speak quickly and fluently."
        elif speed >= 1.1:
            speed_hint = " Speak slightly faster."
        full_prompt = (
            f"{prompt}{speed_hint}\n\n"
            f"Speak only the following text verbatim without adding anything else:\n{text}"
        )
        gen_cfg = types.GenerateContentConfig(
            response_modalities=["AUDIO"],
            speech_config=types.SpeechConfig(
                language_code=self.cfg.tts_language_code or "en-US",
                voice_config=types.VoiceConfig(
                    prebuilt_voice_config=types.PrebuiltVoiceConfig(
                        voice_name=self.cfg.tts_voice_name or "Charon"
                    )
                ),
            ),
            http_options=types.HttpOptions(
                timeout=TTS_TIMEOUT_SECONDS * 1000,
                retry_options=types.HttpRetryOptions(attempts=1),
            ),
        )

        def call_client(client: genai.Client) -> bytes:
            resp = client.models.generate_content(
                model=self.cfg.tts_model,
                contents=full_prompt,
                config=gen_cfg,
            )
            return self._pcm_response_to_ogg(resp)

        if self._router_in_aistudio_mode() and self.cfg.all_api_keys:
            return self._run_on_aistudio(call_client, description="voice reply")

        last_err: Exception | None = None
        if self.cfg.vertex_project_id:
            for loc in self._vertex_locations():
                try:
                    return call_client(self._vertex_client(loc))
                except Exception as e:
                    if self._failover_to_aistudio(e):
                        return self._run_on_aistudio(call_client, description="voice reply")
                    last_err = e
                    print(f"[tts] Vertex synthesis failed ({loc}): {e}", flush=True)

        if self.cfg.all_api_keys:
            return self._run_on_aistudio(call_client, description="voice reply")
        raise last_err or RuntimeError("Gemini TTS synthesis failed.")

    def _tts_synthesize_chunk(self, text: str, prompt: str, speed: float) -> bytes:
        if self._router_in_aistudio_mode():
            try:
                return self._tts_gemini_chunk(text, prompt, speed)
            except Exception as e:
                if self.cfg.vertex_project_id or self._service_account_key_path() is not None:
                    print(f"[tts] Gemini TTS failed, trying Cloud TTS fallback: {e}", flush=True)
                    return self._tts_cloud_chunk(text, prompt, speed)
                raise
        try:
            return self._tts_cloud_chunk(text, prompt, speed)
        except Exception as e:
            print(f"[tts] Cloud TTS failed, trying Gemini TTS fallback: {e}", flush=True)
            return self._tts_gemini_chunk(text, prompt, speed)

    def send_voice(
        self,
        text: str,
        style: str = "",
        tone: str = "",
        speed: float | int | str = "normal",
    ) -> str:
        """Synthesize a spoken voice note, encode to OGG/OPUS, and queue it for Telegram voice delivery."""
        if not self.cfg.tts_enabled:
            return json.dumps({"ok": False, "error": "Voice synthesis (TTS) is disabled in configuration."}, ensure_ascii=False)

        print(f"  [tts] style={style!r} tone={tone!r} speed={speed!r} chars={len(text or '')}", flush=True)
        clean_text = strip_markdown_for_tts(text or "")
        if not clean_text:
            return json.dumps({"ok": False, "error": "Text to speak is empty."}, ensure_ascii=False)
        if len(clean_text) > TTS_MAX_TOTAL_CHARS:
            return json.dumps(
                {
                    "ok": False,
                    "error": (
                        f"Text is too long ({len(clean_text)} chars, limit {TTS_MAX_TOTAL_CHARS}). "
                        "Shorten it or split into multiple voice notes."
                    ),
                },
                ensure_ascii=False,
            )
        parsed_speed = _parse_speed(speed)

        prompt_parts: list[str] = []
        if (style or "").strip():
            prompt_parts.append(f"Style: {style.strip()}")
        if (tone or "").strip():
            prompt_parts.append(f"Tone: {tone.strip()}")
        if not prompt_parts:
            prompt_parts.append("Read in a natural, calm, friendly conversational tone")
        style_prompt = ". ".join(p.rstrip(".") for p in prompt_parts) + "."
        while len(style_prompt.encode("utf-8")) > 1500:
            style_prompt = style_prompt[:-50]

        try:
            chunks = split_tts_chunks(clean_text, TTS_MAX_BYTES)
            ogg_parts = [self._tts_synthesize_chunk(chunk, style_prompt, parsed_speed) for chunk in chunks]
            ogg_bytes = concat_ogg_chunks(ogg_parts)
            out_dir = self._temp_dir(self.voice_dir)
            fname = f"voice_reply_{datetime.now(self.state.tz).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}.ogg"
            host_path = out_dir / fname
            with self._open_for_write(host_path) as f:
                f.write(ogg_bytes)
        except Exception as e:
            return json.dumps({"ok": False, "error": f"Voice synthesis failed: {e}"}, ensure_ascii=False)

        duration = self._media_seconds(host_path)
        self.state.pending_media.append(
            {
                "path": str(host_path),
                "caption": "",
                "media_type": "voice",
                "as_document": False,
                "as_voice": True,
            }
        )
        return json.dumps(
            {
                "ok": True,
                "file": self._container_path(host_path),
                "duration_seconds": round(duration, 1),
                "size_bytes": len(ogg_bytes),
                "speed": parsed_speed,
                "chunks": len(chunks),
                "status": (
                    "Voice note generated and queued for Telegram delivery at the end of this turn. "
                    "If replying by voice only, end your response with a single dot `.` without repeating the spoken text; "
                    "brief links, code, or commands may still be included."
                ),
            },
            ensure_ascii=False,
            indent=2,
        )

    def attach_screenshot(self, part: types.Part) -> None:
        """Attach normalized image or binary media bytes to a tool function response part for model inspection."""
        response = getattr(part, "function_response", None)
        if not response:
            return
        name = response.name or ""
        if name not in IMAGE_TOOL_NAMES and not name.startswith("browser_"):
            return
        try:
            raw_res = (response.response or {}).get("result")
            if isinstance(raw_res, dict):
                info = raw_res
            else:
                info = json.loads(raw_res or "{}")

            images = info.get("images")
            if isinstance(images, list) and images:
                parts: list[types.FunctionResponsePart] = []
                total_bytes = 0
                for img_path in images[:MAX_MULTI_IMAGE_COUNT]:
                    if not isinstance(img_path, str) or not img_path.strip():
                        continue
                    host_path = self._resolve_path(img_path)
                    data = model_image(host_path, ruler=False)
                    if total_bytes + len(data) > MAX_HISTORY_MEDIA_BYTES:
                        break
                    total_bytes += len(data)
                    parts.append(
                        types.FunctionResponsePart(
                            inline_data=types.FunctionResponseBlob(mime_type="image/jpeg", data=data)
                        )
                    )
                if parts:
                    response.parts = parts
                return

            cpath = (
                info.get("view_path")
                or info.get("container_path")
                or info.get("screenshot")
                or info.get("screenshot_path")
            )
            if not cpath:
                return
            host_path = self._resolve_path(cpath)
            ext = host_path.suffix.lower()
            if name == "inspect_file" and ext in VIEW_FILE_TYPES:
                mime = VIEW_FILE_TYPES[ext]
                data = host_path.read_bytes()
            elif name == "send_file" and ext not in IMAGE_EXTENSIONS:
                return
            else:
                use_ruler = name == "browser" or name.startswith("browser_")
                mime = "image/jpeg"
                data = model_image(host_path, ruler=use_ruler)
            if len(data) > MAX_HISTORY_MEDIA_BYTES:
                raise ValueError(f"File is {len(data) // 1_000_000} MB; inspect a smaller range.")
            response.parts = [
                types.FunctionResponsePart(
                    inline_data=types.FunctionResponseBlob(mime_type=mime, data=data)
                )
            ]
        except Exception as e:
            print(f"Screenshot or media could not be attached: {e}", flush=True)
            if isinstance(response.response, dict):
                response.response["image_error"] = f"Media could not be attached for inspection: {e}"

    def _bot_token(self) -> str:
        if self.cfg.telegram_bot_token:
            return self.cfg.telegram_bot_token
        if self.tg is not None:
            token = getattr(self.tg, "token", "") or getattr(self.tg, "bot_token", "")
            if token:
                return str(token)
        return ""

    def _send_typing(self, chat_id: Any) -> None:
        if not chat_id:
            return
        if self.tg is not None:
            for attr in ("send_chat_action", "chat_action"):
                fn = getattr(self.tg, attr, None)
                if callable(fn):
                    try:
                        fn(chat_id, "typing")
                        return
                    except Exception:
                        pass
            for attr in ("try_call", "api_try", "call"):
                fn = getattr(self.tg, attr, None)
                if callable(fn):
                    try:
                        fn("sendChatAction", {"chat_id": chat_id, "action": "typing"})
                        return
                    except Exception:
                        pass
        token = self._bot_token()
        if not token:
            return
        try:
            payload = json.dumps({"chat_id": chat_id, "action": "typing"}).encode("utf-8")
            req = urllib.request.Request(
                f"https://api.telegram.org/bot{token}/sendChatAction",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10):
                pass
        except Exception:
            pass

    def download_telegram_file(self, file_id: str) -> tuple[bytes, str]:
        """Download a Telegram file by file_id and return (raw_bytes, telegram_file_path)."""
        if self.tg is not None:
            fn = getattr(self.tg, "download_file", None)
            if callable(fn):
                return fn(file_id)
        token = self._bot_token()
        if not token:
            raise RuntimeError("Telegram bot token is not configured.")
        quoted_id = urllib.parse.quote(file_id, safe="")
        info_url = f"https://api.telegram.org/bot{token}/getFile?file_id={quoted_id}"
        with urllib.request.urlopen(info_url, timeout=60) as info_resp:
            resp = json.loads(info_resp.read().decode("utf-8"))
        file_path = resp["result"]["file_path"]
        dl_url = f"https://api.telegram.org/file/bot{token}/{file_path}"
        with urllib.request.urlopen(dl_url, timeout=180) as dl_resp:
            return dl_resp.read(), file_path

    def save_incoming_file(self, raw: bytes, suggested_name: str, msg_id: int = 0) -> tuple[str, str]:
        """Save an incoming Telegram attachment under /workspace/Downloads/Telegram/ with collision handling."""
        self.incoming_dir.mkdir(parents=True, exist_ok=True)
        safe = re.sub(r'[\\/*?:"<>|\x00-\x1f]', "_", os.path.basename(suggested_name or "")).strip()
        if not safe or safe in (".", ".."):
            safe = f"telegram_file_{msg_id or int(time.time())}"
        base, ext = os.path.splitext(safe)
        cand = self.incoming_dir / safe
        if cand.exists():
            try:
                if cand.stat().st_size == len(raw):
                    return str(cand), f"/workspace/Downloads/Telegram/{safe}"
            except OSError:
                pass
            suffix = f"_{msg_id}" if msg_id else f"_{int(time.time())}"
            safe = f"{base}{suffix}{ext}"
            cand = self.incoming_dir / safe
        with self._open_for_write(cand) as f:
            f.write(raw)
        return str(cand), f"/workspace/Downloads/Telegram/{safe}"

    def _save_incoming_voice(self, raw: bytes, name: str) -> str:
        safe = re.sub(r'[\\/*?:"<>|\x00-\x1f]', "_", os.path.basename(name or "")).strip()
        if not safe or safe in (".", ".."):
            safe = f"voice_{int(time.time())}.ogg"
        target = self._temp_dir(self.voice_dir) / safe
        with self._open_for_write(target) as f:
            f.write(raw)
        return f"/workspace/temp/voice/{safe}"

    def _stt_language_codes(self) -> list[str]:
        if self.cfg.tts_language_code:
            return [self.cfg.tts_language_code]
        lang = (self.cfg.language or "en").strip().lower()
        if "-" in lang:
            return [lang]
        if lang == "en":
            return ["en-US"]
        return [f"{lang}-{lang.upper()}"]

    def transcribe_voice(self, audio_bytes: bytes, mime_type: str) -> str:
        """Transcribe voice audio bytes using the configured STT model, custom vocabulary, and retry/failover logic."""
        config = types.GenerateContentConfig(
            audio_transcription_config=types.AudioTranscriptionConfig(
                language_codes=self._stt_language_codes(),
                custom_vocabulary=list(self.cfg.stt_custom_vocabulary),
            ),
            http_options=types.HttpOptions(
                timeout=180_000,
                retry_options=types.HttpRetryOptions(attempts=1),
            ),
        )
        audio = types.Part.from_bytes(data=audio_bytes, mime_type=mime_type)

        def call_stt(client: genai.Client) -> str:
            resp = client.models.generate_content(
                model=self.cfg.stt_model,
                contents=[audio],
                config=config,
            )
            return (resp.text or "").strip()

        last_err: Exception | None = None
        if self._router_in_aistudio_mode() and self.cfg.all_api_keys:
            for wait in STT_RETRY_WAITS:
                if wait:
                    time.sleep(wait)
                try:
                    return self._run_on_aistudio(call_stt, description="voice transcription")
                except errors.APIError as e:
                    if e.code not in RETRY_STATUS_CODES:
                        last_err = e
                        break
                    last_err = e
                except Exception as e:
                    last_err = e
                    break
            if self.cfg.vertex_project_id:
                for location in self._vertex_locations():
                    try:
                        return call_stt(self._vertex_client(location))
                    except Exception as e:
                        last_err = e
            raise last_err or RuntimeError("Voice transcription failed.")

        if self.cfg.vertex_project_id:
            for wait in STT_RETRY_WAITS:
                if wait:
                    time.sleep(wait)
                for location in self._vertex_locations():
                    client = self._vertex_client(location)
                    try:
                        return call_stt(client)
                    except errors.APIError as e:
                        if self._failover_to_aistudio(e):
                            return self._run_on_aistudio(call_stt, description="voice transcription")
                        if e.code not in RETRY_STATUS_CODES:
                            raise
                        last_err = e

        if self.cfg.all_api_keys:
            return self._run_on_aistudio(call_stt, description="voice transcription")
        raise last_err or RuntimeError("Voice transcription failed: no STT backend configured.")

    def extract_media_part(
        self,
        message: dict[str, Any],
        photo_idx: int | None = None,
        photo_total: int | None = None,
    ) -> tuple[types.Part | None, str | None, str | None]:
        """Extract media or file attachments from a Telegram message as (Part, metadata_tag, media_kind)."""
        msg_id = int(message.get("message_id") or 0)
        try:
            if message.get("sticker"):
                st = message["sticker"]
                emoji = st.get("emoji") or "none"
                set_name = st.get("set_name") or "sticker"
                if st.get("is_animated"):
                    st_kind = "animated sticker (.tgs)"
                    ext_st = ".tgs"
                elif st.get("is_video"):
                    st_kind = "video sticker (.webm - frames)"
                    ext_st = ".webm"
                else:
                    st_kind = "static sticker (.webp)"
                    ext_st = ".webp"

                raw_st, _ = self.download_telegram_file(st["file_id"])
                _, cpath = self.save_incoming_file(raw_st, f"sticker_{set_name}_{msg_id}{ext_st}", msg_id=msg_id)
                tag = f"[STICKER | emoji: {emoji} | pack: {set_name} | type: {st_kind} | saved: {cpath}]"

                thumb = st.get("thumbnail") or st.get("thumb")
                if st.get("is_video"):
                    try:
                        png_bytes = video_bytes_to_png(raw_st, ext=".webm")
                        return types.Part.from_bytes(data=png_bytes, mime_type="image/png"), tag, "STICKER"
                    except Exception as e:
                        print(f"Video sticker ffmpeg fallback: {e}", flush=True)
                        if thumb and thumb.get("file_id"):
                            raw_t, _ = self.download_telegram_file(thumb["file_id"])
                            png_bytes = image_bytes_to_png(raw_t)
                            return types.Part.from_bytes(data=png_bytes, mime_type="image/png"), tag, "STICKER"
                        return None, tag, "STICKER"
                if st.get("is_animated"):
                    if thumb and thumb.get("file_id"):
                        raw_t, _ = self.download_telegram_file(thumb["file_id"])
                        png_bytes = image_bytes_to_png(raw_t)
                        return types.Part.from_bytes(data=png_bytes, mime_type="image/png"), tag, "STICKER"
                    return None, tag, "STICKER"
                png_bytes = image_bytes_to_png(raw_st)
                return types.Part.from_bytes(data=png_bytes, mime_type="image/png"), tag, "STICKER"

            if message.get("animation"):
                anim = message["animation"]
                raw, fpath = self.download_telegram_file(anim["file_id"])
                ext = os.path.splitext(fpath)[1] or ".mp4"
                fname = anim.get("file_name") or f"gif_{msg_id}{ext}"
                _, cpath = self.save_incoming_file(raw, fname, msg_id=msg_id)
                dur = anim.get("duration")
                dur_str = f" | duration: {dur}s" if dur is not None else ""
                tag = f"[GIF | file: {fname}{dur_str} | saved: {cpath}]"
                try:
                    if ext.lower() == ".gif":
                        png_bytes = image_bytes_to_png(raw)
                    else:
                        png_bytes = video_bytes_to_png(raw, ext=ext)
                    return types.Part.from_bytes(data=png_bytes, mime_type="image/png"), tag, "GIF"
                except Exception:
                    thumb = anim.get("thumbnail") or anim.get("thumb")
                    if thumb and thumb.get("file_id"):
                        traw, _ = self.download_telegram_file(thumb["file_id"])
                        png_bytes = image_bytes_to_png(traw)
                        return types.Part.from_bytes(data=png_bytes, mime_type="image/png"), tag, "GIF"
                    return types.Part.from_bytes(data=raw, mime_type="video/mp4"), tag, "GIF"

            if message.get("photo"):
                best = message["photo"][-1]
                raw, fpath = self.download_telegram_file(best["file_id"])
                ext = os.path.splitext(fpath)[1] or ".jpg"
                idx_suffix = f"_{photo_idx}" if (photo_total and photo_total > 1 and photo_idx is not None) else ""
                _, cpath = self.save_incoming_file(raw, f"photo_{msg_id}{idx_suffix}{ext}", msg_id=msg_id)
                png_bytes = image_bytes_to_png(raw)
                if photo_total and photo_total > 1 and photo_idx is not None:
                    tag = f"[PHOTO {photo_idx}/{photo_total} | saved: {cpath}]"
                else:
                    tag = f"[PHOTO | saved: {cpath}]"
                return types.Part.from_bytes(data=png_bytes, mime_type="image/png"), tag, "PHOTO"

            if message.get("video"):
                vid = message["video"]
                raw, fpath = self.download_telegram_file(vid["file_id"])
                ext = os.path.splitext(fpath)[1] or ".mp4"
                fname = vid.get("file_name") or f"video_{msg_id}{ext}"
                _, cpath = self.save_incoming_file(raw, fname, msg_id=msg_id)
                tag = f"[VIDEO | file: {fname} | saved: {cpath}]"
                try:
                    png_bytes = video_bytes_to_png(raw, ext=ext)
                    return types.Part.from_bytes(data=png_bytes, mime_type="image/png"), tag, "VIDEO"
                except Exception:
                    return types.Part.from_bytes(data=raw, mime_type="video/mp4"), tag, "VIDEO"

            if message.get("video_note"):
                vn = message["video_note"]
                raw, _ = self.download_telegram_file(vn["file_id"])
                fname = f"video_note_{msg_id}.mp4"
                _, cpath = self.save_incoming_file(raw, fname, msg_id=msg_id)
                tag = f"[VIDEO NOTE | file: {fname} | saved: {cpath}]"
                try:
                    png_bytes = video_bytes_to_png(raw, ext=".mp4")
                    return types.Part.from_bytes(data=png_bytes, mime_type="image/png"), tag, "VIDEO"
                except Exception:
                    return types.Part.from_bytes(data=raw, mime_type="video/mp4"), tag, "VIDEO"

            if message.get("voice"):
                vc = message["voice"]
                self._send_typing((message.get("chat") or {}).get("id"))
                raw, fpath = self.download_telegram_file(vc["file_id"])
                ext = os.path.splitext(fpath)[1] or ".ogg"
                fname = f"voice_{msg_id}{ext}"
                cpath = self._save_incoming_voice(raw, fname)
                dur = int(vc.get("duration") or 0)
                dur_mmss = _format_voice_duration(dur)
                mime = (vc.get("mime_type") or "audio/ogg").split(";")[0].strip()
                if dur > STT_MAX_SECONDS:
                    return (
                        None,
                        (
                            f"[VOICE MESSAGE | duration: {dur_mmss} ({dur}s) | "
                            f"not transcribed because it exceeds 5 minutes; contents unknown | saved: {cpath}]"
                        ),
                        "VOICE MESSAGE",
                    )
                try:
                    start_t = time.time()
                    text = self.transcribe_voice(raw, mime)
                    print(
                        f"Voice transcribed: {dur}s ({dur_mmss}) audio in {time.time() - start_t:.1f}s, {len(text)} chars",
                        flush=True,
                    )
                except Exception as e:
                    print(f"Voice transcription failed: {e}", flush=True)
                    text = ""
                if text:
                    return (
                        None,
                        (
                            f"[VOICE MESSAGE | auto-transcribed (STT), may contain minor recognition errors | "
                            f"duration: {dur_mmss} ({dur}s) | saved: {cpath}]\n[{dur_mmss}] {text}"
                        ),
                        "VOICE MESSAGE",
                    )
                tag = (
                    f"[VOICE MESSAGE | transcription failed, raw audio attached | "
                    f"duration: {dur_mmss} ({dur}s) | saved: {cpath}]"
                )
                return types.Part.from_bytes(data=raw, mime_type=mime), tag, "VOICE MESSAGE"

            if message.get("audio"):
                aud = message["audio"]
                raw, fpath = self.download_telegram_file(aud["file_id"])
                ext = os.path.splitext(fpath)[1] or ".mp3"
                fname = aud.get("file_name") or f"audio_{msg_id}{ext}"
                _, cpath = self.save_incoming_file(raw, fname, msg_id=msg_id)
                title = (aud.get("title") or "").strip()
                perf = (aud.get("performer") or "").strip()
                meta_parts = [part for part in (perf, title) if part]
                meta_str = f" | title: {' - '.join(meta_parts)}" if meta_parts else ""
                tag = f"[AUDIO | file: {fname}{meta_str} | saved: {cpath}]"
                mime = (aud.get("mime_type") or mimetypes.guess_type(fname)[0] or "audio/mpeg").split(";")[0].strip()
                if len(raw) < MAX_HISTORY_MEDIA_BYTES:
                    return types.Part.from_bytes(data=raw, mime_type=mime), tag, "AUDIO"
                return None, tag, "AUDIO"

            if message.get("document"):
                doc = message["document"]
                mime = (doc.get("mime_type") or "").lower().split(";")[0].strip()
                raw, fpath = self.download_telegram_file(doc["file_id"])
                ext_f = os.path.splitext(fpath)[1] or ""
                fname = doc.get("file_name") or f"document_{msg_id}{ext_f}"
                _, cpath = self.save_incoming_file(raw, fname, msg_id=msg_id)
                ext = os.path.splitext(fname)[1].lower()

                if mime == "image/gif" or ext == ".gif":
                    png_bytes = image_bytes_to_png(raw)
                    tag = f"[GIF | file: {fname} | saved: {cpath}]"
                    return types.Part.from_bytes(data=png_bytes, mime_type="image/png"), tag, "GIF"
                if mime.startswith("image/") or ext in (".png", ".jpg", ".jpeg", ".webp", ".bmp"):
                    png_bytes = image_bytes_to_png(raw)
                    tag = f"[PHOTO | file: {fname} | saved: {cpath}]"
                    return types.Part.from_bytes(data=png_bytes, mime_type="image/png"), tag, "PHOTO"
                if mime.startswith("video/") or ext in (".mp4", ".mov", ".webm", ".mkv"):
                    png_bytes = video_bytes_to_png(raw, ext=ext or ".mp4")
                    tag = f"[VIDEO | file: {fname} | saved: {cpath}]"
                    return types.Part.from_bytes(data=png_bytes, mime_type="image/png"), tag, "VIDEO"
                if mime.startswith("audio/") or ext in (".mp3", ".wav", ".ogg", ".opus", ".m4a", ".flac", ".aac"):
                    tag = f"[AUDIO | file: {fname} | saved: {cpath}]"
                    use_mime = mime if mime.startswith("audio/") else (mimetypes.guess_type(fname)[0] or "audio/mpeg")
                    if len(raw) < MAX_HISTORY_MEDIA_BYTES:
                        return types.Part.from_bytes(data=raw, mime_type=use_mime), tag, "AUDIO"
                    return None, tag, "AUDIO"
                if (mime == "application/pdf" or ext == ".pdf") and len(raw) < MAX_HISTORY_MEDIA_BYTES:
                    tag = f"[FILE (PDF) | name: {fname} | size: {len(raw)} bytes | saved: {cpath}]"
                    return types.Part.from_bytes(data=raw, mime_type="application/pdf"), tag, "FILE"

                if mime.startswith("text/") or ext in TEXT_DOCUMENT_EXTENSIONS:
                    try:
                        preview = raw.decode("utf-8", errors="replace")[:8000]
                        tag = (
                            f"[FILE (TEXT/CODE) | name: {fname} | size: {len(raw)} bytes | saved: {cpath}]\n"
                            f"---\n{preview}\n---"
                        )
                        return None, tag, "FILE"
                    except Exception:
                        pass

                tag = f"[FILE | name: {fname} | type: {mime or 'binary'} | size: {len(raw)} bytes | saved: {cpath}]"
                return None, tag, "FILE"
        except Exception as e:
            print(f"Media download error: {e}", flush=True)
        return None, None, None
