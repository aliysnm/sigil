from __future__ import annotations

import array
import base64
import concurrent.futures
import hashlib
import inspect
import json
import math
import os
import re
import threading
import time
import unicodedata
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from google import genai
from google.genai import types

from sigil.config import SigilConfig
from sigil.state import (
    RuntimeState,
    read_json_safe,
    write_atomic,
    write_atomic_json,
)

EMBED_DIM = 768
EMBED_TIMEOUT_MS = 30_000
MEMORY_CORE_SECTIONS: tuple[str, ...] = ("instructions", "identity")
MEMORY_RECALL_COUNT = 8
MEMORY_SEARCH_RESULTS = 12
MEMORY_UPDATE_MAX_CHARS = 60_000

ARCHIVE_SKIP_TITLES: frozenset[str] = frozenset({"tool outputs"})
ARCHIVE_CHUNK_CHARS = 1200
ARCHIVE_CHUNK_OVERLAP = 200
ARCHIVE_RECALL_COUNT = 5
ARCHIVE_RECALL_MIN = 0.62

COMPACT_LOG_HOURS = 48
COMPACT_KEEP_TURNS = 6
COMPACT_KEEP_CHARS = 35_000
COMPACT_KEEP_STEPS = 4
COMPACT_PIECE_CHARS = 45_000
COMPACT_PIECE_SUMMARY_CHARS = 4_000
COMPACT_PIECE_TIMEOUT_MS = 180_000
COMPACT_HEDGE_SECONDS = 35
COMPACT_WORKERS = 4
COMPACT_SUMMARY_MAX_CHARS = 24_000

HISTORY_CONTEXT_LINES = 60
HISTORY_LINE_CHARS = 400
HISTORY_EXCERPT_CHARS = 260
HISTORY_MAX_RESULTS = 20
HISTORY_CONTEXT_MATCH_LIMIT = 8
HISTORY_CONTEXT_RADIUS = 5

MAX_HISTORY_MEDIA_BYTES = 12 * 1024 * 1024
MAX_TOOL_IMAGES = 3
KEEP_WHOLE_RESULTS = 6
SLIM_RESULT_CHARS = 600
IMAGE_STALE_CHARS = 15_000
HOUSEKEEP_TRIGGER_CHARS = 40_000

SUMMARY_OPEN = "<PRIOR_CONVERSATION_SUMMARY>"
SUMMARY_CLOSE = "</PRIOR_CONVERSATION_SUMMARY>"
WORK_OPEN = "<ACTIVE_TASK_CONTEXT>"
WORK_CLOSE = "</ACTIVE_TASK_CONTEXT>"
MEMORY_RECALL_OPEN = "<RELEVANT_MEMORY>"
MEMORY_RECALL_CLOSE = "</RELEVANT_MEMORY>"
HISTORY_RECALL_OPEN = "<RELEVANT_HISTORY>"
HISTORY_RECALL_CLOSE = "</RELEVANT_HISTORY>"
RECALL_TAGS: tuple[str, ...] = (MEMORY_RECALL_OPEN, HISTORY_RECALL_OPEN)

SECRET_HIDDEN = "[redacted]"
SLIM_MARK = "...[truncated; full output archived]"
IMAGE_GONE = "[image omitted from older history; inspect the file or capture a fresh screenshot if needed]"

DEFAULT_MEMORY_TEMPLATE = (
    "# Sigil Memory\n\n"
    "## Identity\n\n"
    "## Instructions\n\n"
    "## Notes\n"
)

_FOLD_EXTRA = str.maketrans(
    {
        "ı": "i",
        "İ": "i",
        "ß": "ss",
        "ø": "o",
        "Ø": "o",
        "ł": "l",
        "Ł": "l",
        "đ": "d",
        "Đ": "d",
    }
)

_MESSAGE_ID_RE = re.compile(r"\[(?:MESSAGE|MSG)\s*#id:\d+\]\s*", re.IGNORECASE)
_ISO_TIME_RE = re.compile(r"(?:ISO Time|ISO Timestamp|ISO):\s*(\S+)", re.IGNORECASE)
_CURRENT_TIME_BLOCK_RE = re.compile(
    r"<CURRENT_TIME>.*?(?:Full Date and Time|Date and Time|Local Time|ISO Time):\s*([^\n<]+).*?</CURRENT_TIME>",
    re.IGNORECASE | re.DOTALL,
)
_ARCHIVE_HEADER_RE = re.compile(r"^===== (\S+ \S+) (.+?) =====\r?\n(.*?)(?=^===== |\Z)", re.MULTILINE | re.DOTALL)
_ARCHIVE_LINE_HEADER_RE = re.compile(r"^===== (\d{4}-\d{2}-\d{2} \d{2}:\d{2})\s+")
_ARCHIVE_LINE_TIME_RE = re.compile(r"(?:Full Date and Time|Date and Time|Local Time):\s*([^\n]{10,25})", re.IGNORECASE)

_SENSITIVE_ARG_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "private_key",
        "client_secret",
        "authorization",
        "cookie",
        "credential",
        "credentials",
    }
)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        SECRET_HIDDEN,
    ),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{25,}\b"), SECRET_HIDDEN),
    (re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9\-_]{20,}\b"), SECRET_HIDDEN),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{25,}\b"), SECRET_HIDDEN),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"), SECRET_HIDDEN),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{15,}\b"), SECRET_HIDDEN),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), SECRET_HIDDEN),
    (re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b"), SECRET_HIDDEN),
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]{20,}=*"), rf"\1{SECRET_HIDDEN}"),
    (
        re.compile(
            r"(?i)((?:api[_-]?key|access[_-]?token|secret[_-]?key|client[_-]?secret)\s*[:=]\s*[\"']?)([A-Za-z0-9\-._~+/]{20,})([\"']?)"
        ),
        rf"\1{SECRET_HIDDEN}\3",
    ),
)


def _fold(text: str) -> str:
    """Normalize text for case- and diacritic-insensitive lexical matching."""
    translated = text.translate(_FOLD_EXTRA)
    decomposed = unicodedata.normalize("NFKD", translated)
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    return stripped.lower()


def _cosine(a: Any, b: Any) -> float:
    """Compute cosine similarity between two numeric vectors."""
    denom = math.sqrt(sum(p * p for p in a)) * math.sqrt(sum(q * q for q in b))
    if not denom:
        return 0.0
    return sum(p * q for p, q in zip(a, b)) / denom


def _entry_title(text: str) -> str:
    """Extract a concise display title from a markdown bullet entry."""
    lines = text.strip().splitlines()
    if not lines:
        return ""
    first = re.sub(r"^\s*-\s*", "", lines[0])
    first = re.sub(r"^\*\*\[[^\]]*\]\*\*\s*(\([^)]*\))?\s*-\s*", "", first)
    first = first.replace("**", "").replace("`", "")
    return re.split(r"\s+—\s+|:\s", first, maxsplit=1)[0].strip()[:70]


def _extract_query_text(query_or_parts: str | list[Any]) -> str:
    """Extract clean query text from a string or list of message parts."""
    parts = query_or_parts if isinstance(query_or_parts, list) else [query_or_parts]
    joined = " ".join(
        p if isinstance(p, str) else (getattr(p, "text", None) or "")
        for p in parts
    )
    return _MESSAGE_ID_RE.sub("", joined).strip()


def _is_user_turn(content: Any) -> bool:
    """Return True when content represents an actual user message turn."""
    parts = content.parts or []
    return (
        content.role == "user"
        and any(p.text for p in parts)
        and not any(p.function_response for p in parts)
    )


def _turn_chars(content: Any) -> int:
    """Estimate character size of a turn excluding inline media and signatures."""
    total = 0
    for part in content.parts or []:
        total += len(part.text or "")
        if part.function_call:
            total += len(json.dumps(part.function_call.args, default=str))
        if part.function_response:
            total += len(json.dumps(part.function_response.response, default=str))
    return total


def _attached_bytes(response: Any) -> int:
    """Compute total inline media bytes attached to a function response."""
    return sum(len(p.inline_data.data or b"") for p in response.parts or [] if p.inline_data)


def _forget_image(response: Any) -> None:
    """Remove inline image attachments from a tool response and mark them omitted."""
    response.parts = None
    if isinstance(response.response, dict):
        response.response["image"] = IMAGE_GONE


def _is_heavy(content: Any) -> bool:
    """Determine whether a conversation turn carries inline media or large tool payloads."""
    for part in content.parts or []:
        if part.inline_data:
            return True
        response = part.function_response
        if response and (
            response.parts
            or (
                SLIM_MARK not in str(response.response)
                and len(str(response.response)) > SLIM_RESULT_CHARS
            )
        ):
            return True
        call = part.function_call
        if (
            call
            and SLIM_MARK not in str(call.args)
            and len(str(call.args)) > SLIM_RESULT_CHARS
        ):
            return True
    return False


def _archive_chunks(text: str) -> list[tuple[str, str]]:
    """Split newly appended archive text into (timestamp, chunk) pairs, skipping tool output dumps."""
    out: list[tuple[str, str]] = []
    for match in _ARCHIVE_HEADER_RE.finditer(text):
        when, title, body = match.group(1), match.group(2).strip(), match.group(3)
        if title.lower() in ARCHIVE_SKIP_TITLES:
            continue
        piece = ""
        for line in body.split("\n"):
            if len(piece) + len(line) > ARCHIVE_CHUNK_CHARS and piece.strip():
                out.append((when, piece.strip()))
                piece = piece[-ARCHIVE_CHUNK_OVERLAP:]
            piece += line[:ARCHIVE_CHUNK_CHARS] + "\n"
        if piece.strip():
            out.append((when, piece.strip()))
    return out


def _pieces(text: str) -> list[str]:
    """Split long transcript text into newline-aligned chunks for parallel summarization."""
    pieces: list[str] = []
    start = 0
    while start < len(text):
        end = start + COMPACT_PIECE_CHARS
        if end < len(text):
            nl = text.rfind("\n", start, end)
            end = nl + 1 if nl >= start else end
        pieces.append(text[start:end])
        start = end
    return pieces


def _insert_in_section(data: str, section: str, entry: str) -> str:
    """Append a markdown bullet entry to the end of the matching H2 section."""
    normalized = data.replace("\r\n", "\n")
    heading = section.strip().removeprefix("## ").strip()
    if heading:
        match = re.search(rf"^## {re.escape(heading)}[^\n]*\n", normalized, re.MULTILINE)
        if match:
            nxt = normalized.find("\n## ", match.end())
            end = len(normalized) if nxt < 0 else nxt
            return normalized[:end].rstrip() + "\n" + entry + "\n" + normalized[end:]
    return normalized.rstrip() + "\n" + entry + "\n"


def _strip_json_fences(raw: str) -> str:
    """Remove optional markdown code fences surrounding JSON output."""
    cleaned = (raw or "").strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


def _error_status_code(exc: Exception) -> int | None:
    """Extract numeric HTTP status code from an exception when available."""
    for attr in ("code", "status_code"):
        val = getattr(exc, attr, None)
        if isinstance(val, int):
            return val
    return None


def _is_retryable_error(exc: Exception) -> bool:
    """Return True when an API error is transient or worth failing over."""
    code = _error_status_code(exc)
    if code in {408, 429, 500, 502, 503, 504}:
        return True
    msg = str(exc).lower()
    tokens = (
        "429",
        "500",
        "502",
        "503",
        "504",
        "timeout",
        "timed out",
        "temporarily unavailable",
        "unavailable",
        "overloaded",
        "resource_exhausted",
        "resource exhausted",
        "rate limit",
        "deadline",
        "connection",
    )
    return any(tok in msg for tok in tokens)


def _is_not_found_error(exc: Exception) -> bool:
    """Return True when a model or endpoint reports HTTP 404 / NOT_FOUND."""
    if _error_status_code(exc) == 404:
        return True
    msg = str(exc).lower()
    return "404" in msg or "not_found" in msg or "not found" in msg


def _is_auth_or_billing_error(exc: Exception) -> bool:
    """Return True when credentials, billing, or quota require switching providers."""
    code = _error_status_code(exc)
    if code in {401, 402, 403, 429}:
        return True
    msg = str(exc).lower()
    tokens = (
        "billing",
        "quota",
        "credit",
        "permission_denied",
        "permission denied",
        "api_key_invalid",
        "invalid api key",
        "unauthenticated",
        "unauthorized",
    )
    return any(tok in msg for tok in tokens)


def strip_empty_thought_signatures(history: list[types.Content]) -> list[types.Content]:
    """Strip empty thought signatures and blank thought-only parts that cause Gemini API rejections."""
    cleaned_history: list[types.Content] = []
    for content in history:
        parts = content.parts
        if not parts:
            cleaned_history.append(content)
            continue
        changed = False
        new_parts: list[types.Part] = []
        for part in parts:
            sig = getattr(part, "thought_signature", None)
            updated = part
            if sig is not None and len(sig) == 0:
                updated = part.model_copy(update={"thought_signature": None})
                changed = True
            has_payload = any(
                (
                    bool(updated.text),
                    updated.function_call is not None,
                    updated.function_response is not None,
                    updated.inline_data is not None,
                    updated.file_data is not None,
                    updated.executable_code is not None,
                    updated.code_execution_result is not None,
                    bool(getattr(updated, "thought_signature", None)),
                )
            )
            if updated.thought and not has_payload:
                changed = True
                continue
            new_parts.append(updated)
        if changed and new_parts:
            cleaned_history.append(content.model_copy(update={"parts": new_parts}))
        else:
            cleaned_history.append(content)
    return cleaned_history


class MemoryArchiveEngine:
    """Manages semantic long-term memory, secret redaction, conversation compaction, and append-only archives."""

    def __init__(self, cfg: SigilConfig, state: RuntimeState, router: Any = None) -> None:
        self.cfg = cfg
        self.state = state
        self.router = router
        self._archive_lock = threading.Lock()
        self._memory_update_lock = threading.Lock()
        self._clients_lock = threading.Lock()
        self._clients: dict[tuple[str, str], genai.Client] = {}
        self._archive_matrix_cache: dict[str, Any] = {
            "rows": 0,
            "matrix": None,
            "norms": None,
            "chunks": [],
        }

    def _read_file_safe(self, path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8")
        except OSError:
            return ""

    def _format_local_time(self, iso_value: str) -> str:
        try:
            dt = datetime.fromisoformat(iso_value).astimezone(self.state.tz)
            return dt.strftime("%Y-%m-%d %H:%M")
        except ValueError:
            return iso_value[:16]

    def _retry_options(self) -> types.HttpRetryOptions:
        if self.router is not None and hasattr(self.router, "retry_options"):
            try:
                return self.router.retry_options()
            except Exception:
                pass
        return types.HttpRetryOptions(attempts=2)

    def _adapt_config_for_model(self, config: types.GenerateContentConfig, model: str) -> types.GenerateContentConfig:
        if self.router is not None and hasattr(self.router, "adapt_config_for_model"):
            try:
                return self.router.adapt_config_for_model(config, model)
            except Exception:
                pass
        return config

    def _vertex_locations(self) -> list[str]:
        seen: list[str] = []
        for loc in (self.cfg.vertex_location, *self.cfg.vertex_backup_locations):
            cleaned = (loc or "").strip()
            if cleaned and cleaned not in seen:
                seen.append(cleaned)
        return seen

    def _get_direct_client(self, kind: str, target: str) -> genai.Client:
        key = (kind, target)
        with self._clients_lock:
            existing = self._clients.get(key)
            if existing is not None:
                return existing
            if kind == "vertex":
                client = genai.Client(
                    vertexai=True,
                    project=self.cfg.vertex_project_id,
                    location=target,
                )
            else:
                client = genai.Client(api_key=target)
            self._clients[key] = client
            return client

    def _direct_client_targets(self) -> list[tuple[str, str]]:
        vertex_targets = (
            [("vertex", loc) for loc in self._vertex_locations()]
            if self.cfg.vertex_project_id
            else []
        )
        key_targets = [("aistudio", k) for k in self.cfg.all_api_keys if k]
        if self.cfg.llm_primary_mode == "vertex":
            return vertex_targets + key_targets
        return key_targets + vertex_targets

    def _model_chain(self, primary_model: str) -> list[str]:
        chain: list[str] = []
        candidates = (
            primary_model,
            self.cfg.primary_model,
            *self.cfg.fallback_models,
            self.cfg.memory_model,
        )
        for model in candidates:
            cleaned = (model or "").strip()
            if cleaned and cleaned not in chain:
                chain.append(cleaned)
        return chain

    def _embed_chunk_via_router(
        self,
        chunk: list[str],
        task: str,
        config: types.EmbedContentConfig,
    ) -> list[list[float]] | None:
        if self.router is None:
            return None
        if hasattr(self.router, "embed_texts"):
            fn = self.router.embed_texts
            sig = inspect.signature(fn)
            kwargs: dict[str, Any] = {}
            if "task" in sig.parameters:
                kwargs["task"] = task
            if "model" in sig.parameters:
                kwargs["model"] = self.cfg.embedding_model
            if "output_dimensionality" in sig.parameters:
                kwargs["output_dimensionality"] = EMBED_DIM
            result = fn(chunk, **kwargs)
            return [list(v) for v in result]
        if hasattr(self.router, "embed_content"):
            fn = self.router.embed_content
            sig = inspect.signature(fn)
            has_var_kw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
            if has_var_kw or {"model", "contents", "config"}.issubset(sig.parameters):
                resp = fn(
                    model=self.cfg.embedding_model,
                    contents=chunk,
                    config=config,
                )
            else:
                resp = fn(chunk, task=task) if "task" in sig.parameters else fn(chunk)
            embeddings = getattr(resp, "embeddings", None)
            if embeddings is not None:
                return [list(e.values) for e in embeddings]
            return [list(v) for v in resp]
        if hasattr(self.router, "in_backup_mode") and hasattr(self.router, "run_backup"):
            if self.router.in_backup_mode():
                resp = self.router.run_backup(
                    lambda client, *_: client.models.embed_content(
                        model=self.cfg.embedding_model,
                        contents=chunk,
                        config=config,
                    ),
                    description="embedding",
                )
                return [list(e.values) for e in resp.embeddings]
        if hasattr(self.router, "endpoint_client"):
            locations = list(getattr(self.router, "embed_locations", None) or self._vertex_locations())
            last_err: Exception | None = None
            for loc in locations:
                try:
                    resp = self.router.endpoint_client(loc).models.embed_content(
                        model=self.cfg.embedding_model,
                        contents=chunk,
                        config=config,
                    )
                    return [list(e.values) for e in resp.embeddings]
                except Exception as exc:
                    if (
                        hasattr(self.router, "handle_vertex_exhausted")
                        and hasattr(self.router, "run_backup")
                        and self.router.handle_vertex_exhausted(exc)
                    ):
                        resp = self.router.run_backup(
                            lambda client, *_: client.models.embed_content(
                                model=self.cfg.embedding_model,
                                contents=chunk,
                                config=config,
                            ),
                            description="embedding",
                        )
                        return [list(e.values) for e in resp.embeddings]
                    if not (_is_retryable_error(exc) or _is_not_found_error(exc) or _is_auth_or_billing_error(exc)):
                        raise
                    last_err = exc
                    print(f"[fallback] Embedding error ({loc}): {exc}", flush=True)
            if last_err is not None:
                raise last_err
        return None

    def embed_texts(self, texts: list[str], task: str = "RETRIEVAL_DOCUMENT") -> list[list[float]]:
        """Embed text strings using cfg.embedding_model with 768-dim output and multi-endpoint failover."""
        if not texts:
            return []
        config = types.EmbedContentConfig(
            task_type=task,
            output_dimensionality=EMBED_DIM,
            http_options=types.HttpOptions(
                timeout=EMBED_TIMEOUT_MS,
                retry_options=types.HttpRetryOptions(attempts=1),
            ),
        )
        vectors: list[list[float]] = []
        for start in range(0, len(texts), 100):
            chunk = texts[start:start + 100]
            via_router = self._embed_chunk_via_router(chunk, task, config)
            if via_router is not None:
                vectors.extend(via_router)
                continue
            targets = self._direct_client_targets()
            if not targets:
                raise RuntimeError("No Gemini API key or Vertex AI project configured for embeddings.")
            last_err: Exception | None = None
            for kind, target in targets:
                try:
                    client = self._get_direct_client(kind, target)
                    resp = client.models.embed_content(
                        model=self.cfg.embedding_model,
                        contents=chunk,
                        config=config,
                    )
                    vectors.extend(list(e.values) for e in resp.embeddings)
                    last_err = None
                    break
                except Exception as exc:
                    if not (_is_retryable_error(exc) or _is_not_found_error(exc) or _is_auth_or_billing_error(exc)):
                        raise
                    last_err = exc
                    label = target if kind == "vertex" else "aistudio"
                    print(f"[fallback] Embedding error ({label}): {exc}", flush=True)
            if last_err is not None:
                raise last_err
        return vectors

    def _generate_text(
        self,
        prompt: str,
        config: types.GenerateContentConfig,
        primary_model: str,
        hedge_seconds: float,
    ) -> str:
        """Invoke a text or JSON generation request via the configured router or direct multi-endpoint failover."""
        if self.router is not None:
            if hasattr(self.router, "generate_content"):
                fn = self.router.generate_content
                sig = inspect.signature(fn)
                has_var_kw = any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                )
                kwargs: dict[str, Any] = {}
                if has_var_kw or "contents" in sig.parameters:
                    kwargs["contents"] = prompt
                elif "prompt" in sig.parameters:
                    kwargs["prompt"] = prompt
                if has_var_kw or "config" in sig.parameters:
                    kwargs["config"] = config
                if "primary_model" in sig.parameters:
                    kwargs["primary_model"] = primary_model
                elif has_var_kw or "model" in sig.parameters:
                    kwargs["model"] = primary_model
                if "hedge_seconds" in sig.parameters:
                    kwargs["hedge_seconds"] = hedge_seconds
                resp = fn(**kwargs)
                text = resp if isinstance(resp, str) else getattr(resp, "text", "")
                if not text:
                    raise ValueError("empty response")
                return text
            if hasattr(self.router, "call_with_fallback") and hasattr(self.router, "endpoint_client"):
                def ask(location: str, model: str = primary_model) -> str:
                    adapted = self._adapt_config_for_model(config, model)
                    text = self.router.endpoint_client(location).models.generate_content(
                        model=model,
                        contents=prompt,
                        config=adapted,
                    ).text
                    if not text:
                        raise ValueError("empty response")
                    return text

                return self.router.call_with_fallback(ask, hedge_seconds, primary_model=primary_model)

        targets = self._direct_client_targets()
        if not targets:
            raise RuntimeError("No Gemini API key or Vertex AI project configured for model calls.")
        models = self._model_chain(primary_model)
        last_err: Exception | None = None
        for model in models:
            adapted = self._adapt_config_for_model(config, model)
            if len(targets) >= 2 and hedge_seconds > 0:
                try:
                    return self._generate_hedged(prompt, adapted, model, targets, hedge_seconds)
                except Exception as exc:
                    if not (_is_retryable_error(exc) or _is_not_found_error(exc) or _is_auth_or_billing_error(exc)):
                        raise
                    last_err = exc
                    continue
            for kind, target in targets:
                try:
                    client = self._get_direct_client(kind, target)
                    text = client.models.generate_content(
                        model=model,
                        contents=prompt,
                        config=adapted,
                    ).text
                    if not text:
                        raise ValueError("empty response")
                    return text
                except Exception as exc:
                    if not (_is_retryable_error(exc) or _is_not_found_error(exc) or _is_auth_or_billing_error(exc)):
                        raise
                    last_err = exc
        if last_err is not None:
            raise last_err
        raise RuntimeError("All configured endpoints failed to generate a response.")

    def _generate_hedged(
        self,
        prompt: str,
        config: types.GenerateContentConfig,
        model: str,
        targets: list[tuple[str, str]],
        hedge_seconds: float,
    ) -> str:
        """Execute a generation call with hedged failover across multiple configured targets."""
        def invoke(pair: tuple[str, str]) -> str:
            kind, target = pair
            client = self._get_direct_client(kind, target)
            text = client.models.generate_content(
                model=model,
                contents=prompt,
                config=config,
            ).text
            if not text:
                raise ValueError("empty response")
            return text

        pool = concurrent.futures.ThreadPoolExecutor(max_workers=min(len(targets), 3))
        in_flight: set[concurrent.futures.Future[str]] = set()
        next_idx = 0
        last_err: Exception | None = None
        try:
            in_flight.add(pool.submit(invoke, targets[next_idx]))
            next_idx += 1
            while in_flight:
                timeout = hedge_seconds if next_idx < len(targets) else None
                done, in_flight = concurrent.futures.wait(
                    in_flight,
                    timeout=timeout,
                    return_when=concurrent.futures.FIRST_COMPLETED,
                )
                for fut in done:
                    try:
                        return fut.result()
                    except Exception as exc:
                        if not (_is_retryable_error(exc) or _is_not_found_error(exc) or _is_auth_or_billing_error(exc)):
                            raise
                        last_err = exc
                if next_idx < len(targets):
                    in_flight.add(pool.submit(invoke, targets[next_idx]))
                    next_idx += 1
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        if last_err is not None:
            raise last_err
        raise RuntimeError("Hedged generation exhausted all endpoints.")

    def _ensure_memory_initialized_unlocked(self) -> Path:
        path = self.state.memory_path
        if not path.exists() or not self._read_file_safe(path).strip():
            write_atomic(path, DEFAULT_MEMORY_TEMPLATE)
        return path

    def ensure_memory_initialized(self) -> Path:
        """Ensure memory.md exists with clean default English sections."""
        with self.state.memory_lock:
            return self._ensure_memory_initialized_unlocked()

    def memory_parts(self, text: str | None = None) -> tuple[str, list[dict[str, str]]]:
        """Split memory.md into always-loaded core sections and searchable bullet entries."""
        raw = (self._read_file_safe(self.state.memory_path) if text is None else text).replace("\r\n", "\n")
        core: list[str] = []
        entries: list[dict[str, str]] = []
        section = ""
        current: dict[str, str] | None = None
        in_core = True
        for line in raw.split("\n"):
            if line.startswith("#"):
                section = line.lstrip("#").strip()
                in_core = line.startswith("# ") or any(
                    word in _fold(section) for word in MEMORY_CORE_SECTIONS
                )
                current = None
                if in_core:
                    core.append(line)
            elif in_core:
                core.append(line)
            elif line.startswith("- ") or (current is None and line.strip()):
                current = {"section": section, "text": line}
                entries.append(current)
            elif current is not None and line.strip():
                current["text"] += "\n" + line
        if not any(line.startswith("## ") for line in core):
            return raw, []
        return "\n".join(core).strip(), entries

    def core_memory_block(self) -> str:
        """Return the always-injected core sections (Identity and Instructions) of memory.md."""
        self.ensure_memory_initialized()
        core, _ = self.memory_parts()
        return core

    def memory_titles_block(self) -> str:
        """Return a compact title-only index of every searchable entry in memory.md."""
        self.ensure_memory_initialized()
        _, entries = self.memory_parts()
        out: list[str] = []
        section: str | None = None
        for entry in entries:
            if entry["section"] != section:
                section = entry["section"]
                out.append(f"# {section}")
            title = _entry_title(entry["text"])
            if title:
                out.append(f"- {title}")
        return "\n".join(out)

    def _memory_vectors(self, entries: list[dict[str, str]]) -> list[array.array]:
        """Load or incrementally compute cached float32 embeddings keyed by entry content hash."""
        tag = f"{self.cfg.embedding_model}/{EMBED_DIM}"
        with self.state.memory_lock:
            store = read_json_safe(self.state.memory_index_path, {})
            if not isinstance(store, dict):
                store = {}
            vectors: dict[str, str] = (
                dict(store.get("vectors", {}))
                if store.get("model") == tag and isinstance(store.get("vectors"), dict)
                else {}
            )
            keys = [
                hashlib.sha1(f"{e['section']}\n{e['text']}".encode("utf-8")).hexdigest()
                for e in entries
            ]
            missing: list[tuple[str, dict[str, str]]] = []
            seen_missing: set[str] = set()
            for key, entry in zip(keys, entries):
                if key not in vectors and key not in seen_missing:
                    missing.append((key, entry))
                    seen_missing.add(key)
            if missing:
                new_vectors = self.embed_texts(
                    [f"{e['section']}: {e['text']}"[:4000] for _, e in missing],
                    task="RETRIEVAL_DOCUMENT",
                )
                for (key, _), vector in zip(missing, new_vectors):
                    vectors[key] = base64.b64encode(array.array("f", vector).tobytes()).decode("ascii")
                kept = set(keys)
                write_atomic_json(
                    self.state.memory_index_path,
                    {"model": tag, "vectors": {k: v for k, v in vectors.items() if k in kept}},
                )
            return [array.array("f", base64.b64decode(vectors[key])) for key in keys]

    def recall_memory(self, query: str, count: int = MEMORY_RECALL_COUNT) -> list[dict[str, str]]:
        """Return memory.md entries most relevant to query, falling back to lexical matching when offline."""
        _, entries = self.memory_parts()
        if not entries or not (query or "").strip():
            return []
        try:
            vectors = self._memory_vectors(entries)
            wanted = self.embed_texts([query[:4000]], task="RETRIEVAL_QUERY")[0]
            scores: list[float] = [_cosine(wanted, v) for v in vectors]
        except Exception as exc:
            print(f"Memory recall by meaning failed, matching words: {exc}", flush=True)
            words = set(re.findall(r"\w+", _fold(query)))
            scores = [
                float(len(words & set(re.findall(r"\w+", _fold(f"{e['section']} {e['text']}")))))
                for e in entries
            ]
        best = sorted(range(len(entries)), key=lambda i: -scores[i])[:count]
        return [entries[i] for i in best if scores[i] > 0]

    def recall_block(self, query: str | list[Any]) -> str:
        """Build a <RELEVANT_MEMORY> prompt block for the current user message."""
        cleaned = _extract_query_text(query)
        found = self.recall_memory(cleaned, MEMORY_RECALL_COUNT)
        if not found:
            return ""
        lines = "\n".join(f"[{e['section']}] {e['text']}" for e in found)
        return (
            f"{MEMORY_RECALL_OPEN}\n"
            f"Automatically selected from memory.md for this message (not the full file):\n"
            f"{lines}\n"
            f"{MEMORY_RECALL_CLOSE}"
        )

    def warm_memory_index(self) -> None:
        """Precompute and persist embeddings for memory.md entries without raising on failure."""
        try:
            self.ensure_memory_initialized()
            _, entries = self.memory_parts()
            if entries:
                self._memory_vectors(entries)
        except Exception as exc:
            print(f"Memory index warmup failed: {exc}", flush=True)

    def search_memory(self, query: str) -> str:
        """Search long-term memory.md by meaning for devices, projects, people, places, preferences, and past decisions."""
        print(f"  [memory:search] {query}", flush=True)
        found = self.recall_memory(query, MEMORY_SEARCH_RESULTS)
        if not found:
            return f"Not found in memory: {query}"
        return "\n\n".join(f"[{e['section']}]\n{e['text']}" for e in found)

    def _known_secrets(self) -> list[str]:
        values: set[str] = set()
        for value in self.state.seen_secrets:
            if value:
                values.add(value)
        for value in (
            self.cfg.telegram_bot_token,
            self.cfg.serper_api_key,
            *self.cfg.all_api_keys,
        ):
            if value and len(value) >= 8:
                values.add(value)
        return sorted(values, key=len, reverse=True)

    def hide_secrets(self, text: str) -> str:
        """Scrub seen runtime secrets, configured credentials, and obvious API keys or tokens from text."""
        if not text:
            return ""
        scrubbed = text
        for value in self._known_secrets():
            if value in scrubbed:
                scrubbed = scrubbed.replace(value, SECRET_HIDDEN)
        for pattern, replacement in _SECRET_PATTERNS:
            scrubbed = pattern.sub(replacement, scrubbed)
        return scrubbed

    def _scrub_mapping(self, obj: Any) -> Any:
        if isinstance(obj, dict):
            cleaned: dict[str, Any] = {}
            for k, v in obj.items():
                if str(k).lower() in _SENSITIVE_ARG_KEYS and v:
                    cleaned[k] = SECRET_HIDDEN
                else:
                    cleaned[k] = self._scrub_mapping(v)
            return cleaned
        if isinstance(obj, list):
            return [self._scrub_mapping(item) for item in obj]
        if isinstance(obj, str):
            return self.hide_secrets(obj)
        return obj

    def scrub_history_and_reply(self, history: list[Any], reply: str) -> str:
        """Redacts secrets across conversation history and the outgoing reply, then clears seen_secrets."""
        for content in history:
            for part in content.parts or []:
                call = part.function_call
                if call and isinstance(call.args, dict):
                    call.args = self._scrub_mapping(call.args)
                if part.text:
                    part.text = self.hide_secrets(part.text)
        cleaned_reply = self.hide_secrets(reply)
        self.state.seen_secrets.clear()
        return cleaned_reply

    def _archive_files(self) -> list[Path]:
        if not self.state.archive_dir.exists():
            return []
        return sorted(
            p
            for p in self.state.archive_dir.glob("*.txt")
            if p.is_file() and not p.is_symlink()
        )

    def append_archive(self, title: str, text: str) -> Path | None:
        """Append a dated section to the daily append-only archive file inside state.archive_dir."""
        try:
            self.state.archive_dir.mkdir(parents=True, exist_ok=True)
            now = datetime.now(self.state.tz)
            archive_path = self.state.archive_dir / f"{now.strftime('%Y-%m-%d')}.txt"
            if archive_path.is_symlink():
                raise OSError("Refusing to write to symlinked archive file.")
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            safe_text = self.hide_secrets(text)
            fd = os.open(str(archive_path), flags, 0o664)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(f"\n\n===== {now.strftime('%Y-%m-%d %H:%M')} {title} =====\n{safe_text}\n")
            return archive_path
        except Exception as exc:
            print(f"Archive write failed: {exc}", flush=True)
            return None

    def update_archive_index(self) -> int:
        """Incrementally embed newly appended bytes from dated archive files into the float32 vector store."""
        tag = f"{self.cfg.embedding_model}/{EMBED_DIM}"
        new_total = 0
        with self._archive_lock:
            meta = read_json_safe(self.state.archive_index_path, None)
            if (
                not isinstance(meta, dict)
                or meta.get("model") != tag
                or not isinstance(meta.get("offsets"), dict)
                or not isinstance(meta.get("chunks"), list)
            ):
                meta = {"model": tag, "offsets": {}, "chunks": []}
                self.state.archive_vectors_path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.state.archive_vectors_path, "wb"):
                    pass
                if os.name != "nt":
                    os.chmod(self.state.archive_vectors_path, 0o600)
                self._archive_matrix_cache.update(rows=0, matrix=None, norms=None, chunks=[])

            updated_any = False
            for path in self._archive_files():
                prev_offset = int(meta["offsets"].get(path.name, 0))
                try:
                    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                except OSError:
                    continue
                with os.fdopen(fd, "rb") as f:
                    f.seek(0, os.SEEK_END)
                    size = f.tell()
                    if prev_offset > size:
                        prev_offset = 0
                    f.seek(prev_offset)
                    new_bytes = f.read()
                if not new_bytes.strip():
                    continue
                text = new_bytes.decode("utf-8", "replace")
                chunks = _archive_chunks(text)
                file_vectors: list[list[float]] = []
                for start in range(0, len(chunks), 100):
                    batch = chunks[start:start + 100]
                    file_vectors.extend(
                        self.embed_texts(
                            [f"{when}\n{piece}" for when, piece in batch],
                            task="RETRIEVAL_DOCUMENT",
                        )
                    )
                if file_vectors:
                    self.state.archive_vectors_path.parent.mkdir(parents=True, exist_ok=True)
                    expected_bytes = len(meta["chunks"]) * EMBED_DIM * array.array("f").itemsize
                    existed = self.state.archive_vectors_path.exists()
                    mode = "r+b" if existed else "wb"
                    with open(self.state.archive_vectors_path, mode) as vf:
                        vf.seek(0, os.SEEK_END)
                        if vf.tell() > expected_bytes:
                            vf.truncate(expected_bytes)
                        vf.seek(0, os.SEEK_END)
                        for vector in file_vectors:
                            vf.write(array.array("f", vector).tobytes())
                    if not existed and os.name != "nt":
                        os.chmod(self.state.archive_vectors_path, 0o600)
                    meta["chunks"].extend(
                        {"d": when, "t": piece, "f": path.name} for when, piece in chunks
                    )
                meta["offsets"][path.name] = prev_offset + len(new_bytes)
                new_total += len(chunks)
                write_atomic(
                    self.state.archive_index_path,
                    json.dumps(meta, ensure_ascii=False),
                )
                updated_any = True

            if updated_any:
                print(
                    f"Archive index: {new_total} new pieces, {len(meta['chunks'])} in all",
                    flush=True,
                )
        return new_total

    def _safe_archive_index(self) -> None:
        try:
            self.update_archive_index()
        except Exception as exc:
            print(f"Archive index update failed: {exc}", flush=True)

    def _archive_matrix(self) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        import numpy as np

        with self._archive_lock:
            try:
                meta = read_json_safe(self.state.archive_index_path, None)
                if not isinstance(meta, dict) or not isinstance(meta.get("chunks"), list):
                    return None, []
                chunks = meta["chunks"]
                if not self.state.archive_vectors_path.exists():
                    return None, []
                matrix = np.fromfile(self.state.archive_vectors_path, dtype=np.float32)
            except (OSError, ValueError, KeyError):
                return None, []
        rows = min(len(chunks), len(matrix) // EMBED_DIM)
        if rows <= 0:
            return None, []
        if rows != self._archive_matrix_cache["rows"] or self._archive_matrix_cache["matrix"] is None:
            m = matrix[:rows * EMBED_DIM].reshape(rows, EMBED_DIM)
            self._archive_matrix_cache.update(
                rows=rows,
                matrix=m,
                norms=np.linalg.norm(m, axis=1) + 1e-9,
                chunks=chunks[:rows],
            )
        return self._archive_matrix_cache, self._archive_matrix_cache["chunks"]

    def _archive_recall(self, query: str, count: int) -> list[tuple[float, dict[str, Any]]]:
        import numpy as np

        store, chunks = self._archive_matrix()
        if not store or not chunks or not query.strip():
            return []
        q = np.array(self.embed_texts([query[:4000]], task="RETRIEVAL_QUERY")[0], dtype=np.float32)
        scores = store["matrix"] @ q / (store["norms"] * (np.linalg.norm(q) + 1e-9))
        best = np.argsort(-scores)[:count]
        return [(float(scores[i]), chunks[i]) for i in best if scores[i] >= ARCHIVE_RECALL_MIN]

    def archive_recall_block(self, query: str | list[Any]) -> str:
        """Build a <RELEVANT_HISTORY> prompt block from semantically similar archived conversation chunks."""
        cleaned = _extract_query_text(query)
        try:
            found = self._archive_recall(cleaned, ARCHIVE_RECALL_COUNT)
        except Exception as exc:
            print(f"Archive recall failed: {exc}", flush=True)
            return ""
        if not found:
            return ""
        lines = "\n\n".join(f"[{chunk['d']}]\n{chunk['t']}" for _, chunk in found)
        return (
            f"{HISTORY_RECALL_OPEN}\n"
            f"Automatically selected from older archived conversation sections for this message (partial excerpt, may be incomplete):\n"
            f"{lines}\n"
            f"{HISTORY_RECALL_CLOSE}"
        )

    def _archive_lines(self) -> list[str]:
        all_lines: list[str] = []
        for path in self._archive_files():
            try:
                fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            except OSError:
                continue
            with os.fdopen(fd, encoding="utf-8", errors="replace") as f:
                all_lines.extend(f.read().splitlines())
        return all_lines

    def search_history(self, query: str = "", context: bool = False, line: int = 0) -> str:
        """Search the verbatim conversation archive across all dated files, newest matches first, or inspect lines around a line number."""
        print(f"  [history:search] {query or line} (context={context})", flush=True)
        lines = self._archive_lines()
        target_line = line
        if not target_line and context and query.strip().isdigit():
            target_line = int(query.strip())
        if target_line > 0:
            start = max(target_line - 1 - HISTORY_CONTEXT_LINES // 2, 0)
            shown = lines[start:start + HISTORY_CONTEXT_LINES]
            if not shown:
                return f"Line {target_line} does not exist in the archive."
            return "\n".join(
                f"{start + i + 1}: {ln[:HISTORY_LINE_CHARS]}"
                for i, ln in enumerate(shown)
            )
        words = _fold(query).split()
        if not words:
            return "error: a search query or line number is required."
        matches: list[tuple[int, str, str]] = []
        when = "unknown date"
        resume = 0
        for i, current_line in enumerate(lines):
            hdr = _ARCHIVE_LINE_HEADER_RE.match(current_line)
            if hdr:
                when = hdr.group(1)
            else:
                tm = _ARCHIVE_LINE_TIME_RE.search(current_line)
                if tm:
                    when = tm.group(1).strip()
            if i < resume:
                continue
            raw = " ".join(lines[i:i + 3])
            folded = _fold(raw)
            if all(w in folded for w in words):
                at = max(folded.find(words[0]) - 80, 0)
                excerpt = " ".join(raw[at:at + HISTORY_EXCERPT_CHARS].split())
                matches.append((i, when, excerpt))
                resume = i + 3
        if not matches:
            return f"Not found in archive: {query}"
        newest = matches[::-1]
        if context:
            rendered_blocks: list[str] = []
            for idx, stamp, _ in newest[:HISTORY_CONTEXT_MATCH_LIMIT]:
                lo = max(idx - HISTORY_CONTEXT_RADIUS, 0)
                hi = min(idx + HISTORY_CONTEXT_RADIUS + 3, len(lines))
                snippet = "\n".join(
                    f"  {n + 1}: {lines[n][:HISTORY_LINE_CHARS]}"
                    for n in range(lo, hi)
                )
                rendered_blocks.append(f"[{stamp}] line {idx + 1}:\n{snippet}")
            return "\n\n".join([f"{len(matches)} matches, newest first (with context):"] + rendered_blocks)
        formatted = [
            f"[{stamp}] line {idx + 1}: {excerpt}"
            for idx, stamp, excerpt in newest[:HISTORY_MAX_RESULTS]
        ]
        return "\n\n".join([f"{len(matches)} matches, newest first:"] + formatted)

    def _log_compaction(
        self,
        kind: str,
        turns_before: int,
        turns_after: int,
        tokens_before: int = 0,
    ) -> None:
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(hours=COMPACT_LOG_HOURS)
        entries: list[dict[str, Any]] = []
        try:
            with open(self.state.compaction_log_path, encoding="utf-8") as f:
                for raw_line in f:
                    if not raw_line.strip():
                        continue
                    item = json.loads(raw_line)
                    if datetime.fromisoformat(item["time"]) >= cutoff:
                        entries.append(item)
        except (OSError, ValueError, KeyError):
            entries = []
        entries.append(
            {
                "time": now.isoformat(),
                "kind": kind,
                "turns_before": turns_before,
                "turns_after": turns_after,
                "tokens_before": tokens_before,
            }
        )
        write_atomic(
            self.state.compaction_log_path,
            "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in entries),
        )

    def compaction_history_text(self) -> str:
        """Return a human-readable summary of conversation compactions over the last 48 hours."""
        cutoff = datetime.now(timezone.utc) - timedelta(hours=COMPACT_LOG_HOURS)
        entries: list[dict[str, Any]] = []
        try:
            with open(self.state.compaction_log_path, encoding="utf-8") as f:
                for raw_line in f:
                    if not raw_line.strip():
                        continue
                    item = json.loads(raw_line)
                    if datetime.fromisoformat(item["time"]) >= cutoff:
                        entries.append(item)
        except (OSError, ValueError, KeyError):
            entries = []
        if not entries:
            return "The conversation has not been compacted in the last 48 hours."
        lines = [f"Compacted {len(entries)} time(s) in the last 48 hours:"]
        for entry in entries:
            size = (
                f", {entry['tokens_before']:,} tokens before"
                if entry.get("tokens_before")
                else ""
            )
            lines.append(
                f"- {self._format_local_time(entry['time'])}: {entry['kind']}, "
                f"{entry['turns_before']} -> {entry['turns_after']} turns{size}"
            )
        return "\n".join(lines)

    def load_conversation(self) -> dict[str, Any]:
        """Load persisted conversation history, sanitizing empty thought signatures and quarantining corrupt files."""
        path = self.state.history_path
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                history = strip_empty_thought_signatures(
                    [types.Content.model_validate(c) for c in data["history"]]
                )
                return {
                    "history": history,
                    "tokens": int(data.get("tokens", 0) or 0),
                    "tool_state": data.get("tool_state") or {},
                }
            except Exception as exc:
                print(f"Conversation file unreadable, setting it aside: {exc}", flush=True)
                try:
                    os.replace(path, f"{path}.corrupt-{int(time.time())}")
                except OSError:
                    pass
        return {"history": [], "tokens": 0, "tool_state": {}}

    def save_conversation(self, conversation: dict[str, Any]) -> None:
        """Sanitize empty thought signatures and atomically persist conversation state."""
        cleaned = strip_empty_thought_signatures(conversation.get("history") or [])
        conversation["history"] = cleaned
        payload = {
            "history": [c.model_dump(mode="json", exclude_none=True) for c in cleaned],
            "tokens": conversation.get("tokens", 0),
            "tool_state": conversation.get("tool_state") or {},
        }
        write_atomic(
            self.state.history_path,
            json.dumps(payload, ensure_ascii=False),
        )

    def _render_content(self, content: Any) -> str:
        who = f"{self.cfg.owner_name}/system" if content.role == "user" else "Sigil"
        lines: list[str] = []
        for part in content.parts or []:
            if part.thought or (part.text or "").startswith(SUMMARY_OPEN):
                continue
            if part.text:
                lines.append(f"{who}: {self.hide_secrets(part.text)}")
            elif part.function_call:
                name = part.function_call.name or ""
                safe_args = self._scrub_mapping(part.function_call.args)
                args_str = json.dumps(safe_args, ensure_ascii=False, default=str)[:1000]
                lines.append(f"[tool call] {name}: {self.hide_secrets(args_str)}")
            elif part.function_response:
                name = part.function_response.name or ""
                output_str = json.dumps(
                    part.function_response.response, ensure_ascii=False, default=str
                )[:2000]
                lines.append(f"[tool result] {name}: {self.hide_secrets(output_str)}")
            elif part.inline_data:
                lines.append(f"[media: {part.inline_data.mime_type}]")
        return "\n".join(lines)

    def _keep_from(self, history: list[Any]) -> int:
        """Index of the oldest user turn kept verbatim so tool calls stay paired with their responses."""
        start = len(history)
        chars = 0
        turns = 0
        for i in range(len(history) - 1, -1, -1):
            chars += _turn_chars(history[i])
            if chars > COMPACT_KEEP_CHARS:
                break
            if _is_user_turn(history[i]):
                start = i
                turns += 1
                if turns >= COMPACT_KEEP_TURNS:
                    break
        return start

    def _step_cut(self, history: list[Any]) -> int:
        """Index of the oldest model tool-calling step kept verbatim during mid-job compaction."""
        if not history:
            return 0
        cut = len(history) - 1
        chars = 0
        steps = 0
        for i in range(len(history) - 1, -1, -1):
            chars += _turn_chars(history[i])
            if chars > COMPACT_KEEP_CHARS or _is_user_turn(history[i]):
                break
            if history[i].role == "model" and any(p.function_call for p in history[i].parts or []):
                cut = i
                steps += 1
                if steps >= COMPACT_KEEP_STEPS:
                    break
        if history[cut].role != "model":
            if cut > 0 and history[cut - 1].role == "model":
                cut -= 1
            else:
                return 0
        return cut

    def _ask_summary(self, prompt: str) -> str:
        config = types.GenerateContentConfig(
            thinking_config=types.ThinkingConfig(thinking_level=types.ThinkingLevel.MEDIUM),
            http_options=types.HttpOptions(
                timeout=COMPACT_PIECE_TIMEOUT_MS,
                retry_options=self._retry_options(),
            ),
        )
        return self._generate_text(
            prompt=prompt,
            config=config,
            primary_model=self.cfg.primary_model,
            hedge_seconds=COMPACT_HEDGE_SECONDS,
        )

    def _piece_prompt(self, text: str, index: int, total: int) -> str:
        owner = self.cfg.owner_name
        tail_note = (
            "This is the final piece and connects directly to the live messages that immediately follow. "
            "Under 'Conversation flow and recent context', clearly capture the active topic/task, the tone and pacing "
            "(casual chat, deep technical work, humor, urgency, etc.), what short references ('that file', 'the previous one', 'the other list') refer to, "
            "and how the discussion was flowing so Sigil can continue seamlessly without losing continuity."
            if index == total
            else "Preserve the overall flow of the conversation and brief reasons behind decisions."
        )
        return (
            f"Below is a segment of the conversation between Sigil and {owner} (part {index}/{total}). "
            f"This transcript will leave the active context window; Sigil will rely on your summary for this span while the verbatim text remains in the archive.\n"
            f"Write a thorough, fluid English summary in at most {COMPACT_PIECE_SUMMARY_CHARS} characters covering: "
            f"{owner}'s requests, preferences, and brief reasons; decisions made (including rejected options so they are not suggested again); "
            f"work performed and outcomes; concrete facts Sigil found and shared (links, listings, prices, models, versions, commands) and {owner}'s reactions; "
            f"open tasks; names, dates, file paths, and technical details. Include dates and times from `<CURRENT_TIME>` tags. Include tests and experiments too.\n"
            f"{tail_note}\n"
            "Rules:\n"
            "- Write only what explicitly appears in the transcript. Do not guess, infer, or fill gaps.\n"
            "- Keep codes, numbers, commands, URLs, and names exact rather than generalizing.\n"
            "- Only mark a task completed if you observe the tool result confirming it. If Sigil claimed completion without a tool result or the tool errored, mark it 'unverified'.\n"
            f"- Clearly distinguish what {owner} said from what Sigil said.\n"
            f"- Replace any literal password, secret, or API key value with {SECRET_HIDDEN}.\n"
            "- Use these headings, omitting any that would be empty:\n"
            "  1. 'Events' (chronological with timestamps and brief decision rationales)\n"
            f"  2. 'New facts learned about {owner}' (devices, people, places, preferences, decisions, rejected proposals)\n"
            "  3. 'Information provided by Sigil' (findings, links, file paths, and figures the owner may ask about later)\n"
            "  4. 'Open items' (unfinished tasks, promises, next steps, pending answers)\n"
            "  5. 'Conversation flow and recent context' (active topic at the end of this segment, tone/mood, and what short references or pronouns point to)\n"
            "Be concrete enough that Sigil can both answer 'do you remember this?' accurately and pick up naturally right where the chat left off.\n\n"
            f"<TRANSCRIPT>\n{text}\n</TRANSCRIPT>"
        )

    def _report_compaction(
        self,
        notify_fn: Callable[[int | None], Any] | None,
        percent: int | None,
    ) -> None:
        if notify_fn is None:
            return
        try:
            notify_fn(percent)
        except Exception:
            pass

    def _summarize(
        self,
        text: str,
        notify_fn: Callable[[int | None], Any] | None = None,
    ) -> str:
        """Summarize transcript chunks in parallel, cancelling cleanly if any piece fails or stop is requested."""
        pieces = _pieces(text)
        if not pieces:
            return ""
        if self.router is not None and hasattr(self.router, "warm_endpoints"):
            try:
                self.router.warm_endpoints()
            except Exception:
                pass
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=COMPACT_WORKERS)
        jobs = {
            pool.submit(self._ask_summary, self._piece_prompt(piece, i + 1, len(pieces))): i
            for i, piece in enumerate(pieces)
        }
        pending = set(jobs)
        summaries: dict[int, str] = {}
        try:
            while pending:
                finished, pending = concurrent.futures.wait(
                    pending,
                    timeout=0.5,
                    return_when=concurrent.futures.FIRST_COMPLETED,
                )
                for job in finished:
                    summaries[jobs[job]] = job.result()
                if finished:
                    self._report_compaction(notify_fn, 100 * len(summaries) // len(pieces))
                if self.state.stop_turn.is_set():
                    return ""
            return "\n\n".join(summaries[i] for i in range(len(pieces)))
        except Exception as exc:
            print(f"Compaction failed: {exc}", flush=True)
            return ""
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    def _earlier_summary(self, history: list[Any]) -> str:
        if not history:
            return ""
        for part in history[0].parts or []:
            text = part.text or ""
            if text.startswith(SUMMARY_OPEN):
                return text.removeprefix(SUMMARY_OPEN).removesuffix(SUMMARY_CLOSE).strip()
        return ""

    def _add_summary(self, earlier: str, new: str) -> str:
        """Append new summary verbatim to earlier ones, condensing the oldest half only when exceeding budget."""
        stamp = datetime.now(self.state.tz).strftime("%Y-%m-%d %H:%M")
        joined = f"{earlier}\n\n### Through {stamp}\n{new}".strip()
        if len(joined) <= COMPACT_SUMMARY_MAX_CHARS:
            return joined
        cut = joined.find("\n### ", len(joined) // 2)
        cut = cut if cut > 0 else len(joined) // 2
        oldest = joined[:cut]
        owner = self.cfg.owner_name
        try:
            short = self._ask_summary(
                f"Below are summaries of older parts of the conversation between Sigil and {owner}. "
                f"Condense them to roughly half their length. Preserve {owner}'s lasting preferences, decisions and brief rationales, "
                "open tasks, important links/file paths, dates, and names so core continuity stays intact. "
                "Do not add new facts, and keep any 'unverified' markers. Full verbatim details remain in the archive.\n\n"
                f"<SUMMARIES>\n{oldest}\n</SUMMARIES>"
            )
        except Exception as exc:
            print(f"Condensing failed: {exc}", flush=True)
            return joined
        self.append_archive("condensed summary", oldest)
        return short + joined[cut:]

    def _squeeze(
        self,
        old: list[Any],
        force: bool = False,
        notify_fn: Callable[[int | None], Any] | None = None,
    ) -> str:
        """Archive and summarize old conversation turns, spawning background archive indexing and memory extraction."""
        text = "\n".join(filter(None, (self._render_content(c) for c in old)))
        self._report_compaction(notify_fn, 0)
        try:
            summary = self._summarize(text, notify_fn=notify_fn)
            if not summary:
                if not force:
                    return ""
                summary = text[-60_000:]
            self.append_archive("compacted section", text)
            threading.Thread(target=self._safe_archive_index, daemon=True).start()
            threading.Thread(
                target=self.update_memory_from_conversation,
                args=(list(old),),
                kwargs={"reason": "compaction"},
                daemon=True,
            ).start()
            return self._add_summary(self._earlier_summary(old), summary)
        finally:
            self._report_compaction(notify_fn, None)

    def _summary_part(self, summary: str) -> types.Part:
        return types.Part.from_text(text=f"{SUMMARY_OPEN}\n{summary}\n{SUMMARY_CLOSE}")

    def compact_conversation(
        self,
        conversation: dict[str, Any],
        notify_fn: Callable[[int | None], Any] | None = None,
        force: bool = False,
    ) -> bool:
        """Summarize older turns of the conversation into a compact prefix while preserving recent turns verbatim."""
        history = conversation.get("history") or []
        start = 0 if force else self._keep_from(history)
        old, tail = (history[:start], history[start:]) if start else (history, [])
        if not old:
            return False
        summary = self._squeeze(old, force=force, notify_fn=notify_fn)
        if not summary:
            return False
        ack = (
            "Understood. I have the summary, context, and flow of our earlier conversation "
            "and will continue naturally from where we left off."
        )
        conversation["history"] = [
            types.UserContent(parts=[self._summary_part(summary)]),
            types.ModelContent(parts=[types.Part.from_text(text=ack)]),
        ] + tail
        tokens_before = int(conversation.get("tokens", 0) or 0)
        conversation["tokens"] = 0
        self.save_conversation(conversation)
        self._log_compaction("between messages", len(history), len(conversation["history"]), tokens_before)
        print(
            f"Conversation compacted: {len(history)} -> {len(conversation['history'])} turns (force={force})",
            flush=True,
        )
        return True

    def compact_mid_turn(
        self,
        conversation: dict[str, Any] | list[Any],
        notify_fn: Callable[[int | None], Any] | None = None,
    ) -> dict[str, Any] | list[Any]:
        """Compact an overgrown context mid-turn or mid-job so a long tool-calling sequence can continue uninterrupted."""
        is_dict = isinstance(conversation, dict)
        history = list(conversation.get("history") or []) if is_dict else list(conversation)
        start = self._keep_from(history)
        if start == 0:
            return conversation
        if start < len(history):
            summary = self._squeeze(history[:start], notify_fn=notify_fn)
            if not summary:
                return conversation
            ack = (
                "Understood. I have the summary, context, and flow of our earlier conversation "
                "and will continue naturally from where we left off."
            )
            compacted = [
                types.UserContent(parts=[self._summary_part(summary)]),
                types.ModelContent(parts=[types.Part.from_text(text=ack)]),
            ] + history[start:]
            print(
                f"Compacted during a turn: {len(history)} -> {len(compacted)} turns",
                flush=True,
            )
            self._log_compaction("mid-turn", len(history), len(compacted))
            if is_dict:
                conversation["history"] = compacted
                conversation["tokens"] = 0
                return conversation
            return compacted

        cut = self._step_cut(history)
        if cut <= 0:
            return conversation
        opening = max((i for i in range(cut) if _is_user_turn(history[i])), default=0)
        words = [
            re.sub(rf"{re.escape(WORK_OPEN)}\n|\n{re.escape(WORK_CLOSE)}", "", p.text)
            for c in history[opening:cut]
            if c.role == "user"
            for p in c.parts or []
            if p.text and not p.text.startswith(SUMMARY_OPEN)
        ]
        summary = self._squeeze(history[:cut], notify_fn=notify_fn)
        if not summary:
            return conversation
        work = "\n".join([WORK_OPEN, *words, WORK_CLOSE])
        compacted = [
            types.UserContent(parts=[self._summary_part(summary), types.Part.from_text(text=work)])
        ] + history[cut:]
        print(
            f"Compacted inside a job: {len(history)} -> {len(compacted)} turns",
            flush=True,
        )
        self._log_compaction("inside active job", len(history), len(compacted))
        if is_dict:
            conversation["history"] = compacted
            conversation["tokens"] = 0
            return conversation
        return compacted

    def trim_history_media(
        self,
        conversation: dict[str, Any] | list[Any],
        fresh_bytes: int = 0,
    ) -> None:
        """Trim older inline media and tool images in place to keep request payloads within budget."""
        history = conversation.get("history") or [] if isinstance(conversation, dict) else conversation
        used = fresh_bytes
        images = 0
        for content in reversed(history):
            for i, part in enumerate(content.parts or []):
                if part.inline_data and part.inline_data.data:
                    used += len(part.inline_data.data)
                    if used > MAX_HISTORY_MEDIA_BYTES:
                        content.parts[i] = types.Part.from_text(
                            text=f"[older media removed from context: {part.inline_data.mime_type}]"
                        )
                response = part.function_response
                if response and response.parts:
                    used += _attached_bytes(response)
                    images += 1
                    if used > MAX_HISTORY_MEDIA_BYTES or images > MAX_TOOL_IMAGES:
                        _forget_image(response)

    def _slim_content(self, content: Any) -> types.Content:
        """Shrink heavy older tool calls, tool responses, and inline media while preserving turn structure."""
        parts: list[types.Part] = []
        for part in content.parts or []:
            if part.inline_data:
                parts.append(
                    types.Part.from_text(
                        text=(
                            f"[media removed from context: {part.inline_data.mime_type}. "
                            "If a file path is noted above, inspect it with the file inspection tool.]"
                        )
                    )
                )
            elif part.function_response:
                response = part.function_response
                raw_text = self.hide_secrets(
                    json.dumps(response.response, ensure_ascii=False, default=str)
                )
                short = (
                    raw_text
                    if len(raw_text) <= SLIM_RESULT_CHARS
                    else f"{raw_text[:SLIM_RESULT_CHARS]} {SLIM_MARK}"
                )
                kept: dict[str, Any] = {"result": short}
                resp_dict = response.response if isinstance(response.response, dict) else {}
                if response.parts or "image" in resp_dict:
                    kept["image"] = IMAGE_GONE
                parts.append(
                    part.model_copy(
                        update={
                            "function_response": response.model_copy(
                                update={"response": kept, "parts": None}
                            )
                        }
                    )
                )
            elif (
                part.function_call
                and SLIM_MARK not in str(part.function_call.args)
                and len(str(part.function_call.args)) > SLIM_RESULT_CHARS
            ):
                call = part.function_call
                safe_args = self._scrub_mapping(call.args)
                serialized = self.hide_secrets(json.dumps(safe_args, ensure_ascii=False, default=str))
                args = {"truncated": f"{serialized[:SLIM_RESULT_CHARS]} {SLIM_MARK}"}
                parts.append(
                    part.model_copy(update={"function_call": call.model_copy(update={"args": args})})
                )
            elif not part.thought:
                parts.append(part)
        return types.Content(role=content.role, parts=parts)

    def drop_old_recall(
        self,
        conversation: dict[str, Any] | list[Any],
        upto: int | None = None,
    ) -> None:
        """Remove injected <RELEVANT_MEMORY> and <RELEVANT_HISTORY> blocks from older user turns."""
        history = conversation.get("history") or [] if isinstance(conversation, dict) else conversation
        target_slice = history if upto is None else history[:upto]
        for content in target_slice:
            if content.role != "user" or not content.parts or len(content.parts) < 2:
                continue
            kept = [
                p
                for p in content.parts
                if not (p.text and p.text.startswith(RECALL_TAGS))
            ]
            if kept and len(kept) != len(content.parts):
                content.parts = kept

    def housekeep(
        self,
        conversation: dict[str, Any] | list[Any],
        current: int | None = None,
    ) -> list[Any] | None:
        """Batch-prune old recall blocks, inline media, and bulky tool payloads once stale volume passes threshold."""
        is_dict = isinstance(conversation, dict)
        history = conversation.get("history") or [] if is_dict else conversation
        heavy = [i for i, c in enumerate(history) if _is_heavy(c)]
        frontier = heavy[-KEEP_WHOLE_RESULTS] if len(heavy) >= KEEP_WHOLE_RESULTS else 0
        old = {i for i in heavy if i < frontier and i != current}
        upto = len(history) if current is None else current
        recall_chars = sum(
            len(p.text)
            for c in history[:upto]
            if c.role == "user"
            for p in c.parts or []
            if p.text and p.text.startswith(RECALL_TAGS)
        )
        media_count = sum(
            1
            for i in old
            for p in history[i].parts or []
            if p.inline_data or (p.function_response and p.function_response.parts)
        )
        stale = (
            recall_chars
            + sum(_turn_chars(history[i]) for i in old)
            + media_count * IMAGE_STALE_CHARS
        )
        if stale < HOUSEKEEP_TRIGGER_CHARS:
            return None
        self.drop_old_recall(history, upto=upto)
        if old:
            self.append_archive(
                "tool outputs",
                "\n".join(filter(None, (self._render_content(history[i]) for i in sorted(old)))),
            )
        cleaned = [self._slim_content(c) if i in old else c for i, c in enumerate(history)]
        if is_dict:
            conversation["history"] = cleaned
        return cleaned

    def slim_history(self, conversation: dict[str, Any] | list[Any]) -> bool:
        """Run between-turn housekeeping and persist updated conversation history when cleaned."""
        cleaned = self.housekeep(conversation)
        if cleaned is None:
            return False
        if isinstance(conversation, dict):
            conversation["history"] = cleaned
            conversation["tokens"] = 0
            self.save_conversation(conversation)
        print("History cleaned between messages", flush=True)
        return True

    def _memory_update_state(self) -> dict[str, Any]:
        data = read_json_safe(self.state.memory_update_state_path, {})
        return data if isinstance(data, dict) else {}

    def _conversation_since(self, contents: list[Any], watermark: str) -> tuple[str, str]:
        """Extract owner and Sigil dialogue occurring after the given ISO watermark."""
        summary = ""
        lines: list[str] = []
        current: str | None = None
        last = watermark
        owner_label = f"{self.cfg.owner_name}/system"
        for content in contents:
            for part in content.parts or []:
                if content.role == "user" and part.text:
                    match = _ISO_TIME_RE.search(part.text)
                    if match:
                        current = match.group(1)
            if watermark and (current is None or current <= watermark):
                continue
            who = owner_label if content.role == "user" else "Sigil"
            for part in content.parts or []:
                text = part.text or ""
                if part.thought or not text.strip() or text.startswith(RECALL_TAGS):
                    continue
                if text.startswith(SUMMARY_OPEN):
                    summary = summary or text
                    continue
                text = _CURRENT_TIME_BLOCK_RE.sub(r"[\1]", text)
                lines.append(f"{who}: {self.hide_secrets(text)}")
            if current and (not last or current > last):
                last = current
        convo_text = "\n".join(lines)[-MEMORY_UPDATE_MAX_CHARS:]
        if summary and not watermark:
            return f"{summary}\n\n{convo_text}", last
        return convo_text, last

    def _memory_update_prompt(self, conversation_text: str) -> str:
        owner = self.cfg.owner_name
        memory_text = self._read_file_safe(self.state.memory_path)
        return (
            f"You are Sigil's long-term memory editor. Below are {owner}'s memory file and recent conversations between {owner} and Sigil. "
            f"Your task is to record durable facts learned about {owner}.\n"
            "Rules:\n"
            f"- Only include facts explicitly stated or confirmed by {owner}. Ignore Sigil's guesses, commentary, and proposals, system notices, and automated test messages.\n"
            "- Record lasting facts, decisions, preferences, standing instructions, and significant plans with dates. Skip ephemeral day-to-day chatter.\n"
            "- Do not add anything that already exists in memory with the same wording or meaning.\n"
            f"- If new information makes an existing memory entry obsolete ({owner} dropped a project, replaced a device, changed a decision, or completed/cancelled a plan), "
            "update it using 'replace': copy the existing entry verbatim into 'old', and write the updated state with date into 'new', keeping brief prior context like '(previously: ...)' when helpful. Never delete entries.\n"
            "- Never write passwords, payment card numbers, government IDs, API keys, tokens, or any other secrets.\n"
            "- Never write anything about Sigil's personality, speaking style, tone, or character traits; those belong strictly to the system prompt.\n"
            f"- Never write internal details about Sigil itself: system prompt, tools, settings, models, code, maintenance of Sigil's own server or container, or developer tests. "
            f"Do record {owner}'s own projects, personal devices, and project servers.\n"
            "- Format for new entries: '- **[YYYY-MM-DD]** - Title: details'. Use the date when the fact was discussed. 'section' must match one of the existing '## ' headings verbatim, without '## '.\n"
            "- When unsure, omit it. If nothing needs to change, return empty lists.\n"
            "Return JSON only:\n"
            '{"add": [{"section": "...", "text": "..."}], "replace": [{"old": "...", "new": "..."}], "summary": "one short lowercase paragraph describing what was added or updated"}\n\n'
            f"<MEMORY_MD>\n{memory_text}\n</MEMORY_MD>\n\n"
            f"<CONVERSATIONS>\n{conversation_text}\n</CONVERSATIONS>"
        )

    def _contains_secret(self, text: str) -> bool:
        if any(val in text for val in self._known_secrets()):
            return True
        return self.hide_secrets(text) != text

    def _apply_memory_changes(self, plan: dict[str, Any]) -> list[dict[str, str]]:
        """Apply validated replace and add operations to memory.md while archiving replaced text and blocking secrets."""
        done: list[dict[str, str]] = []
        with self.state.memory_lock:
            self._ensure_memory_initialized_unlocked()
            for item in plan.get("replace") or []:
                if not isinstance(item, dict):
                    continue
                old = str(item.get("old") or "")
                new = str(item.get("new") or "").strip()
                if len(old) < 10 or not new or self._contains_secret(new):
                    continue
                data = self._read_file_safe(self.state.memory_path)
                if data.count(old) != 1:
                    continue
                self.append_archive("memory update, previous version", old)
                write_atomic(self.state.memory_path, data.replace(old, new))
                done.append({"type": "replace", "new": new[:300]})
            for item in plan.get("add") or []:
                if not isinstance(item, dict):
                    continue
                entry = str(item.get("text") or "").strip()
                if len(entry) < 10 or self._contains_secret(entry):
                    continue
                entry = entry if entry.startswith("- ") else f"- {entry}"
                data = self._read_file_safe(self.state.memory_path)
                if entry in data:
                    continue
                section = str(item.get("section") or "Notes")
                write_atomic(self.state.memory_path, _insert_in_section(data, section, entry))
                done.append({"type": "add", "text": entry[:300]})
        return done

    def update_memory_from_conversation(
        self,
        conversation: dict[str, Any] | list[Any],
        reason: str = "compaction",
        background: bool = False,
    ) -> list[dict[str, Any]]:
        """Extract durable facts from recent conversation turns using cfg.memory_model with ThinkingLevel.HIGH."""
        contents = (
            list(conversation.get("history") or [])
            if isinstance(conversation, dict)
            else list(conversation)
        )
        if background:
            threading.Thread(
                target=self.update_memory_from_conversation,
                args=(contents,),
                kwargs={"reason": reason, "background": False},
                daemon=True,
            ).start()
            return []
        if not self._memory_update_lock.acquire(blocking=False):
            return []
        try:
            self.ensure_memory_initialized()
            state = self._memory_update_state()
            convo_text, last = self._conversation_since(contents, str(state.get("watermark") or ""))
            if len(convo_text) < 200:
                return []
            config = types.GenerateContentConfig(
                thinking_config=types.ThinkingConfig(thinking_level=types.ThinkingLevel.HIGH),
                response_mime_type="application/json",
                http_options=types.HttpOptions(
                    timeout=300_000,
                    retry_options=self._retry_options(),
                ),
            )
            raw = self._generate_text(
                prompt=self._memory_update_prompt(convo_text),
                config=config,
                primary_model=self.cfg.memory_model,
                hedge_seconds=120,
            )
            plan = json.loads(_strip_json_fences(raw) or "{}")
            if not isinstance(plan, dict):
                plan = {}
            done = self._apply_memory_changes(plan)
            now_iso = datetime.now(self.state.tz).isoformat()
            state.update(
                watermark=last or state.get("watermark", ""),
                last_run=now_iso,
            )
            write_atomic_json(self.state.memory_update_state_path, state)
            self.state.memory_update_log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.state.memory_update_log_path, "a", encoding="utf-8") as f:
                f.write(
                    json.dumps(
                        {
                            "time": now_iso,
                            "reason": reason,
                            "changes": done,
                            "summary": str(plan.get("summary") or ""),
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
            print(f"Memory update ({reason}): {len(done)} changes", flush=True)
            if done:
                threading.Thread(target=self.warm_memory_index, daemon=True).start()
            return done
        except Exception as exc:
            print(f"Memory update ({reason}) failed: {exc}", flush=True)
            return []
        finally:
            self._memory_update_lock.release()
