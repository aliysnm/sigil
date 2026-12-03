from __future__ import annotations

import concurrent.futures
import hashlib
import logging
import queue
import random
import re
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import httpx
from google import genai
from google.genai import errors, types

from sigil.config import SigilConfig
from sigil.state import RuntimeState, read_json_safe, write_atomic

try:
    from google.genai import _transformers as _genai_transformers
except ImportError:
    _genai_transformers = None

logger = logging.getLogger("sigil.providers")

AISTUDIO_ENDPOINT_PREFIX = "ai-studio:"

MODEL_RETRY_ATTEMPTS = 2
SDK_RETRY_STATUS_CODES = (408, 500, 502)
RETRY_STATUS_CODES = (408, 429, 500, 502, 503, 504)

MODEL_REQUEST_TIMEOUT_MS = 180_000
SLOW_ROUND_TIMEOUT_MS = 300_000
AISTUDIO_REQUEST_TIMEOUT_MS = 120_000
PROBE_TIMEOUT_MS = 15_000

HEDGE_AFTER_SECONDS = 25.0
QUOTA_COOLDOWN_SECONDS = 300.0
NOT_FOUND_COOLDOWN_SECONDS = 1800.0
FALLBACK_RECOVERY_INTERVAL = 600.0
BACKUP_MODEL_PROBE_INTERVAL = 600.0
API_KEY_RPM_COOLDOWN_SECONDS = 90.0
API_KEY_RPD_COOLDOWN_SECONDS = 21_600.0
API_KEY_AUTH_COOLDOWN_SECONDS = 1800.0
FALLBACK_EVENT_MIN_INTERVAL = 300.0

VERTEX_PROBE_MESSAGE_INTERVAL = 4
IN_TURN_SILENT_WAIT_ROUNDS = (15, 30, 45)
MALFORMED_RETRIES = 2
EXPLICIT_CACHE_TTL = 3600

EMPTY_THOUGHT_SIGNATURE_MAX_BYTES = 160
SKIP_THOUGHT_SIGNATURE = b"skip_thought_signature_validator"

ALL_PROVIDERS_EXHAUSTED_MESSAGE = (
    "All configured LLM providers and backup API keys are temporarily unavailable or rate-limited. "
    "Send /retry once quotas reset or billing is restored to test all providers again."
)

_PROVIDER_STATUS_TAG_RE = re.compile(
    r"\s*<api_provider_status>.*?</api_provider_status>\s*",
    re.DOTALL,
)


class AllProvidersExhausted(Exception):
    """Raised when the primary provider and all fallback models or backup keys fail."""


class StoppedWaiting(Exception):
    """Raised when the active turn is interrupted while waiting on a model call."""


def strip_empty_thought_signatures(contents: list) -> int:
    """Sanitize short or empty thought_signature bytes from non-thinking model turns.

    Preserves genuine thinking signatures longer than 160 bytes and existing skip
    sentinels. Function-call parts receive the skip sentinel so downstream Gemini
    validation succeeds, while other parts have the empty signature cleared to None.
    Mutates contents in place and returns the count of sanitized parts.
    """
    cleaned = 0
    for content in contents or []:
        if getattr(content, "role", None) != "model":
            continue
        for part in getattr(content, "parts", None) or []:
            sig = getattr(part, "thought_signature", None)
            if (
                isinstance(sig, (bytes, bytearray))
                and 0 < len(sig) <= EMPTY_THOUGHT_SIGNATURE_MAX_BYTES
                and bytes(sig) != SKIP_THOUGHT_SIGNATURE
            ):
                if getattr(part, "function_call", None):
                    part.thought_signature = SKIP_THOUGHT_SIGNATURE
                else:
                    part.thought_signature = None
                cleaned += 1
    return cleaned


def _retry_options() -> types.HttpRetryOptions:
    """Build brief SDK retry options covering only transient 408, 500, and 502 errors."""
    return types.HttpRetryOptions(
        attempts=MODEL_RETRY_ATTEMPTS,
        initial_delay=1,
        max_delay=3,
        exp_base=2,
        http_status_codes=list(SDK_RETRY_STATUS_CODES),
    )


def _is_429(err: Exception) -> bool:
    if isinstance(err, errors.APIError):
        if err.code == 429:
            return True
        if "RESOURCE_EXHAUSTED" in str(err).upper():
            return True
    return False


def _is_not_found(err: Exception) -> bool:
    return isinstance(err, errors.APIError) and err.code == 404


def _is_retryable(err: Exception) -> bool:
    return isinstance(err, httpx.TransportError) or (
        isinstance(err, errors.APIError) and (err.code in RETRY_STATUS_CODES or _is_429(err))
    )


def _is_vertex_credit_exhausted(err: Exception) -> bool:
    """Detect Vertex AI billing or authorization errors (403) separately from 429 load."""
    return isinstance(err, errors.APIError) and err.code == 403


def _is_aistudio_key_exhausted(err: Exception) -> bool:
    """Detect authorization, billing (401/403), or quota (429) errors on an API key."""
    return isinstance(err, errors.APIError) and (err.code in (401, 403) or _is_429(err))


def _key_quota_cooldown_seconds(err: Exception) -> float:
    text = str(err or "").lower()
    if "perday" in text or "generaterequestsperday" in text:
        return API_KEY_RPD_COOLDOWN_SECONDS
    return API_KEY_RPM_COOLDOWN_SECONDS


def _is_zero_quota(err: Exception) -> bool:
    if not _is_429(err):
        return False
    text = str(err or "").lower()
    return "limit: 0" in text or "'quotavalue': '0'" in text or '"quotavalue": "0"' in text


def _is_malformed(resp: Any) -> bool:
    candidates = getattr(resp, "candidates", None)
    return bool(candidates) and "MALFORMED" in str(candidates[0].finish_reason)


def _has_media(parts: Any) -> bool:
    if not parts:
        return False
    items = parts if isinstance(parts, (list, tuple)) else [parts]
    for part in items:
        if isinstance(part, (bytes, bytearray)):
            return True
        if isinstance(part, dict) and (part.get("inline_data") or part.get("file_data")):
            return True
        if getattr(part, "inline_data", None) is not None or getattr(part, "file_data", None) is not None:
            return True
        if type(part).__module__.startswith("PIL."):
            return True
    return False


class ProviderRouter:
    """Routes Gemini requests across Google AI Studio keys or multi-region Vertex AI.

    Supports both primary Google AI Studio mode (primary key plus backup key pool with
    per-model-and-key RPM/RPD cooldowns and per-key 401/403 cooldowns) and primary Vertex AI
    mode (multi-region hedged requests, persisted fastest endpoint, automatic failover to
    backup AI Studio keys on Vertex 403 errors, and silent periodic recovery probes).
    """

    def __init__(
        self,
        cfg: SigilConfig,
        state: RuntimeState,
        *,
        explicit_cache: bool = False,
        core_prefix_provider: Callable[[], list[str]] | None = None,
        system_instruction_builder: Callable[[str | None], str] | None = None,
    ) -> None:
        self.cfg = cfg
        self.state = state
        self.primary_mode: str = (
            "vertex" if (cfg.llm_primary_mode or "").strip().lower() == "vertex" else "aistudio"
        )

        self.primary_model: str = cfg.primary_model
        self.fallback_models: tuple[str, ...] = tuple(m for m in cfg.fallback_models if m)
        self.memory_model: str = cfg.memory_model
        self.embedding_model: str = cfg.embedding_model
        self.extra_backup_models: tuple[str, ...] = (
            (cfg.memory_model,)
            if cfg.memory_model
            and cfg.memory_model != cfg.primary_model
            and cfg.memory_model not in self.fallback_models
            else ()
        )

        self._endpoint_lock = threading.Lock()
        self._endpoints: list[str] = self._load_saved_endpoints()

        self._clients_lock = threading.Lock()
        self._vertex_clients: dict[str, genai.Client] = {}
        self._aistudio_clients: dict[tuple[int, str], genai.Client] = {}

        self._provider_lock = threading.Lock()
        self._active_provider: str = "vertex" if self.primary_mode == "vertex" else "aistudio"
        self._active_key_index: int = 0
        self._last_working_key_index: int | None = None
        self._backup_message_counter: int = 0
        self._last_checked_turn_number: int = -1
        self._key_auth_cooldowns: dict[int, float] = {}
        self._key_model_cooldowns: dict[tuple[str, int], float] = {}

        self._cooldown_lock = threading.Lock()
        self._vertex_cooldowns: dict[tuple[str, str], float] = {}

        self._active_model_lock = threading.Lock()
        self._active_model: str = self.primary_model
        self._fallback_since: float = 0.0
        self._fallback_last_check: float = 0.0
        self._recovery_wake = threading.Event()
        self._recovery_thread_lock = threading.Lock()
        self._recovery_thread: threading.Thread | None = None

        self._last_fallback_log_at: float = 0.0
        self._last_provider_event_at: float = 0.0

        self._explicit_cache: bool = bool(explicit_cache or cfg.extra.get("explicit_cache", False))
        self._cache_lock = threading.Lock()
        self._caches: dict[str, dict[str, Any]] = {}
        self._core_prefix_provider = core_prefix_provider
        self._system_instruction_builder = system_instruction_builder

    def set_core_prefix_provider(self, provider: Callable[[], list[str]] | None) -> None:
        self._core_prefix_provider = provider

    def set_system_instruction_builder(self, builder: Callable[[str | None], str] | None) -> None:
        self._system_instruction_builder = builder

    def _stop_requested(self) -> bool:
        return bool(self.state.stop_turn.is_set())

    def _backup_keys_file_path(self) -> Path:
        return self.cfg.secrets_dir / "backup_api_keys.json"

    def _load_saved_endpoints(self) -> list[str]:
        """Keep the fastest previously answering Vertex endpoint first across restarts."""
        raw_order = [self.cfg.vertex_location, *self.cfg.vertex_backup_locations]
        order: list[str] = []
        for loc in raw_order:
            cleaned = (loc or "").strip()
            if cleaned and cleaned not in order:
                order.append(cleaned)
        if not order:
            order = ["global"]
        try:
            saved = self.state.endpoint_path.read_text(encoding="utf-8").strip()
        except OSError:
            return order
        if not saved or saved not in order:
            return order
        return sorted(order, key=lambda location: location != saved)

    def _default_vertex_endpoint(self) -> str:
        with self._endpoint_lock:
            return self._endpoints[0] if self._endpoints else (self.cfg.vertex_location or "global")

    def _make_default_endpoint(self, location: str) -> None:
        with self._endpoint_lock:
            if location in self._endpoints and location != self._endpoints[0]:
                logger.info("Default Vertex endpoint updated to %s", location)
                self._endpoints.remove(location)
                self._endpoints.insert(0, location)
                try:
                    write_atomic(self.state.endpoint_path, location)
                except OSError as err:
                    logger.warning("Failed to persist preferred endpoint %s: %s", location, err)

    def _next_endpoint(self) -> None:
        """Rotate an unresponsive Vertex endpoint to the back of the list."""
        with self._endpoint_lock:
            if len(self._endpoints) > 1:
                self._endpoints.append(self._endpoints.pop(0))

    def _model_locations(self, model: str) -> list[str]:
        with self._endpoint_lock:
            return list(self._endpoints)

    def _load_aistudio_keys(self) -> list[dict[str, Any]]:
        """Assemble configured Google AI Studio keys from config and optional secrets JSON."""
        entries: list[dict[str, Any]] = []
        seen: set[str] = set()

        def add_key(name: str, key: str, is_primary: bool = False) -> None:
            cleaned = (key or "").strip()
            if not cleaned or cleaned in seen:
                return
            seen.add(cleaned)
            entries.append({"name": name, "key": cleaned, "is_primary": is_primary})

        if self.primary_mode == "aistudio":
            if self.cfg.gemini_api_key:
                add_key("primary", self.cfg.gemini_api_key, is_primary=True)
            backup_num = 1
            for key in self.cfg.gemini_backup_api_keys:
                before = len(entries)
                add_key(f"backup-{backup_num}", key, is_primary=False)
                if len(entries) > before:
                    backup_num += 1
        else:
            backup_num = 1
            for key in self.cfg.all_api_keys:
                before = len(entries)
                add_key(f"backup-{backup_num}", key, is_primary=False)
                if len(entries) > before:
                    backup_num += 1

        file_data = read_json_safe(self._backup_keys_file_path(), default=None)
        raw_list: Any = []
        if isinstance(file_data, dict):
            raw_list = file_data.get("keys") or []
        elif isinstance(file_data, list):
            raw_list = file_data

        for i, item in enumerate(raw_list or []):
            if isinstance(item, str) and item.strip():
                add_key(f"backup-file-{i + 1}", item.strip(), is_primary=False)
            elif isinstance(item, dict):
                val = str(item.get("key") or "").strip()
                if val:
                    name = str(item.get("name") or f"backup-file-{i + 1}").strip()
                    add_key(name, val, is_primary=False)

        return entries

    def _resolve_aistudio_index(self, endpoint_name: str) -> int:
        part = endpoint_name[len(AISTUDIO_ENDPOINT_PREFIX):]
        keys = self._load_aistudio_keys()
        for i, entry in enumerate(keys):
            if entry["name"] == part:
                return i
        if part.isdigit():
            return int(part)
        with self._provider_lock:
            return self._active_key_index

    def _new_vertex_client(self, location: str) -> genai.Client:
        return genai.Client(
            vertexai=True,
            project=self.cfg.vertex_project_id or None,
            location=location,
            http_options=types.HttpOptions(
                retry_options=_retry_options(),
                timeout=MODEL_REQUEST_TIMEOUT_MS,
            ),
        )

    def _new_aistudio_client(self, api_key: str) -> genai.Client:
        return genai.Client(
            api_key=api_key,
            http_options=types.HttpOptions(
                retry_options=_retry_options(),
                timeout=MODEL_REQUEST_TIMEOUT_MS,
            ),
        )

    def _vertex_client(self, location: str | None = None) -> genai.Client:
        target = location or self._default_vertex_endpoint()
        with self._clients_lock:
            if target not in self._vertex_clients:
                self._vertex_clients[target] = self._new_vertex_client(target)
            return self._vertex_clients[target]

    def _aistudio_client(self, index: int | None = None) -> genai.Client:
        keys = self._load_aistudio_keys()
        if not keys:
            raise RuntimeError("No Google AI Studio API keys are configured.")
        with self._provider_lock:
            chosen = (self._active_key_index if index is None else index) % len(keys)
        api_key = keys[chosen]["key"]
        digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:16]
        cache_key = (chosen, digest)
        with self._clients_lock:
            if cache_key not in self._aistudio_clients:
                self._aistudio_clients[cache_key] = self._new_aistudio_client(api_key)
            return self._aistudio_clients[cache_key]

    def get_client(self, location: str | None = None) -> genai.Client:
        """Return a cached GenAI client for the active provider, Vertex region, or AI Studio key."""
        if isinstance(location, str) and location.startswith(AISTUDIO_ENDPOINT_PREFIX):
            return self._aistudio_client(self._resolve_aistudio_index(location))
        if self.primary_mode == "aistudio":
            if location is None:
                return self._aistudio_client()
            idx = self._resolve_aistudio_index(f"{AISTUDIO_ENDPOINT_PREFIX}{location}")
            return self._aistudio_client(idx)
        if location is None and self.in_backup_mode():
            return self._aistudio_client()
        return self._vertex_client(location)

    def embed_client(self) -> genai.Client:
        """Return a ready GenAI client suitable for embedding calls."""
        if self.primary_mode == "aistudio" or self.in_backup_mode():
            indices = self._ordered_key_indices(ignore_cooldown=False, model=self.embedding_model)
            if indices:
                return self._aistudio_client(indices[0])
            return self._aistudio_client()
        return self._vertex_client(None)

    def active_model(self) -> str:
        """Return the currently active primary or fallback chat model."""
        with self._active_model_lock:
            return self._active_model

    def in_backup_mode(self) -> bool:
        """Return True when running on failover backup API keys rather than the primary route."""
        with self._provider_lock:
            if self.primary_mode == "vertex":
                return self._active_provider == "backup"
            return bool(self.cfg.gemini_api_key) and self._active_key_index != 0

    def provider_status(self, endpoint_name: str | None = None) -> dict[str, Any]:
        """Return structured status metadata for the active provider and key rotation state."""
        keys = self._load_aistudio_keys()
        with self._provider_lock:
            provider = self._active_provider
            idx = self._active_key_index
            counter = self._backup_message_counter
        vertex_endpoint = self._default_vertex_endpoint() if self.primary_mode == "vertex" else ""
        total = len(keys)
        if isinstance(endpoint_name, str) and endpoint_name.startswith(AISTUDIO_ENDPOINT_PREFIX) and total > 0:
            provider = "backup" if self.primary_mode == "vertex" else "aistudio"
            idx = self._resolve_aistudio_index(endpoint_name) % total
        if total > 0:
            idx = idx % total
            key_name = keys[idx]["name"]
        else:
            idx = 0
            key_name = ""
        is_backup = (
            provider == "backup"
            if self.primary_mode == "vertex"
            else (bool(self.cfg.gemini_api_key) and idx != 0)
        )
        return {
            "primary_mode": self.primary_mode,
            "provider": provider,
            "in_backup_mode": is_backup,
            "active_model": self.active_model(),
            "vertex_endpoint": vertex_endpoint,
            "key_index": idx,
            "key_position": (idx + 1) if total else 0,
            "key_total": total,
            "key_name": key_name,
            "message_counter": counter,
        }

    def provider_status_block(self, endpoint_name: str | None = None) -> str:
        """Build an XML status block injected into the system prompt when running in backup mode."""
        status = self.provider_status(endpoint_name=endpoint_name)
        if not status["in_backup_mode"]:
            return ""
        name = status["key_name"] or "backup"
        pos = status["key_position"]
        total = status["key_total"]
        if self.primary_mode == "vertex":
            return (
                "<api_provider_status>\n"
                f"Active API provider: Backup Google AI Studio API key ({name}, {pos}/{total}).\n"
                "The primary Vertex AI connection returned a billing or authorization error (403), "
                "so the system automatically failed over to a backup API key.\n"
                f"Every {VERTEX_PROBE_MESSAGE_INTERVAL} messages, the system silently probes Vertex AI "
                "and restores it automatically once available.\n"
                "Backup API keys typically have stricter per-minute and per-day quotas; avoid redundant tool calls "
                "and clearly tell the user if asked which API provider is currently active.\n"
                "</api_provider_status>"
            )
        return (
            "<api_provider_status>\n"
            f"Active API provider: Backup Google AI Studio API key ({name}, {pos}/{total}).\n"
            "The primary Google AI Studio API key temporarily hit a quota or authorization limit, "
            "so the system automatically rotated to a backup API key.\n"
            f"Every {VERTEX_PROBE_MESSAGE_INTERVAL} messages, the system checks whether the primary key "
            "has recovered and restores it automatically.\n"
            "Backup API keys may have stricter per-minute and per-day quotas; avoid redundant tool calls "
            "and clearly tell the user if asked which API provider is currently active.\n"
            "</api_provider_status>"
        )

    def is_retry_command(self, text: str) -> bool:
        """Return True if user input is a manual provider retry command such as /retry."""
        cleaned = (text or "").strip().casefold().lstrip("/")
        if "@" in cleaned:
            cleaned = cleaned.split("@", 1)[0]
        compact = re.sub(r"[\s_-]+", "", cleaned)
        return compact in {"retry", "retryproviders", "retryall"}

    def _log_provider_event(self, level: int, message: str, throttle: bool = True) -> None:
        now = time.time()
        if throttle and now - self._last_provider_event_at < FALLBACK_EVENT_MIN_INTERVAL:
            return
        self._last_provider_event_at = now
        logger.log(level, "%s", message)

    def _log_fallback_event(self, primary: str, backup: str, location: str, err: Exception) -> None:
        now = time.time()
        if now - self._last_fallback_log_at < FALLBACK_EVENT_MIN_INTERVAL:
            return
        self._last_fallback_log_at = now
        code = getattr(err, "code", type(err).__name__)
        logger.warning(
            "Model fallback (%s): temporarily using %s (%s) instead of %s",
            code,
            backup,
            location,
            primary,
        )

    def _log_fallback_recovery(self, model: str, location: str) -> None:
        logger.info("Model recovery: %s (%s) is healthy again, restored as default model.", model, location)

    def _key_in_cooldown(self, index: int, model: str | None = None) -> bool:
        now = time.time()
        with self._provider_lock:
            auth_until = self._key_auth_cooldowns.get(index, 0.0)
            if auth_until > now:
                return True
            if auth_until:
                self._key_auth_cooldowns.pop(index, None)
            if model:
                mk = (model, index)
                model_until = self._key_model_cooldowns.get(mk, 0.0)
                if model_until > now:
                    return True
                if model_until:
                    self._key_model_cooldowns.pop(mk, None)
            return False

    def _cooldown_key(self, index: int, seconds: float, model: str | None = None) -> None:
        until = time.time() + seconds
        with self._provider_lock:
            if model:
                self._key_model_cooldowns[(model, index)] = until
            else:
                self._key_auth_cooldowns[index] = until

    def _clear_key_cooldowns(self, index: int | None = None, model: str | None = None) -> None:
        with self._provider_lock:
            if index is None and model is None:
                self._key_auth_cooldowns.clear()
                self._key_model_cooldowns.clear()
            elif model is not None and index is not None:
                self._key_model_cooldowns.pop((model, index), None)
            elif index is not None:
                self._key_auth_cooldowns.pop(index, None)
                for mk in [k for k in self._key_model_cooldowns if k[1] == index]:
                    self._key_model_cooldowns.pop(mk, None)

    def _ordered_key_indices(
        self,
        ignore_cooldown: bool = False,
        start: int | None = None,
        model: str | None = None,
    ) -> list[int]:
        keys = self._load_aistudio_keys()
        count = len(keys)
        if count == 0:
            return []
        with self._provider_lock:
            base = (self._active_key_index if start is None else start) % count
        circular = [(base + offset) % count for offset in range(count)]
        if ignore_cooldown:
            return circular
        return [idx for idx in circular if not self._key_in_cooldown(idx, model=model)]

    def _in_vertex_cooldown(self, model: str, location: str) -> bool:
        with self._cooldown_lock:
            until = self._vertex_cooldowns.get((model, location), 0.0)
            if until <= time.time():
                self._vertex_cooldowns.pop((model, location), None)
                return False
            return True

    def _mark_vertex_cooldown(self, model: str, location: str, seconds: float) -> None:
        with self._cooldown_lock:
            self._vertex_cooldowns[(model, location)] = time.time() + seconds

    def _clear_vertex_cooldown(self, model: str, location: str) -> None:
        with self._cooldown_lock:
            self._vertex_cooldowns.pop((model, location), None)

    def _clear_vertex_model_cooldowns(self, model: str) -> None:
        with self._cooldown_lock:
            for key in [k for k in self._vertex_cooldowns if k[0] == model]:
                self._vertex_cooldowns.pop(key, None)

    def _clear_all_vertex_cooldowns(self) -> None:
        with self._cooldown_lock:
            self._vertex_cooldowns.clear()

    def _enter_vertex_backup_mode(self, err: Exception | None = None) -> bool:
        """Fail over silently from Vertex AI to backup Google AI Studio API keys on 403."""
        if self.primary_mode != "vertex":
            return False
        keys = self._load_aistudio_keys()
        if not keys:
            return False
        count = len(keys)
        changed = False
        with self._provider_lock:
            if self._active_provider != "backup":
                self._active_provider = "backup"
                self._backup_message_counter = 0
                now = time.time()
                start = (
                    self._last_working_key_index % count
                    if self._last_working_key_index is not None
                    else 0
                )
                circular = [(start + offset) % count for offset in range(count)]
                first_open = next(
                    (i for i in circular if self._key_auth_cooldowns.get(i, 0.0) <= now),
                    start,
                )
                self._active_key_index = first_open
                changed = True
            chosen_idx = self._active_key_index % count
            chosen_name = keys[chosen_idx]["name"]
            pos = chosen_idx + 1
        if changed:
            code = getattr(err, "code", type(err).__name__) if err else "403"
            self._log_provider_event(
                logging.WARNING,
                f"Primary Vertex AI returned authorization/billing error ({code}); switched to backup "
                f"Google AI Studio mode ({chosen_name}, {pos}/{count}). Vertex AI will be silently "
                f"probed every {VERTEX_PROBE_MESSAGE_INTERVAL} messages.",
            )
        return True

    def _set_active_aistudio_key(self, index: int, name: str = "") -> None:
        keys = self._load_aistudio_keys()
        count = len(keys)
        if count == 0:
            return
        index = index % count
        label = name or keys[index]["name"]
        target_provider = "backup" if self.primary_mode == "vertex" else "aistudio"
        changed = False
        with self._provider_lock:
            if self._active_provider != target_provider or self._active_key_index != index:
                changed = True
            self._active_provider = target_provider
            self._active_key_index = index
            self._last_working_key_index = index
            self._key_auth_cooldowns.pop(index, None)
        if changed:
            logger.info("Active Google AI Studio key updated: %s (%d/%d)", label, index + 1, count)

    def _switch_to_vertex_mode(self, endpoint: str = "") -> None:
        changed = False
        with self._provider_lock:
            if self._active_provider != "vertex":
                changed = True
            self._active_provider = "vertex"
            self._backup_message_counter = 0
        self._clear_all_vertex_cooldowns()
        prev_model = self.active_model()
        target_ep = endpoint or self._default_vertex_endpoint()
        if prev_model != self.primary_model:
            self._set_active_model(self.primary_model, target_ep)
        elif endpoint:
            self._make_default_endpoint(endpoint)
        if changed:
            self._log_provider_event(
                logging.INFO,
                f"Primary Vertex AI connection recovered ({target_ep}); restored as active provider.",
                throttle=False,
            )

    def _set_active_model(self, new_model: str, location: str = "", err: Exception | None = None) -> None:
        with self._active_model_lock:
            prev = self._active_model
            if new_model == prev:
                return
            self._active_model = new_model
            now = time.time()
            if new_model == self.primary_model:
                self._fallback_since = 0.0
                self._fallback_last_check = 0.0
            else:
                if prev == self.primary_model:
                    self._fallback_since = now
                    self._fallback_last_check = now
                self._recovery_wake.set()
        if new_model == self.primary_model:
            self._clear_vertex_model_cooldowns(self.primary_model)
            if location and not location.startswith(AISTUDIO_ENDPOINT_PREFIX):
                self._make_default_endpoint(location)
            target_loc = location or (
                self._default_vertex_endpoint() if self.primary_mode == "vertex" else "aistudio"
            )
            self._log_fallback_recovery(self.primary_model, target_loc)
        else:
            interval_min = int(
                (BACKUP_MODEL_PROBE_INTERVAL if (self.primary_mode == "aistudio" or self.in_backup_mode()) else FALLBACK_RECOVERY_INTERVAL)
                // 60
            )
            logger.warning(
                "Active model changed: %s -> %s@%s (primary model will be probed every %d min)",
                prev,
                new_model,
                location or "?",
                interval_min,
            )
            self._log_fallback_event(self.primary_model, new_model, location or "?", err or RuntimeError("fallback"))

    def _probe_vertex_silently(self) -> tuple[bool, str]:
        """Silently probe Vertex AI with a minimal LOW-thinking request; abort immediately on 403."""
        endpoints = self._model_locations(self.primary_model)
        probe_cfg = types.GenerateContentConfig(
            thinking_config=types.ThinkingConfig(thinking_level=types.ThinkingLevel.LOW),
            max_output_tokens=16,
            http_options=types.HttpOptions(
                timeout=PROBE_TIMEOUT_MS,
                retry_options=types.HttpRetryOptions(attempts=1),
            ),
        )
        for endpoint in endpoints:
            try:
                self._vertex_client(endpoint).models.generate_content(
                    model=self.primary_model,
                    contents="hi",
                    config=probe_cfg,
                )
                return True, endpoint
            except Exception as err:
                if _is_vertex_credit_exhausted(err):
                    return False, ""
                continue
        return False, ""

    def _probe_model(self, location: str, model: str) -> None:
        """Issue a lightweight LOW-thinking ping to verify whether model@location responds."""
        self.get_client(location).models.generate_content(
            model=model,
            contents="hi",
            config=types.GenerateContentConfig(
                thinking_config=types.ThinkingConfig(thinking_level=types.ThinkingLevel.LOW),
                max_output_tokens=512,
                http_options=types.HttpOptions(
                    timeout=PROBE_TIMEOUT_MS,
                    retry_options=types.HttpRetryOptions(attempts=1),
                ),
            ),
        )

    def _probe_aistudio_key(self, index: int, name: str) -> tuple[bool, str]:
        """Probe a single Google AI Studio key across candidate models with a short timeout."""
        probe_cfg = types.GenerateContentConfig(
            thinking_config=types.ThinkingConfig(thinking_level=types.ThinkingLevel.LOW),
            max_output_tokens=16,
            http_options=types.HttpOptions(
                timeout=PROBE_TIMEOUT_MS,
                retry_options=types.HttpRetryOptions(attempts=1),
            ),
        )
        models_to_try: list[str] = []
        for m in (self.primary_model, *self.fallback_models, *self.extra_backup_models):
            if m and m not in models_to_try:
                models_to_try.append(m)
        client = self._aistudio_client(index)
        for model in models_to_try:
            try:
                client.models.generate_content(model=model, contents="hi", config=probe_cfg)
                return True, model
            except Exception as err:
                code = getattr(err, "code", None)
                if isinstance(err, errors.APIError) and code in (401, 403):
                    self._cooldown_key(index, API_KEY_AUTH_COOLDOWN_SECONDS)
                    return False, ""
                if _is_429(err):
                    self._cooldown_key(index, _key_quota_cooldown_seconds(err), model=model)
                    continue
                continue
        return False, ""

    def check_primary_on_message(self) -> bool:
        """Every 4 messages in backup mode, silently probe the primary provider for recovery."""
        self._last_checked_turn_number = self.state.chat_turn_number
        with self._provider_lock:
            if self.primary_mode == "vertex":
                if self._active_provider != "backup":
                    return False
            else:
                if not (self.cfg.gemini_api_key and self._active_key_index != 0):
                    return False
            self._backup_message_counter += 1
            if self._backup_message_counter < VERTEX_PROBE_MESSAGE_INTERVAL:
                return False
            self._backup_message_counter = 0

        if self.primary_mode == "vertex":
            try:
                ok, endpoint = self._probe_vertex_silently()
            except Exception:
                ok, endpoint = False, ""
            if ok:
                self._switch_to_vertex_mode(endpoint)
                return True
            logger.info(
                "Periodic %d-message Vertex AI probe failed; continuing on backup Google AI Studio keys.",
                VERTEX_PROBE_MESSAGE_INTERVAL,
            )
            return False

        keys = self._load_aistudio_keys()
        if not keys or self._key_in_cooldown(0, model=self.primary_model):
            return False
        primary_endpoint = f"{AISTUDIO_ENDPOINT_PREFIX}{keys[0]['name']}"
        try:
            self._probe_model(primary_endpoint, self.primary_model)
            self._clear_key_cooldowns(index=0)
            self._set_active_aistudio_key(0, keys[0]["name"])
            if self.active_model() != self.primary_model:
                self._set_active_model(self.primary_model, primary_endpoint)
            logger.info("Primary Google AI Studio key recovered and restored as active.")
            return True
        except Exception as err:
            code = getattr(err, "code", None)
            if isinstance(err, errors.APIError) and code in (401, 403):
                self._cooldown_key(0, API_KEY_AUTH_COOLDOWN_SECONDS)
            elif _is_429(err):
                self._cooldown_key(0, _key_quota_cooldown_seconds(err), model=self.primary_model)
            logger.info(
                "Periodic %d-message primary API key probe failed; continuing on backup key.",
                VERTEX_PROBE_MESSAGE_INTERVAL,
            )
            return False

    def _silent_wait(self, seconds: float, stop_event: threading.Event | None = None) -> bool:
        """Pause silently between retry rounds while staying immediately interruptible."""
        deadline = time.time() + max(0.0, seconds)
        while time.time() < deadline:
            if self._stop_requested():
                raise StoppedWaiting()
            if stop_event is not None and stop_event.is_set():
                return False
            remaining = min(0.5, deadline - time.time())
            if remaining > 0:
                time.sleep(remaining)
        return True

    def retry_all_providers(self) -> dict[str, Any]:
        """Clear all cooldowns, test the primary provider first, then probe backup keys in parallel."""
        self._clear_all_vertex_cooldowns()
        self._clear_key_cooldowns()
        prev_active = self.active_model()

        if self.primary_mode == "vertex":
            try:
                vertex_ok, vertex_ep = self._probe_vertex_silently()
            except Exception:
                vertex_ok, vertex_ep = False, ""
            if vertex_ok:
                self._switch_to_vertex_mode(vertex_ep)
                return {
                    "ok": True,
                    "provider": "vertex",
                    "endpoint": vertex_ep,
                    "model": self.primary_model,
                    "message": (
                        "System notice: primary Vertex AI connection is healthy and has been restored "
                        "as the active provider."
                    ),
                }

            keys = self._load_aistudio_keys()
            if not keys:
                return {"ok": False, "provider": "none", "message": ALL_PROVIDERS_EXHAUSTED_MESSAGE}

            working = self._probe_aistudio_keys_parallel(keys, range(len(keys)))
            if not working:
                logger.warning("Manual retry: Vertex AI and all backup keys failed to respond.")
                return {"ok": False, "provider": "none", "message": ALL_PROVIDERS_EXHAUSTED_MESSAGE}

            primary_pool = [item for item in working if item[2] == self.primary_model]
            chosen_idx, chosen_name, chosen_model = random.choice(primary_pool or working)
            self._set_active_aistudio_key(chosen_idx, chosen_name)
            with self._provider_lock:
                self._backup_message_counter = 0
            endpoint = f"{AISTUDIO_ENDPOINT_PREFIX}{chosen_name}"
            if chosen_model != prev_active:
                self._set_active_model(chosen_model, endpoint)
            total = len(keys)
            logger.info(
                "Manual retry: Vertex AI unavailable; selected %s (%d/%d, model: %s) from %d/%d working keys.",
                chosen_name,
                chosen_idx + 1,
                total,
                chosen_model,
                len(working),
                total,
            )
            return {
                "ok": True,
                "provider": "backup",
                "key_index": chosen_idx,
                "key_name": chosen_name,
                "working_count": len(working),
                "total_keys": total,
                "model": chosen_model,
                "message": (
                    f"System notice: primary Vertex AI is still unavailable; randomly activated "
                    f"{chosen_name} ({chosen_idx + 1}/{total}) from {len(working)} working backup key(s)."
                ),
            }

        keys = self._load_aistudio_keys()
        if not keys:
            return {"ok": False, "provider": "none", "message": ALL_PROVIDERS_EXHAUSTED_MESSAGE}

        total = len(keys)
        primary_fallback: tuple[int, str, str] | None = None
        if self.cfg.gemini_api_key:
            ok, working_model = self._probe_aistudio_key(0, keys[0]["name"])
            if ok and working_model == self.primary_model:
                self._set_active_aistudio_key(0, keys[0]["name"])
                with self._provider_lock:
                    self._backup_message_counter = 0
                endpoint = f"{AISTUDIO_ENDPOINT_PREFIX}{keys[0]['name']}"
                if working_model != prev_active:
                    self._set_active_model(working_model, endpoint)
                return {
                    "ok": True,
                    "provider": "aistudio",
                    "key_index": 0,
                    "key_name": keys[0]["name"],
                    "working_count": 1,
                    "total_keys": total,
                    "model": working_model,
                    "message": (
                        f"System notice: primary Google AI Studio key ({keys[0]['name']}) is healthy "
                        f"and active on {working_model}."
                    ),
                }
            if ok:
                primary_fallback = (0, keys[0]["name"], working_model)
            probe_indices: Sequence[int] = range(1, total)
        else:
            probe_indices = range(total)

        working = self._probe_aistudio_keys_parallel(keys, probe_indices)
        if primary_fallback is not None:
            working.append(primary_fallback)
        if not working:
            logger.warning("Manual retry: all configured Google AI Studio keys failed to respond.")
            return {"ok": False, "provider": "none", "message": ALL_PROVIDERS_EXHAUSTED_MESSAGE}

        primary_pool = [item for item in working if item[2] == self.primary_model]
        if primary_pool:
            chosen_idx, chosen_name, chosen_model = random.choice(primary_pool)
        elif primary_fallback is not None:
            chosen_idx, chosen_name, chosen_model = primary_fallback
        else:
            chosen_idx, chosen_name, chosen_model = random.choice(working)

        self._set_active_aistudio_key(chosen_idx, chosen_name)
        with self._provider_lock:
            self._backup_message_counter = 0
        endpoint = f"{AISTUDIO_ENDPOINT_PREFIX}{chosen_name}"
        if chosen_model != prev_active:
            self._set_active_model(chosen_model, endpoint)
        logger.info(
            "Manual retry: activated Google AI Studio key %s (%d/%d, model: %s) from %d/%d working keys.",
            chosen_name,
            chosen_idx + 1,
            total,
            chosen_model,
            len(working),
            total,
        )
        return {
            "ok": True,
            "provider": "aistudio",
            "key_index": chosen_idx,
            "key_name": chosen_name,
            "working_count": len(working),
            "total_keys": total,
            "model": chosen_model,
            "message": (
                f"System notice: activated Google AI Studio key {chosen_name} "
                f"({chosen_idx + 1}/{total}, model: {chosen_model}) from {len(working)} working key(s)."
            ),
        }

    def _probe_aistudio_keys_parallel(
        self,
        keys: list[dict[str, Any]],
        indices: Sequence[int],
    ) -> list[tuple[int, str, str]]:
        idx_list = list(indices)
        if not idx_list:
            return []
        working: list[tuple[int, str, str]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(12, len(idx_list))) as pool:
            futures = {
                pool.submit(self._probe_aistudio_key, idx, keys[idx]["name"]): (idx, keys[idx]["name"])
                for idx in idx_list
            }
            for future in concurrent.futures.as_completed(futures):
                idx, name = futures[future]
                try:
                    ok, working_model = future.result()
                except Exception:
                    ok, working_model = False, ""
                if ok:
                    working.append((idx, name, working_model))
        return working

    def run_auxiliary_call(
        self,
        fn: Callable[[genai.Client, str, str], Any],
        description: str = "request",
    ) -> Any:
        """Execute a single-model helper call (embedding, STT, TTS) with provider failover."""
        if self.primary_mode == "vertex" and not self.in_backup_mode():
            endpoint = self._default_vertex_endpoint()
            try:
                return fn(self._vertex_client(endpoint), endpoint, endpoint)
            except StoppedWaiting:
                raise
            except Exception as err:
                if _is_vertex_credit_exhausted(err) and self._enter_vertex_backup_mode(err):
                    return self._run_aistudio_auxiliary_call(fn, description=description)
                raise
        return self._run_aistudio_auxiliary_call(fn, description=description)

    def _run_aistudio_auxiliary_call(
        self,
        fn: Callable[[genai.Client, str, str], Any],
        description: str = "request",
    ) -> Any:
        """Rotate circularly across Google AI Studio keys for single-model auxiliary requests."""
        last_error: Exception | None = None
        wait_rounds = (0, *IN_TURN_SILENT_WAIT_ROUNDS)
        for wait_seconds in wait_rounds:
            if wait_seconds > 0:
                logger.warning(
                    "Auxiliary %s: all Google AI Studio keys temporarily exhausted; pausing %ds silently.",
                    description,
                    wait_seconds,
                )
                self._silent_wait(wait_seconds)
            keys = self._load_aistudio_keys()
            if not keys:
                raise AllProvidersExhausted("No Google AI Studio API keys are configured.")
            tried: set[int] = set()
            has_transient = False
            zero_quota_count = 0
            for ignore_cooldown in (False, True):
                indices = self._ordered_key_indices(ignore_cooldown=ignore_cooldown, model=description)
                for idx in indices:
                    if idx in tried:
                        continue
                    tried.add(idx)
                    if self._stop_requested():
                        raise StoppedWaiting()
                    name = keys[idx]["name"]
                    endpoint = f"{AISTUDIO_ENDPOINT_PREFIX}{name}"
                    try:
                        result = fn(self._aistudio_client(idx), name, endpoint)
                        self._set_active_aistudio_key(idx, name)
                        self._clear_key_cooldowns(index=idx, model=description)
                        return result
                    except StoppedWaiting:
                        raise
                    except Exception as err:
                        last_error = err
                        code = getattr(err, "code", None)
                        if isinstance(err, errors.APIError) and code in (401, 403):
                            self._cooldown_key(idx, API_KEY_AUTH_COOLDOWN_SECONDS)
                            logger.warning(
                                "Auxiliary %s: %s returned auth/billing error (%s); rotating to next key.",
                                description,
                                name,
                                code,
                            )
                            continue
                        if _is_429(err):
                            self._cooldown_key(idx, _key_quota_cooldown_seconds(err), model=description)
                            if _is_zero_quota(err):
                                zero_quota_count += 1
                            else:
                                has_transient = True
                            logger.warning(
                                "Auxiliary %s: %s hit quota limit (429); rotating to next key.",
                                description,
                                name,
                            )
                            continue
                        if _is_retryable(err) or _is_not_found(err):
                            has_transient = True
                            logger.warning(
                                "Auxiliary %s: %s returned transient error (%s); rotating to next key.",
                                description,
                                name,
                                code or type(err).__name__,
                            )
                            continue
                        raise
            if zero_quota_count and not has_transient:
                logger.warning(
                    "Auxiliary %s: quota appears to be zero on this plan; skipping silent waits.",
                    description,
                )
                break
        raise AllProvidersExhausted(
            str(last_error or f"Google AI Studio auxiliary call failed for {description}")
        ) from last_error

    def _first_answer(
        self,
        fn: Callable[[str], Any],
        patience: float,
        locations: list[str] | None = None,
        probe_model: str | None = None,
    ) -> Any:
        """Race Vertex regions with hedged probing and fast 429/404 failover.

        Starts the preferred endpoint immediately. If it stays silent past patience or fails
        with a 5xx error, probes all endpoints concurrently with 'hi' and launches the fastest
        responder. On 429 or 404, immediately jumps to the next untried endpoint without probing.
        """
        if locations is not None:
            order = list(locations)
        else:
            order = self._model_locations(probe_model or self.active_model())
        if not order:
            raise RuntimeError("No Vertex AI endpoints are configured.")

        first = order[0]
        events: queue.Queue[tuple[str, str | None, Any, Exception | None]] = queue.Queue()
        model_for_probe = probe_model or self.active_model()

        def attempt(location: str) -> None:
            try:
                events.put(("work", location, fn(location), None))
            except Exception as err:
                events.put(("work", location, None, err))

        def probe_all() -> None:
            pings: queue.Queue[tuple[str, float | None]] = queue.Queue()

            def ping(location: str) -> None:
                started = time.time()
                try:
                    self._probe_model(location, model_for_probe)
                    pings.put((location, time.time() - started))
                except Exception as err:
                    logger.warning("Vertex probe failed at %s: %s", location, err)
                    pings.put((location, None))

            for loc in order:
                threading.Thread(target=ping, args=(loc,), daemon=True).start()
            for _ in order:
                try:
                    loc, elapsed = pings.get(timeout=PROBE_TIMEOUT_MS / 1000.0 + 5.0)
                except queue.Empty:
                    break
                if elapsed is not None:
                    events.put(("probe", loc, elapsed, None))
                    return
            events.put(("probe", None, None, None))

        tried: set[str] = set()
        running = 0

        def start(location: str) -> None:
            nonlocal running
            tried.add(location)
            running += 1
            self.get_client(location)
            threading.Thread(target=attempt, args=(location,), daemon=True).start()

        def next_untried() -> str | None:
            return next((loc for loc in order if loc not in tried), None)

        start(first)
        probed = False
        probe_in_flight = False
        probe_at: float | None = time.time() + patience
        last_error: Exception | None = None

        while True:
            if probe_at is not None and not probed and time.time() >= probe_at:
                probe_at = None
                probed = True
                probe_in_flight = True
                logger.info("No answer yet from %s; probing all Vertex endpoints.", first)
                threading.Thread(target=probe_all, daemon=True).start()
            try:
                kind, location, result, error = events.get(timeout=0.5)
            except queue.Empty:
                if self._stop_requested():
                    raise StoppedWaiting()
                continue

            if kind == "probe":
                probe_in_flight = False
                if location is None:
                    logger.warning("No Vertex endpoint answered the probe.")
                else:
                    logger.info("%s answered probe first in %.1fs", location, result)
                    self._make_default_endpoint(location)
                    if location not in tried:
                        start(location)
                if not running:
                    nxt = next_untried()
                    if nxt is not None:
                        logger.info("Failover to next Vertex endpoint: %s", nxt)
                        start(nxt)
                    else:
                        raise last_error or RuntimeError("No Vertex endpoint responded.")
                continue

            running -= 1
            if error is None:
                if location:
                    self._make_default_endpoint(location)
                return result
            logger.warning("Model request failed at %s: %s", location, error)
            last_error = error
            if not (_is_retryable(error) or _is_not_found(error)):
                if not running and not probe_in_flight:
                    raise error
                continue
            if _is_429(error) or _is_not_found(error):
                nxt = next_untried()
                if nxt is not None:
                    tag = "429" if _is_429(error) else "404"
                    logger.warning("Vertex failover (%s): %s -> %s", tag, location, nxt)
                    start(nxt)
                    if not probed:
                        probe_at = time.time() + patience
                elif not running and not probe_in_flight:
                    raise last_error
            elif not probed and probe_at is not None:
                probe_at = 0.0
            else:
                nxt = next_untried()
                if nxt is not None:
                    logger.warning("Vertex failover (error): %s -> %s", location, nxt)
                    start(nxt)
                elif not running and not probe_in_flight:
                    raise last_error

    def _aistudio_call_with_fallback(
        self,
        fn: Callable[[str, str], Any],
        primary_model: str | None = None,
        fallback_models: Sequence[str] | None = None,
    ) -> Any:
        """Rotate across Google AI Studio keys and fallback models with silent mid-turn waits."""
        requested = primary_model or self.primary_model
        track_active = requested == self.primary_model
        start_model = self.active_model() if track_active else requested
        backups = list(self.fallback_models if fallback_models is None else fallback_models)
        if fallback_models is None:
            for extra_m in self.extra_backup_models:
                if extra_m not in backups:
                    backups.append(extra_m)

        candidate_models: list[str] = []
        for m in [start_model, requested, *backups]:
            if m and m not in candidate_models:
                candidate_models.append(m)

        last_error: Exception | None = None
        wait_rounds = (0, *IN_TURN_SILENT_WAIT_ROUNDS)
        for wait_seconds in wait_rounds:
            if wait_seconds > 0:
                if self.primary_mode == "vertex":
                    logger.warning(
                        "All backup API keys temporarily exhausted mid-turn; pausing %ds silently before "
                        "probing Vertex AI and retrying backup keys.",
                        wait_seconds,
                    )
                else:
                    logger.warning(
                        "All Google AI Studio API keys temporarily exhausted mid-turn; pausing %ds silently "
                        "before retrying.",
                        wait_seconds,
                    )
                self._silent_wait(wait_seconds)
                if self.primary_mode == "vertex":
                    try:
                        vertex_ok, vertex_ep = self._probe_vertex_silently()
                    except Exception:
                        vertex_ok, vertex_ep = False, ""
                    if vertex_ok:
                        self._switch_to_vertex_mode(vertex_ep)
                        try:
                            return fn(vertex_ep, requested)
                        except StoppedWaiting:
                            raise
                        except Exception as ve:
                            if _is_vertex_credit_exhausted(ve):
                                self._enter_vertex_backup_mode(ve)
                            else:
                                last_error = ve

            keys = self._load_aistudio_keys()
            if not keys:
                raise AllProvidersExhausted("No Google AI Studio API keys are configured.")

            tried: set[tuple[str, int]] = set()
            for ignore_cooldown in (False, True):
                for cand_model in candidate_models:
                    indices = self._ordered_key_indices(
                        ignore_cooldown=ignore_cooldown,
                        model=cand_model,
                    )
                    for idx in indices:
                        if (cand_model, idx) in tried:
                            continue
                        tried.add((cand_model, idx))
                        if self._stop_requested():
                            raise StoppedWaiting()
                        key_name = keys[idx]["name"]
                        endpoint = f"{AISTUDIO_ENDPOINT_PREFIX}{key_name}"
                        try:
                            result = fn(endpoint, cand_model)
                            self._set_active_aistudio_key(idx, key_name)
                            self._clear_key_cooldowns(index=idx, model=cand_model)
                            if track_active and cand_model != start_model:
                                self._set_active_model(cand_model, endpoint, err=last_error)
                            elif not track_active and cand_model != requested:
                                self._log_fallback_event(
                                    requested,
                                    cand_model,
                                    endpoint,
                                    last_error or RuntimeError("model fallback"),
                                )
                            return result
                        except StoppedWaiting:
                            raise
                        except Exception as err:
                            last_error = err
                            code = getattr(err, "code", None)
                            if isinstance(err, errors.APIError) and code in (401, 403):
                                self._cooldown_key(idx, API_KEY_AUTH_COOLDOWN_SECONDS)
                                logger.warning(
                                    "%s@%s returned auth/billing error (%s); rotating to next key.",
                                    cand_model,
                                    key_name,
                                    code,
                                )
                                continue
                            if _is_429(err):
                                self._cooldown_key(
                                    idx,
                                    _key_quota_cooldown_seconds(err),
                                    model=cand_model,
                                )
                                logger.warning(
                                    "%s@%s hit quota limit (429); rotating to next key.",
                                    cand_model,
                                    key_name,
                                )
                                continue
                            if _is_not_found(err):
                                logger.warning(
                                    "%s@%s returned 404 Not Found; advancing to next candidate model.",
                                    cand_model,
                                    key_name,
                                )
                                break
                            if _is_retryable(err):
                                logger.warning(
                                    "%s@%s returned transient error (%s); rotating to next key.",
                                    cand_model,
                                    key_name,
                                    code or type(err).__name__,
                                )
                                continue
                            raise

        raise AllProvidersExhausted(
            str(last_error or "No Google AI Studio API key or model responded.")
        ) from last_error

    def call_with_fallback(
        self,
        fn: Callable[[str, str], Any],
        patience: float | None = None,
        primary_model: str | None = None,
        fallback_models: Sequence[str] | None = None,
    ) -> Any:
        """Execute fn(location, model) through the active provider with full fallback routing."""
        if self.primary_mode == "aistudio" or self.in_backup_mode():
            return self._aistudio_call_with_fallback(
                fn,
                primary_model=primary_model,
                fallback_models=fallback_models,
            )

        effective_patience = HEDGE_AFTER_SECONDS if patience is None else patience
        requested = primary_model or self.primary_model
        track_active = requested == self.primary_model
        start_model = self.active_model() if track_active else requested
        backups = list(self.fallback_models if fallback_models is None else fallback_models)
        start_locs = self._model_locations(start_model)
        active_start_locs = [loc for loc in start_locs if not self._in_vertex_cooldown(start_model, loc)]
        last_error: Exception | None = None
        start_tried = False

        def run_for(model: str, location: str) -> Any:
            try:
                res = fn(location, model)
                self._clear_vertex_cooldown(model, location)
                return res
            except Exception as err:
                if _is_429(err):
                    self._mark_vertex_cooldown(model, location, QUOTA_COOLDOWN_SECONDS)
                elif _is_not_found(err):
                    self._mark_vertex_cooldown(model, location, NOT_FOUND_COOLDOWN_SECONDS)
                raise

        if active_start_locs:
            start_tried = True
            try:
                if active_start_locs == start_locs:
                    return self._first_answer(
                        lambda loc: run_for(start_model, loc),
                        effective_patience,
                        probe_model=start_model,
                    )
                return self._first_answer(
                    lambda loc: run_for(start_model, loc),
                    effective_patience,
                    locations=active_start_locs,
                    probe_model=start_model,
                )
            except StoppedWaiting:
                raise
            except Exception as err:
                if _is_vertex_credit_exhausted(err) and self._enter_vertex_backup_mode(err):
                    return self._aistudio_call_with_fallback(
                        fn,
                        primary_model=primary_model,
                        fallback_models=fallback_models,
                    )
                if not (_is_retryable(err) or _is_not_found(err)):
                    raise
                last_error = err
                logger.warning("Vertex model exhausted (%s): %s", start_model, err)
        else:
            logger.info("Vertex model (%s) is in cooldown across all regions; trying fallbacks.", start_model)

        def try_models(candidates: list[str], ignore_cooldown: bool) -> tuple[bool, Any]:
            nonlocal last_error
            for cand_model in candidates:
                for loc in self._model_locations(cand_model):
                    if self._stop_requested():
                        raise StoppedWaiting()
                    if not ignore_cooldown and self._in_vertex_cooldown(cand_model, loc):
                        continue
                    try:
                        logger.info("Trying Vertex fallback: %s@%s", cand_model, loc)
                        res = run_for(cand_model, loc)
                        logger.info("Vertex fallback succeeded: %s@%s (replacing %s)", cand_model, loc, start_model)
                        if track_active:
                            self._set_active_model(cand_model, loc, err=last_error)
                        else:
                            self._log_fallback_event(
                                requested,
                                cand_model,
                                loc,
                                last_error or RuntimeError("429 cooldown"),
                            )
                        return True, res
                    except StoppedWaiting:
                        raise
                    except Exception as err:
                        if _is_vertex_credit_exhausted(err) and self._enter_vertex_backup_mode(err):
                            return True, self._aistudio_call_with_fallback(
                                fn,
                                primary_model=primary_model,
                                fallback_models=fallback_models,
                            )
                        if not (_is_retryable(err) or _is_not_found(err)):
                            raise
                        last_error = err
                        code = getattr(err, "code", type(err).__name__)
                        logger.warning(
                            "Vertex fallback failed (%s): %s@%s; advancing to next candidate.",
                            code,
                            cand_model,
                            loc,
                        )
            return False, None

        other_backups = [m for m in backups if m != start_model and m != requested]
        ok, res = try_models(other_backups, ignore_cooldown=False)
        if ok:
            return res

        if start_model != requested:
            ok, res = try_models([requested], ignore_cooldown=True)
            if ok:
                return res
        elif not start_tried:
            try:
                return self._first_answer(
                    lambda loc: run_for(start_model, loc),
                    effective_patience,
                    locations=start_locs,
                    probe_model=start_model,
                )
            except StoppedWaiting:
                raise
            except Exception as err:
                if _is_vertex_credit_exhausted(err) and self._enter_vertex_backup_mode(err):
                    return self._aistudio_call_with_fallback(
                        fn,
                        primary_model=primary_model,
                        fallback_models=fallback_models,
                    )
                if not (_is_retryable(err) or _is_not_found(err)):
                    raise
                last_error = err

        all_fallbacks = [m for m in backups if m != requested]
        ok, res = try_models(all_fallbacks, ignore_cooldown=True)
        if ok:
            return res

        raise AllProvidersExhausted(
            str(last_error or "No model or endpoint responded.")
        ) from last_error

    def _adapt_config_for_model(self, config: types.GenerateContentConfig, model: str) -> types.GenerateContentConfig:
        return config

    def _cached_config(self, location: str, config: types.GenerateContentConfig) -> types.GenerateContentConfig:
        """Use or asynchronously refresh an explicit Vertex context cache for system prompt and core tools."""
        if not self._explicit_cache or not config.system_instruction or _genai_transformers is None:
            return config
        core_prefix = self._core_prefix_provider() if self._core_prefix_provider else None
        active_names = [getattr(fn, "__name__", str(fn)) for fn in (config.tools or [])]
        if core_prefix is not None and active_names and active_names != core_prefix:
            return config
        key_names = core_prefix if core_prefix is not None else active_names
        key = hashlib.sha1(
            f"{self.primary_model}|{config.system_instruction}|{','.join(key_names)}".encode("utf-8")
        ).hexdigest()
        now = time.time()
        with self._cache_lock:
            entry = self._caches.get(location)
            usable = bool(entry and entry.get("name") and entry["key"] == key and entry["expires"] > now + 60)
            busy = bool(entry and entry.get("busy"))
            if not busy and (not usable or (entry and entry["expires"] - now < EXPLICIT_CACHE_TTL / 2)):
                old = entry.get("name") if entry and not usable else None
                self._caches[location] = dict(entry or {}, busy=True)
                threading.Thread(
                    target=self._refresh_cache,
                    args=(location, config, key, usable, old),
                    daemon=True,
                ).start()
        if usable and entry:
            return config.model_copy(
                update={"system_instruction": None, "tools": None, "cached_content": entry["name"]}
            )
        return config

    def _refresh_cache(
        self,
        location: str,
        config: types.GenerateContentConfig,
        key: str,
        extend: bool,
        old: str | None,
    ) -> None:
        client = self.get_client(location)
        try:
            if extend:
                with self._cache_lock:
                    cache_name = (self._caches.get(location) or {}).get("name")
                if cache_name:
                    client.caches.update(
                        name=cache_name,
                        config=types.UpdateCachedContentConfig(ttl=f"{EXPLICIT_CACHE_TTL}s"),
                    )
                    with self._cache_lock:
                        if location in self._caches:
                            self._caches[location].update(
                                expires=time.time() + EXPLICIT_CACHE_TTL,
                                busy=False,
                            )
                    return
            if old:
                try:
                    client.caches.delete(name=old)
                except Exception:
                    pass
            tools = (
                _genai_transformers.t_tools(client._api_client, config.tools)
                if (_genai_transformers is not None and config.tools)
                else None
            )
            cache = client.caches.create(
                model=self.primary_model,
                config=types.CreateCachedContentConfig(
                    system_instruction=config.system_instruction,
                    tools=tools,
                    ttl=f"{EXPLICIT_CACHE_TTL}s",
                    display_name="sigil-system",
                ),
            )
            with self._cache_lock:
                self._caches[location] = {
                    "key": key,
                    "name": cache.name,
                    "expires": time.time() + EXPLICIT_CACHE_TTL,
                    "busy": False,
                }
            total_tokens = cache.usage_metadata.total_token_count if cache.usage_metadata else "?"
            logger.info("Explicit cache created at %s: %s tokens", location, total_tokens)
        except Exception as err:
            logger.info("Explicit cache unavailable at %s, sending without it: %s", location, err)
            with self._cache_lock:
                self._caches.pop(location, None)

    def _timed_send(
        self,
        chat: Any,
        parts: Any,
        config: types.GenerateContentConfig,
        model: str | None = None,
        location: str = "",
    ) -> Any:
        """Send one chat turn with an appropriate server deadline and log token usage."""
        has_media = _has_media(parts)
        if isinstance(location, str) and location.startswith(AISTUDIO_ENDPOINT_PREFIX):
            limit = (AISTUDIO_REQUEST_TIMEOUT_MS * 2) if has_media else AISTUDIO_REQUEST_TIMEOUT_MS
        else:
            limit = SLOW_ROUND_TIMEOUT_MS if has_media else MODEL_REQUEST_TIMEOUT_MS
        options = types.HttpOptions(timeout=limit, retry_options=_retry_options())
        started = time.time()
        resp = chat.send_message(parts, config=config.model_copy(update={"http_options": options}))
        usage = getattr(resp, "usage_metadata", None)
        if usage:
            tag = f" [fallback: {model}@{location}]" if model and model != self.primary_model else ""
            n_tools = len(config.tools or [])
            logger.info(
                "Model round: %.1fs prompt=%s cached=%s thoughts=%s tools=%d%s",
                time.time() - started,
                usage.prompt_token_count,
                usage.cached_content_token_count,
                usage.thoughts_token_count,
                n_tools,
                tag,
            )
        return resp

    def _refresh_provider_status_in_prompt(
        self,
        system_instruction: str,
        endpoint_name: str | None,
        builder: Callable[[str | None], str] | None,
    ) -> str:
        if builder is not None:
            return builder(endpoint_name)
        stripped = _PROVIDER_STATUS_TAG_RE.sub("\n\n", system_instruction).strip()
        block = self.provider_status_block(endpoint_name=endpoint_name)
        if not block:
            return stripped
        return f"{stripped}\n\n{block}" if stripped else block

    def hedged_send(
        self,
        chat: Any,
        parts: list,
        config: types.GenerateContentConfig,
        *,
        primary_model: str | None = None,
        fallback_models: Sequence[str] | None = None,
        system_instruction_builder: Callable[[str | None], str] | None = None,
    ) -> tuple[Any, Any]:
        """Run one isolated chat step with hedging, failover, cache recovery, and malformed retries.

        Only the winning attempt's chat object is returned so failed or raced attempts never
        corrupt conversation history.
        """
        if self.state.chat_turn_number > 0 and self.state.chat_turn_number != self._last_checked_turn_number:
            self.check_primary_on_message()

        target_primary = primary_model or self.primary_model
        history = chat.get_history() if hasattr(chat, "get_history") else list(chat or [])
        prompt_builder = system_instruction_builder or self._system_instruction_builder

        def attempt(location: str, model: str | None = None) -> tuple[Any, Any]:
            chosen_model = model or target_primary
            base_cfg = self._adapt_config_for_model(config, chosen_model)
            is_aistudio_ep = isinstance(location, str) and location.startswith(AISTUDIO_ENDPOINT_PREFIX)
            ep_arg = location if is_aistudio_ep else None
            ep_status = self.provider_status(endpoint_name=ep_arg)
            needs_backup_tag = bool(ep_status["in_backup_mode"])
            ep_key_name = ep_status["key_name"]

            if isinstance(base_cfg.system_instruction, str) and base_cfg.system_instruction:
                has_tag = "<api_provider_status>" in base_cfg.system_instruction
                key_mismatch = bool(
                    needs_backup_tag
                    and ep_key_name
                    and f"({ep_key_name}," not in base_cfg.system_instruction
                )
                if needs_backup_tag != has_tag or key_mismatch:
                    updated_prompt = self._refresh_provider_status_in_prompt(
                        base_cfg.system_instruction,
                        ep_arg,
                        prompt_builder,
                    )
                    base_cfg = base_cfg.model_copy(update={"system_instruction": updated_prompt})

            resp = None
            attempt_chat = None
            for _ in range(MALFORMED_RETRIES + 1):
                cfg_for_send = (
                    base_cfg
                    if is_aistudio_ep
                    else (self._cached_config(location, base_cfg) if chosen_model == self.primary_model else base_cfg)
                )
                attempt_chat = self.get_client(location).chats.create(
                    model=chosen_model,
                    config=cfg_for_send,
                    history=list(history),
                )
                try:
                    resp = self._timed_send(
                        attempt_chat,
                        parts,
                        cfg_for_send,
                        model=chosen_model,
                        location=location,
                    )
                except errors.APIError as err:
                    if cfg_for_send is base_cfg or "cach" not in str(err).lower():
                        raise
                    logger.info("Explicit cache refused at %s, sending without it: %s", location, err)
                    with self._cache_lock:
                        self._caches.pop(location, None)
                    attempt_chat = self.get_client(location).chats.create(
                        model=chosen_model,
                        config=base_cfg,
                        history=list(history),
                    )
                    resp = self._timed_send(
                        attempt_chat,
                        parts,
                        base_cfg,
                        model=chosen_model,
                        location=location,
                    )
                if not _is_malformed(resp):
                    break
                logger.warning("Malformed model response at %s (%s); retrying in fresh chat.", location, chosen_model)
            return resp, attempt_chat

        patience = HEDGE_AFTER_SECONDS * (2.0 if _has_media(parts) else 1.0)
        try:
            return self.call_with_fallback(
                attempt,
                patience=patience,
                primary_model=target_primary,
                fallback_models=fallback_models,
            )
        except StoppedWaiting:
            if self.primary_mode == "vertex" and not self.in_backup_mode():
                self._next_endpoint()
            raise

    def _check_default_model_recovery(self) -> tuple[bool, str]:
        """Probe the primary model across non-cooled endpoints or API keys and restore it if healthy."""
        with self._active_model_lock:
            if self._active_model == self.primary_model:
                return False, ""
            self._fallback_last_check = time.time()

        if self.primary_mode == "aistudio" or self.in_backup_mode():
            keys = self._load_aistudio_keys()
            indices = self._ordered_key_indices(ignore_cooldown=False, model=self.primary_model)
            if self.primary_mode == "aistudio" and self.cfg.gemini_api_key and 0 in indices and indices[0] != 0:
                indices.remove(0)
                indices.insert(0, 0)
            for idx in indices:
                name = keys[idx]["name"]
                loc = f"{AISTUDIO_ENDPOINT_PREFIX}{name}"
                try:
                    self._probe_model(loc, self.primary_model)
                    self._set_active_aistudio_key(idx, name)
                    self._clear_key_cooldowns(index=idx, model=self.primary_model)
                    self._set_active_model(self.primary_model, loc)
                    return True, loc
                except Exception as err:
                    code = getattr(err, "code", None)
                    if isinstance(err, errors.APIError) and code in (401, 403):
                        self._cooldown_key(idx, API_KEY_AUTH_COOLDOWN_SECONDS)
                    elif _is_429(err):
                        self._cooldown_key(idx, _key_quota_cooldown_seconds(err), model=self.primary_model)
                    logger.info("Background recovery probe (%s@%s) failed: %s", self.primary_model, loc, err)
            logger.info(
                "Background recovery: %s is still unavailable (active: %s); retrying in %d min.",
                self.primary_model,
                self.active_model(),
                int(BACKUP_MODEL_PROBE_INTERVAL // 60),
            )
            return False, ""

        for loc in self._model_locations(self.primary_model):
            try:
                self._probe_model(loc, self.primary_model)
                self._set_active_model(self.primary_model, loc)
                return True, loc
            except Exception as err:
                if _is_429(err):
                    self._mark_vertex_cooldown(self.primary_model, loc, QUOTA_COOLDOWN_SECONDS)
                elif _is_not_found(err):
                    self._mark_vertex_cooldown(self.primary_model, loc, NOT_FOUND_COOLDOWN_SECONDS)
                logger.info("Background recovery probe (%s@%s) failed: %s", self.primary_model, loc, err)
        logger.info(
            "Background recovery: %s is still unavailable (active: %s); retrying in %d min.",
            self.primary_model,
            self.active_model(),
            int(FALLBACK_RECOVERY_INTERVAL // 60),
        )
        return False, ""

    def _fallback_recovery_loop(self) -> None:
        """Periodically probe the primary model in the background while running on a fallback model."""
        while True:
            try:
                with self._active_model_lock:
                    current = self._active_model
                    since = max(self._fallback_since, self._fallback_last_check)
                if current == self.primary_model:
                    self._recovery_wake.wait(timeout=60.0)
                    self._recovery_wake.clear()
                    continue
                interval = (
                    BACKUP_MODEL_PROBE_INTERVAL
                    if (self.primary_mode == "aistudio" or self.in_backup_mode())
                    else FALLBACK_RECOVERY_INTERVAL
                )
                wait = (since + interval) - time.time()
                if wait > 0:
                    self._recovery_wake.wait(timeout=min(wait, 30.0))
                    self._recovery_wake.clear()
                    continue
                self._check_default_model_recovery()
            except Exception as err:
                logger.warning("Background model recovery loop error: %s", err)
                time.sleep(30.0)

    def start_recovery_thread(self) -> threading.Thread:
        """Start the background fallback model recovery daemon thread if not already running."""
        with self._recovery_thread_lock:
            if self._recovery_thread is not None and self._recovery_thread.is_alive():
                return self._recovery_thread
            thread = threading.Thread(
                target=self._fallback_recovery_loop,
                name="sigil-provider-recovery",
                daemon=True,
            )
            thread.start()
            self._recovery_thread = thread
            return thread
