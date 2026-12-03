from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return int(raw.strip())


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return float(raw.strip())


def _env_csv(name: str, default: tuple[str, ...] = ()) -> tuple[str, ...]:
    raw = os.getenv(name)
    if raw is None:
        return default
    items = [part.strip() for part in raw.split(",") if part.strip()]
    return tuple(items)


@dataclass(frozen=True)
class SigilConfig:
    telegram_bot_token: str = ""
    telegram_allowed_user_id: int = 0

    owner_name: str = "Owner"
    timezone: str = "UTC"
    language: str = "en"

    data_dir: Path = Path("./data")
    secrets_dir: Path = Path("./secrets")
    workspace_dir: Path = Path("./workspace")
    tool_config_path: Path = Path("./config/tools.example.json")
    system_guide_path: Path = Path("./docs/SYSTEM_GUIDE.md")

    llm_primary_mode: str = "aistudio"
    gemini_api_key: str = ""
    gemini_backup_api_keys: tuple[str, ...] = ()
    vertex_project_id: str = ""
    vertex_location: str = "global"
    vertex_backup_locations: tuple[str, ...] = ("eu", "us")

    primary_model: str = "gemini-3.8-flash"
    fallback_models: tuple[str, ...] = ("gemini-3.7-flash", "gemini-3.6-flash")
    memory_model: str = "gemini-3.5-flash-lite"
    embedding_model: str = "gemini-embedding-001"
    stt_model: str = "gemini-3.5-transcribe"
    tts_model: str = "gemini-3.1-flash-tts-preview"
    subagent_lite_model: str = "gemini-3.5-flash-lite"
    subagent_balanced_model: str = "gemini-3.8-flash"
    subagent_deep_model: str = "gemini-4-neon"

    tts_enabled: bool = True
    tts_language_code: str = "en-US"
    tts_voice_name: str = "Charon"
    stt_custom_vocabulary: tuple[str, ...] = ("Sigil", "Telegram", "Gemini", "Chrome", "Docker")

    sandbox_container: str = "sigil-sandbox"
    browser_daemon_host: str = "127.0.0.1"
    browser_daemon_port: int = 8765
    novnc_url: str = "http://127.0.0.1:6080/"

    context_compact_tokens: int = 80_000
    idle_tool_evict_turns: int = 7

    web_search_enabled: bool = False
    serper_api_key: str = ""

    wikipedia_enabled: bool = True
    wikipedia_default_lang: str = "en"

    weather_enabled: bool = True
    weather_default_city: str = "London"
    weather_default_lat: float = 51.5072
    weather_default_lon: float = -0.1276

    osint_enabled: bool = False
    osint_reports_host_dir: Path = Path("./data/osint_reports")
    osint_cache_dir: Path = Path("./data/osint_cache")
    osint_max_concurrent: int = 2
    osint_max_per_hour: int = 8

    usb_helper_enabled: bool = False
    usb_helper_bin: str = "/usr/local/sbin/sigil-usb"

    host_access_enabled: bool = False
    host_access_helper_bin: str = "/usr/local/sbin/sigil-host-access"
    host_access_wait_seconds: int = 3600
    host_access_window_seconds: int = 600

    extra: dict = field(default_factory=dict)

    @property
    def all_api_keys(self) -> tuple[str, ...]:
        keys = list(self.gemini_backup_api_keys)
        if self.gemini_api_key and self.gemini_api_key not in keys:
            keys.insert(0, self.gemini_api_key)
        return tuple(keys)

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> "SigilConfig":
        if env_file:
            load_dotenv(env_file)
        else:
            load_dotenv()

        data_dir = Path(os.getenv("SIGIL_DATA_DIR", "./data")).resolve()
        secrets_dir = Path(os.getenv("SIGIL_SECRETS_DIR", "./secrets")).resolve()
        workspace_dir = Path(os.getenv("SIGIL_WORKSPACE_DIR", "./workspace")).resolve()
        tool_cfg = Path(os.getenv("SIGIL_TOOL_CONFIG", "./config/tools.example.json")).resolve()
        guide_path = Path(os.getenv("SIGIL_SYSTEM_GUIDE", "./docs/SYSTEM_GUIDE.md")).resolve()
        osint_dir = Path(os.getenv("OSINT_REPORTS_HOST_DIR", str(data_dir / "osint_reports"))).resolve()
        osint_cache = Path(os.getenv("OSINT_CACHE_DIR", str(data_dir / "osint_cache"))).resolve()

        return cls(
            telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", "").strip(),
            telegram_allowed_user_id=_env_int("TELEGRAM_ALLOWED_USER_ID", 0),
            owner_name=os.getenv("SIGIL_OWNER_NAME", "Owner").strip(),
            timezone=os.getenv("SIGIL_TIMEZONE", "UTC").strip(),
            language=os.getenv("SIGIL_LANGUAGE", "en").strip(),
            data_dir=data_dir,
            secrets_dir=secrets_dir,
            workspace_dir=workspace_dir,
            tool_config_path=tool_cfg,
            system_guide_path=guide_path,
            llm_primary_mode=os.getenv("LLM_PRIMARY_MODE", "aistudio").strip().lower(),
            gemini_api_key=os.getenv("GEMINI_API_KEY", "").strip(),
            gemini_backup_api_keys=_env_csv("GEMINI_BACKUP_API_KEYS"),
            vertex_project_id=os.getenv("VERTEX_PROJECT_ID", "").strip(),
            vertex_location=os.getenv("VERTEX_LOCATION", "global").strip(),
            vertex_backup_locations=_env_csv("VERTEX_BACKUP_LOCATIONS", ("eu", "us")),
            primary_model=os.getenv("LLM_PRIMARY_MODEL", "gemini-3.8-flash").strip(),
            fallback_models=_env_csv("LLM_FALLBACK_MODELS", ("gemini-3.7-flash", "gemini-3.6-flash")),
            memory_model=os.getenv("LLM_MEMORY_MODEL", "gemini-3.5-flash-lite").strip(),
            embedding_model=os.getenv("LLM_EMBEDDING_MODEL", "gemini-embedding-001").strip(),
            stt_model=os.getenv("LLM_STT_MODEL", "gemini-3.5-transcribe").strip(),
            tts_model=os.getenv("LLM_TTS_MODEL", "gemini-3.1-flash-tts-preview").strip(),
            subagent_lite_model=os.getenv("SUBAGENT_LITE_MODEL", "gemini-3.5-flash-lite").strip(),
            subagent_balanced_model=os.getenv("SUBAGENT_BALANCED_MODEL", "gemini-3.8-flash").strip(),
            subagent_deep_model=os.getenv("SUBAGENT_DEEP_MODEL", "gemini-4-neon").strip(),
            tts_enabled=_env_bool("TTS_ENABLED", True),
            tts_language_code=os.getenv("TTS_LANGUAGE_CODE", "en-US").strip(),
            tts_voice_name=os.getenv("TTS_VOICE_NAME", "Charon").strip(),
            stt_custom_vocabulary=_env_csv(
                "STT_CUSTOM_VOCABULARY",
                ("Sigil", "Telegram", "Gemini", "Chrome", "Docker"),
            ),
            sandbox_container=os.getenv("SANDBOX_CONTAINER_NAME", "sigil-sandbox").strip(),
            browser_daemon_host=os.getenv("BROWSER_DAEMON_HOST", "127.0.0.1").strip(),
            browser_daemon_port=_env_int("BROWSER_DAEMON_PORT", 8765),
            novnc_url=os.getenv("NOVNC_URL", "http://127.0.0.1:6080/").strip(),
            context_compact_tokens=_env_int("CONTEXT_COMPACT_TOKENS", 80_000),
            idle_tool_evict_turns=_env_int("IDLE_TOOL_EVICT_TURNS", 7),
            web_search_enabled=_env_bool("WEB_SEARCH_ENABLED", False),
            serper_api_key=os.getenv("SERPER_API_KEY", "").strip(),
            wikipedia_enabled=_env_bool("WIKIPEDIA_ENABLED", True),
            wikipedia_default_lang=os.getenv("WIKIPEDIA_DEFAULT_LANG", "en").strip(),
            weather_enabled=_env_bool("WEATHER_ENABLED", True),
            weather_default_city=os.getenv("WEATHER_DEFAULT_CITY", "London").strip(),
            weather_default_lat=_env_float("WEATHER_DEFAULT_LAT", 51.5072),
            weather_default_lon=_env_float("WEATHER_DEFAULT_LON", -0.1276),
            osint_enabled=_env_bool("OSINT_ENABLED", False),
            osint_reports_host_dir=osint_dir,
            osint_cache_dir=osint_cache,
            osint_max_concurrent=_env_int("OSINT_MAX_CONCURRENT", 2),
            osint_max_per_hour=_env_int("OSINT_MAX_PER_HOUR", 8),
            usb_helper_enabled=_env_bool("USB_HELPER_ENABLED", False),
            usb_helper_bin=os.getenv("USB_HELPER_BIN", "/usr/local/sbin/sigil-usb").strip(),
            host_access_enabled=_env_bool("HOST_ACCESS_ENABLED", False),
            host_access_helper_bin=os.getenv("HOST_ACCESS_HELPER_BIN", "/usr/local/sbin/sigil-host-access").strip(),
            host_access_wait_seconds=_env_int("HOST_ACCESS_WAIT_SECONDS", 3600),
            host_access_window_seconds=_env_int("HOST_ACCESS_WINDOW_SECONDS", 600),
        )
