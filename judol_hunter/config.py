"""12-factor configuration loader for judol-hunter with multi-model failover chains."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path


def _split_models(raw: str, default: str) -> list[str]:
    """Split comma-separated model names and deduplicate while preserving order."""
    items = [m.strip() for m in (raw.strip() or default).split(",") if m.strip()]
    return list(dict.fromkeys(items))


@dataclass(frozen=True, slots=True)
class AIProviderConfig:
    """Single OpenAI-compatible LLM model endpoint in the failover chain."""

    name: str
    base_url: str
    api_key: str
    model: str
    timeout_seconds: float = 25.0

    @property
    def provider_group(self) -> str:
        """Base provider identifier (e.g. 'gemini' for 'gemini:gemini-2.5-flash')."""
        return self.name.split(":", 1)[0]

    def masked_key(self) -> str:
        """Return masked API key safe for UI/logging output."""
        if len(self.api_key) <= 4:
            return "****"
        return f"****{self.api_key[-4:]}"


@dataclass(frozen=True, slots=True)
class Config:
    """Immutable runtime configuration loaded from environment and optional .env file."""

    db_path: Path = Path("data/hunter.db")
    ready_csv_path: Path = Path("data/ready_links.csv")
    ready_txt_path: Path = Path("data/ready_links.txt")
    sheet_urls: tuple[str, ...] = field(default_factory=tuple)
    host: str = "127.0.0.1"
    port: int = 8080
    proxy_url: str = ""
    verifier_concurrency: int = 25
    http_timeout: float = 10.0
    scrape_interval_minutes: int = 15
    urlscan_api_key: str = ""
    urlscan_api_keys: tuple[str, ...] = field(default_factory=tuple)
    team_name: str = "Tim Hackathon 303"
    team_contact: str = ""
    dossier_dir: Path = Path("data/dossiers")
    ai_batch_size: int = 10
    ai_providers: tuple[AIProviderConfig, ...] = field(default_factory=tuple)


def load_dotenv(env_path: Path = Path(".env")) -> None:
    """Load simple KEY=VALUE lines, preserving non-empty process environment values."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and (key not in os.environ or not os.environ[key].strip()):
            os.environ[key] = value


def _parse_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer: {raw!r}") from exc
    return max(minimum, min(maximum, val))


def _parse_float(name: str, default: float, minimum: float, maximum: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be a number: {raw!r}") from exc
    return max(minimum, min(maximum, val))


def _parse_sheet_urls() -> tuple[str, ...]:
    raw = os.environ.get("HUNTER_SHEET_URLS", "").strip()
    if not raw:
        return ()
    items = [part.strip() for part in raw.replace("\n", ",").split(",") if part.strip()]
    return tuple(items[:4])


def _parse_urlscan_api_keys() -> tuple[str, ...]:
    """Parse one or more comma/newline-separated urlscan.io API keys preserving order."""
    raw_combined = ",".join(
        part
        for part in (
            os.environ.get("HUNTER_URLSCAN_API_KEY", "").strip(),
            os.environ.get("HUNTER_URLSCAN_API_KEYS", "").strip(),
        )
        if part
    )
    if not raw_combined:
        return ()
    items = [part.strip() for part in raw_combined.replace("\n", ",").split(",") if part.strip()]
    return tuple(dict.fromkeys(items))


def _build_ai_providers() -> tuple[AIProviderConfig, ...]:
    """Build ordered multi-model failover chain: DeepSeek -> Gemini -> 9Router -> Grok (+ Groq)."""
    providers: list[AIProviderConfig] = []

    raw_json = os.environ.get("HUNTER_AI_PROVIDERS", "").strip()
    if raw_json:
        try:
            items = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ValueError(f"HUNTER_AI_PROVIDERS must be valid JSON array: {exc}") from exc
        if not isinstance(items, list):
            raise ValueError("HUNTER_AI_PROVIDERS must be a JSON array")
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                raise ValueError(f"HUNTER_AI_PROVIDERS[{idx}] must be an object")
            base_url = str(item.get("base_url", "")).strip().rstrip("/")
            api_key = str(item.get("api_key", "")).strip()
            base_name = str(item.get("name", f"provider-{idx+1}")).strip()
            raw_models = str(item.get("model", "")).strip()
            if base_url and raw_models:
                for model in _split_models(raw_models, raw_models):
                    entry_name = f"{base_name}:{model}" if ":" not in base_name else base_name
                    providers.append(
                        AIProviderConfig(
                            name=entry_name,
                            base_url=base_url,
                            api_key=api_key or "no-key",
                            model=model,
                            timeout_seconds=float(item.get("timeout_seconds", 25.0)),
                        )
                    )

    shorthands = [
        (
            "netra",
            os.environ.get("NETRA_BASE_URL", "").strip() or "https://api.netraruntime.com/v1",
            os.environ.get("NETRA_API_KEY", "").strip(),
            _split_models(os.environ.get("NETRA_MODEL", ""), "deepseek/deepseek-v4.1-flash:uncensored"),
            35.0,
        ),
        (
            "deepseek",
            os.environ.get("DEEPSEEK_BASE_URL", "").strip() or "https://api.deepseek.com/v1",
            os.environ.get("DEEPSEEK_API_KEY", "").strip(),
            _split_models(os.environ.get("DEEPSEEK_MODEL", ""), "deepseek-chat,deepseek-reasoner"),
            25.0,
        ),
        (
            "gemini",
            "https://generativelanguage.googleapis.com/v1beta/openai",
            os.environ.get("GEMINI_API_KEY", "").strip(),
            _split_models(
                os.environ.get("GEMINI_MODEL", ""),
                "gemini-3.5-flash-lite,gemini-flash-lite-latest,gemini-3.1-flash-lite",
            ),
            25.0,
        ),
        (
            "9router",
            os.environ.get("NINEROUTER_BASE_URL", "").strip() or "http://localhost:20128/v1",
            os.environ.get("NINEROUTER_API_KEY", "").strip(),
            _split_models(os.environ.get("NINEROUTER_MODEL", ""), "combo/free"),
            30.0,
        ),
        (
            "grok",
            os.environ.get("GROK_BASE_URL", "").strip() or "https://api.x.ai/v1",
            os.environ.get("GROK_API_KEY", "").strip(),
            _split_models(os.environ.get("GROK_MODEL", ""), "grok-3-mini"),
            45.0,
        ),
        (
            "groq",
            "https://api.groq.com/openai/v1",
            os.environ.get("GROQ_API_KEY", "").strip(),
            _split_models(
                os.environ.get("GROQ_MODEL", ""),
                "openai/gpt-oss-120b,qwen/qwen3.8-27b,openai/gpt-oss-20b",
            ),
            25.0,
        ),
    ]
    existing_keys = {(p.base_url, p.model) for p in providers}
    for base_name, base_url, api_key, models, timeout_s in shorthands:
        if not api_key:
            continue
        clean_url = base_url.rstrip("/")
        for model in models:
            if (clean_url, model) in existing_keys:
                continue
            existing_keys.add((clean_url, model))
            providers.append(
                AIProviderConfig(
                    name=f"{base_name}:{model}",
                    base_url=clean_url,
                    api_key=api_key,
                    model=model,
                    timeout_seconds=timeout_s,
                )
            )

    return tuple(providers)


def load_config(env_path: Path | None = Path(".env")) -> Config:
    """Load validated Config from optional .env file and OS environment variables."""
    if env_path is not None:
        if env_path == Path(".env"):
            project_env = Path(__file__).resolve().parent.parent / ".env"
            if project_env.is_file():
                env_path = project_env
        load_dotenv(env_path)

    urlscan_keys = _parse_urlscan_api_keys()
    return Config(
        db_path=Path(os.environ.get("HUNTER_DB_PATH", "data/hunter.db").strip() or "data/hunter.db"),
        ready_csv_path=Path(os.environ.get("HUNTER_READY_CSV", "data/ready_links.csv").strip() or "data/ready_links.csv"),
        ready_txt_path=Path(os.environ.get("HUNTER_READY_TXT", "data/ready_links.txt").strip() or "data/ready_links.txt"),
        sheet_urls=_parse_sheet_urls(),
        host=os.environ.get("HUNTER_HOST", "127.0.0.1").strip() or "127.0.0.1",
        port=_parse_int("HUNTER_PORT", 8080, 1, 65535),
        proxy_url=os.environ.get("HUNTER_PROXY_URL", "").strip(),
        verifier_concurrency=_parse_int("HUNTER_VERIFIER_CONCURRENCY", 25, 1, 100),
        http_timeout=_parse_float("HUNTER_HTTP_TIMEOUT", 10.0, 2.0, 60.0),
        scrape_interval_minutes=_parse_int("HUNTER_SCRAPE_INTERVAL_MIN", 15, 2, 120),
        urlscan_api_key=urlscan_keys[0] if urlscan_keys else "",
        urlscan_api_keys=urlscan_keys,
        team_name=os.environ.get("HUNTER_TEAM_NAME", "Tim Hackathon 303").strip() or "Tim Hackathon 303",
        team_contact=os.environ.get("HUNTER_TEAM_CONTACT", "").strip(),
        dossier_dir=Path(os.environ.get("HUNTER_DOSSIER_DIR", "data/dossiers").strip() or "data/dossiers"),
        ai_batch_size=_parse_int("HUNTER_AI_BATCH_SIZE", 10, 1, 20),
        ai_providers=_build_ai_providers(),
    )
