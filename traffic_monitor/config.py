"""JSON configuration with environment overrides for API credentials."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, TypeVar

from dotenv import load_dotenv


T = TypeVar("T")
PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass
class CaptureConfig:
    interface: str | None = None
    pcap: str | None = None
    promiscuous: bool = True
    snaplen: int = 65535
    queue_size: int = 10000


@dataclass
class StorageConfig:
    database: str = "../data/traffic.db"
    alerts_jsonl: str | None = "../data/alerts.jsonl"


@dataclass
class FloodConfig:
    enabled: bool = True
    window_seconds: float = 1.0
    cooldown_seconds: float = 10.0
    syn_pps: float = 200.0
    udp_pps: float = 1000.0
    icmp_pps: float = 200.0
    min_packets: int = 50
    max_window_packets: int = 200_000


@dataclass
class SensitiveConfig:
    enabled: bool = True
    dictionary: str | None = "sensitive_dict.example.txt"
    cooldown_seconds: float = 30.0
    max_matches_per_event: int = 10
    max_payload_bytes: int = 8192


@dataclass
class ReplayConfig:
    enabled: bool = True
    seq_regression_threshold: int = 1_000_000
    timestamp_regression_threshold: int = 1_000
    timestamp_rate_window_seconds: float = 30.0
    timestamp_rate_factor: float = 10.0
    timestamp_rate_min_delta: int = 10_000
    timestamp_rate_min_samples: int = 5
    timestamp_rate_max_samples: int = 32
    fingerprint_window_seconds: float = 60.0
    fingerprint_cooldown_seconds: float = 5.0
    max_fingerprints: int = 50_000
    window_seconds: float = 5.0
    min_repeats: int = 3
    cooldown_seconds: float = 10.0
    max_tracked_flows: int = 50_000
    max_payloads_per_flow: int = 64
    max_entries_per_payload: int = 16


@dataclass
class LlmConfig:
    """OpenAI-compatible chat-completions API settings.

    The secret is read from an environment variable so it never needs to be
    stored in config/config.json.
    """

    enabled: bool = True
    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o-mini"
    api_key_env: str = "LLM_API_KEY"
    timeout_seconds: float = 60.0
    max_retries: int = 1
    temperature: float = 0.1
    max_tokens: int = 800
    max_history_events: int = 5
    assets: str | None = "assets.json"
    runbook: str | None = "runbooks.md"


@dataclass
class Config:
    capture: CaptureConfig = field(default_factory=CaptureConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)
    flood: FloodConfig = field(default_factory=FloodConfig)
    sensitive: SensitiveConfig = field(default_factory=SensitiveConfig)
    replay: ReplayConfig = field(default_factory=ReplayConfig)
    llm: LlmConfig = field(default_factory=LlmConfig)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _build(cls: type[T], data: dict[str, Any]) -> T:
    names = {item.name for item in fields(cls)}
    return cls(**{key: value for key, value in data.items() if key in names})


def _resolve(value: str | None, base: Path) -> str | None:
    if value is None:
        return None
    path = Path(value)
    return str(path if path.is_absolute() else (base / path).resolve())


def load_env_file(
    path: str | Path, *, override: bool = False
) -> bool:
    """Load one dotenv file; existing process variables win by default."""
    return load_dotenv(dotenv_path=Path(path), override=override)


def load_project_env(
    config_dir: str | Path | None = None,
) -> Path | None:
    """Load the nearest project ``.env`` without overwriting shell variables."""
    explicit = os.getenv("TRAFFIC_MONITOR_ENV_FILE")
    if explicit:
        target = Path(explicit).expanduser().resolve()
        load_env_file(target)
        return target

    candidates: list[Path] = []
    if config_dir is not None:
        config_path = Path(config_dir).resolve()
        candidates.extend((config_path.parent / ".env", config_path / ".env"))
    candidates.extend((Path.cwd() / ".env", PROJECT_ROOT / ".env"))

    seen: set[Path] = set()
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if resolved.is_file():
            load_env_file(resolved)
            return resolved
    return None


def load_config(path: str | Path) -> Config:
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(
            f"配置文件不存在：{path}。请从项目根目录运行，或显式传入 --config。"
        )
    raw = json.loads(path.read_text(encoding="utf-8"))
    base = path.resolve().parent
    load_project_env(base)
    config = Config(
        capture=_build(CaptureConfig, raw.get("capture", {})),
        storage=_build(StorageConfig, raw.get("storage", {})),
        flood=_build(FloodConfig, raw.get("flood", {})),
        sensitive=_build(SensitiveConfig, raw.get("sensitive", {})),
        replay=_build(ReplayConfig, raw.get("replay", {})),
        llm=_build(LlmConfig, raw.get("llm", {})),
    )

    config.capture.pcap = _resolve(config.capture.pcap, base)
    config.storage.database = _resolve(config.storage.database, base) or config.storage.database
    config.storage.alerts_jsonl = _resolve(config.storage.alerts_jsonl, base)
    config.sensitive.dictionary = _resolve(config.sensitive.dictionary, base)
    config.llm.assets = _resolve(config.llm.assets, base)
    config.llm.runbook = _resolve(config.llm.runbook, base)

    # Environment overrides keep deployment-specific values outside the repo.
    if os.getenv("LLM_API_BASE"):
        config.llm.base_url = os.environ["LLM_API_BASE"]
    if os.getenv("LLM_MODEL"):
        config.llm.model = os.environ["LLM_MODEL"]
    return config
