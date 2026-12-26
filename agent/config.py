"""Central configuration for CanaryGuard.

Every path can be overridden with an environment variable. Relative values are
resolved against ``CANARYGUARD_HOME`` (the repository root by default) so the
project behaves the same regardless of the current working directory.

Pydantic :class:`~pydantic.BaseModel` settings with type validation are available
via the :class:`~agent.config.Settings` class; module-level names are preserved
for backward compatibility.
"""

from __future__ import annotations

import os
import warnings
from pathlib import Path
from typing import Dict

from pydantic import BaseModel

_REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_dotenv() -> None:
    """Load a simple KEY=VALUE .env file without an extra dependency."""
    env_file = _REPO_ROOT / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key.strip(), value)


_load_dotenv()
_HOME = Path(os.getenv("CANARYGUARD_HOME", str(_REPO_ROOT))).expanduser().resolve()


def _path(value: str, home: str | Path | None = None) -> str:
    """Resolve a value as a path against ``CANARYGUARD_HOME``."""
    home = Path(home) if home else _HOME
    return str((home / value).resolve())


def _bool(value: str, default: bool = False) -> bool:
    """Convert a string to bool."""
    return value.lower() in ("true", "1", "yes")


def _float(value: str, default: float = 0.0) -> float:
    """Convert a string to float."""
    return float(value)


def _int(value: str, default: int = 0) -> int:
    """Convert a string to int."""
    return int(value)


# ── Pydantic Settings class (BaseModel, not BaseSettings) ────────────────

class Settings(BaseModel):
    """Pydantic BaseModel-backed settings with type validation.

    Unlike BaseSettings, this does not auto-read os.env at class definition
    time, avoiding the ModelPrivateAttr warning. Values are loaded lazily
    via init_settings().
    """

    alert_threshold: float = 60.0
    containment_threshold: float = 80.0
    max_upload_bytes: int = 943718400
    report_interval_seconds: float = 1.0
    sampling_window_seconds: int = 15
    ca_files: Dict[str, str] = {
        "canary_1.txt": "IMPORTANT DOCUMENTS - DO NOT MODIFY",
        "canary_2.txt": "FINANCIAL RECORDS - SENSITIVE",
        "canary_3.txt": "PROJECT PLANS - CONFIDENTIAL",
        "canary_4.txt": "USER DATABASE EXPORT - DO NOT DELETE",
    }
    protected_dir: str = "sandbox/user_documents"
    snapshot_vault_dir: str = "sandbox/immutable_snapshots"
    upload_dir: str = "data/uploads"
    db_path: str = "data/canaryguard.db"
    model_path: str = "data/model.pkl"
    frontend_dir: str = "frontend"
    rate_limit_requests: int = 600
    login_attempts: int = 5
    decoy_paths: str = "/.env|/admin|/api/debug|/api/admin/keys"
    allow_process_termination: bool = False
    admin_token: str = ""
    session_secret: str = ""
    session_ttl_seconds: int = 28800
    nvidia_api_key: str = ""
    nvidia_model: str = "nvidia/nemotron-3.5-bolt-e4b"
    nvidia_base_url: str = "https://integrate.api.nvidia.com/v1"
    nvidia_timeout_seconds: int = 30
    vault_master_key: str = ""
    host: str = "127.0.0.1"
    port: int = 8000

    model_config = {"arbitrary_types_allowed": True, "extra": "allow"}


# ── Lazy singleton ──────────────────────────────────────────────────────

_settings: Settings | None = None


def init_settings() -> Settings:
    """Initialize or re-initialize the global settings from .env / environment.

    Returns the :class:`~agent.config.Settings` instance. Safe to call
    multiple times; subsequent calls override with new environment values.
    """
    global _settings, _HOME
    # Load .env fresh each time
    _load_dotenv()
    _HOME = Path(os.getenv("CANARYGUARD_HOME", str(_REPO_ROOT))).expanduser().resolve()
    env_aliases = {
        "alert_threshold": ("ALERT_THRESHOLD",),
        "containment_threshold": ("CONTAINMENT_THRESHOLD",),
        "max_upload_bytes": ("MAX_UPLOAD_BYTES",),
        "report_interval_seconds": ("REPORT_INTERVAL_SECONDS",),
        "sampling_window_seconds": ("SAMPLING_WINDOW_SECONDS",),
        "protected_dir": ("PROTECTED_DIR",),
        "snapshot_vault_dir": ("SNAPSHOT_VAULT_DIR",),
        "upload_dir": ("UPLOAD_DIR",),
        "db_path": ("DB_PATH",),
        "model_path": ("MODEL_PATH",),
        "frontend_dir": ("FRONTEND_DIR",),
        "rate_limit_requests": ("RATE_LIMIT_REQUESTS",),
        "login_attempts": ("LOGIN_ATTEMPTS",),
        "decoy_paths": ("DECOY_PATHS",),
        "allow_process_termination": ("ALLOW_PROCESS_TERMINATION",),
        "admin_token": ("CANARYGUARD_ADMIN_TOKEN",),
        "session_secret": ("CANARYGUARD_SESSION_SECRET", "SESSION_SECRET"),
        "session_ttl_seconds": ("SESSION_TTL_SECONDS",),
        "nvidia_api_key": ("NVIDIA_API_KEY",),
        "nvidia_model": ("NVIDIA_MODEL",),
        "nvidia_base_url": ("NVIDIA_BASE_URL",),
        "nvidia_timeout_seconds": ("NVIDIA_TIMEOUT_SECONDS",),
        "vault_master_key": ("VAULT_MASTER_KEY",),
        "host": ("BACKEND_HOST",),
        "port": ("BACKEND_PORT",),
    }
    env_vars: dict[str, str] = {}
    for field_name, env_names in env_aliases.items():
        for env_name in env_names:
            value = os.getenv(env_name)
            if value is not None:
                env_vars[field_name] = value
                break
    try:
        _settings = Settings(**env_vars)
    except Exception as exc:  # noqa: BLE001
        warnings.warn(f"Could not initialize Settings from environment: {exc}. Using defaults.")
        _settings = Settings()
    setattr(_settings, "CANARYGUARD_ADMIN_TOKEN", _settings.admin_token)
    setattr(_settings, "ALLOW_PROCESS_TERMINATION", _settings.allow_process_termination)
    setattr(_settings, "CONTAINMENT_THRESHOLD", _settings.containment_threshold)
    setattr(_settings, "MAX_UPLOAD_BYTES", _settings.max_upload_bytes)
    setattr(_settings, "PROTECTED_DIR", _settings.protected_dir)
    setattr(_settings, "VAULT_MASTER_KEY", _settings.vault_master_key)
    setattr(_settings, "NVIDIA_MODEL", _settings.nvidia_model)
    setattr(_settings, "SESSION_SECRET", _settings.session_secret)
    setattr(_settings, "SESSION_TTL_SECONDS", _settings.session_ttl_seconds)
    setattr(_settings, "ADMIN_TOKEN", _settings.admin_token)
    setattr(_settings, "RATE_LIMIT_REQUESTS", _settings.rate_limit_requests)
    setattr(_settings, "LOGIN_ATTEMPTS", _settings.login_attempts)
    setattr(_settings, "DECOY_PATHS", _settings.decoy_paths)
    setattr(_settings, "SAMPLING_WINDOW_SECONDS", _settings.sampling_window_seconds)
    setattr(_settings, "REPORT_INTERVAL_SECONDS", _settings.report_interval_seconds)
    setattr(_settings, "CANARY_FILES", _settings.ca_files)

    # Generate secure defaults for secrets when not provided via env/.env.
    # Never ship hardcoded secrets — they must be unique per deployment.
    import secrets as _secrets_mod
    if not _settings.session_secret:
        _settings.session_secret = _secrets_mod.token_hex(32)
        setattr(_settings, "SESSION_SECRET", _settings.session_secret)
    if not _settings.vault_master_key:
        _settings.vault_master_key = _secrets_mod.token_hex(32)
        setattr(_settings, "VAULT_MASTER_KEY", _settings.vault_master_key)

    if "_sync_module_settings" in globals():
        _sync_module_settings()
    return _settings


def _settings_fields() -> list[str]:
    """Return field names of the Settings model."""
    return list(Settings.model_fields)  # type: ignore[attr-defined]


def _reload_settings() -> None:
    """Reload settings from environment (internal helper)."""
    init_settings()


def get_settings() -> Settings:
    """Return the current settings instance, initializing if needed."""
    global _settings
    if _settings is None:
        _settings = init_settings()
    return _settings


# Module-level settings singleton (initialized at import time)
settings = init_settings()


# ── Backward-compatible module-level names ───────────────────────────────

#: Alert threshold risk score for triggering incidents.
ALERT_THRESHOLD: float = 60.0

#: Containment threshold risk score for triggering process containment.
CONTAINMENT_THRESHOLD: float = 80.0

#: Maximum upload size in bytes (900 MB).
MAX_UPLOAD_BYTES: int = 943718400

#: Report interval in seconds.
REPORT_INTERVAL_SECONDS: float = 1.0

#: Sampling window in seconds for behavioral features.
SAMPLING_WINDOW_SECONDS: int = 15

#: Canary/decoy file names and baseline content.
#: Used by agent/honeyfiles.py deploy_honeyfiles() and rearm_honeyfiles().
CANARY_FILES: dict[str, str] = {
    "canary_1.txt": "IMPORTANT DOCUMENTS - DO NOT MODIFY",
    "canary_2.txt": "FINANCIAL RECORDS - SENSITIVE",
    "canary_3.txt": "PROJECT PLANS - CONFIDENTIAL",
    "canary_4.txt": "USER DATABASE EXPORT - DO NOT DELETE",
}

#: Protected sandbox directory (relative to CANARYGUARD_HOME).
PROTECTED_DIR: str = "sandbox/user_documents"

#: Snapshot vault directory (relative to CANARYGUARD_HOME).
SNAPSHOT_VAULT_DIR: str = "sandbox/immutable_snapshots"

#: Upload storage directory (relative to CANARYGUARD_HOME).
UPLOAD_DIR: str = "data/uploads"

#: SQLite audit ledger path (relative to CANARYGUARD_HOME).
DB_PATH: str = "data/canaryguard.db"

#: Trained model path (relative to CANARYGUARD_HOME).
MODEL_PATH: str = "data/model.pkl"

#: Frontend web UI directory (relative to CANARYGUARD_HOME).
FRONTEND_DIR: str = "frontend"

#: Rate limit: requests per client per minute.
RATE_LIMIT_REQUESTS: int = 600

#: Login attempts per client per 5 minutes before throttling.
LOGIN_ATTEMPTS: int = 5

#: Decoy endpoint paths (pipe-separated, served with fake content).
DECOY_PATHS: str = "/.env|/admin|/api/debug|/api/admin/keys"

#: Allow actual process termination by the agent.
#: Defaults to FALSE (simulated mode) for safety.
#: Set TRUE only in disposable test VMs.
ALLOW_PROCESS_TERMINATION: bool = False

#: Admin token for operator authentication.
#: If empty, authentication is disabled (local demo mode).
ADMIN_TOKEN: str = ""

#: Session secret key for signing cookies.
#: Auto-generated if not set via CANARYGUARD_SESSION_SECRET / SESSION_SECRET env var.
SESSION_SECRET: str = ""

#: Session time-to-live in seconds.
SESSION_TTL_SECONDS: int = 28800

#: Maximum upload size in bytes (900 MB).
MAX_UPLOAD_BYTES: int = 943718400

#: Frontend web UI directory (relative to CANARYGUARD_HOME).
FRONTEND_DIR: str = "frontend"

#: Snapshot vault directory (relative to CANARYGUARD_HOME).
SNAPSHOT_VAULT_DIR: str = "sandbox/immutable_snapshots"

#: Vault master key for deriving encryption keys.
#: Auto-generated if not set via VAULT_MASTER_KEY env var.
VAULT_MASTER_KEY: str = ""

#: NVIDIA API key for incident summarization via NIM.
#: If empty, AI advisor is disabled and deterministic heuristic summaries are returned instead.
NVIDIA_API_KEY: str = ""

#: NVIDIA NIM model ID for incident summarization.
NVIDIA_MODEL: str = "nvidia/nemotron-3.5-bolt-e4b"

#: NVIDIA API base URL for NIM endpoints.
NVIDIA_BASE_URL: str = "https://integrate.api.nvidia.com/v1"

#: Timeout in seconds for NVIDIA API calls.
#: Minimum 5s, maximum 120s.
NVIDIA_TIMEOUT_SECONDS: int = 30

#: FastAPI bind host and port.
HOST: str = "127.0.0.1"
PORT: int = 8000


def _sync_module_settings() -> None:
    """Keep backward-compatible module constants aligned with environment settings."""
    global ALERT_THRESHOLD, CONTAINMENT_THRESHOLD, MAX_UPLOAD_BYTES
    global REPORT_INTERVAL_SECONDS, SAMPLING_WINDOW_SECONDS, CANARY_FILES
    global PROTECTED_DIR, SNAPSHOT_VAULT_DIR, UPLOAD_DIR, DB_PATH, MODEL_PATH
    global FRONTEND_DIR, RATE_LIMIT_REQUESTS, LOGIN_ATTEMPTS, DECOY_PATHS
    global ALLOW_PROCESS_TERMINATION, ADMIN_TOKEN, SESSION_SECRET
    global SESSION_TTL_SECONDS, VAULT_MASTER_KEY, NVIDIA_API_KEY
    global NVIDIA_MODEL, NVIDIA_BASE_URL, NVIDIA_TIMEOUT_SECONDS, HOST, PORT

    current = get_settings()
    ALERT_THRESHOLD = current.alert_threshold
    CONTAINMENT_THRESHOLD = current.containment_threshold
    MAX_UPLOAD_BYTES = current.max_upload_bytes
    REPORT_INTERVAL_SECONDS = current.report_interval_seconds
    SAMPLING_WINDOW_SECONDS = current.sampling_window_seconds
    CANARY_FILES = current.ca_files
    PROTECTED_DIR = Path(_path(current.protected_dir))
    SNAPSHOT_VAULT_DIR = Path(_path(current.snapshot_vault_dir))
    UPLOAD_DIR = Path(_path(current.upload_dir))
    DB_PATH = Path(_path(current.db_path))
    MODEL_PATH = Path(_path(current.model_path))
    FRONTEND_DIR = current.frontend_dir
    if not Path(FRONTEND_DIR).is_absolute():
        FRONTEND_DIR = _REPO_ROOT / FRONTEND_DIR
    RATE_LIMIT_REQUESTS = current.rate_limit_requests
    LOGIN_ATTEMPTS = current.login_attempts
    DECOY_PATHS = current.decoy_paths
    ALLOW_PROCESS_TERMINATION = current.allow_process_termination
    ADMIN_TOKEN = current.admin_token
    SESSION_SECRET = current.session_secret
    SESSION_TTL_SECONDS = current.session_ttl_seconds
    VAULT_MASTER_KEY = current.vault_master_key
    NVIDIA_API_KEY = current.nvidia_api_key
    NVIDIA_MODEL = current.nvidia_model
    NVIDIA_BASE_URL = current.nvidia_base_url
    NVIDIA_TIMEOUT_SECONDS = current.nvidia_timeout_seconds
    HOST = current.host
    PORT = current.port


_sync_module_settings()


# ── Directory utilities ──────────────────────────────────────────────────

def ensure_directories() -> None:
    """Create all required directories based on CANARYGUARD_HOME setting.

    Resolves relative paths against CANARYGUARD_HOME (or project root if not set).
    Creates directories if they don't exist. Safe to call multiple times.
    Note: DB_PATH and MODEL_PATH are file paths; only their parent directories
    are created. If the files already exist, they are left untouched.
    """
    from pathlib import Path

    home = _HOME if _HOME else Path(__file__).resolve().parents[1]

    # Create directory dirs as Path objects
    Path(home / Path(PROTECTED_DIR)).mkdir(parents=True, exist_ok=True)
    Path(home / Path(SNAPSHOT_VAULT_DIR)).mkdir(parents=True, exist_ok=True)
    Path(home / Path(UPLOAD_DIR)).mkdir(parents=True, exist_ok=True)

    # Create parent dirs for file paths (as strings, preserving str type)
    db_parent = str(home / Path(DB_PATH).parent)
    model_parent = str(home / Path(MODEL_PATH).parent)
    # Ensure parent directories exist
    Path(db_parent).mkdir(parents=True, exist_ok=True)
    Path(model_parent).mkdir(parents=True, exist_ok=True)


# ── Configuration schema ─────────────────────────────────────────────────

class CONFIG_SCHEMA(BaseModel):
    """Pydantic BaseModel representing the configuration schema for validation."""

    alert_threshold: float = 60.0
    containment_threshold: float = 80.0
    max_upload_bytes: int = 943718400
    report_interval_seconds: float = 1.0
    sampling_window_seconds: int = 15
    ca_files: dict[str, str] = {
        "canary_1.txt": "IMPORTANT DOCUMENTS - DO NOT MODIFY",
        "canary_2.txt": "FINANCIAL RECORDS - SENSITIVE",
        "canary_3.txt": "PROJECT PLANS - CONFIDENTIAL",
        "canary_4.txt": "USER DATABASE EXPORT - DO NOT DELETE",
    }
    protected_dir: str = "sandbox/user_documents"
    snapshot_vault_dir: str = "sandbox/immutable_snapshots"
    upload_dir: str = "data/uploads"
    db_path: str = "data/canaryguard.db"
    model_path: str = "data/model.pkl"
    frontend_dir: str = "frontend"
    rate_limit_requests: int = 600
    login_attempts: int = 5
    decoy_paths: str = "/.env|/admin|/api/debug|/api/admin/keys"
    allow_process_termination: bool = False
    admin_token: str = ""
    session_secret: str = ""
    session_ttl_seconds: int = 28800
    nvidia_api_key: str = ""
    nvidia_model: str = "nvidia/nemotron-3.5-bolt-e4b"
    nvidia_base_url: str = "https://integrate.api.nvidia.com/v1"
    nvidia_timeout_seconds: int = 30


# ════════════════════════════════════════════════════════════════════════
# End of agent/config.py
# ═════════════════════════════════════════════════════════════════════════