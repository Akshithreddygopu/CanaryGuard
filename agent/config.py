"""Central configuration for CanaryGuard.

Every path can be overridden with an environment variable. Relative values are
resolved against ``CANARYGUARD_HOME`` (the repository root by default) so the
project behaves the same regardless of the current working directory.
"""

from __future__ import annotations

import os
from pathlib import Path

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


def _path(name: str, default: str) -> Path:
    raw = os.getenv(name, default)
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = _HOME / candidate
    return candidate.resolve()


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


BASE_DIR = _REPO_ROOT
HOME_DIR = _HOME
FRONTEND_DIR = BASE_DIR / "frontend"

DATA_DIR = _path("DATA_DIR", "data")
PROTECTED_DIR = _path("PROTECTED_DIR", "sandbox/user_documents")
SNAPSHOT_VAULT_DIR = _path("SNAPSHOT_VAULT_DIR", "sandbox/immutable_snapshots")
UPLOAD_DIR = _path("UPLOAD_DIR", "data/uploads")
DB_PATH = _path("DB_PATH", "data/canaryguard.db")
MODEL_PATH = _path("MODEL_PATH", "data/model.pkl")

ALERT_THRESHOLD = _float("ALERT_THRESHOLD", 60.0)
CONTAINMENT_THRESHOLD = _float("CONTAINMENT_THRESHOLD", 80.0)
SAMPLING_WINDOW_SECONDS = _float("SAMPLING_WINDOW_SECONDS", 15.0)
REPORT_INTERVAL_SECONDS = _float("REPORT_INTERVAL_SECONDS", 1.0)

MAX_UPLOAD_BYTES = _int("MAX_UPLOAD_BYTES", 100 * 1024 * 1024)
VAULT_MASTER_KEY = os.getenv(
    "VAULT_MASTER_KEY", "canaryguard-development-key-change-me"
)
ALLOW_PROCESS_TERMINATION = _bool("ALLOW_PROCESS_TERMINATION", False)

# Authentication. Leave the token empty only for a trusted local demo.
ADMIN_TOKEN = os.getenv("CANARYGUARD_ADMIN_TOKEN", "").strip()
SESSION_SECRET = os.getenv("CANARYGUARD_SESSION_SECRET", "").strip() or (
    VAULT_MASTER_KEY + ":session"
)
SESSION_TTL_SECONDS = _int("SESSION_TTL_SECONDS", 8 * 60 * 60)

# Optional NVIDIA NIM / OpenAI-compatible endpoint for incident summaries.
NVIDIA_API_KEY = os.getenv("NVIDIA_API_KEY", "").strip()
NVIDIA_BASE_URL = os.getenv(
    "NVIDIA_BASE_URL", "https://integrate.api.nvidia.com/v1"
).rstrip("/")
NVIDIA_MODEL = os.getenv("NVIDIA_MODEL", "nvidia/nemotron-3.5-bolt-e4b")
NVIDIA_TIMEOUT_SECONDS = _float("NVIDIA_TIMEOUT_SECONDS", 30.0)

HOST = os.getenv("BACKEND_HOST", "127.0.0.1")
PORT = _int("BACKEND_PORT", 8000)

CANARY_FILES = {
    "CONFIDENTIAL_Q4_FINANCIALS.docx": (
        "Quarterly financial projections.\n"
        "This is a decoy file monitored by CanaryGuard.\n"
    ),
    "employee_payroll_and_passwords.xlsx": (
        "Employee payroll export.\n"
        "This is a decoy file monitored by CanaryGuard.\n"
    ),
    "client_database_master_backup.sql": (
        "CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT);\n"
        "-- CanaryGuard decoy file\n"
    ),
    "private_keys_production.pem": (
        "-----BEGIN PRIVATE KEY-----\n"
        "canaryguard-decoy-not-a-real-key\n"
        "-----END PRIVATE KEY-----\n"
    ),
}


def ensure_directories() -> None:
    for directory in (
        DATA_DIR,
        PROTECTED_DIR,
        SNAPSHOT_VAULT_DIR,
        UPLOAD_DIR,
        DB_PATH.parent,
        MODEL_PATH.parent,
    ):
        directory.mkdir(parents=True, exist_ok=True)
