"""Environment variable validation script.

Validates that all required environment variables are present and properly formatted.
Used as a CI gate: `python utils/env_validation.py` must exit 0.

Exit codes:
  0 - All vars valid
  1 - Missing required var
  2 - Type/format error
  3 - Value out of range
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Load .env from project root so standalone runs also validate
PROJECT_ROOT = Path(__file__).resolve().parents[1]
env_file = PROJECT_ROOT / ".env"
if env_file.exists():
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key.strip(), value)

from typing import Any

# Import the new Pydantic Settings after it's created
# This script validates the .env file and config

REQUIRED_VARS = [
    "CANARYGUARD_HOME",
    "CANARYGUARD_ADMIN_TOKEN",
    "CANARYGUARD_SESSION_SECRET",
    "VAULT_MASTER_KEY",
    "NVIDIA_API_KEY",
    "NVIDIA_MODEL",
    "NVIDIA_BASE_URL",
    "ALLOW_PROCESS_TERMINATION",
    "ALERT_THRESHOLD",
    "CONTAINMENT_THRESHOLD",
    "MAX_UPLOAD_BYTES",
    "SESSION_TTL_SECONDS",
    "SESSION_SECRET",
]

VALIDATE_TYPE = {
    "CANARYGUARD_HOME": str,
    "CANARYGUARD_ADMIN_TOKEN": str,
    "CANARYGUARD_SESSION_SECRET": str,
    "VAULT_MASTER_KEY": str,
    "NVIDIA_API_KEY": str,
    "NVIDIA_MODEL": str,
    "NVIDIA_BASE_URL": str,
    "ALLOW_PROCESS_TERMINATION": lambda v: v.lower() in ("true", "1", "yes"),
    "ALERT_THRESHOLD": float,
    "CONTAINMENT_THRESHOLD": float,
    "MAX_UPLOAD_BYTES": int,
    "SESSION_TTL_SECONDS": int,
    "SESSION_SECRET": str,
}

RANGE_VARS = {
    "ALERT_THRESHOLD": (0, 100),
    "CONTAINMENT_THRESHOLD": (0, 100),
    "MAX_UPLOAD_BYTES": (1024, 10 * 1024 * 1024 * 1024),  # 1 KB to 10 GB
    "SESSION_TTL_SECONDS": (60, 604800),  # 1 min to 7 days
}


def validate_var(name: str, value: str) -> tuple[bool, str]:
    """Validate a single environment variable.

    Returns (is_valid, error_message).
    """
    if name not in os.environ:
        return False, f"Missing required environment variable: {name}"

    expected_type = VALIDATE_TYPE.get(name)
    if expected_type is not None:
        try:
            if callable(expected_type):
                expected_type(value)
            else:
                expected_type(value)  # May raise ValueError
        except (ValueError, TypeError) as e:
            return False, f"Invalid type for {name}: {value}. Expected {expected_type.__name__}. Error: {e}"

    if name in RANGE_VARS:
        min_val, max_val = RANGE_VARS[name]
        try:
            numeric_value = expected_type(value) if not callable(expected_type) else expected_type(value)
            if numeric_value < min_val or numeric_value > max_val:
                return False, f"{name} out of range [{min_val}, {max_val}], got {numeric_value}"
        except (ValueError, TypeError):
            return False, f"Cannot validate range for {name}: {value}"

    return True, ""


def main() -> int:
    """Run all validations and return exit code."""
    errors: list[str] = []

    for var_name in REQUIRED_VARS:
        is_valid, error = validate_var(var_name, os.getenv(var_name, ""))
        if not is_valid:
            errors.append(error)

    if errors:
        print("Environment validation FAILED:")
        for error in errors:
            print(f"  - {error}")
        return 1

    print("Environment validation PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())