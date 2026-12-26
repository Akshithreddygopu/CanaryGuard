"""Deception layer: plant and identify decoy honeyfiles."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from .config import CANARY_FILES, PROTECTED_DIR

CANARY_NAMES = frozenset(CANARY_FILES)


def deploy_honeyfiles(
    directory: str | Path | None = None,
    names: Iterable[str] | None = None,
) -> list[Path]:
    """Create decoy files with the correct baseline content.

    Overwrites any existing files so that the canary status always reflects
    the expected content. This ensures the system reports the correct number
    of armed canaries on startup.
    """
    target = Path(directory or PROTECTED_DIR)
    target.mkdir(parents=True, exist_ok=True)
    selected = list(names or CANARY_NAMES)
    created: list[Path] = []
    for name in selected:
        path = target / name
        path.write_bytes(CANARY_FILES[name].encode("utf-8"))
        created.append(path)
    return created


def rearm_honeyfiles(directory: str | Path | None = None) -> list[Path]:
    """Rewrite every decoy to its clean baseline content."""
    target = Path(directory or PROTECTED_DIR)
    target.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    for name, content in CANARY_FILES.items():
        path = target / name
        path.write_bytes(content.encode("utf-8"))
        paths.append(path)
    return paths


def is_honeyfile(
    path: str | Path,
    directory: str | Path | None = None,
) -> bool:
    """Return True when ``path`` refers to one of the decoy files."""
    candidate = Path(path)
    if candidate.name not in CANARY_NAMES:
        return False
    target = Path(directory or PROTECTED_DIR)
    try:
        return candidate.resolve().parent == target.resolve()
    except OSError:
        return False


def canary_status(directory: str | Path | None = None) -> list[dict]:
    """Describe each canary for the dashboard."""
    target = Path(directory or PROTECTED_DIR)
    status: list[dict] = []
    for name, content in CANARY_FILES.items():
        path = target / name
        armed = path.exists() and path.read_bytes() == content.encode("utf-8")
        status.append(
            {
                "name": name,
                "path": str(path),
                "armed": armed,
                "size": path.stat().st_size if path.exists() else 0,
            }
        )
    return status
