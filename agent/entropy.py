"""Byte-level Shannon entropy helpers."""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path

DEFAULT_READ_LIMIT = 1024 * 1024


def shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy in bits per byte (0.0 - 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in Counter(data).values()
    )


def file_entropy(path: str | Path, max_bytes: int = DEFAULT_READ_LIMIT) -> float:
    """Read up to ``max_bytes`` from a file and return its entropy.

    Reading a bounded prefix keeps the monitor responsive for very large
    files while remaining representative for detection purposes.
    """
    path = Path(path)
    try:
        with path.open("rb") as handle:
            return shannon_entropy(handle.read(max_bytes))
    except (OSError, ValueError):
        return 0.0


def is_high_entropy(value: float, threshold: float = 7.5) -> bool:
    return value >= threshold
