"""Rolling-window behavioural feature extraction."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from .config import SAMPLING_WINDOW_SECONDS

FEATURE_NAMES = (
    "canary_hit",
    "encrypted_extension",
    "high_entropy",
    "mass_rename",
    "write_burst",
    "delete_burst",
    "entropy_delta",
    "suspicious_process",
)

ENCRYPTED_SUFFIXES = {".locked", ".crypto", ".encrypted", ".enc", ".crypt"}
SUSPICIOUS_PROCESS_MARKERS = ("ransom", "crypt", "locker", "wiper", "malware")


@dataclass
class ActivityEvent:
    kind: str
    path: str
    timestamp: float = field(default_factory=time.time)
    entropy: float = 0.0
    previous_entropy: float = 0.0
    pid: int | None = None
    process: str | None = None

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "path": self.path,
            "timestamp": self.timestamp,
            "entropy": round(self.entropy, 3),
            "pid": self.pid,
            "process": self.process,
        }


class RollingWindow:
    """Thread-safe sliding window of file/process activity."""

    def __init__(self, window_seconds: float = SAMPLING_WINDOW_SECONDS) -> None:
        self.window_seconds = window_seconds
        self._events: deque[ActivityEvent] = deque(maxlen=1000)
        self._lock = threading.RLock()

    def record(
        self,
        kind: str,
        path: str | Path,
        *,
        entropy: float = 0.0,
        previous_entropy: float = 0.0,
        pid: int | None = None,
        process: str | None = None,
    ) -> ActivityEvent:
        event = ActivityEvent(
            kind=kind,
            path=str(path),
            entropy=entropy,
            previous_entropy=previous_entropy,
            pid=pid,
            process=process,
        )
        with self._lock:
            self._events.append(event)
        return event

    def clear(self) -> None:
        with self._lock:
            self._events.clear()

    def events(self, now: float | None = None) -> list[ActivityEvent]:
        cutoff = (now or time.time()) - self.window_seconds
        with self._lock:
            return [event for event in self._events if event.timestamp >= cutoff]

    def feature_dict(self) -> dict[str, float]:
        events = self.events()
        writes = [e for e in events if e.kind in {"created", "modified"}]
        renames = [e for e in events if e.kind == "renamed"]
        deletes = [e for e in events if e.kind == "deleted"]
        canaries = [e for e in events if e.kind == "canary"]
        encrypted = [
            e
            for e in events
            if Path(e.path).suffix.lower() in ENCRYPTED_SUFFIXES
        ]
        max_entropy = max((e.entropy for e in events), default=0.0)
        max_delta = max(
            (max(0.0, e.entropy - e.previous_entropy) for e in events), default=0.0
        )
        suspicious_process = any(
            e.process and any(marker in e.process.lower() for marker in SUSPICIOUS_PROCESS_MARKERS)
            for e in events
        )

        return {
            "canary_hit": 1.0 if canaries else 0.0,
            "encrypted_extension": 1.0 if encrypted else 0.0,
            "high_entropy": 1.0 if max_entropy >= 7.5 else 0.0,
            "mass_rename": min(1.0, len(renames) / 5.0),
            "write_burst": min(1.0, len(writes) / 20.0),
            "delete_burst": min(1.0, len(deletes) / 8.0),
            "entropy_delta": min(1.0, max_delta / 2.0),
            "suspicious_process": 1.0 if suspicious_process else 0.0,
            # Counts are returned for explainability/UI but are not model inputs.
            "_counts": {
                "writes": len(writes),
                "renames": len(renames),
                "deletes": len(deletes),
                "canaries": len(canaries),
                "encrypted_extensions": len(encrypted),
                "max_entropy": round(max_entropy, 3),
                "max_entropy_delta": round(max_delta, 3),
            },
        }

    def vector(self) -> list[float]:
        features = self.feature_dict()
        return [float(features[name]) for name in FEATURE_NAMES]
