"""Autonomous endpoint agent: watches the protected directory and scores events."""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any, Callable

from .config import (
    ALERT_THRESHOLD,
    CONTAINMENT_THRESHOLD,
    PROTECTED_DIR,
    REPORT_INTERVAL_SECONDS,
)
from .containment import ContainmentEngine
from .detector import RiskDetector
from .entropy import file_entropy
from .features import RollingWindow
from .honeyfiles import canary_status, deploy_honeyfiles, is_honeyfile

try:
    from watchdog.events import FileSystemEvent, FileSystemEventHandler
    from watchdog.observers import Observer
except ImportError:  # pragma: no cover - polling fallback covers minimal installs
    FileSystemEvent = object  # type: ignore[assignment,misc]
    FileSystemEventHandler = object  # type: ignore[assignment,misc]
    Observer = None  # type: ignore[assignment]


class _WatchdogHandler(FileSystemEventHandler):  # type: ignore[misc]
    def __init__(self, agent: "CanaryGuardAgent") -> None:
        self.agent = agent

    def on_created(self, event: FileSystemEvent) -> None:
        if not getattr(event, "is_directory", False):
            self.agent.ingest_file_event(event.src_path, "created")

    def on_modified(self, event: FileSystemEvent) -> None:
        if not getattr(event, "is_directory", False):
            self.agent.ingest_file_event(event.src_path, "modified")

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not getattr(event, "is_directory", False):
            self.agent.ingest_file_event(event.src_path, "deleted")

    def on_moved(self, event: FileSystemEvent) -> None:
        if not getattr(event, "is_directory", False):
            self.agent.ingest_file_event(event.dest_path, "renamed")


class CanaryGuardAgent:
    def __init__(
        self,
        protected_dir: str | Path | None = None,
        *,
        on_incident: Callable[[dict[str, Any]], None] | None = None,
        detector: RiskDetector | None = None,
        window: RollingWindow | None = None,
    ) -> None:
        self.protected_dir = Path(protected_dir or PROTECTED_DIR)
        self.window = window or RollingWindow()
        self.detector = detector or RiskDetector()
        self.containment = ContainmentEngine()
        self.on_incident = on_incident

        self._observer: Any = None
        self._poll_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._lock = threading.RLock()
        self._entropy_cache: dict[str, float] = {}
        self._last_event: dict[str, float] = {}
        self._mtimes: dict[str, float] = {}
        self._last_incident: dict[str, float] = {}
        self._muted_until = 0.0

        self.incidents: deque[dict[str, Any]] = deque(maxlen=100)
        self.events: deque[dict[str, Any]] = deque(maxlen=200)
        self.running = False
        self.mode = "idle"
        self.last_result: dict[str, Any] = self.detector.score(
            self.window.feature_dict()
        )

    # --------------------------------------------------------------- lifecycle
    def start(self) -> None:
        if self.running:
            return
        self.protected_dir.mkdir(parents=True, exist_ok=True)
        deploy_honeyfiles(self.protected_dir)
        self._snapshot_mtimes()
        self._stop_event.clear()

        if Observer is not None:
            try:
                self._observer = Observer()
                self._observer.schedule(
                    _WatchdogHandler(self), str(self.protected_dir), recursive=True
                )
                self._observer.start()
                self.mode = "watchdog"
                self.running = True
                return
            except Exception:  # noqa: BLE001 - fall back to polling
                self._observer = None

        self.mode = "polling"
        self.running = True
        self._poll_thread = threading.Thread(
            target=self._poll_loop, name="canaryguard-poll", daemon=True
        )
        self._poll_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._observer is not None:
            try:
                self._observer.stop()
                self._observer.join(timeout=2)
            except Exception:  # noqa: BLE001
                pass
            self._observer = None
        if self._poll_thread is not None:
            self._poll_thread.join(timeout=2)
            self._poll_thread = None
        self.running = False
        self.mode = "idle"

    def acknowledge_recovery(self) -> None:
        self.window.clear()
        self._entropy_cache.clear()
        self._last_event.clear()
        self._last_incident.clear()
        # Ignore watcher notifications still queued from the restoration writes.
        self._muted_until = time.time() + 1.0
        self.last_result = self.detector.score(self.window.feature_dict())

    # ------------------------------------------------------------ event intake
    def ingest_file_event(
        self,
        path: str | Path,
        kind: str = "modified",
        *,
        entropy: float | None = None,
        previous_entropy: float | None = None,
        pid: int | None = None,
        process: str | None = None,
    ) -> dict[str, Any]:
        path = Path(path)
        now = time.time()
        if now < self._muted_until:
            return self.last_result

        # Coalesce duplicate watcher notifications for the same file.
        if now - self._last_event.get(str(path), 0.0) < 0.2:
            return self.last_result
        self._last_event[str(path)] = now

        if kind == "deleted":
            previous = self._entropy_cache.pop(str(path), 0.0)
            current = 0.0
        else:
            current = entropy if entropy is not None else file_entropy(path)
            previous = (
                previous_entropy
                if previous_entropy is not None
                else self._entropy_cache.get(str(path), 0.0)
            )
            self._entropy_cache[str(path)] = current

        event = self.window.record(
            kind,
            path,
            entropy=current,
            previous_entropy=previous,
            pid=pid,
            process=process,
        )
        self._remember(event.as_dict())

        if is_honeyfile(path, self.protected_dir) and kind != "deleted":
            canary_event = self.window.record(
                "canary",
                path,
                entropy=current,
                previous_entropy=previous,
                pid=pid,
                process=process,
            )
            self._remember(canary_event.as_dict())

        return self._evaluate(path=path, pid=pid, process=process)

    def ingest_process_event(
        self,
        *,
        pid: int | None,
        process: str,
        path: str = "process://telemetry",
    ) -> dict[str, Any]:
        event = self.window.record("process", path, pid=pid, process=process)
        self._remember(event.as_dict())
        return self._evaluate(path=Path(path), pid=pid, process=process)

    def _evaluate(
        self,
        *,
        path: Path,
        pid: int | None,
        process: str | None,
    ) -> dict[str, Any]:
        features = self.window.feature_dict()
        result = self.detector.score(features)
        result["counts"] = features["_counts"]
        self.last_result = result

        if result["score"] < ALERT_THRESHOLD:
            return result

        throttle_key = f"{path}:{result['level']}"
        now = time.time()
        if now - self._last_incident.get(throttle_key, 0.0) < 2.0:
            return result
        self._last_incident[throttle_key] = now

        action: dict[str, Any] | None = None
        if result["score"] >= CONTAINMENT_THRESHOLD:
            action = self.containment.contain(
                pid,
                reason=", ".join(factor["label"] for factor in result["factors"][:3])
                or "Risk threshold exceeded",
                expected_name=process,
            )

        incident = {
            "id": uuid.uuid4().hex[:12],
            "timestamp": time.time(),
            "path": str(path),
            "pid": pid,
            "process": process,
            "score": result["score"],
            "level": result["level"],
            "factors": result["factors"],
            "counts": result["counts"],
            "recommendation": result["recommendation"],
            "containment": action,
        }
        with self._lock:
            self.incidents.appendleft(incident)

        if self.on_incident is not None:
            try:
                self.on_incident(incident)
            except Exception:  # noqa: BLE001 - a UI callback must not stop detection
                pass
        return result

    def _remember(self, event: dict[str, Any]) -> None:
        with self._lock:
            self.events.appendleft(event)

    # --------------------------------------------------------------- snapshots
    def status_snapshot(self) -> dict[str, Any]:
        features = self.window.feature_dict()
        result = self.detector.score(features)
        result["counts"] = features["_counts"]
        self.last_result = result
        with self._lock:
            incidents = list(self.incidents)[:20]
            events = list(self.events)[:30]
        canaries = canary_status(self.protected_dir)
        armed = sum(1 for canary in canaries if canary["armed"])
        return {
            "status": "ALERT" if result["score"] >= ALERT_THRESHOLD else "MONITORING",
            "risk_score": result["score"],
            "risk_level": result["level"],
            "factors": result["factors"],
            "model": result["model"],
            "recommendation": result["recommendation"],
            "thresholds": {
                "alert": ALERT_THRESHOLD,
                "containment": CONTAINMENT_THRESHOLD,
            },
            "counts": result["counts"],
            "canaries": canaries,
            "canaries_armed": armed,
            "canaries_total": len(canaries),
            "incidents": incidents,
            "events": events,
            "containment": self.containment.history(),
            "monitoring": self.running,
            "watch_mode": self.mode,
            "protected_dir": str(self.protected_dir),
        }

    # ----------------------------------------------------------------- polling
    def _snapshot_mtimes(self) -> None:
        self._mtimes = {}
        for path in self.protected_dir.rglob("*"):
            if path.is_file():
                try:
                    self._mtimes[str(path)] = path.stat().st_mtime
                except OSError:
                    continue

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            current: dict[str, float] = {}
            for path in self.protected_dir.rglob("*"):
                if not path.is_file():
                    continue
                try:
                    current[str(path)] = path.stat().st_mtime
                except OSError:
                    continue

            for path, mtime in current.items():
                if self._stop_event.is_set():
                    return
                if path not in self._mtimes:
                    self.ingest_file_event(path, "created")
                elif mtime != self._mtimes[path]:
                    self.ingest_file_event(path, "modified")
            for path in set(self._mtimes) - set(current):
                self.ingest_file_event(path, "deleted")

            self._mtimes = current
            self._stop_event.wait(max(0.5, REPORT_INTERVAL_SECONDS))
