"""Process containment.

Termination is disabled by default. The demo runs in simulated mode so that a
false positive cannot kill a legitimate process on the host. Set
``ALLOW_PROCESS_TERMINATION=true`` only inside a disposable test VM.
"""

from __future__ import annotations

import os
import threading
import time
from collections import deque
from typing import Any

from .config import ALLOW_PROCESS_TERMINATION

try:  # psutil is optional for pure unit tests
    import psutil
except ImportError:  # pragma: no cover - exercised only in minimal installs
    psutil = None  # type: ignore[assignment]

PROTECTED_PIDS = {0, 1, 4}


class ContainmentEngine:
    def __init__(self, allow_termination: bool | None = None) -> None:
        self.allow_termination = (
            ALLOW_PROCESS_TERMINATION if allow_termination is None else allow_termination
        )
        self._history: deque[dict[str, Any]] = deque(maxlen=100)
        self._lock = threading.Lock()

    def contain(
        self,
        pid: int | None,
        reason: str,
        *,
        expected_name: str | None = None,
        create_time: float | None = None,
    ) -> dict[str, Any]:
        action: dict[str, Any] = {
            "timestamp": time.time(),
            "pid": pid,
            "reason": reason,
            "status": "SIMULATED",
            "detail": "No process identifier supplied; containment simulated.",
        }

        if pid is None:
            return self._record(action)

        if pid in PROTECTED_PIDS or pid == os.getpid():
            action.update(
                status="REFUSED",
                detail="Refusing to act on a protected/system process.",
            )
            return self._record(action)

        if not self.allow_termination:
            action["detail"] = (
                "ALLOW_PROCESS_TERMINATION is disabled; termination simulated."
            )
            return self._record(action)

        if psutil is None:
            action.update(status="FAILED", detail="psutil is not installed.")
            return self._record(action)

        try:
            process = psutil.Process(pid)
            if expected_name and expected_name.lower() not in process.name().lower():
                action.update(
                    status="REFUSED",
                    detail=(
                        f"PID {pid} is {process.name()!r}, expected "
                        f"{expected_name!r}; possible PID reuse."
                    ),
                )
                return self._record(action)
            if create_time is not None and abs(process.create_time() - create_time) > 1:
                action.update(
                    status="REFUSED",
                    detail="Process start time changed; possible PID reuse.",
                )
                return self._record(action)

            action["process"] = process.name()
            process.suspend()
            action["status"] = "SUSPENDED"
            process.terminate()
            try:
                process.wait(timeout=2)
            except psutil.TimeoutExpired:
                process.kill()
            action["status"] = "TERMINATED"
            action["detail"] = "Process suspended and terminated."
        except Exception as exc:  # noqa: BLE001 - containment must never crash the agent
            action.update(status="FAILED", detail=str(exc))
        return self._record(action)

    def _record(self, action: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._history.appendleft(action)
        return action

    def history(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._history)[:limit]
