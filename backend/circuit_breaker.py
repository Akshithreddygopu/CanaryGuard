"""Async circuit breaker pattern for NVIDIA AI advisor calls.

States: Closed (normal) -> Open (failures exceeded) -> Half-Open (probe) -> Closed (recovered).

- Closed: requests go through to the NVIDIA API. Failure counter increments on errors.
- Open: after ``failure_threshold`` consecutive failures, the circuit opens.
  All requests are immediately short-circuited without contacting the API.
- Half-Open: after a cooldown, one request is allowed through to probe
  connectivity. If it succeeds, the circuit closes; if it fails, it re-opens.
"""

from __future__ import annotations

import threading
import time
from typing import Callable, TypeVar

F = TypeVar("F", bound=Callable[..., any])


class AsyncCircuitBreaker:
    """Thread-safe circuit breaker with 3-state pattern.

    States:
        - CLOSED: normal operation, requests pass through
        - OPEN: circuit open, all requests short-circuited immediately
        - HALF_OPEN: probe request allowed through to test recovery

    Transitions:
        CLOSED --(failure_threshold failures)--> OPEN
        OPEN --(after cooldown)--> HALF_OPEN (one probe request)
        HALF_OPEN --(probe succeeds)--> CLOSED
        HALF_OPEN --(probe fails)--> OPEN
    """

    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        half_open_max_calls: int = 1,
    ) -> None:
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.half_open_max_calls = half_open_max_calls

        self._state: str = "closed"  # closed, open, half_open
        self._failure_count = 0
        self._last_failure_time: float | None = None
        self._half_open_calls = 0
        self._lock = threading.Lock()

        # Callback executed when circuit opens
        self.on_open: Callable[[], None] = lambda: None
        # Callback executed when circuit closes
        self.on_close: Callable[[], None] = lambda: None

    def call(self, fn: F, *args, **kwargs) -> any:
        """Execute ``fn`` through the circuit breaker.

        If the circuit is CLOSED or HALF_OPEN (and within call limit),
        ``fn`` is executed.  On success the circuit stays open (or closes).
        On failure the failure counter increments and may open the circuit.

        Returns the result of ``fn``*, or the fallback value if the circuit
        is OPEN.

        ``*`` In HALF_OPEN state only one call is allowed; subsequent calls
        immediately raise ``RuntimeError`` until the probe completes.
        """
        with self._lock:
            if self._state == "open":
                if time.time() - self._last_failure_time >= self.recovery_timeout:
                    self._transition_to_half_open()
                else:
                    # Circuit is open: immediate short-circuit
                    raise RuntimeError("Circuit breaker is open")

            if self._state == "half_open":
                if self._half_open_calls >= self.half_open_max_calls:
                    raise RuntimeError("Circuit breaker half-open: probe already in progress")
                self._half_open_calls += 1

        try:
            result = fn(*args, **kwargs)
        except Exception:
            with self._lock:
                self._failure_count += 1
                self._last_failure_time = time.time()
                if self._failure_count >= self.failure_threshold:
                    self._transition_to_open()
            raise
        else:
            with self._lock:
                if self._state == "half_open":
                    self._transition_to_closed()
            return result

    def _transition_to_open(self) -> None:
        self._state = "open"
        self._failure_count = 0
        self._last_failure_time = time.time()
        self._half_open_calls = 0
        self.on_open()

    def _transition_to_closed(self) -> None:
        self._state = "closed"
        self._failure_count = 0
        self._last_failure_time = None
        self._half_open_calls = 0
        self.on_close()

    def _transition_to_half_open(self) -> None:
        self._state = "half_open"
        self._failure_count = 0
        self._last_failure_time = time.time()
        self._half_open_calls = 0

    @property
    def state(self) -> str:
        """Return current circuit state: 'closed', 'open', or 'half_open'."""
        with self._lock:
            return self._state

    @property
    def failure_count(self) -> int:
        """Return number of consecutive failures recorded."""
        with self._lock:
            return self._failure_count


# Convenience: wrap a function so calls go through the circuit breaker
def circuit_breaker(
    failure_threshold: int = 5,
    recovery_timeout: float = 30.0,
    half_open_max_calls: int = 1,
) -> Callable[[F], F]:
    """Decorator factory that wraps a function with :class:`AsyncCircuitBreaker`.

    Example::

        @circuit_breaker(failure_threshold=3, recovery_timeout=15.0)
        def fetch_incident_data(incident_id: str) -> dict:
            ...
    """
    breaker = AsyncCircuitBreaker(
        failure_threshold=failure_threshold,
        recovery_timeout=recovery_timeout,
        half_open_max_calls=half_open_max_calls,
    )

    def wrapper(*args, **kwargs):
        return breaker.call(lambda *a, **kw: fn(*a, **kw), *args, **kwargs)

    # Preserve breaker state accessibility for monitoring
    wrapper.breaker = breaker  # type: ignore[attr-defined]
    return wrapper  # type: ignore[return-value]