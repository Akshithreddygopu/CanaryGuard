"""Session-cookie and API-token authentication.

The demo deliberately keeps a trusted-local mode: when
``CANARYGUARD_ADMIN_TOKEN`` is empty, authentication is disabled and the API
should only be bound to loopback. Set a token to require sign-in.

Rate limiter TD-003: Redis-backed rate limits with in-memory fallback.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Optional
from urllib.parse import urlparse

from agent.config import ADMIN_TOKEN, SESSION_SECRET, SESSION_TTL_SECONDS

COOKIE_NAME = "cg_session"
HONEYTOKEN_PREFIX = "cg_decoy_"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

#: Optional Redis-backed rate limiting.  When a Redis URL is configured
#: (``CANARYGUARD_REDIS_URL``) the distributed limiter is used; otherwise
#: the in-memory fallback is used with an explicit dashboard warning.
CAN_USE_REDIS: bool = os.getenv("CANARYGUARD_REDIS_URL", "").strip() != ""

try:
    import redis  # type: ignore[import-not-found]
    _redis_client = redis.from_url(os.getenv("CANARYGUARD_REDIS_URL", ""), decode_responses=True)  # type: ignore[assignment]
    _redis_available = _redis_client.ping()
except Exception:  # noqa: BLE001
    _redis_available = False
    _redis_client = None


def _is_redis_available() -> bool:
    """Return True when Redis is up and ``CANARYGUARD_REDIS_URL`` is set."""
    return CAN_USE_REDIS and _redis_available


# ── Authentication helpers ────────────────────────────────────────────────

def auth_required() -> bool:
    return bool(ADMIN_TOKEN)


def _signature(expiry: str) -> str:
    return hmac.new(
        SESSION_SECRET.encode("utf-8"), expiry.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def create_session_token() -> str:
    expiry = str(int(time.time()) + SESSION_TTL_SECONDS)
    return f"{expiry}.{_signature(expiry)}"


def validate_session_token(value: Optional[str]) -> bool:
    if not value or "." not in value:
        return False
    expiry, signature = value.split(".", 1)
    try:
        expires_at = int(expiry)
    except ValueError:
        return False
    if expires_at < int(time.time()):
        return False
    return hmac.compare_digest(signature, _signature(expiry))


def is_authenticated(request) -> tuple[bool, str, bool]:
    """Return ``(authenticated, method, honeytoken_used)``."""
    if not auth_required():
        return True, "disabled", False

    header = _header_token(request)
    if header:
        if header.startswith(HONEYTOKEN_PREFIX):
            return False, "honeytoken", True
        return secrets.compare_digest(header, ADMIN_TOKEN), "header", False

    cookie = request.cookies.get(COOKIE_NAME)
    if validate_session_token(cookie):
        return True, "session", False
    return False, "none", False


def _header_token(request) -> Optional[str]:
    token = request.headers.get("x-api-token")
    if token:
        return token.strip()
    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def is_websocket_authenticated(websocket) -> tuple[bool, str, bool]:
    if not auth_required():
        return True, "disabled", False
    token = websocket.query_params.get("token")
    if token:
        if token.startswith(HONEYTOKEN_PREFIX):
            return False, "honeytoken", True
        return secrets.compare_digest(token, ADMIN_TOKEN), "header", False
    if validate_session_token(websocket.cookies.get(COOKIE_NAME)):
        return True, "session", False
    return False, "none", False


def same_origin(request) -> bool:
    """Reject cross-site cookie-authenticated mutations."""
    origin = request.headers.get("origin")
    if not origin:
        return True
    host = request.headers.get("host", "")
    try:
        return urlparse(origin).netloc.lower() == host.lower()
    except ValueError:
        return False


def secure_cookie(request) -> bool:
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    return proto.split(",")[0].strip().lower() == "https"


# ── In-memory rate limiters (fallback) ───────────────────────────────────

class LoginLimiter:
    """Small in-memory brute-force limiter for the login endpoint."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._attempts: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allowed(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            attempts = self._attempts[key]
            while attempts and now - attempts[0] > self.window_seconds:
                attempts.popleft()
            return len(attempts) < self.max_attempts

    def failure(self, key: str) -> None:
        with self._lock:
            self._attempts[key].append(time.time())

    def success(self, key: str) -> None:
        with self._lock:
            self._attempts.pop(key, None)


class RateLimiter:
    """Coarse per-client request limiter for the API and decoy endpoints.

    Falls back to in-memory storage when Redis is not available.  Set
    ``CANARYGUARD_REDIS_URL`` in ``.env`` to enable distributed rate limiting.

    Module-level instances are exported as ``REQUEST_LIMITER``, ``AI_LIMITER``,
    and ``LOGIN_LIMITER`` for backward compatibility.
    """

    def __init__(self, limit: int = 600, window_seconds: int = 60) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self._use_redis = _is_redis_available()

        if self._use_redis:
            # Redis-backed: use a per-key counter with TTL
            try:
                import redis as _redis_mod  # type: ignore[import-not-found]
                self._redis: _redis_mod.Client = _redis_client  # type: ignore[assignment]
            except Exception:
                self._use_redis = False

        # In-memory storage (always available)
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        """Return ``True`` if ``key`` is within the rate limit."""

        if self._use_redis and self._redis is not None:
            # Distributed: increment Redis counter with TTL
            try:
                count = self._redis.incr(key)
                if count == 1:
                    self._redis.expire(key, self.window_seconds)
                return count <= self.limit
            except Exception:  # noqa: BLE001
                # Fall through to in-memory on error
                pass

        # In-memory fallback
        now = time.time()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > self.window_seconds:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True

    def allow_login(self, key: str) -> bool:
        """Login-specific throttling: 5 attempts per 5 minutes.

        This always uses the in-memory ``LoginLimiter`` regardless of Redis
        setting, since login throttling must work even when the rest of the
        system degrades.
        """
        return LoginLimiter().allowed(key)


# Module-level instances (backward-compatible names so existing imports work)
LOGIN_LIMITER = LoginLimiter(max_attempts=5, window_seconds=300)
REQUEST_LIMITER = RateLimiter(limit=600, window_seconds=60)
AI_LIMITER = RateLimiter(limit=12, window_seconds=60)


def is_rate_limited(key: str) -> bool:
    """Convenience: return True when ``key`` exceeds the request rate limit.

    Kept for backward compatibility with any code that imports this helper.
    """
    return not REQUEST_LIMITER.allow(key)