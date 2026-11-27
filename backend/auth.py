"""Session-cookie and API-token authentication.

The demo deliberately keeps a trusted-local mode: when
``CANARYGUARD_ADMIN_TOKEN`` is empty, authentication is disabled and the API
should only be bound to loopback. Set a token to require sign-in.
"""

from __future__ import annotations

import hashlib
import hmac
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


def _header_token(request) -> Optional[str]:
    token = request.headers.get("x-api-token")
    if token:
        return token.strip()
    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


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
    """Coarse per-client request limiter for the API and decoy endpoints."""

    def __init__(self, limit: int = 300, window_seconds: int = 60) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > self.window_seconds:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True
