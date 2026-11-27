from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient
from starlette.datastructures import Headers

from backend import auth
from backend.auth import (
    LoginLimiter,
    RateLimiter,
    create_session_token,
    is_authenticated,
    validate_session_token,
)
from backend.deception import DECOY_EXACT, HONEYTOKEN, decoy_response, is_decoy
from backend.main import app


class FakeRequest:
    def __init__(self, headers: dict[str, str] | None = None, cookies=None) -> None:
        self.headers = Headers(headers or {})
        self.cookies = cookies or {}


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_decoy_paths_are_recognised() -> None:
    assert is_decoy("/.env")
    assert is_decoy("/admin")
    assert is_decoy("/api/debug")
    assert not is_decoy("/api/status")
    assert not is_decoy("/")


def test_decoy_response_contains_only_fake_secrets() -> None:
    status_code, body, media_type, kind = decoy_response("/.env")
    assert status_code == 200
    assert media_type == "text/plain"
    assert kind == "fake_env"
    assert HONEYTOKEN in body
    assert "cg_decoy_vault_key" in body

    _, api_body, api_media, api_kind = decoy_response("/api/admin/keys")
    assert api_media == "application/json"
    assert api_kind == "fake_api_keys"
    assert HONEYTOKEN in api_body


def test_decoy_list_is_not_the_real_api() -> None:
    # A guard against accidentally shadowing a real endpoint with a decoy.
    assert "/api/status" not in DECOY_EXACT
    assert "/api/upload" not in DECOY_EXACT


def test_session_tokens_round_trip_and_reject_tampering(monkeypatch) -> None:
    monkeypatch.setattr(auth, "SESSION_SECRET", "unit-test-secret")
    token = create_session_token()
    assert validate_session_token(token)
    assert not validate_session_token(token + "x")
    assert not validate_session_token("not-a-token")
    assert not validate_session_token("")


def test_expired_session_is_rejected(monkeypatch) -> None:
    monkeypatch.setattr(auth, "SESSION_SECRET", "unit-test-secret")
    expiry = str(int(time.time()) - 10)
    expired = f"{expiry}.{auth._signature(expiry)}"
    assert not validate_session_token(expired)


def test_api_token_authentication_and_honeytoken(monkeypatch) -> None:
    monkeypatch.setattr(auth, "ADMIN_TOKEN", "real-operator-token")

    ok, method, honey = is_authenticated(
        FakeRequest({"x-api-token": "real-operator-token"})
    )
    assert ok and method == "header" and not honey

    ok, method, honey = is_authenticated(
        FakeRequest({"authorization": "Bearer real-operator-token"})
    )
    assert ok and method == "header"

    ok, method, honey = is_authenticated(FakeRequest({"x-api-token": "wrong"}))
    assert not ok and not honey

    ok, method, honey = is_authenticated(
        FakeRequest({"x-api-token": "cg_decoy_0123456789abcdef"})
    )
    assert not ok and honey and method == "honeytoken"


def test_authentication_disabled_grants_local_access() -> None:
    ok, method, honey = is_authenticated(FakeRequest())
    assert ok and method == "disabled" and not honey


def test_login_limiter_blocks_after_failures() -> None:
    limiter = LoginLimiter(max_attempts=2, window_seconds=60)
    assert limiter.allowed("1.2.3.4")
    limiter.failure("1.2.3.4")
    assert limiter.allowed("1.2.3.4")
    limiter.failure("1.2.3.4")
    assert not limiter.allowed("1.2.3.4")
    limiter.success("1.2.3.4")
    assert limiter.allowed("1.2.3.4")


def test_rate_limiter_budget() -> None:
    limiter = RateLimiter(limit=2, window_seconds=60)
    assert limiter.allow("client")
    assert limiter.allow("client")
    assert not limiter.allow("client")
    assert limiter.allow("other-client")


def test_login_surface_is_public(client: TestClient) -> None:
    page = client.get("/login")
    assert page.status_code == 200
    assert "Operator login" in page.text

    status = client.get("/api/auth/status")
    assert status.status_code == 200
    assert status.json()["auth_required"] is False


def test_login_is_a_noop_when_auth_is_disabled(client: TestClient) -> None:
    response = client.post("/api/auth/login", json={"token": "anything"})
    assert response.status_code == 200
    assert response.json()["status"] == "AUTH_DISABLED"


def test_decoy_request_is_served_and_recorded(client: TestClient) -> None:
    before = client.get("/api/status").json()["security"]["counts"].get(
        "DECOY_PROBE", 0
    )
    response = client.get("/.env")
    assert response.status_code == 200
    assert "CANARYGUARD_ADMIN_TOKEN=cg_decoy_" in response.text

    after = client.get("/api/status").json()["security"]["counts"].get(
        "DECOY_PROBE", 0
    )
    assert after == before + 1


def test_security_headers_are_present(client: TestClient) -> None:
    response = client.get("/api/health")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]
    assert "object-src 'none'" in response.headers["Content-Security-Policy"]


def test_ai_endpoint_is_honest_without_a_key(client: TestClient) -> None:
    client.post("/api/simulate/attack")
    response = client.post("/api/ai/explain", json={"incident_id": None})
    assert response.status_code == 200
    body = response.json()
    assert body["enabled"] is False
    assert "NVIDIA_API_KEY" in body["text"]


def test_unknown_incident_is_not_explained(client: TestClient) -> None:
    response = client.post("/api/ai/explain", json={"incident_id": "missing"})
    assert response.status_code == 404
