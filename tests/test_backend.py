from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from backend.main import app


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_status_reports_armed_canaries(client: TestClient) -> None:
    response = client.get("/api/status")
    assert response.status_code == 200
    body = response.json()
    assert body["product"] == "CanaryGuard"
    assert body["canaries_total"] == 4
    assert body["canaries_armed"] == 4
    assert body["monitoring"] is True
    assert 0 <= body["risk_score"] <= 100


def test_safe_upload_is_encrypted(client: TestClient) -> None:
    response = client.post(
        "/api/upload",
        files={"file": ("notes.txt", b"hello canaryguard", "text/plain")},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "UPLOADED"
    assert body["encryption"] == "AES-256-GCM"

    info = client.get(f"/api/uploads/{body['file_id']}")
    assert info.status_code == 200
    assert info.json()["encrypted"] is True

    verify = client.get(f"/api/uploads/{body['file_id']}/verify")
    assert verify.status_code == 200
    assert verify.json()["integrity"] == "ok"


def test_malicious_upload_is_blocked(client: TestClient) -> None:
    response = client.post(
        "/api/upload",
        files={"file": ("malware.exe", b"MZ", "application/octet-stream")},
    )
    assert response.status_code == 403
    assert response.json()["status"] == "BLOCKED"


def test_attack_restore_cycle(client: TestClient) -> None:
    attack = client.post("/api/simulate/attack")
    assert attack.status_code == 200
    body = attack.json()
    assert body["status"] == "ATTACK_SIMULATED"
    assert body["risk"]["score"] >= 80

    status = client.get("/api/status").json()
    assert status["risk_score"] >= 80
    assert status["canaries_armed"] < 4
    assert len(status["incidents"]) >= 1

    restore = client.post("/api/restore", json={"snapshot_id": None})
    assert restore.status_code == 200
    assert restore.json()["restored_count"] >= 1

    time.sleep(0.2)
    recovered = client.get("/api/status").json()
    assert recovered["canaries_armed"] == 4
    assert recovered["risk_score"] < 60


def test_audit_chain_is_valid(client: TestClient) -> None:
    response = client.get("/api/audit?limit=100")
    assert response.status_code == 200
    body = response.json()
    assert body["chain"]["valid"] is True
    assert body["chain"]["entries"] >= 1
