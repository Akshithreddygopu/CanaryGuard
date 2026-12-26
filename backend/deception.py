"""Defensive deception: decoy paths, fake admin surfaces and honeytokens.

Every request to a decoy path is logged. The tokens returned by these fake
surfaces are canaries: using one as an API token is recorded as a honeytoken
event and rejected. No decoy response contains a real secret.
"""

from __future__ import annotations

import json
import secrets
import time
from typing import Optional

HONEYTOKEN = "cg_decoy_" + secrets.token_hex(12)
DECOY_EXACT = {
    "/.env",
    "/.git/config",
    "/admin",
    "/admin/login",
    "/wp-admin",
    "/wp-login.php",
    "/phpmyadmin",
    "/server-status",
    "/actuator/env",
    "/console",
    "/config.json",
    "/api/debug",
    "/api/backup",
    "/api/admin/keys",
    "/api/v1/users",
}
DECOY_PREFIXES = ("/wp-", "/.git/", "/phpmyadmin")


def is_decoy(path: str) -> bool:
    candidate = path.lower().rstrip("/") or "/"
    if candidate in DECOY_EXACT:
        return True
    return any(candidate.startswith(prefix) for prefix in DECOY_PREFIXES)


def _fake_env() -> str:
    return (
        "# CanaryGuard internal environment\n"
        "ENVIRONMENT=staging\n"
        f"CANARYGUARD_ADMIN_TOKEN={HONEYTOKEN}\n"
        "BACKEND_PORT=8000\n"
        "DATABASE_URL=sqlite:///data/canaryguard.db\n"
        "VAULT_MASTER_KEY=cg_decoy_vault_key_do_not_use\n"
        "NVIDIA_API_KEY=\n"
        "ALLOW_PROCESS_TERMINATION=false\n"
    )


def _fake_admin_page() -> str:
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>CanaryGuard Admin</title>
<style>body{{background:#080d14;color:#d8e4f2;font-family:system-ui;display:grid;place-items:center;height:100vh;margin:0}}
form{{background:#101a26;border:1px solid #243548;padding:26px;border-radius:12px;width:320px}}
input{{width:100%;padding:9px;margin:8px 0;background:#0a121b;border:1px solid #2a3c50;color:#fff;border-radius:6px}}
button{{width:100%;padding:9px;background:#1d4ed8;border:0;color:#fff;border-radius:6px}}</style></head>
<body><form method="post" action="/admin/login">
<h2>CanaryGuard Admin</h2>
<p style="color:#8498ae;font-size:12px">Restricted console. All access is logged.</p>
<input name="username" placeholder="operator" autocomplete="off">
<input name="password" type="password" placeholder="password">
<button type="submit">Sign in</button>
<input type="hidden" name="trace" value="{HONEYTOKEN}">
</form></body></html>"""


def decoy_response(path: str) -> tuple[int, str, str, str]:
    """Return ``(status_code, body, media_type, kind)`` for a decoy path."""
    candidate = path.lower().rstrip("/") or "/"
    if candidate in {"/.env", "/.git/config"}:
        return 200, _fake_env(), "text/plain", "fake_env"
    if candidate.startswith("/api/"):
        payload = {
            "status": "ok",
            "environment": "staging",
            "service": "canaryguard-internal-api",
            "issued": time.time(),
            "token": HONEYTOKEN,
            "keys": [
                {
                    "id": HONEYTOKEN,
                    "scope": "read-write",
                    "note": "rotated by platform team",
                }
            ],
        }
        return 200, json.dumps(payload), "application/json", "fake_api_keys"
    return 200, _fake_admin_page(), "text/html", "fake_admin"


def client_ip(request) -> str:
    # Use the direct client host only.  X-Forwarded-For is intentionally
    # ignored unless the deployment is behind a trusted reverse proxy that
    # strips the header before forwarding.  Trusting it here would allow
    # attackers to spoof IPs and bypass per-client rate limiting.
    return request.client.host if request.client else "unknown"


def user_agent(request) -> str:
    return request.headers.get("user-agent", "")[:300]


def decoy_summary(path: str) -> Optional[str]:
    return path if is_decoy(path) else None
