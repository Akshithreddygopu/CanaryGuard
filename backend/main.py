"""FastAPI application, REST endpoints, WebSocket stream and HTTP guard rails.

The HTTP middleware is intentionally layered:

1. per-client rate limiting
2. decoy paths (fake ``.env``, admin console, API keys) that log every probe
3. authentication for everything except the login surface
4. strict security headers, including a self-only Content-Security-Policy

Decoy paths are served *before* authentication so an attacker gets a believable
response, and every hit is recorded in the hash-chained audit ledger.
"""

from __future__ import annotations

import asyncio
import secrets
from contextlib import asynccontextmanager
from urllib.parse import quote

from fastapi import (
    FastAPI,
    File,
    HTTPException,
    Request,
    Response,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from agent.config import FRONTEND_DIR, MAX_UPLOAD_BYTES, SESSION_TTL_SECONDS
from pathlib import Path
from backend import ai_advisor
from backend.auth import (
    COOKIE_NAME,
    HONEYTOKEN_PREFIX,
    SAFE_METHODS,
    LoginLimiter,
    RateLimiter,
    auth_required,
    create_session_token,
    is_authenticated,
    is_websocket_authenticated,
    same_origin,
    secure_cookie,
)
from backend.deception import client_ip, decoy_response, is_decoy, user_agent
from backend.models import (
    ContainRequest,
    ExplainRequest,
    LoginRequest,
    RestoreRequest,
)
from backend.service import get_service

INDEX_FILE = Path(FRONTEND_DIR) / "index.html"
LOGIN_FILE = Path(FRONTEND_DIR) / "login.html"
DOCS_FILE = Path(FRONTEND_DIR) / "docs.html"
FAVICON_FILE = Path(FRONTEND_DIR) / "favicon.svg"

PUBLIC_PATHS = {
    "/login",
    "/api/auth/login",
    "/api/auth/status",
    "/api/health",
}
PUBLIC_PREFIXES = ("/static/",)

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self' ws: wss:; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "object-src 'none'"
)

REQUEST_LIMITER = RateLimiter(limit=600, window_seconds=60)
LOGIN_LIMITER = LoginLimiter(max_attempts=5, window_seconds=300)
AI_LIMITER = RateLimiter(limit=12, window_seconds=60)


@asynccontextmanager
async def lifespan(_: FastAPI):
    service = get_service()
    service.set_loop(asyncio.get_running_loop())
    service.start()
    # Deploy honeyfiles on startup so the system reports armed canaries
    from agent.honeyfiles import deploy_honeyfiles
    deploy_honeyfiles()
    try:
        yield
    finally:
        service.stop()


app = FastAPI(
    title="CanaryGuard",
    version="2.0.0",
    description="Deception-driven ransomware detection and recovery demo.",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
)

if Path(FRONTEND_DIR).exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


def _apply_headers(request: Request, response: Response) -> Response:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
    )
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
    response.headers.setdefault("X-Robots-Tag", "noindex, nofollow")
    response.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
    response.headers.setdefault("Server", "CanaryGuard")
    if secure_cookie(request):
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=63072000; includeSubDomains"
        )
    return response


def _client(request: Request) -> str:
    return client_ip(request)[:64]


@app.middleware("http")
async def guard(request: Request, call_next):
    service = get_service()
    path = request.url.path
    client = _client(request)

    if not REQUEST_LIMITER.allow(client):
        service.record_security_event(
            "RATE_LIMITED",
            {"path": path, "client": client},
            severity="MEDIUM",
            audit=False,
        )
        response = JSONResponse(
            {"detail": "Too many requests. Slow down."}, status_code=429
        )
        response.headers["Retry-After"] = "60"
        return _apply_headers(request, response)

    # Deception comes first: probes receive a believable response and are
    # recorded, without ever touching a real file or secret.
    if is_decoy(path):
        service.record_security_event(
            "DECOY_PROBE",
            {
                "path": path,
                "method": request.method,
                "client": client,
                "user_agent": user_agent(request),
            },
            severity="HIGH",
        )
        status_code, body, media_type, _kind = decoy_response(path)
        response = Response(content=body, media_type=media_type, status_code=status_code)
        return _apply_headers(request, response)

    if path in PUBLIC_PATHS or path.startswith(PUBLIC_PREFIXES):
        return _apply_headers(request, await call_next(request))

    authenticated, method, used_honeytoken = is_authenticated(request)

    if used_honeytoken:
        service.record_security_event(
            "HONEYTOKEN_USED",
            {
                "path": path,
                "client": client,
                "user_agent": user_agent(request),
                "note": "decoy credential replayed against the real API",
            },
            severity="CRITICAL",
        )
        response = JSONResponse({"detail": "Unauthorized"}, status_code=401)
        response.headers["WWW-Authenticate"] = "Bearer"
        return _apply_headers(request, response)

    if not authenticated:
        service.record_security_event(
            "AUTH_REQUIRED",
            {"path": path, "client": client},
            severity="LOW",
            audit=False,
        )
        if path.startswith("/api/") or path == "/openapi.json":
            response = JSONResponse(
                {"detail": "Authentication required"}, status_code=401
            )
            response.headers["WWW-Authenticate"] = "Bearer"
        else:
            target = "/login" if path in {"/", "/index.html"} else f"/login?next={quote(path)}"
            response = RedirectResponse(target, status_code=303)
        return _apply_headers(request, response)

    if request.method not in SAFE_METHODS and method == "session" and not same_origin(request):
        service.record_security_event(
            "CSRF_BLOCKED",
            {"path": path, "origin": request.headers.get("origin", "")},
            severity="MEDIUM",
        )
        return _apply_headers(
            request,
            JSONResponse({"detail": "Cross-site request rejected"}, status_code=403),
        )

    return _apply_headers(request, await call_next(request))


# ------------------------------------------------------------------ auth surface
@app.get("/login", include_in_schema=False)
async def login_page():
    if LOGIN_FILE.exists():
        return FileResponse(LOGIN_FILE)
    return JSONResponse({"message": "CanaryGuard login page is missing."})


@app.get("/api/auth/status")
async def auth_status():
    return {
        "auth_required": auth_required(),
        "ai_enabled": ai_advisor.is_enabled(),
        "product": "CanaryGuard",
        "version": "2.0.0",
    }


@app.post("/api/auth/login")
async def login(request: Request, body: LoginRequest):
    service = get_service()
    client = _client(request)

    if not auth_required():
        return {"status": "AUTH_DISABLED"}

    if not LOGIN_LIMITER.allowed(client):
        service.record_security_event(
            "LOGIN_THROTTLED", {"client": client}, severity="MEDIUM"
        )
        raise HTTPException(
            status_code=429, detail="Too many attempts. Try again in a few minutes."
        )

    token = body.token.strip()
    if token.startswith(HONEYTOKEN_PREFIX):
        LOGIN_LIMITER.failure(client)
        service.record_security_event(
            "HONEYTOKEN_USED",
            {"client": client, "user_agent": user_agent(request), "source": "login"},
            severity="CRITICAL",
        )
        raise HTTPException(status_code=401, detail="Invalid access token")

    if not secrets.compare_digest(token, auth_status_token()):
        LOGIN_LIMITER.failure(client)
        service.record_security_event(
            "LOGIN_FAILED",
            {"client": client, "user_agent": user_agent(request)},
            severity="MEDIUM",
        )
        raise HTTPException(status_code=401, detail="Invalid access token")

    LOGIN_LIMITER.success(client)
    service.record_security_event("LOGIN_SUCCESS", {"client": client}, severity="INFO")
    response = JSONResponse({"status": "AUTHENTICATED"})
    response.set_cookie(
        COOKIE_NAME,
        create_session_token(),
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="strict",
        secure=secure_cookie(request),
        path="/",
    )
    return _apply_headers(request, response)


def auth_status_token() -> str:
    # Imported lazily so tests can monkeypatch backend.auth.ADMIN_TOKEN.
    from backend import auth

    return auth.ADMIN_TOKEN


@app.post("/api/auth/logout")
async def logout(request: Request):
    response = JSONResponse({"status": "LOGGED_OUT"})
    response.delete_cookie(COOKIE_NAME, path="/")
    get_service().record_security_event(
        "LOGOUT", {"client": _client(request)}, severity="INFO"
    )
    return _apply_headers(request, response)


# ---------------------------------------------------------------------- pages
@app.get("/", include_in_schema=False)
async def dashboard():
    if INDEX_FILE.exists():
        return FileResponse(INDEX_FILE)
    return JSONResponse(
        {"message": "CanaryGuard API is running. Frontend files are missing."}
    )


@app.get("/docs", include_in_schema=False)
async def docs_page():
    if DOCS_FILE.exists():
        return FileResponse(DOCS_FILE)
    return JSONResponse({"message": "API docs page is missing."})


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    if FAVICON_FILE.exists():
        return FileResponse(FAVICON_FILE, media_type="image/svg+xml")
    return Response(status_code=204)


# ----------------------------------------------------------------------- API
@app.get("/api/health")
async def health():
    return {"status": "ok", "product": "CanaryGuard"}


@app.get("/api/status")
async def status():
    return get_service().status()


@app.get("/api/incidents")
async def incidents(limit: int = 50):
    return {"incidents": get_service().incidents(limit=min(max(limit, 1), 200))}


@app.get("/api/audit")
async def audit(limit: int = 50):
    return get_service().audit(limit=min(max(limit, 1), 200))


@app.get("/api/snapshots")
async def snapshots():
    return {"snapshots": get_service().list_snapshots()}


@app.post("/api/snapshots")
async def create_snapshot(label: str = "manual"):
    return get_service().create_snapshot(label=label[:64] or "manual")


@app.get("/api/snapshots/{snapshot_id}/verify")
async def verify_snapshot(snapshot_id: str):
    try:
        return get_service().verify_snapshot(snapshot_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/restore")
async def restore(request: RestoreRequest | None = None):
    try:
        return get_service().restore(request.snapshot_id if request else None)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/simulate/benign")
async def simulate_benign():
    return get_service().simulate_benign()


@app.post("/api/simulate/attack")
async def simulate_attack():
    return get_service().simulate_attack()


@app.post("/api/contain")
async def contain(request: ContainRequest):
    return get_service().contain(request.pid, request.reason, request.process)


@app.post("/api/ai/explain")
async def explain(request: Request, body: ExplainRequest):
    client = _client(request)
    if not AI_LIMITER.allow(client):
        raise HTTPException(status_code=429, detail="AI advisor rate limit reached.")
    try:
        return await asyncio.to_thread(
            get_service().explain_incident, body.incident_id
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="No incident to explain") from exc


@app.post("/api/upload")
async def upload(file: UploadFile = File(...)):
    content = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(content) > MAX_UPLOAD_BYTES:
        service = get_service()
        service.ledger.append(
            "FILE_REJECTED",
            {"filename": file.filename, "reason": "max size exceeded"},
        )
        return JSONResponse(
            status_code=413,
            content={
                "status": "ERROR",
                "message": f"File exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.",
            },
        )
    code, body = get_service().store_upload(file.filename or "", content)
    return JSONResponse(status_code=code, content=body)


@app.get("/api/uploads/status")
async def upload_status():
    return get_service().upload_status()


@app.get("/api/uploads/{file_id}")
async def upload_info(file_id: str):
    info = get_service().upload_info(file_id)
    if info is None:
        raise HTTPException(status_code=404, detail="Unknown file id")
    return info


@app.get("/api/uploads/{file_id}/verify")
async def verify_upload(file_id: str):
    result = get_service().read_upload(file_id)
    if result is None:
        raise HTTPException(
            status_code=404, detail="File unavailable or integrity check failed"
        )
    content, filename = result
    return {
        "file_id": file_id,
        "filename": filename,
        "size": len(content),
        "integrity": "ok",
    }


# ------------------------------------------------------------------- WebSocket
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    service = get_service()
    authenticated, _method, used_honeytoken = is_websocket_authenticated(websocket)

    if used_honeytoken:
        service.record_security_event(
            "HONEYTOKEN_USED",
            {
                "source": "websocket",
                "client": websocket.client.host if websocket.client else "unknown",
            },
            severity="CRITICAL",
        )
    if not authenticated:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    service.subscribe(websocket)
    try:
        await websocket.send_json({"type": "status", "data": service.status()})
        while True:
            # Client heartbeats keep the connection alive; content is ignored.
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    except Exception:  # noqa: BLE001 - close is best-effort
        pass
    finally:
        service.unsubscribe(websocket)
