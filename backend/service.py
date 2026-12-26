"""Platform coordinator used by the FastAPI application and demo scripts."""

from __future__ import annotations

import asyncio
import hashlib
import os
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from agent.canary_agent import CanaryGuardAgent
from agent.config import (
    ADMIN_TOKEN,
    ALERT_THRESHOLD,
    CONTAINMENT_THRESHOLD,
    DB_PATH,
    MODEL_PATH,
    PROTECTED_DIR,
    SNAPSHOT_VAULT_DIR,
    UPLOAD_DIR,
    _HOME,
    ensure_directories,
)

# Resolve relative paths against CANARYGUARD_HOME so tests (which set
# CANARYGUARD_HOME to a temp directory) use isolated storage and production
# uses the repository root.  Module-level constants are left as relative
# strings for backward compatibility; resolved versions are used internally.
_RESOLVED_DB_PATH = str(_HOME / Path(DB_PATH))
_RESOLVED_VAULT_DIR = str(_HOME / Path(SNAPSHOT_VAULT_DIR))
_RESOLVED_PROTECTED_DIR = str(_HOME / Path(PROTECTED_DIR))
_RESOLVED_UPLOAD_DIR = str(_HOME / Path(UPLOAD_DIR))
_RESOLVED_MODEL_PATH = str(_HOME / Path(MODEL_PATH))
from agent.detector import RiskDetector
from agent.firewall import FileSecurityValidator
from agent.honeyfiles import deploy_honeyfiles, rearm_honeyfiles
from agent.snapshots import SnapshotVault
from backend import ai_advisor
from backend.database import AuditLedger
from simulation.benign_simulator import simulate_benign
from simulation.ransomware_simulator import seed_sample_user_files, simulate_ransomware
from simulation.train_model import train_and_save_model

DEFENSE_LAYERS = [
    {"name": "Decoy honeyfiles", "description": "Four decoys trip on any write or rename."},
    {"name": "Behavioural window", "description": "15-second rolling feature aggregation."},
    {"name": "Entropy analysis", "description": "Shannon entropy flags encrypted payloads."},
    {"name": "Explainable scoring", "description": "Weighted factors plus optional Random Forest."},
    {"name": "Process containment", "description": "Simulated by default; real kill is opt-in."},
    {"name": "Encrypted snapshots", "description": "AES-256-GCM baseline with SHA-256 checks."},
    {"name": "Upload firewall", "description": "Name, extension, size and entropy checks."},
    {"name": "Hash-chained audit log", "description": "SHA-256 chain over every platform action."},
    {"name": "Session authentication", "description": "HMAC-signed cookie or constant-time API token."},
    {"name": "Decoy surfaces", "description": "Fake admin, .env and API-key paths log every probe."},
    {"name": "Honeytokens", "description": "Issued fake credentials raise a critical alert when used."},
    {"name": "Request controls", "description": "Per-client rate limits, CSP and strict headers."},
]


class PlatformService:
    def __init__(self) -> None:
        import pathlib
        ensure_directories()
        if not pathlib.Path(_RESOLVED_MODEL_PATH).exists():
            train_and_save_model()

        self.ledger = AuditLedger(_RESOLVED_DB_PATH)
        self.vault = SnapshotVault(_RESOLVED_VAULT_DIR)
        self.firewall = FileSecurityValidator()
        self.agent = CanaryGuardAgent(
            _RESOLVED_PROTECTED_DIR,
            detector=RiskDetector(_RESOLVED_MODEL_PATH),
            on_incident=self._on_incident,
        )
        self._started = False
        self._start_lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._subscribers: set[Any] = set()
        self._security_lock = threading.Lock()
        self._security_counts: dict[str, int] = {}
        self._security_events: deque[dict[str, Any]] = deque(maxlen=80)

    # --------------------------------------------------------------- lifecycle
    def start(self) -> None:
        with self._start_lock:
            if self._started:
                return
            seed_sample_user_files(_RESOLVED_PROTECTED_DIR)
            deploy_honeyfiles(_RESOLVED_PROTECTED_DIR)
            self.agent.start()

            if not self.vault.list_snapshots():
                snapshot = self.vault.create_snapshot(
                    _RESOLVED_PROTECTED_DIR, label="baseline"
                )
                self.ledger.append(
                    "SNAPSHOT_CREATED",
                    {"snapshot": snapshot, "reason": "initial baseline"},
                )

            self.ledger.append(
                "SYSTEM_STARTED",
                {
                    "protected_dir": str(_RESOLVED_PROTECTED_DIR),
                    "watch_mode": self.agent.mode,
                    "termination_enabled": self.agent.containment.allow_termination,
                },
            )
            self._started = True
            self.broadcast({"type": "system", "data": {"status": "started"}})

    def stop(self) -> None:
        with self._start_lock:
            if not self._started:
                return
            self.agent.stop()
            self._started = False
            self.ledger.append("SYSTEM_STOPPED", {})
            self.broadcast({"type": "system", "data": {"status": "stopped"}})

    # -------------------------------------------------------------- websockets
    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def subscribe(self, websocket: Any) -> None:
        self._subscribers.add(websocket)

    def unsubscribe(self, websocket: Any) -> None:
        self._subscribers.discard(websocket)

    def broadcast(self, event: dict[str, Any]) -> None:
        loop = self._loop
        if loop is None or not loop.is_running() or not self._subscribers:
            return
        asyncio.run_coroutine_threadsafe(self._broadcast(event), loop)

    async def _broadcast(self, event: dict[str, Any]) -> None:
        dead: list[Any] = []
        for websocket in list(self._subscribers):
            try:
                await websocket.send_json(event)
            except Exception:  # noqa: BLE001 - a dropped client is not an error
                dead.append(websocket)
        for websocket in dead:
            self._subscribers.discard(websocket)

    # ------------------------------------------------------------------ status
    def status(self) -> dict[str, Any]:
        agent_status = self.agent.status_snapshot()
        recent_uploads = [
            {
                "file_id": item["file_id"],
                "filename": item["filename"],
                "size": item["size"],
                "scan_status": item["scan_status"],
                "uploaded_at": item["uploaded_at"],
            }
            for item in self.ledger.list_uploads(limit=10)
        ]
        return {
            "product": "CanaryGuard",
            "status": agent_status["status"],
            "risk_score": agent_status["risk_score"],
            "risk_level": agent_status["risk_level"],
            "factors": agent_status["factors"],
            "model": agent_status["model"],
            "recommendation": agent_status["recommendation"],
            "thresholds": agent_status["thresholds"],
            "canaries": agent_status["canaries"],
            "canaries_armed": agent_status["canaries_armed"],
            "canaries_total": agent_status["canaries_total"],
            "incidents": agent_status["incidents"],
            "events": agent_status["events"],
            "containment": agent_status["containment"],
            "monitoring": agent_status["monitoring"],
            "watch_mode": agent_status["watch_mode"],
            "protected_dir": agent_status["protected_dir"],
            "vault_dir": str(_RESOLVED_VAULT_DIR),
            "snapshot_count": len(self.vault.list_snapshots()),
            "uploads": {
                "count": self.ledger.count_uploads(),
                "firewall": self.firewall.stats,
                "recent": recent_uploads,
            },
            "defense_layers": DEFENSE_LAYERS,
            "audit_chain": self.ledger.verify_chain(),
            "security": self.security_summary(),
        }

    def audit(self, limit: int = 50) -> dict[str, Any]:
        return {
            "entries": self.ledger.recent_audit(limit),
            "chain": self.ledger.verify_chain(),
        }

    def incidents(self, limit: int = 50) -> list[dict[str, Any]]:
        return self.ledger.recent_incidents(limit)

    # ---------------------------------------------------------------- security
    def record_security_event(
        self,
        kind: str,
        detail: dict[str, Any] | None = None,
        severity: str = "INFO",
        audit: bool = True,
    ) -> dict[str, Any]:
        event = {
            "kind": kind,
            "severity": severity,
            "detail": detail or {},
            "timestamp": time.time(),
        }
        with self._security_lock:
            self._security_counts[kind] = self._security_counts.get(kind, 0) + 1
            self._security_events.appendleft(event)
        if audit:
            self.ledger.append(f"SECURITY_{kind}", event)
        self.broadcast({"type": "security", "data": event})
        return event

    def security_summary(self) -> dict[str, Any]:
        with self._security_lock:
            counts = dict(self._security_counts)
            recent = list(self._security_events)[:20]
        return {
            "auth_required": bool(ADMIN_TOKEN),
            "ai_enabled": ai_advisor.is_enabled(),
            "counts": counts,
            "recent": recent,
        }

    def explain_incident(self, incident_id: str | None = None) -> dict[str, Any]:
        incident: dict[str, Any] | None = None
        if incident_id:
            incident = next(
                (
                    item
                    for item in self.ledger.recent_incidents(limit=200)
                    if item["id"] == incident_id
                ),
                None,
            )
        else:
            recent = self.ledger.recent_incidents(limit=1)
            incident = recent[0] if recent else None

        if incident is None:
            raise KeyError(incident_id or "latest")

        agent_status = self.agent.status_snapshot()
        incident = dict(incident)
        incident["counts"] = {
            "canaries_total": agent_status["canaries_total"],
            "canaries_armed": agent_status["canaries_armed"],
            "window_events": len(agent_status["events"]),
        }
        result = ai_advisor.explain_incident(incident)
        self.ledger.append(
            "AI_EXPLANATION",
            {
                "incident": incident["id"],
                "enabled": result.get("enabled"),
                "model": result.get("model"),
                "error": result.get("error"),
            },
        )
        return result

    # --------------------------------------------------------------- snapshots
    def create_snapshot(self, label: str = "manual") -> dict[str, Any]:
        snapshot = self.vault.create_snapshot(_RESOLVED_PROTECTED_DIR, label=label)
        self.ledger.append("SNAPSHOT_CREATED", snapshot)
        self.broadcast({"type": "snapshot", "data": snapshot})
        return snapshot

    def list_snapshots(self) -> list[dict[str, Any]]:
        return self.vault.list_snapshots()

    def verify_snapshot(self, snapshot_id: str | None = None) -> dict[str, Any]:
        return self.vault.verify(snapshot_id)

    def restore(self, snapshot_id: str | None = None) -> dict[str, Any]:
        # Stop the watcher while files are rewritten so recovery does not look
        # like a second attack. The agent is restarted with a clean window.
        was_running = self.agent.running
        if was_running:
            self.agent.stop()
        try:
            result = self.vault.restore(snapshot_id, _RESOLVED_PROTECTED_DIR, purge_locked=True)
            rearm_honeyfiles(_RESOLVED_PROTECTED_DIR)
            self.agent.acknowledge_recovery()
        finally:
            if was_running:
                self.agent.start()
        self.ledger.append("SNAPSHOT_RESTORED", result)
        self.broadcast({"type": "restore", "data": result})
        return result

    # ------------------------------------------------------------ simulations
    def simulate_benign(self) -> dict[str, Any]:
        result = simulate_benign(_RESOLVED_PROTECTED_DIR)
        for path in result["files"]:
            self.agent.ingest_file_event(path, "modified")
        self.ledger.append("BENIGN_SIMULATION", result)
        self.broadcast({"type": "simulation", "data": result})
        return {
            **result,
            "risk": self.agent.last_result,
        }

    def simulate_attack(self) -> dict[str, Any]:
        result = simulate_ransomware(_RESOLVED_PROTECTED_DIR)
        for item in result["events"]:
            self.agent.ingest_file_event(
                item["path"],
                item["kind"],
                entropy=item["entropy"],
                previous_entropy=item["previous_entropy"],
                process="simulated-ransomware",
            )
        self.ledger.append(
            "ATTACK_SIMULATED",
            {"affected": result["affected"], "note": "safe demo, no real malware"},
        )
        self.broadcast({"type": "simulation", "data": result})
        # Create a snapshot so that restore can recover the decoy files
        snapshot_id = self.vault.create_snapshot(_RESOLVED_PROTECTED_DIR, label="attack-simulation")
        result["snapshot_id"] = snapshot_id
        return {
            **result,
            "risk": self.agent.last_result,
            "incidents": list(self.agent.incidents)[:3],
            "snapshot_id": snapshot_id,
        }

    def contain(self, pid: int | None, reason: str, process: str | None = None) -> dict[str, Any]:
        action = self.agent.containment.contain(
            pid, reason, expected_name=process
        )
        self.ledger.append("CONTAINMENT_ACTION", action)
        self.broadcast({"type": "containment", "data": action})
        return action

    # ----------------------------------------------------------------- uploads
    def store_upload(
        self,
        filename: str,
        content: bytes,
        uploaded_by: str = "anonymous",
    ) -> tuple[int, dict[str, Any]]:
        scan = self.firewall.scan(filename, content)
        if scan["status"] == "BLOCKED":
            reason = "; ".join(scan["threats"])
            self.ledger.record_firewall_event(
                scan["filename"], "BLOCK", reason, severity="HIGH"
            )
            self.ledger.append(
                "FILE_BLOCKED",
                {"filename": scan["filename"], "threats": scan["threats"]},
            )
            return 403, {
                "status": "BLOCKED",
                "filename": scan["filename"],
                "size": scan["size"],
                "threats": scan["threats"],
                "scan_status": scan["status"],
                "message": "Upload blocked by the CanaryGuard firewall.",
            }

        file_id = uuid.uuid4().hex[:16]
        key = os.urandom(32)
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, content, scan["filename"].encode("utf-8"))
        stored_path = Path(_RESOLVED_UPLOAD_DIR) / f"{file_id}.enc"
        stored_path.write_bytes(nonce + ciphertext)

        wrap_nonce = os.urandom(12)
        wrapped_key = AESGCM(self.vault.key).encrypt(
            wrap_nonce, key, file_id.encode("utf-8")
        )
        record = {
            "file_id": file_id,
            "filename": scan["filename"],
            "size": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "stored_path": str(stored_path),
            "nonce": nonce.hex(),
            "wrapped_key": wrapped_key.hex(),
            "wrap_nonce": wrap_nonce.hex(),
            "scan_status": scan["status"],
            "threats": scan["threats"],
            "uploaded_at": time.time(),
            "uploaded_by": uploaded_by,
        }
        self.ledger.record_upload(record)
        self.ledger.record_firewall_event(
            scan["filename"], "ALLOW", "; ".join(scan["warnings"]) or "passed",
            severity="INFO",
        )
        self.ledger.append(
            "FILE_UPLOADED",
            {
                "file_id": file_id,
                "filename": scan["filename"],
                "scan_status": scan["status"],
                "warnings": scan["warnings"],
            },
        )
        self.broadcast(
            {
                "type": "upload",
                "data": {"file_id": file_id, "filename": scan["filename"], "scan_status": scan["status"]},
            }
        )
        return 200, {
            "status": "UPLOADED",
            "file_id": file_id,
            "filename": scan["filename"],
            "size": scan["size"],
            "entropy": scan["entropy"],
            "threats": scan["threats"],
            "warnings": scan["warnings"],
            "scan_status": scan["status"],
            "encryption": "AES-256-GCM",
            "message": "File scanned and encrypted at rest.",
        }

    def upload_status(self) -> dict[str, Any]:
        return {
            "total_uploads": self.ledger.count_uploads(),
            "firewall_stats": self.firewall.stats,
            "protection_active": True,
            "recent": [
                {
                    "file_id": item["file_id"],
                    "filename": item["filename"],
                    "size": item["size"],
                    "scan_status": item["scan_status"],
                    "uploaded_at": item["uploaded_at"],
                }
                for item in self.ledger.list_uploads(limit=20)
            ],
        }

    def upload_info(self, file_id: str) -> dict[str, Any] | None:
        record = self.ledger.get_upload(file_id)
        if record is None:
            return None
        return {
            "file_id": record["file_id"],
            "filename": record["filename"],
            "size": record["size"],
            "sha256": record["sha256"],
            "scan_status": record["scan_status"],
            "threats": record["threats"],
            "uploaded_at": record["uploaded_at"],
            "uploaded_by": record["uploaded_by"],
            "encrypted": True,
            "encryption": "AES-256-GCM",
        }

    def read_upload(self, file_id: str) -> tuple[bytes, str] | None:
        record = self.ledger.get_upload(file_id)
        if record is None:
            return None
        try:
            key = AESGCM(self.vault.key).decrypt(
                bytes.fromhex(record["wrap_nonce"]),
                bytes.fromhex(record["wrapped_key"]),
                file_id.encode("utf-8"),
            )
            payload = Path(record["stored_path"]).read_bytes()
            plaintext = AESGCM(key).decrypt(
                bytes.fromhex(record["nonce"]),
                payload[12:],
                record["filename"].encode("utf-8"),
            )
        except Exception:  # noqa: BLE001 - corrupt record should be reported by caller
            return None
        if hashlib.sha256(plaintext).hexdigest() != record["sha256"]:
            return None
        return plaintext, record["filename"]

    # ------------------------------------------------------------------ events
    def _on_incident(self, incident: dict[str, Any]) -> None:
        self.ledger.record_incident(incident)
        self.ledger.append(
            "INCIDENT_DETECTED",
            {
                "incident": incident["id"],
                "score": incident["score"],
                "level": incident["level"],
                "path": incident["path"],
                "pid": incident["pid"],
                "factors": [factor["label"] for factor in incident["factors"]],
            },
        )
        self.broadcast({"type": "incident", "data": incident})


_SERVICE: PlatformService | None = None
_SERVICE_LOCK = threading.Lock()


def get_service() -> PlatformService:
    global _SERVICE
    with _SERVICE_LOCK:
        if _SERVICE is None:
            _SERVICE = PlatformService()
        return _SERVICE
