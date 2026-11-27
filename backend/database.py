"""SQLite persistence with a SHA-256 hash-chained audit ledger."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


class AuditLedger:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._initialize()

    def _initialize(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    action TEXT NOT NULL,
                    details TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    hash TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    timestamp REAL NOT NULL,
                    score REAL NOT NULL,
                    level TEXT NOT NULL,
                    path TEXT,
                    pid INTEGER,
                    process TEXT,
                    factors TEXT,
                    containment TEXT
                );

                CREATE TABLE IF NOT EXISTS uploads (
                    file_id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    stored_path TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    wrapped_key TEXT NOT NULL,
                    wrap_nonce TEXT NOT NULL,
                    scan_status TEXT NOT NULL,
                    threats TEXT NOT NULL,
                    uploaded_at REAL NOT NULL,
                    uploaded_by TEXT
                );

                CREATE TABLE IF NOT EXISTS firewall_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    filename TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    reason TEXT,
                    severity TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);
                CREATE INDEX IF NOT EXISTS idx_upload_timestamp ON uploads(uploaded_at);
                CREATE INDEX IF NOT EXISTS idx_incident_timestamp ON incidents(timestamp);
                """
            )

    # ------------------------------------------------------------------ events
    def append(self, action: str, details: Any) -> dict[str, Any]:
        if not isinstance(details, str):
            details = json.dumps(details, sort_keys=True, default=str)
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            previous = row["hash"] if row else GENESIS_HASH
            timestamp = time.time()
            payload = json.dumps(
                {"action": action, "details": details, "timestamp": timestamp},
                sort_keys=True,
            )
            digest = hashlib.sha256((previous + payload).encode("utf-8")).hexdigest()
            cursor = self._conn.execute(
                """
                INSERT INTO audit_log (timestamp, action, details, prev_hash, hash)
                VALUES (?, ?, ?, ?, ?)
                """,
                (timestamp, action, details, previous, digest),
            )
            return {
                "id": cursor.lastrowid,
                "timestamp": timestamp,
                "action": action,
                "details": details,
                "prev_hash": previous,
                "hash": digest,
            }

    def recent_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def verify_chain(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log ORDER BY id ASC"
            ).fetchall()
        previous = GENESIS_HASH
        for row in rows:
            payload = json.dumps(
                {
                    "action": row["action"],
                    "details": row["details"],
                    "timestamp": row["timestamp"],
                },
                sort_keys=True,
            )
            expected = hashlib.sha256((previous + payload).encode("utf-8")).hexdigest()
            if row["prev_hash"] != previous or row["hash"] != expected:
                return {"valid": False, "broken_at": row["id"], "entries": len(rows)}
            previous = row["hash"]
        return {"valid": True, "broken_at": None, "entries": len(rows)}

    # --------------------------------------------------------------- incidents
    def record_incident(self, incident: dict[str, Any]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO incidents
                    (id, timestamp, score, level, path, pid, process, factors, containment)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident["id"],
                    incident["timestamp"],
                    incident["score"],
                    incident["level"],
                    incident.get("path"),
                    incident.get("pid"),
                    incident.get("process"),
                    json.dumps(incident.get("factors", [])),
                    json.dumps(incident.get("containment")),
                ),
            )

    def recent_incidents(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM incidents ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
        incidents: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["factors"] = json.loads(item["factors"] or "[]")
            item["containment"] = json.loads(item["containment"]) if item["containment"] else None
            incidents.append(item)
        return incidents

    # ----------------------------------------------------------------- uploads
    def record_upload(self, record: dict[str, Any]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO uploads
                    (file_id, filename, size, sha256, stored_path, nonce,
                     wrapped_key, wrap_nonce, scan_status, threats, uploaded_at, uploaded_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["file_id"],
                    record["filename"],
                    record["size"],
                    record["sha256"],
                    record["stored_path"],
                    record["nonce"],
                    record["wrapped_key"],
                    record["wrap_nonce"],
                    record["scan_status"],
                    json.dumps(record.get("threats", [])),
                    record["uploaded_at"],
                    record.get("uploaded_by", "anonymous"),
                ),
            )

    def get_upload(self, file_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM uploads WHERE file_id = ?", (file_id,)
            ).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["threats"] = json.loads(item["threats"] or "[]")
        return item

    def list_uploads(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM uploads ORDER BY uploaded_at DESC LIMIT ?", (limit,)
            ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["threats"] = json.loads(item["threats"] or "[]")
            items.append(item)
        return items

    def count_uploads(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS count FROM uploads").fetchone()
        return int(row["count"])

    # ------------------------------------------------------------- firewall log
    def record_firewall_event(
        self,
        filename: str,
        event_type: str,
        reason: str,
        severity: str = "INFO",
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO firewall_events (timestamp, filename, event_type, reason, severity)
                VALUES (?, ?, ?, ?, ?)
                """,
                (time.time(), filename, event_type, reason, severity),
            )

    def recent_firewall_events(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM firewall_events ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
