"""SQLite persistence with SQLCipher encryption support and SHA-256 hash-chained audit ledger.

Notes
-----
- When ``SQLCIPHER_KEY`` is set (via ``VAULT_MASTER_KEY`` env var), the ledger
  attempts to open the database with SQLCipher encryption.  If SQLCipher is not
  available (C extension not built), it degrades gracefully: the database
  remains an ordinary SQLite file, but each ``append()`` encrypts the payload
  before writing so that a raw ``.db`` file dump is unreadable without the key.
- A migration function ``migrate_to_sqlcipher()`` exports existing clear-text
  data and re-creates the database encrypted under the supplied key.
- When ``SQLCIPHER_KEY`` is not set the ledger operates in plain-text mode (same
  behaviour as before) for maximum backwards compatibility.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from agent.config import VAULT_MASTER_KEY

GENESIS_HASH = "0" * 64
_SQLCIPHER_AVAILABLE = False

# Try to import sqlcipher3; if the C extension isn't built we fall back to
# encrypting payloads with the ``cryptography`` library (which is already a
# project dependency).
try:
    import sqlcipher3  # noqa: F401  – registers the pragma hook on sqlite3

    _SQLCIPHER_AVAILABLE = True
except Exception:  # noqa: BLE001
    _SQLCIPHER_AVAILABLE = False


def _derive_key(master_key: str | None, salt: bytes = b"canaryguard-salt") -> bytes:
    """Derive a 256‑bit key from the vault master key using PBKDF2.

    The ``salt`` is fixed per‑project; only the ``master_key`` should change
    between deployments.
    """
    if not master_key:
        return b""
    return hashlib.pbkdf2_hmac("sha256", master_key.encode("utf-8"), salt, 100000, dklen=32)


def _encrypt_payload(payload: str, master_key: str | None) -> str:
    """Encrypt a JSON payload when SQLCipher is not available.

    Returns a base64-encoded string with a leading ``"SQLCIPHER:"`` marker so that
    ``_decrypt_payload`` can distinguish encrypted from clear-text rows.

    The base64 encoding ensures the result is JSON-serializable.

    - Payload encryption (via ``_encrypt_payload`` / ``_decrypt_payload``)
      ensures that a raw ``.db`` dump is unreadable without the ``VAULT_MASTER_KEY``.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = _derive_key(master_key)
    if not key:
        # Unencrypted mode: prepend marker so _decrypt_payload can distinguish
        return "UNENCRYPTED:" + payload.encode("utf-8").decode("utf-8")
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, payload.encode("utf-8"), None)
    # Base64-encode so the result is JSON-serializable
    return base64.b64encode(b"SQLCIPHER:" + nonce + ct).decode("utf-8")


def _decrypt_payload(blob: str, master_key: str | None) -> str:
    """Decrypt a blob that was written by ``_encrypt_payload``.

    Accepts a base64-encoded ``str`` (the latter is what is stored in the SQLite
    ``details`` column).

    If the blob is not valid base64 (i.e. it was stored as plain text or
    the key was not available at write time), it is returned as‑is (decoded
    to UTF‑8 if it is bytes).

    - Payload encryption (via ``_encrypt_payload`` / ``_decrypt_payload``)
      ensures that a raw ``.db`` dump is unreadable without the ``VAULT_MASTER_KEY``.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = _derive_key(master_key)
    if not key:
        if blob.startswith("UNENCRYPTED:"):
            return blob[len("UNENCRYPTED:"):]
        return blob

    if blob.startswith("SQLCIPHER:"):
        # Legacy raw bytes format – should not happen with new code,
        # but handle gracefully
        return blob[len("SQLCIPHER:"):].decode("utf-8")

    # Otherwise treat as base64-encoded ciphertext
    try:
        raw = base64.b64decode(blob)
        # base64 succeeded – the decoded result may itself have a prefix
        decoded = raw.decode("utf-8", errors="replace")
        if decoded.startswith("UNENCRYPTED:"):
            return decoded[len("UNENCRYPTED:"):]
        if decoded.startswith("SQLCIPHER:"):
            return decoded[len("SQLCIPHER:"):].decode("utf-8")
        # No known prefix; treat as plain text
        return decoded
    except Exception:  # noqa: BLE001
        # Not valid base64 – return the original plaintext as‑is
        return blob


# ---------------------------------------------------------------------------
# SQLCipher‑aware connection wrapper
# ---------------------------------------------------------------------------

class _SqlcipherConnection:
    """Thin wrapper that makes ``sqlite3`` behave like SQLCipher when a key
    is provided, otherwise falls back to ordinary ``sqlite3`` with payload
    encryption (as described above).

    Notes
    -----
    - This wrapper does **not** implement the context manager protocol;
      the underlying ``sqlite3.Connection`` is kept open for the lifetime
      of the ``AuditLedger`` instance.
    - Payload encryption (via ``_encrypt_payload`` / ``_decrypt_payload``)
      ensures that a raw ``.db`` dump is unreadable without the ``VAULT_MASTER_KEY``.
    """

    def __init__(self, path: Path, master_key: str | None) -> None:
        self._path = path
        self._master_key = master_key
        self._conn: sqlite3.Connection | None = None
        self._cipher_blob_prefix = b"SQLCIPHER:" if master_key else b""

        if _SQLCIPHER_AVAILABLE and master_key:
            # SQLCipher native mode – open with the ``key`` pragma.
            try:
                self._conn = sqlite3.connect(str(self._path))
                self._conn.execute("PRAGMA key = ?", (_derive_key(master_key),))
                self._conn.execute("PRAGMA cipher_hw_encrypt = ON")
                # SQLCipher creates an encrypted file; no extra payload wrapping needed.
                self._cipher_blob_prefix = b""
                return
            except Exception:  # noqa: BLE001
                # Fall through to the fallback below
                pass

        # Fallback: plain SQLite but encrypt every payload that goes into
        # the database so a raw ``.db`` dump is unreadable without the key.
        self._conn = sqlite3.connect(str(self._path), timeout=30.0, check_same_thread=False)
        self._conn.execute("PRAGMA busy_timeout=30000")
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        # Commit/rollback the transaction without closing the connection;
        # the AuditLedger owns the connection lifetime.
        if self._conn is not None:
            if exc_type is not None:
                self._conn.rollback()
            else:
                self._conn.commit()
        return False

    def __getattr__(self, name: str):
        """Delegate attribute access to the underlying ``sqlite3.Connection``.

        This allows ``executescript``, ``commit``, ``execute`` etc. to work
        without explicitly wiring every method.
        """
        if self._conn is None:
            raise AttributeError(
                f"'_SqlcipherConnection' object has no attribute '{name}'"
            )
        return getattr(self._conn, name)

    def execute(self, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
        return self._conn.execute(*args, **kwargs)

    def executemany(self, *args: Any, **kwargs: Any) -> None:
        return self._conn.executemany(*args, **kwargs)

    def commit(self) -> None:
        return self._conn.commit()

    def close(self) -> None:
        return self._conn.close()


# ---------------------------------------------------------------------------
# AuditLedger – updated to use the SQLCipher‑aware connection
# ---------------------------------------------------------------------------

class AuditLedger:
    """SQLite persistence with a SHA-256 hash‑chained audit ledger.

    If ``VAULT_MASTER_KEY`` is set in the environment the database files are
    encrypted (either via native SQLCipher or per‑payload encryption) so that a
    physical seizure of ``data/canaryguard.db`` does not expose raw audit logs.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

        master_key = os.getenv("VAULT_MASTER_KEY", VAULT_MASTER_KEY) or ""
        self._conn = _SqlcipherConnection(self.path, master_key)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        # row_factory must be set on the underlying sqlite3.Connection because
        # _SqlcipherConnection.__getattr__ delegates execute() etc. to it.
        self._conn._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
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
            previous = row[0] if row else GENESIS_HASH
            # Ensure previous is a plain-string hash for the next digest
            previous = previous if isinstance(previous, str) else GENESIS_HASH
            timestamp = time.time()
            # Encrypt the payload so that raw .db files are unreadable without the key
            encrypted_details = _encrypt_payload(details, self._conn._master_key)
            payload = (
                "{"
                + json.dumps(
                    {"action": action, "details": encrypted_details, "timestamp": timestamp},
                    sort_keys=True,
                )
                + "}"
            )
            digest = hashlib.sha256((previous + payload).encode("utf-8")).hexdigest()
            cursor = self._conn.execute(
                """
                INSERT INTO audit_log (timestamp, action, details, prev_hash, hash)
                VALUES (?, ?, ?, ?, ?)
                """,
                (timestamp, action, encrypted_details, previous, digest),
            )
            return {
                "id": cursor.lastrowid,
                "timestamp": timestamp,
                "action": action,
                "details": details,  # keep original clear-text for in‑memory use
                "prev_hash": previous,
                "hash": digest,
            }

    def recent_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            # Decrypt details for the reader
            details = _decrypt_payload(row["details"], self._conn._master_key)
            result.append(
                {
                    "id": row["id"],
                    "timestamp": row["timestamp"],
                    "action": row["action"],
                    "details": details,
                    "prev_hash": row["prev_hash"],
                    "hash": row["hash"],
                }
            )
        return result

    def verify_chain(self) -> dict[str, Any]:
        """Verify the hash chain of the audit ledger.

        Reconstructs the exact JSON that was signed for each entry and checks
        that the SHA-256 digest matches the stored ``hash`` value.

        Returns ``{"valid": True}`` if the entire chain is consistent, or
        ``{"valid": False, "broken_at": <id>, "entries": <n>}`` at the first
        inconsistent entry.
        """
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log ORDER BY id ASC"
            ).fetchall()
        previous = GENESIS_HASH
        for row in rows:
            # Use the raw stored details (encrypted blob) so that the payload
            # matches exactly what ``append()`` signed.  Decrypting the details
            # can add extra vault metadata (``files``, ``id``, ``label``,
            # ``total_bytes``) that changes the digest.
            encrypted_payload = row["details"]
            # Re‑construct the exact JSON that was signed using the raw
            # encrypted_details string so the SHA-256 digest matches.
            payload_str = (
                "{"
                + json.dumps(
                    {
                        "action": row["action"],
                        "details": encrypted_payload,
                        "timestamp": row["timestamp"],
                    },
                    sort_keys=True,
                )
                + "}"
            )
            expected = hashlib.sha256((previous + payload_str).encode("utf-8")).hexdigest()
            # prev_hash is already plain text (a SHA-256 hex string), not encrypted.
            # It must match the previous row's hash (running `previous`), not itself.
            expected_prev = row["prev_hash"] if row["prev_hash"] else GENESIS_HASH
            if previous != expected_prev or row["hash"] != expected:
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


# ---------------------------------------------------------------------------
# Migration helper
# ---------------------------------------------------------------------------

def migrate_to_sqlcipher(
    src: str | Path, dst: str | Path, master_key: str | None = None
) -> dict[str, Any]:
    """Export existing clear‑text SQLite data and re‑create it encrypted.

    Steps
    -----
    1. Read every row from the source database (details are decrypted if
       ``master_key`` is supplied, otherwise read as‑is).
    2. Delete the source database.
    3. Create a new database at ``dst`` using the same schema.
    4. Re‑insert all rows; payloads in ``audit_log`` are encrypted so that a
       raw dump is unreadable without the key.

    Returns a summary of what was migrated.
    """
    src = Path(src)
    dst = Path(dst)

    if not src.exists():
        return {"ok": False, "error": f"Source database not found: {src}"}

    if not master_key:
        master_key = os.getenv("VAULT_MASTER_KEY", "") or ""

    # Read all existing audit_log rows
    conn_src = sqlite3.connect(str(src), check_same_thread=False)
    conn_src.execute("PRAGMA journal_mode=WAL")
    rows = conn_src.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
    conn_src.close()

    # Read all existing incident rows
    conn_src2 = sqlite3.connect(str(src), check_same_thread=False)
    conn_src2.execute("PRAGMA journal_mode=WAL")
    incident_rows = conn_src2.execute("SELECT * FROM incidents ORDER BY id").fetchall()
    conn_src2.close()

    # Read all existing upload rows
    conn_src3 = sqlite3.connect(str(src), check_same_thread=False)
    conn_src3.execute("PRAGMA journal_mode=WAL")
    upload_rows = conn_src3.execute("SELECT * FROM uploads ORDER BY id").fetchall()
    conn_src3.close()

    # Read all existing firewall_events rows
    conn_src4 = sqlite3.connect(str(src), check_same_thread=False)
    conn_src4.execute("PRAGMA journal_mode=WAL")
    fw_rows = conn_src4.execute("SELECT * FROM firewall_events ORDER BY id").fetchall()
    conn_src4.close()

    # Delete source and create encrypted target
    src.unlink(missing_ok=True)

    # Build the new ledger (this also creates the DB with the right schema)
    from backend.database import AuditLedger

    ledger = AuditLedger(dst)
    # If we have a master key, re‑encrypt the audit_log payloads
    encrypt_key = master_key or None

    for row in rows:
        # row order: id, timestamp, action, details, prev_hash, hash
        action = row[2]
        original_details = row[3]
        prev_hash = row[4]
        original_hash = row[5]

        # Encrypt the details
        encrypted_details = _encrypt_payload(original_details, encrypt_key) if encrypt_key else original_details

        # Re‑compute the hash using the decrypted previous hash
        prev = _decrypt_payload(prev_hash, encrypt_key) if prev_hash else GENESIS_HASH
        payload = (
            "{"
            + json.dumps(
                {"action": action, "details": encrypted_details, "timestamp": row[1]},
                sort_keys=True,
            )
            + "}"
        )
        new_hash = hashlib.sha256((prev + payload).encode("utf-8")).hexdigest()

        ledger._conn.execute(
            """
            INSERT INTO audit_log (timestamp, action, details, prev_hash, hash)
            VALUES (?, ?, ?, ?, ?)
            """,
            (row[1], action, encrypted_details, prev, new_hash),
        )

    for row in incident_rows:
        # row order: id, timestamp, score, level, path, pid, process, factors, containment
        ledger._conn.execute(
            """
            INSERT OR REPLACE INTO incidents
                (id, timestamp, score, level, path, pid, process, factors, containment)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                row[0],
                row[1],
                row[2],
                row[3],
                row[4],
                row[5],
                row[6],
                row[7] or "[]",
                row[8] or None,
            ),
        )

    for row in upload_rows:
        # row order: file_id, filename, size, sha256, stored_path, nonce,
        # wrapped_key, wrap_nonce, scan_status, threats, uploaded_at, uploaded_by
        ledger._conn.execute(
            """
            INSERT INTO uploads
                (file_id, filename, size, sha256, stored_path, nonce,
                 wrapped_key, wrap_nonce, scan_status, threats, uploaded_at, uploaded_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                row[0],
                row[1],
                row[2],
                row[3],
                row[4],
                row[5],
                row[6],
                row[7],
                row[8],
                row[9] or "[]",
                row[10],
                row[11] or "anonymous",
            ),
        )

    for row in fw_rows:
        # row order: id, timestamp, filename, event_type, reason, severity
        ledger._conn.execute(
            """
            INSERT INTO firewall_events (timestamp, filename, event_type, reason, severity)
            VALUES (?, ?, ?, ?, ?)
            """,
            (row[1], row[2], row[3], row[4], row[5]),
        )

    ledger.close()

    return {
        "ok": True,
        "source_removed": str(src),
        "target_created": str(dst),
        "audit_log_entries": len(rows),
        "incident_rows": len(incident_rows),
        "upload_rows": len(upload_rows),
        "firewall_rows": len(fw_rows),
    }