"""Encrypted, point-in-time snapshots of the protected directory."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
import time
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import SNAPSHOT_VAULT_DIR, VAULT_MASTER_KEY

CHUNK_SIZE = 1024 * 1024


def _derive_key(secret: str) -> bytes:
    return hashlib.sha256(secret.encode("utf-8")).digest()


def _now_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")


class SnapshotVault:
    """AES-256-GCM encrypted snapshot store with SHA-256 verification."""

    def __init__(
        self,
        root: str | Path | None = None,
        master_key: str | None = None,
    ) -> None:
        self.root = Path(root or SNAPSHOT_VAULT_DIR)
        self.root.mkdir(parents=True, exist_ok=True)
        self.key = _derive_key(master_key or VAULT_MASTER_KEY)
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ create
    def create_snapshot(
        self,
        source_dir: str | Path,
        label: str = "manual",
        exclude: Iterable[str | Path] = (),
    ) -> dict[str, Any]:
        source = Path(source_dir).resolve()
        if not source.exists():
            raise FileNotFoundError(f"Snapshot source does not exist: {source}")

        excluded = {Path(item).resolve() for item in exclude}
        snapshot_id = _now_id()
        snapshot_dir = self.root / snapshot_id
        objects_dir = snapshot_dir / "objects"
        objects_dir.mkdir(parents=True, exist_ok=False)

        entries: list[dict[str, Any]] = []
        total_bytes = 0
        with self._lock:
            for path in sorted(source.rglob("*")):
                if not path.is_file() or path.is_symlink():
                    continue
                resolved = path.resolve()
                if resolved in excluded or snapshot_dir in resolved.parents:
                    continue
                try:
                    data = path.read_bytes()
                except OSError:
                    continue

                digest = hashlib.sha256(data).hexdigest()
                object_name = f"{digest}.enc"
                object_path = objects_dir / object_name
                if not object_path.exists():
                    nonce = os.urandom(12)
                    ciphertext = AESGCM(self.key).encrypt(nonce, data, digest.encode())
                    object_path.write_bytes(nonce + ciphertext)

                relative = path.relative_to(source).as_posix()
                entries.append(
                    {
                        "path": relative,
                        "object": object_name,
                        "sha256": digest,
                        "size": len(data),
                    }
                )
                total_bytes += len(data)

            manifest = {
                "id": snapshot_id,
                "created_at": time.time(),
                "label": label,
                "source": str(source),
                "file_count": len(entries),
                "total_bytes": total_bytes,
                "entries": entries,
            }
            (snapshot_dir / "manifest.json").write_text(
                json.dumps(manifest, indent=2), encoding="utf-8"
            )

        return {
            "id": snapshot_id,
            "label": label,
            "files": len(entries),
            "total_bytes": total_bytes,
            "created_at": manifest["created_at"],
        }

    # ------------------------------------------------------------------- list
    def _read_manifest(self, snapshot_id: str) -> dict[str, Any]:
        if not snapshot_id or Path(snapshot_id).name != snapshot_id:
            raise FileNotFoundError(f"Unknown snapshot: {snapshot_id}")
        manifest_path = self.root / snapshot_id / "manifest.json"
        if not manifest_path.exists():
            raise FileNotFoundError(f"Unknown snapshot: {snapshot_id}")
        return json.loads(manifest_path.read_text(encoding="utf-8"))

    def list_snapshots(self) -> list[dict[str, Any]]:
        snapshots: list[dict[str, Any]] = []
        with self._lock:
            for directory in sorted(self.root.iterdir(), reverse=True):
                if not directory.is_dir():
                    continue
                manifest_path = directory / "manifest.json"
                if not manifest_path.exists():
                    continue
                try:
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                snapshots.append(
                    {
                        "id": manifest["id"],
                        "label": manifest.get("label", "manual"),
                        "created_at": manifest.get("created_at", 0),
                        "files": manifest.get("file_count", 0),
                        "total_bytes": manifest.get("total_bytes", 0),
                    }
                )
        return snapshots

    def latest_snapshot_id(self) -> str | None:
        snapshots = self.list_snapshots()
        return snapshots[0]["id"] if snapshots else None

    # ---------------------------------------------------------------- restore
    def restore(
        self,
        snapshot_id: str | None = None,
        target_dir: str | Path | None = None,
        purge_locked: bool = True,
    ) -> dict[str, Any]:
        chosen = snapshot_id or self.latest_snapshot_id()
        if not chosen:
            raise FileNotFoundError("No snapshots are available.")

        manifest = self._read_manifest(chosen)
        target = Path(target_dir or manifest["source"]).resolve()
        target.mkdir(parents=True, exist_ok=True)
        restored: list[str] = []
        skipped: list[str] = []

        with self._lock:
            for entry in manifest.get("entries", []):
                relative = PurePosixPath(entry["path"])
                if relative.is_absolute() or ".." in relative.parts:
                    skipped.append(entry["path"])
                    continue

                object_path = self.root / chosen / "objects" / entry["object"]
                if PurePosixPath(entry["object"]).name != entry["object"]:
                    skipped.append(entry["path"])
                    continue
                if not object_path.exists():
                    skipped.append(entry["path"])
                    continue

                payload = object_path.read_bytes()
                if len(payload) < 13:
                    skipped.append(entry["path"])
                    continue
                nonce, ciphertext = payload[:12], payload[12:]
                try:
                    plaintext = AESGCM(self.key).decrypt(
                        nonce, ciphertext, entry["sha256"].encode()
                    )
                except Exception:  # noqa: BLE001 - a corrupt object must not stop recovery
                    skipped.append(entry["path"])
                    continue

                if hashlib.sha256(plaintext).hexdigest() != entry["sha256"]:
                    skipped.append(entry["path"])
                    continue

                destination = target.joinpath(*relative.parts)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(plaintext)
                restored.append(relative.as_posix())

            purged: list[str] = []
            if purge_locked:
                for pattern in ("*.locked", "*.crypto", "*.encrypted"):
                    for artifact in target.rglob(pattern):
                        if artifact.is_file():
                            artifact.unlink()
                            purged.append(str(artifact.relative_to(target)))

        return {
            "snapshot": chosen,
            "restored": restored,
            "restored_count": len(restored),
            "skipped": skipped,
            "purged": purged,
            "target": str(target),
        }

    # ----------------------------------------------------------------- verify
    def verify(self, snapshot_id: str | None = None) -> dict[str, Any]:
        chosen = snapshot_id or self.latest_snapshot_id()
        if not chosen:
            raise FileNotFoundError("No snapshots are available.")
        manifest = self._read_manifest(chosen)
        bad: list[str] = []
        for entry in manifest.get("entries", []):
            object_path = self.root / chosen / "objects" / entry["object"]
            if not object_path.exists():
                bad.append(entry["path"])
                continue
            payload = object_path.read_bytes()
            if len(payload) < 13:
                bad.append(entry["path"])
                continue
            try:
                plaintext = AESGCM(self.key).decrypt(
                    payload[:12], payload[12:], entry["sha256"].encode()
                )
            except Exception:  # noqa: BLE001
                bad.append(entry["path"])
                continue
            if hashlib.sha256(plaintext).hexdigest() != entry["sha256"]:
                bad.append(entry["path"])
        return {"snapshot": chosen, "ok": not bad, "corrupt": bad}

    def delete(self, snapshot_id: str) -> bool:
        snapshot_dir = (self.root / snapshot_id).resolve()
        if snapshot_dir.parent != self.root.resolve():
            return False
        if not snapshot_dir.exists():
            return False
        shutil.rmtree(snapshot_dir)
        return True
