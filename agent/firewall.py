"""Upload firewall: filename, extension, size and entropy checks."""

from __future__ import annotations

import re
import threading
from pathlib import Path
from typing import Any

from .config import MAX_UPLOAD_BYTES
from .entropy import shannon_entropy

MALICIOUS_EXTENSIONS = {
    ".exe",
    ".dll",
    ".sys",
    ".scr",
    ".com",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".vbe",
    ".wsf",
    ".hta",
    ".msi",
    ".iso",
    ".jar",
    ".app",
    ".dmg",
    ".ace",
    ".rar",
    ".locked",
    ".crypto",
    ".encrypted",
}

ALLOWED_EXTENSIONS = {
    # Documents
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".odt",
    ".ods",
    ".rtf",
    # Text and data
    ".txt",
    ".md",
    ".csv",
    ".json",
    ".xml",
    ".yaml",
    ".yml",
    ".ini",
    ".log",
    ".sql",
    # Images
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".svg",
    ".bmp",
    ".webp",
    ".ico",
    ".tif",
    ".tiff",
    # Media
    ".mp3",
    ".wav",
    ".flac",
    ".aac",
    ".mp4",
    ".mov",
    ".avi",
    ".mkv",
    ".webm",
    # Archives
    ".zip",
    ".7z",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    # Web and code
    ".html",
    ".htm",
    ".css",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".py",
    ".java",
    ".c",
    ".cpp",
    ".h",
    ".go",
    ".rb",
    ".php",
    ".rs",
    ".sh",
}

RANSOMWARE_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"HOW[_-]?TO[_-]?RECOVER",
        r"RESTORE[_-]?YOUR[_-]?FILES",
        r"PAYMENT[_-]?INSTRUCTION",
        r"DECRYPT[_-]?YOUR[_-]?FILES",
        r"README[_-]?TO[_-]?RECOVER",
        r"FILES[_-]?ENCRYPTED",
        r"_RESTORE_",
        r"(?:^|[_\-.])LOCKED(?:$|\.)",
        r"RANSOMWARE|MALWARE|VIRUS|TROJAN",
    )
]

SUSPICIOUS_EXTENSIONS = {".bin", ".dat", ".tmp", ".bak"}


class FileSecurityValidator:
    def __init__(self, max_bytes: int | None = None) -> None:
        self.max_bytes = MAX_UPLOAD_BYTES if max_bytes is None else max_bytes
        self._stats = {"total_scanned": 0, "blocked": 0, "safe": 0, "suspicious": 0}
        self._lock = threading.Lock()

    @property
    def stats(self) -> dict[str, int]:
        with self._lock:
            return dict(self._stats)

    def scan(self, filename: str, content: bytes) -> dict[str, Any]:
        threats: list[str] = []
        warnings: list[str] = []
        name = Path(filename or "").name
        suffix = Path(name).suffix.lower()

        if not name or name in {".", ".."} or "\x00" in name:
            threats.append("Invalid or missing filename")

        if suffix in MALICIOUS_EXTENSIONS:
            threats.append(f"Executable or ransomware extension '{suffix}'")

        for pattern in RANSOMWARE_PATTERNS:
            if pattern.search(name):
                threats.append(f"Ransomware filename pattern '{pattern.pattern}'")
                break

        if len(content) == 0:
            threats.append("File is empty")
        elif len(content) > self.max_bytes:
            threats.append(
                f"File is too large ({len(content)} bytes > {self.max_bytes} bytes)"
            )

        entropy = shannon_entropy(content[: 1024 * 1024])
        if entropy >= 7.85:
            warnings.append(f"High entropy ({entropy:.2f} bits/byte); content may be encrypted")
        elif suffix and suffix not in ALLOWED_EXTENSIONS and suffix not in SUSPICIOUS_EXTENSIONS:
            warnings.append(f"Unrecognised extension '{suffix}'")

        if threats:
            status = "BLOCKED"
        elif warnings:
            status = "SUSPICIOUS"
        else:
            status = "SAFE"

        with self._lock:
            self._stats["total_scanned"] += 1
            if status == "BLOCKED":
                self._stats["blocked"] += 1
            elif status == "SUSPICIOUS":
                self._stats["suspicious"] += 1
            else:
                self._stats["safe"] += 1

        return {
            "filename": name,
            "status": status,
            "threats": threats,
            "warnings": warnings,
            "size": len(content),
            "entropy": round(entropy, 3),
            "extension": suffix,
        }
