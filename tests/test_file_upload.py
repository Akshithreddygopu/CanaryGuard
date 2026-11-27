from __future__ import annotations

import os

from agent.firewall import FileSecurityValidator


def test_safe_text_passes() -> None:
    validator = FileSecurityValidator(max_bytes=4096)
    result = validator.scan("notes.txt", b"ordinary project notes\n")
    assert result["status"] == "SAFE"
    assert result["threats"] == []


def test_executable_is_blocked() -> None:
    validator = FileSecurityValidator(max_bytes=4096)
    result = validator.scan("malware.exe", b"MZ dummy")
    assert result["status"] == "BLOCKED"
    assert any("extension" in threat.lower() for threat in result["threats"])


def test_ransomware_name_is_blocked() -> None:
    validator = FileSecurityValidator(max_bytes=4096)
    result = validator.scan("HOW_TO_RECOVER_YOUR_FILES.txt", b"pay")
    assert result["status"] == "BLOCKED"
    assert any("ransomware" in threat.lower() for threat in result["threats"])


def test_empty_and_oversized_are_blocked() -> None:
    validator = FileSecurityValidator(max_bytes=10)
    assert validator.scan("empty.txt", b"")["status"] == "BLOCKED"
    assert validator.scan("large.txt", b"x" * 11)["status"] == "BLOCKED"


def test_high_entropy_is_flagged() -> None:
    validator = FileSecurityValidator(max_bytes=8192)
    result = validator.scan("payload.txt", os.urandom(4096))
    assert result["status"] == "SUSPICIOUS"
    assert result["entropy"] > 7.0


def test_statistics_track_results() -> None:
    validator = FileSecurityValidator(max_bytes=4096)
    validator.scan("a.txt", b"safe")
    validator.scan("b.exe", b"MZ")
    stats = validator.stats
    assert stats["total_scanned"] == 2
    assert stats["blocked"] == 1
