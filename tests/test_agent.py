from __future__ import annotations

from pathlib import Path

from agent.containment import ContainmentEngine
from agent.detector import RiskDetector
from agent.entropy import shannon_entropy
from agent.features import FEATURE_NAMES, RollingWindow
from agent.honeyfiles import canary_status, deploy_honeyfiles, is_honeyfile
from agent.snapshots import SnapshotVault
from simulation.train_model import train_and_save_model


def test_entropy_bounds() -> None:
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"aaaaaaaa") == 0.0
    assert 7.6 <= shannon_entropy(bytes(range(256))) <= 8.0


def test_honeyfiles_are_deployed_and_recognised(tmp_path: Path) -> None:
    paths = deploy_honeyfiles(tmp_path)
    assert len(paths) == 4
    assert all(path.exists() for path in paths)
    assert is_honeyfile(paths[0], tmp_path)
    assert not is_honeyfile(tmp_path / "ordinary.txt", tmp_path)

    status = canary_status(tmp_path)
    assert len(status) == 4
    assert all(item["armed"] for item in status)


def test_canary_produces_critical_score() -> None:
    window = RollingWindow()
    window.record("canary", "/sandbox/decoy.docx", entropy=7.9)
    features = window.feature_dict()
    assert features["canary_hit"] == 1.0
    assert features["high_entropy"] == 1.0

    result = RiskDetector(model_path="does-not-exist.pkl").score(features)
    assert result["score"] >= 95
    assert result["level"] == "CRITICAL"
    assert any(factor["feature"] == "canary_hit" for factor in result["factors"])


def test_snapshot_round_trip(tmp_path: Path) -> None:
    source = tmp_path / "protected"
    source.mkdir()
    original = source / "notes.txt"
    original.write_text("clean baseline\n", encoding="utf-8")

    vault = SnapshotVault(tmp_path / "vault", master_key="test-key")
    snapshot = vault.create_snapshot(source, label="baseline")
    assert snapshot["files"] == 1

    original.write_text("damaged content\n", encoding="utf-8")
    locked = source / "notes.txt.locked"
    locked.write_text("ciphertext", encoding="utf-8")

    restored = vault.restore(snapshot["id"], source)
    assert restored["restored_count"] == 1
    assert original.read_text(encoding="utf-8") == "clean baseline\n"
    assert not locked.exists()
    assert vault.verify(snapshot["id"])["ok"] is True


def test_containment_defaults_to_simulated() -> None:
    engine = ContainmentEngine(allow_termination=False)
    action = engine.contain(123456, reason="unit test")
    assert action["status"] == "SIMULATED"
    assert "disabled" in action["detail"].lower()


def test_trained_model_keeps_clean_window_at_zero(tmp_path: Path) -> None:
    model_path = train_and_save_model(tmp_path / "model.pkl")
    detector = RiskDetector(model_path)

    clean = {name: 0.0 for name in FEATURE_NAMES}
    assert detector.score(clean)["score"] == 0.0

    attack = dict(clean)
    attack["canary_hit"] = 1.0
    attack["high_entropy"] = 1.0
    assert detector.score(attack)["score"] >= 95.0
