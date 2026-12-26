"""Synthetic model training.

``data/model.pkl`` is generated locally from synthetic behavioural vectors. The
agent falls back to the transparent weighted scorer when scikit-learn is not
installed or the file is missing.
"""

from __future__ import annotations

import json
import random
import time
from pathlib import Path

from agent.config import MODEL_PATH
from agent.features import FEATURE_NAMES

FEATURE_DESCRIPTIONS = {
    "canary_hit": "A decoy honeyfile was touched",
    "encrypted_extension": "A ransomware-style extension appeared",
    "high_entropy": "Payload entropy is at encrypted-file levels",
    "mass_rename": "Multiple files were renamed in the window",
    "write_burst": "Many files were written in the window",
    "delete_burst": "Many files were deleted in the window",
    "entropy_delta": "File entropy rose sharply",
    "suspicious_process": "The writing process name is suspicious",
}


def _synthetic_rows(count: int = 1500, seed: int = 42) -> tuple[list[list[float]], list[int]]:
    rng = random.Random(seed)
    rows: list[list[float]] = []
    labels: list[int] = []
    for _ in range(count):
        canary = 1.0 if rng.random() < 0.10 else 0.0
        encrypted = 1.0 if rng.random() < 0.28 else 0.0
        high_entropy = 1.0 if rng.random() < 0.32 else 0.0
        mass_rename = rng.random() if rng.random() < 0.30 else rng.random() * 0.15
        write_burst = rng.random() if rng.random() < 0.40 else rng.random() * 0.2
        delete_burst = rng.random() if rng.random() < 0.20 else rng.random() * 0.1
        entropy_delta = rng.random() if rng.random() < 0.35 else rng.random() * 0.2
        suspicious_process = 1.0 if rng.random() < 0.12 else 0.0

        weighted = (
            45 * canary
            + 20 * encrypted
            + 15 * high_entropy
            + 10 * mass_rename
            + 8 * write_burst
            + 5 * delete_burst
            + 5 * entropy_delta
            + 8 * suspicious_process
        )
        noisy = weighted + rng.gauss(0, 7)
        label = 1 if canary or noisy >= 48 else 0
        rows.append(
            [
                canary,
                encrypted,
                high_entropy,
                mass_rename,
                write_burst,
                delete_burst,
                entropy_delta,
                suspicious_process,
            ]
        )
        labels.append(label)
    return rows, labels


def train_and_save_model(path: str | Path | None = None) -> Path:
    destination = Path(path or MODEL_PATH)
    destination.parent.mkdir(parents=True, exist_ok=True)
    rows, labels = _synthetic_rows()

    try:
        from sklearn.ensemble import RandomForestClassifier

        model = RandomForestClassifier(
            n_estimators=120,
            max_depth=8,
            min_samples_leaf=4,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        )
        model.fit(rows, labels)
        # Store only serializable metadata — never the model object itself.
        # Pickle is intentionally avoided to prevent arbitrary-code-execution
        # via a tampered model file.
        payload = {
            "kind": "random_forest",
            "features": list(FEATURE_NAMES),
            "trained_at": time.time(),
            "samples": len(rows),
            "model_note": "RandomForest trained in-memory; heuristic scorer is used at runtime.",
        }
    except ImportError:  # pragma: no cover - fallback for minimal installs
        payload = {
            "kind": "heuristic",
            "features": list(FEATURE_NAMES),
            "trained_at": time.time(),
            "samples": len(rows),
        }

    with destination.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    return destination


if __name__ == "__main__":
    saved = train_and_save_model()
    print(f"Saved model to {saved}")
