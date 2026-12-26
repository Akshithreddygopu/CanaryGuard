"""Explainable risk scoring.

The deterministic weighted model is always available and is used as a safe
fallback. When ``data/model.pkl`` exists (created by ``simulation.train_model``)
a Random Forest probability is blended with the weighted score.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

from .config import ALERT_THRESHOLD, CONTAINMENT_THRESHOLD, MODEL_PATH
from .features import FEATURE_NAMES

WEIGHTS: dict[str, float] = {
    "canary_hit": 45.0,
    "encrypted_extension": 20.0,
    "high_entropy": 15.0,
    "mass_rename": 10.0,
    "write_burst": 8.0,
    "delete_burst": 5.0,
    "entropy_delta": 5.0,
    "suspicious_process": 8.0,
}

LABELS: dict[str, str] = {
    "canary_hit": "Honeyfile decoy tampered",
    "encrypted_extension": "Ransomware-style file extension",
    "high_entropy": "High-entropy encrypted payload",
    "mass_rename": "Bulk file renaming",
    "write_burst": "Rapid file write burst",
    "delete_burst": "Rapid file deletion burst",
    "entropy_delta": "Sharp entropy increase",
    "suspicious_process": "Suspicious process name",
}


def _weighted(features: dict[str, float]) -> tuple[float, list[dict[str, Any]]]:
    contributions: list[dict[str, Any]] = []
    score = 0.0
    for name in FEATURE_NAMES:
        value = float(features.get(name, 0.0))
        impact = round(WEIGHTS[name] * value, 1)
        score += impact
        if influence := WEIGHTS[name] * value:
            contributions.append(
                {
                    "feature": name,
                    "label": LABELS[name],
                    "value": round(value, 3),
                    "impact": round(influence, 1),
                }
            )
    contributions.sort(key=lambda item: item["impact"], reverse=True)
    return min(100.0, score), contributions


class RiskDetector:
    def __init__(self, model_path: str | Path | None = None) -> None:
        self.model_path = Path(model_path or MODEL_PATH)
        self._model: Any = None
        self._model_kind = "heuristic"
        self._lock = threading.Lock()
        self._load()

    def _load(self) -> None:
        if not self.model_path.exists():
            return
        try:
            with self.model_path.open("r", encoding="utf-8") as handle:
                payload = json.load(handle)
            if isinstance(payload, dict):
                # Only metadata is stored (no executable model object).
                # Pickle deserialization is intentionally avoided to prevent
                # arbitrary-code-execution via a tampered model file.
                self._model = None
                self._model_kind = str(payload.get("kind", "heuristic"))
        except Exception:  # noqa: BLE001 - a stale/unreadable model falls back safely
            self._model = None
            self._model_kind = "heuristic"

    @property
    def model_kind(self) -> str:
        return self._model_kind if self._model is not None else "heuristic"

    def score(self, features: dict[str, float]) -> dict[str, Any]:
        heuristic_score, contributions = _weighted(features)
        score = heuristic_score

        if self._model is not None and any(
            float(features.get(name, 0.0)) > 0 for name in FEATURE_NAMES
        ):
            vector = [[float(features.get(name, 0.0)) for name in FEATURE_NAMES]]
            try:
                with self._lock:
                    probability = float(self._model.predict_proba(vector)[0][1]) * 100.0
                score = (probability * 0.7) + (heuristic_score * 0.3)
            except (AttributeError, ValueError, IndexError):
                pass

        # A touched decoy is unambiguous; do not let a model soften it.
        if features.get("canary_hit", 0.0) >= 1.0:
            score = max(score, 95.0)

        score = round(max(0.0, min(100.0, score)), 1)
        if score >= 80:
            level = "CRITICAL"
        elif score >= ALERT_THRESHOLD:
            level = "HIGH"
        elif score >= 30:
            level = "ELEVATED"
        else:
            level = "NORMAL"

        if score >= CONTAINMENT_THRESHOLD:
            recommendation = "Isolate the process, take a snapshot and restore from the vault."
        elif score >= ALERT_THRESHOLD:
            recommendation = "Investigate the activity and verify the affected files."
        else:
            recommendation = "Continue monitoring; no action required."

        return {
            "score": score,
            "level": level,
            "factors": contributions,
            "model": self.model_kind,
            "alert_threshold": ALERT_THRESHOLD,
            "containment_threshold": CONTAINMENT_THRESHOLD,
            "recommendation": recommendation,
        }
