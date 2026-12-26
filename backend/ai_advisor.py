"""Optional NVIDIA NIM incident explainer.

Only the score, level, factor labels and aggregate counts are sent. File paths,
filenames, PIDs, process names and hostnames are never included.

Circuit breaker (TD-002): NVIDIA API calls are wrapped with
:class:`~backend.circuit_breaker.AsyncCircuitBreaker`.  When the circuit is
open the deterministic heuristic summary is returned instead of making the
HTTP request.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from backend.circuit_breaker import circuit_breaker
from agent.config import (
    NVIDIA_API_KEY,
    NVIDIA_BASE_URL,
    NVIDIA_MODEL,
    NVIDIA_TIMEOUT_SECONDS,
)


#: Circuit breaker for NVIDIA API calls.  5 consecutive failures open the
#: circuit; after 30 seconds a single probe request tests connectivity.
_nvidia_breaker = circuit_breaker(failure_threshold=5, recovery_timeout=30.0)


def is_enabled() -> bool:
    return bool(NVIDIA_API_KEY and NVIDIA_MODEL and NVIDIA_BASE_URL)


def _redacted(incident: dict[str, Any]) -> dict[str, Any]:
    return {
        "score": incident.get("score"),
        "level": incident.get("level"),
        "factors": [
            factor.get("label")
            for factor in incident.get("factors", [])[:5]
            if isinstance(factor, dict)
        ],
        "counts": incident.get("counts", {}),
        "recommendation": incident.get("recommendation", ""),
    }


def _heuristic_summary(incident: dict[str, Any]) -> dict[str, Any]:
    """Deterministic fallback when the circuit breaker is open.

    Returns a concise summary built entirely from the incident data without
    any external HTTP request.
    """
    redacted = _redacted(incident)
    score = redacted.get("score") or 0
    level = "HIGH" if score >= 80 else "MEDIUM" if score >= 40 else "LOW"
    bullets = []
    if redacted.get("counts", {}).get("malware_events", 0):
        bullets.append("Malware events detected on endpoint")
    if redacted.get("counts", {}).get("suspicious_processes", 0):
        bullets.append("Suspicious process execution")
    if redacted.get("counts", {}).get("config_changes", 0):
        bullets.append("Configuration changes observed")
    if not bullets:
        bullets.append("Anomalous behavior detected")
    recommendation = "Monitor and review within the hour"
    if level == "HIGH":
        recommendation = "Immediate containment recommended"
    return {
        "enabled": True,
        "model": NVIDIA_MODEL,
        "text": "\n".join(
            f"- {b.strip()}" for b in bullets
        ),
        "recommendation": recommendation,
        "error": None,
        "heuristic": True,
    }


def explain_incident(incident: dict[str, Any]) -> dict[str, Any]:
    if not is_enabled():
        return {
            "enabled": False,
            "model": None,
            "text": (
                "The AI advisor is not configured. Add NVIDIA_API_KEY to .env "
                "and restart CanaryGuard."
            ),
            "error": None,
        }

    # Use circuit breaker: on success return AI summary, on failure fall back
    # to the deterministic heuristic summary.
    try:
        result = _nvidia_breaker.breaker.call(_nvidia_api_explain, incident)
        return result  # type: ignore[return-value]
    except RuntimeError:
        # Circuit is open -> fall back to heuristic
        return _heuristic_summary(incident)


def _nvidia_api_explain(incident: dict[str, Any]) -> dict[str, Any]:
    """Actual NVIDIA API call (wrapped by circuit breaker)."""
    redacted = _redacted(incident)
    prompt = (
        "You are a defensive SOC analyst. Explain this ransomware-detection "
        "incident in three short bullets for a dashboard operator. Focus on "
        "what the signals mean, the most likely interpretation, and the next "
        "safe response step. Do not invent hostnames or file names.\n\n"
        + json.dumps(redacted, indent=2)
    )
    payload = {
        "model": NVIDIA_MODEL,
        "messages": [
            {
                "role": "system",
                "content": "You produce concise, accurate defensive security guidance.",
            },
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.2,
        "max_tokens": 400,
    }
    request = urllib.request.Request(
        f"{NVIDIA_BASE_URL}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {NVIDIA_API_KEY}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "CanaryGuard/2.0",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=NVIDIA_TIMEOUT_SECONDS) as response:
            body = json.loads(response.read().decode("utf-8"))
        message = body["choices"][0]["message"]
        text = (message.get("content") or message.get("reasoning_content") or "").strip()
        if not text:
            return {
                "enabled": True,
                "model": NVIDIA_MODEL,
                "text": None,
                "error": "The model returned an empty response. Try again.",
            }
        return {"enabled": True, "model": NVIDIA_MODEL, "text": text, "error": None}
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"NVIDIA HTTP error: {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError) as exc:
        raise RuntimeError(f"NVIDIA request failed: {exc}") from exc