"""Optional NVIDIA NIM incident explainer.

Only the score, level, factor labels and aggregate counts are sent. File paths,
filenames, PIDs, process names and hostnames are never included.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from agent.config import (
    NVIDIA_API_KEY,
    NVIDIA_BASE_URL,
    NVIDIA_MODEL,
    NVIDIA_TIMEOUT_SECONDS,
)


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
        return {
            "enabled": True,
            "model": NVIDIA_MODEL,
            "text": None,
            "error": f"NVIDIA endpoint returned HTTP {exc.code}",
        }
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError):
        return {
            "enabled": True,
            "model": NVIDIA_MODEL,
            "text": None,
            "error": "NVIDIA request failed; check connectivity and the configured model.",
        }
