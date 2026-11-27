"""Safe ransomware simulator.

This writes high-entropy bytes to copies inside the sandbox and tampers with a
decoy canary. It never executes malware and never touches files outside the
protected sandbox directory.
"""

from __future__ import annotations

import os
from pathlib import Path

from agent.config import PROTECTED_DIR
from agent.entropy import file_entropy, shannon_entropy
from agent.honeyfiles import deploy_honeyfiles

from .benign_simulator import seed_sample_user_files


def simulate_ransomware(directory: str | Path | None = None) -> dict:
    target = Path(directory or PROTECTED_DIR)
    target.mkdir(parents=True, exist_ok=True)
    seed_sample_user_files(target)

    victim = target / "customer_list.csv"
    original = victim.read_bytes() if victim.exists() else b"id,name\n1,Acme\n"
    previous_entropy = shannon_entropy(original)

    payload = os.urandom(48 * 1024)
    payload_entropy = shannon_entropy(payload)
    locked = target / "customer_list.csv.locked"
    locked.write_bytes(payload)
    victim.write_bytes(payload)

    canaries = deploy_honeyfiles(target)
    canary = canaries[0]
    canary_entropy = file_entropy(canary)
    ransom_note = (
        b"YOUR FILES HAVE BEEN ENCRYPTED\n"
        b"This is a CanaryGuard decoy. Nothing real was encrypted.\n"
    )
    canary.write_bytes(ransom_note + payload[: 16 * 1024])

    events = [
        {
            "path": str(locked),
            "kind": "created",
            "entropy": payload_entropy,
            "previous_entropy": 0.0,
        },
        {
            "path": str(victim),
            "kind": "modified",
            "entropy": payload_entropy,
            "previous_entropy": previous_entropy,
        },
        {
            "path": str(canary),
            "kind": "modified",
            "entropy": file_entropy(canary),
            "previous_entropy": canary_entropy,
        },
    ]

    return {
        "status": "ATTACK_SIMULATED",
        "affected": [str(locked), str(victim), str(canary)],
        "canary": str(canary),
        "events": events,
        "note": (
            "Safe simulation: high-entropy bytes were written inside the sandbox "
            "and a decoy canary was tampered with."
        ),
    }
