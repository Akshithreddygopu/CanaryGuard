"""Benign office-workload simulator."""

from __future__ import annotations

import time
from pathlib import Path

from agent.config import PROTECTED_DIR

SAMPLE_FILES = {
    "quarterly_notes.txt": "Quarterly planning notes.\nOwner: finance team.\n",
    "project_plan.md": "# Project plan\n\n- Draft proposal\n- Review budget\n",
    "customer_list.csv": "id,name,region\n1,Acme,EMEA\n2,Globex,APAC\n",
}

BENIGN_LINES = (
    "\nUpdated note: reviewed the quarterly figures and scheduled a follow-up.\n",
    "\n# Meeting notes\n\n- Reviewed the draft plan\n- Next review on Friday\n",
    "\n3,Initech,AMER\n",
)


def seed_sample_user_files(directory: str | Path | None = None) -> list[str]:
    target = Path(directory or PROTECTED_DIR)
    target.mkdir(parents=True, exist_ok=True)
    created: list[str] = []
    for name, content in SAMPLE_FILES.items():
        path = target / name
        if not path.exists():
            path.write_text(content, encoding="utf-8")
        created.append(str(path))
    return created


def simulate_benign(directory: str | Path | None = None) -> dict:
    target = Path(directory or PROTECTED_DIR)
    target.mkdir(parents=True, exist_ok=True)
    seed_sample_user_files(target)

    touched: list[str] = []
    for name, line in zip(SAMPLE_FILES, BENIGN_LINES):
        path = target / name
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line)
        touched.append(str(path))

    scratch = target / f"scratch_{int(time.time())}.txt"
    scratch.write_text("temporary benign workspace file\n", encoding="utf-8")
    scratch.unlink()

    return {
        "status": "BENIGN_ACTIVITY",
        "files": touched,
        "note": "Plain-text edits by a normal office workload.",
    }
