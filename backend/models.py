"""Pydantic request/response schemas for the API."""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field


class ContainRequest(BaseModel):
    pid: Optional[int] = Field(default=None, ge=1)
    process: Optional[str] = None
    reason: str = "Manual containment"


class RestoreRequest(BaseModel):
    snapshot_id: Optional[str] = None


class SnapshotRequest(BaseModel):
    label: str = "manual"


class SimulateRequest(BaseModel):
    confirm: bool = True


class LoginRequest(BaseModel):
    token: str = Field(min_length=1, max_length=512)


class ExplainRequest(BaseModel):
    incident_id: Optional[str] = None
