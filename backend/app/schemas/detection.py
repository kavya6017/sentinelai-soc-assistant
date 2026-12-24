from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DetectionResult(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    severity_rationale: str
    event_ids: list[str]  # the evidence
    entities: dict[str, str] = Field(default_factory=dict)  # e.g. {"src_ip": "..."}
    first_seen: datetime
    last_seen: datetime