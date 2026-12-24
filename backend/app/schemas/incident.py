from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from app.schemas.detection import DetectionResult, Severity


class Incident(BaseModel):
    incident_id: str
    title: str
    severity: Severity
    status: str = "open"
    start_time: datetime
    end_time: datetime
    entities: dict[str, list[str]] = Field(default_factory=dict)
    rule_ids: list[str]
    event_ids: list[str]
    detections: list[DetectionResult]
