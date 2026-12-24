from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field


class EvidenceRef(BaseModel):
    event_id: str
    reason: str


class AIAnalysis(BaseModel):
    incident_id: str = ""
    model: str = ""
    prompt_version: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    summary: str
    severity_assessment: str = ""
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    facts: list[str] = Field(default_factory=list)
    hypotheses: list[str] = Field(default_factory=list)
    evidence: list[EvidenceRef] = Field(default_factory=list)
    mitre_mapping: list[str] = Field(default_factory=list)
    next_steps: list[str] = Field(default_factory=list)
    recommended_response: list[str] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    playbook_refs: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
