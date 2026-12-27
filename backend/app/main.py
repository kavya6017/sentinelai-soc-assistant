from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app.services.ai.analyzer import analyze_incident
from app.services.ai.providers import AnthropicProvider, MockProvider
from app.services.pipeline import build_state, incident_detail, incident_summary

ROOT = Path(__file__).resolve().parents[2]
FRONTEND = ROOT / "frontend"

app = FastAPI(title="SentinelAI - AI SOC Assistant")
STATE = build_state(ROOT)
ANALYSES: dict[str, dict] = {}
VERDICTS: dict[str, str] = {}
AUDIT: list[dict] = []


class Feedback(BaseModel):
    verdict: Literal["true_positive", "false_positive", "needs_more_data"]
    note: str = Field("", max_length=500)


def _get(incident_id: str):
    for inc in STATE["incidents"]:
        if inc.incident_id == incident_id:
            return inc
    raise HTTPException(status_code=404, detail="incident not found")


def _audit(action: str, incident_id: str, detail: str = "") -> None:
    AUDIT.append({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "incident_id": incident_id,
        "detail": detail,
    })


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/api/v1/incidents")
def list_incidents() -> list[dict]:
    return [incident_summary(i, VERDICTS) for i in STATE["incidents"]]


@app.get("/api/v1/incidents/{incident_id}")
def get_incident(incident_id: str) -> dict:
    inc = _get(incident_id)
    return incident_detail(inc, STATE["events_by_id"], VERDICTS, ANALYSES.get(incident_id))


@app.post("/api/v1/incidents/{incident_id}/analyze")
def analyze(incident_id: str, force: bool = False) -> dict:
    inc = _get(incident_id)
    if incident_id in ANALYSES and not force:
        return ANALYSES[incident_id]
    provider = AnthropicProvider() if os.getenv("LLM_PROVIDER") == "anthropic" else MockProvider()
    result = analyze_incident(inc, STATE["events"], provider, STATE["chunks"])
    ANALYSES[incident_id] = result.model_dump(mode="json")
    _audit("ai_analysis", incident_id, f"model={result.model} prompt={result.prompt_version}")
    return ANALYSES[incident_id]


@app.post("/api/v1/incidents/{incident_id}/feedback")
def feedback(incident_id: str, body: Feedback) -> dict:
    _get(incident_id)
    VERDICTS[incident_id] = body.verdict
    _audit("analyst_verdict", incident_id, f"{body.verdict}: {body.note}")
    return {"incident_id": incident_id, "status": body.verdict}


@app.get("/api/v1/audit")
def audit() -> list[dict]:
    return AUDIT


@app.get("/")
def index() -> FileResponse:
    return FileResponse(FRONTEND / "index.html")
