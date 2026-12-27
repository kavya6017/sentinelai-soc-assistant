from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from app.schemas.incident import Incident
from app.services.ai.redaction import redact
from app.services.correlation.incidents import correlate
from app.services.detection.brute_force import BruteForceRule
from app.services.detection.engine import DetectionEngine
from app.services.detection.success_after_failures import SuccessAfterFailuresRule
from app.services.ingestion.linux_auth import parse_lines
from app.services.rag.retriever import load_chunks


def build_state(root: Path, year: int = 2026) -> dict:
    """Run the full pipeline on the synthetic demo log. Demo thresholds are low (3)
    because the demo log is tiny; production defaults are 20 failures / 5 minutes."""
    with open(root / "data" / "sample_logs" / "demo_attacks.log", encoding="utf-8-sig") as f:
        events = parse_lines(f, year=year).events
    engine = DetectionEngine()
    engine.register(BruteForceRule(threshold=3, window=timedelta(minutes=5)))
    engine.register(SuccessAfterFailuresRule(min_failures=3))
    return {
        "events": events,
        "events_by_id": {e.event_id: e for e in events},
        "incidents": correlate(engine.run(events)),
        "chunks": load_chunks(root / "data" / "knowledge_base"),
    }


def incident_summary(inc: Incident, verdicts: dict[str, str]) -> dict:
    return {
        "incident_id": inc.incident_id,
        "title": inc.title,
        "severity": inc.severity.value,
        "status": verdicts.get(inc.incident_id, "open"),
        "start_time": inc.start_time.isoformat(),
        "end_time": inc.end_time.isoformat(),
        "entities": inc.entities,
        "rule_ids": inc.rule_ids,
        "event_count": len(inc.event_ids),
    }


def incident_detail(inc: Incident, events_by_id: dict, verdicts: dict[str, str], analysis: dict | None) -> dict:
    evts = sorted((events_by_id[i] for i in inc.event_ids if i in events_by_id), key=lambda e: e.timestamp)
    return {
        **incident_summary(inc, verdicts),
        "detections": [
            {
                "rule_id": d.rule_id,
                "severity": d.severity.value,
                "title": d.title,
                "severity_rationale": d.severity_rationale,
            }
            for d in inc.detections
        ],
        "events": [
            {
                "event_id": e.event_id,
                "timestamp": e.timestamp.isoformat(),
                "event_type": e.event_type,
                "src_ip": e.src_ip,
                "username": e.username,
                "hostname": e.hostname,
                "message": redact(e.raw_message),
            }
            for e in evts
        ],
        "analysis": analysis,
    }
