import sys
from datetime import timedelta
from pathlib import Path

from app.services.ai.analyzer import analyze_incident
from app.services.ai.providers import AnthropicProvider, MockProvider
from app.services.correlation.incidents import correlate
from app.services.detection.brute_force import BruteForceRule
from app.services.detection.engine import DetectionEngine
from app.services.detection.success_after_failures import SuccessAfterFailuresRule
from app.services.ingestion.linux_auth import parse_lines
from app.services.rag.retriever import load_chunks

with open("../data/sample_logs/linux_auth.log", encoding="utf-8-sig") as f:
    events = parse_lines(f, year=2026).events

engine = DetectionEngine()
engine.register(BruteForceRule(threshold=3, window=timedelta(minutes=5)))
engine.register(SuccessAfterFailuresRule(min_failures=3))
incidents = correlate(engine.run(events))

provider = AnthropicProvider() if "--live" in sys.argv else MockProvider()
chunks = load_chunks(Path("../data/knowledge_base"))
print(analyze_incident(incidents[0], events, provider, chunks).model_dump_json(indent=2))
