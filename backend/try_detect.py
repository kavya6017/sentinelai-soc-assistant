from datetime import timedelta

from app.services.ingestion.linux_auth import parse_lines
from app.services.detection.engine import DetectionEngine
from app.services.detection.brute_force import BruteForceRule

with open("../data/sample_logs/linux_auth.log", encoding="utf-8") as f:
    events = parse_lines(f, year=2026).events

engine = DetectionEngine()
engine.register(BruteForceRule(threshold=3, window=timedelta(minutes=5)))

for d in engine.run(events):
    print(d.rule_id, d.severity.value, d.entities)
    print("reason:", d.severity_rationale)
    print("evidence:", len(d.event_ids), "events")