from datetime import timedelta

from app.services.ingestion.linux_auth import parse_lines
from app.services.detection.engine import DetectionEngine
from app.services.detection.brute_force import BruteForceRule
from app.services.detection.success_after_failures import SuccessAfterFailuresRule
from app.services.correlation.incidents import correlate

with open("../data/sample_logs/linux_auth.log", encoding="utf-8-sig") as f:
    events = parse_lines(f, year=2026).events

engine = DetectionEngine()
engine.register(BruteForceRule(threshold=3, window=timedelta(minutes=5)))
engine.register(SuccessAfterFailuresRule(min_failures=3))

detections = engine.run(events)
print("detections:", [d.rule_id for d in detections])

for inc in correlate(detections):
    print(inc.incident_id, inc.severity.value, inc.title)
    print("  rules:", inc.rule_ids, "| entities:", inc.entities)
    print("  events:", len(inc.event_ids), "|", inc.start_time, "->", inc.end_time)
