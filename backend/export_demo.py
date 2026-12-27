import json
from pathlib import Path

from app.services.ai.analyzer import analyze_incident
from app.services.ai.providers import MockProvider
from app.services.pipeline import build_state, incident_detail

ROOT = Path(__file__).resolve().parents[1]
state = build_state(ROOT)
provider = MockProvider()

out = []
for inc in state["incidents"]:
    analysis = analyze_incident(inc, state["events"], provider, state["chunks"]).model_dump(mode="json")
    out.append(incident_detail(inc, state["events_by_id"], {}, analysis))

target = ROOT / "frontend" / "demo.json"
target.parent.mkdir(exist_ok=True)
target.write_text(json.dumps({"incidents": out}, indent=2), encoding="utf-8")
print(f"wrote {target} with {len(out)} incidents")
