from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def incidents():
    return client.get("/api/v1/incidents").json()


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_list_incidents():
    data = incidents()
    assert len(data) == 3
    assert data[0]["severity"] == "critical"


def test_detail_has_timeline_reasons_and_no_analysis_yet():
    d = client.get(f"/api/v1/incidents/{incidents()[2]['incident_id']}").json()
    assert d["events"] and d["detections"]
    assert d["analysis"] is None


def test_analyze_is_valid_and_cached():
    iid = incidents()[0]["incident_id"]
    a = client.post(f"/api/v1/incidents/{iid}/analyze").json()
    assert a["model"] == "mock-provider" and a["evidence"] and not a["warnings"]
    b = client.post(f"/api/v1/incidents/{iid}/analyze").json()
    assert a["created_at"] == b["created_at"]


def test_feedback_updates_status_and_rejects_bad_verdict():
    iid = incidents()[1]["incident_id"]
    ok = client.post(f"/api/v1/incidents/{iid}/feedback", json={"verdict": "false_positive", "note": "x"})
    assert ok.status_code == 200
    status = {i["incident_id"]: i["status"] for i in incidents()}[iid]
    assert status == "false_positive"
    bad = client.post(f"/api/v1/incidents/{iid}/feedback", json={"verdict": "nonsense"})
    assert bad.status_code == 422


def test_unknown_incident_is_404():
    assert client.get("/api/v1/incidents/inc_nope").status_code == 404


def test_dashboard_is_served():
    r = client.get("/")
    assert r.status_code == 200 and "SentinelAI" in r.text
