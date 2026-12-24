from datetime import datetime, timedelta, timezone

from app.schemas.event import NormalizedEvent
from app.services.correlation.incidents import correlate
from app.services.detection.brute_force import BruteForceRule
from app.services.detection.success_after_failures import SuccessAfterFailuresRule

BASE = datetime(2026, 10, 1, 9, 0, 0, tzinfo=timezone.utc)


def ev(kind: str, offset: int, ip: str = "203.0.113.50", user: str = "admin"):
    return NormalizedEvent(
        timestamp=BASE + timedelta(seconds=offset),
        source_type="linux_auth",
        event_type=kind,
        src_ip=ip,
        username=user,
        status="failure" if kind == "login_failure" else "success",
        raw_message=f"{kind} {user} {ip} at {offset}",
    )


def failures(n, ip="203.0.113.50", start=0):
    return [ev("login_failure", start + i, ip) for i in range(n)]


def test_success_after_failures_fires_and_is_critical():
    events = failures(10) + [ev("login_success", 20)]
    r = SuccessAfterFailuresRule(min_failures=10).evaluate(events)
    assert len(r) == 1
    assert r[0].severity.value == "critical"
    assert len(r[0].event_ids) == 11  # 10 failures + the success


def test_success_without_failures_does_not_fire():
    assert SuccessAfterFailuresRule(min_failures=10).evaluate([ev("login_success", 5)]) == []


def test_success_from_a_different_ip_does_not_fire():
    events = failures(10, ip="203.0.113.50") + [ev("login_success", 20, ip="198.51.100.7")]
    assert SuccessAfterFailuresRule(min_failures=10).evaluate(events) == []


def test_old_failures_outside_window_do_not_count():
    events = failures(10) + [ev("login_success", 7200)]  # 2 hours later
    assert SuccessAfterFailuresRule(min_failures=10).evaluate(events) == []


def test_two_rules_same_ip_become_one_incident():
    events = failures(20) + [ev("login_success", 30)]
    dets = BruteForceRule(threshold=20).evaluate(events) + \
        SuccessAfterFailuresRule(min_failures=10).evaluate(events)
    incidents = correlate(dets)
    assert len(incidents) == 1
    assert incidents[0].severity.value == "critical"
    assert incidents[0].title.startswith("Possible account compromise")


def test_different_ips_are_not_merged():
    events = failures(20, ip="203.0.113.50") + failures(20, ip="198.51.100.7")
    dets = BruteForceRule(threshold=20).evaluate(events)
    assert len(correlate(dets)) == 2


def test_same_ip_far_apart_in_time_is_not_merged():
    events = failures(20, start=0) + failures(20, start=7200)  # 2 hours apart
    dets = BruteForceRule(threshold=20).evaluate(events)
    assert len(correlate(dets)) == 2
