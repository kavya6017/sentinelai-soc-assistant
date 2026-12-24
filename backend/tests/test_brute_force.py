from datetime import datetime, timedelta, timezone

from app.schemas.event import NormalizedEvent
from app.services.detection.brute_force import BruteForceRule

BASE = datetime(2026, 10, 1, 9, 0, 0, tzinfo=timezone.utc)


def failure(offset_seconds: int, ip: str = "203.0.113.50", n: int = 0, user: str = "admin",
            kind: str = "login_failure"):
    """Build one login event. n keeps each raw_message (and event_id) unique."""
    return NormalizedEvent(
        timestamp=BASE + timedelta(seconds=offset_seconds),
        source_type="linux_auth",
        event_type=kind,
        src_ip=ip,
        username=user,
        status="failure" if kind == "login_failure" else "success",
        raw_message=f"{kind} #{n} for {user} from {ip}",
    )


def burst(count: int, spacing: int, start: int = 0, ip: str = "203.0.113.50"):
    return [failure(start + i * spacing, ip=ip, n=start + i) for i in range(count)]


def test_fires_when_threshold_met_inside_window():
    events = burst(count=20, spacing=1)
    results = BruteForceRule(threshold=20).evaluate(events)
    assert len(results) == 1
    assert results[0].entities["src_ip"] == "203.0.113.50"
    assert len(results[0].event_ids) == 20


def test_does_not_fire_below_threshold():
    events = burst(count=19, spacing=1)
    assert BruteForceRule(threshold=20).evaluate(events) == []


def test_slow_trickle_does_not_fire():
    # 20 failures, 10 minutes apart: never 20 inside any 5-minute window
    events = burst(count=20, spacing=600)
    assert BruteForceRule(threshold=20).evaluate(events) == []


def test_different_ips_are_not_combined():
    events = burst(10, 1, ip="203.0.113.50") + burst(10, 1, start=100, ip="198.51.100.7")
    assert BruteForceRule(threshold=15).evaluate(events) == []


def test_one_continuous_attack_gives_one_alert():
    events = burst(count=30, spacing=1)
    results = BruteForceRule(threshold=20).evaluate(events)
    assert len(results) == 1
    assert len(results[0].event_ids) == 30


def test_two_separate_bursts_give_two_alerts():
    events = burst(20, 1, start=0) + burst(20, 1, start=3600)  # an hour apart
    results = BruteForceRule(threshold=20).evaluate(events)
    assert len(results) == 2


def test_successful_logins_are_ignored():
    events = [failure(i, n=i, kind="login_success") for i in range(20)]
    assert BruteForceRule(threshold=20).evaluate(events) == []
