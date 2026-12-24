from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Sequence

from app.schemas.detection import DetectionResult, Severity
from app.schemas.event import NormalizedEvent
from app.services.detection.engine import Rule


class SuccessAfterFailuresRule(Rule):
    """Fires when a login succeeds from an IP that failed >= min_failures times just before."""

    rule_id = "SUCCESS_AFTER_FAILURES"

    def __init__(self, min_failures: int = 10, window: timedelta = timedelta(minutes=10)):
        self.min_failures = min_failures
        self.window = window

    def evaluate(self, events: Sequence[NormalizedEvent]) -> list[DetectionResult]:
        by_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for e in events:
            if e.src_ip and e.event_type in ("login_failure", "login_success"):
                by_ip[e.src_ip].append(e)

        results: list[DetectionResult] = []
        for ip, evts in by_ip.items():
            evts.sort(key=lambda e: e.timestamp)
            for i, success in enumerate(evts):
                if success.event_type != "login_success":
                    continue
                failures = [
                    f for f in evts[:i]
                    if f.event_type == "login_failure"
                    and success.timestamp - f.timestamp <= self.window
                ]
                if len(failures) < self.min_failures:
                    continue
                user = success.username or "unknown"
                results.append(
                    DetectionResult(
                        rule_id=self.rule_id,
                        title=f"Successful login for {user} after repeated failures from {ip}",
                        severity=Severity.CRITICAL,
                        severity_rationale=(
                            f"{len(failures)} failed logins from {ip} in the {self.window} "
                            f"before a successful login for '{user}'. This pattern is "
                            f"consistent with a possible account compromise."
                        ),
                        event_ids=[f.event_id for f in failures] + [success.event_id],
                        entities={"src_ip": ip, "username": user},
                        first_seen=failures[0].timestamp,
                        last_seen=success.timestamp,
                    )
                )
        return results
