from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Sequence

from app.schemas.detection import DetectionResult, Severity
from app.schemas.event import NormalizedEvent
from app.services.detection.engine import Rule


class BruteForceRule(Rule):
    """Fires when one source IP has >= threshold login failures inside the window."""

    rule_id = "BRUTE_FORCE"

    def __init__(self, threshold: int = 20, window: timedelta = timedelta(minutes=5)):
        self.threshold = threshold
        self.window = window

    def evaluate(self, events: Sequence[NormalizedEvent]) -> list[DetectionResult]:
        by_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for e in events:
            if e.event_type == "login_failure" and e.src_ip:
                by_ip[e.src_ip].append(e)

        results: list[DetectionResult] = []
        for ip, evts in by_ip.items():
            evts.sort(key=lambda e: e.timestamp)

            # Sliding window: find stretches where >= threshold failures fit in the window.
            ranges: list[list[int]] = []
            start = 0
            for end in range(len(evts)):
                while evts[end].timestamp - evts[start].timestamp > self.window:
                    start += 1
                if end - start + 1 >= self.threshold:
                    if ranges and start <= ranges[-1][1]:
                        ranges[-1][1] = end  # overlapping hit: extend the same alert
                    else:
                        ranges.append([start, end])

            for first, last in ranges:
                burst = evts[first : last + 1]
                users = sorted({e.username for e in burst if e.username})
                results.append(
                    DetectionResult(
                        rule_id=self.rule_id,
                        title=f"Possible brute-force attack from {ip}",
                        severity=Severity.HIGH,
                        severity_rationale=(
                            f"{len(burst)} failed logins from {ip} within "
                            f"{self.window}, targeting {len(users)} account(s): "
                            f"{', '.join(users)}."
                        ),
                        event_ids=[e.event_id for e in burst],
                        entities={"src_ip": ip},
                        first_seen=burst[0].timestamp,
                        last_seen=burst[-1].timestamp,
                    )
                )
        return results