from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import timedelta
from typing import Sequence

from app.schemas.detection import DetectionResult, Severity
from app.schemas.incident import Incident

SEVERITY_ORDER = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def _build(group: list[DetectionResult]) -> Incident:
    event_ids = list(dict.fromkeys(eid for d in group for eid in d.event_ids))
    rule_ids = sorted({d.rule_id for d in group})
    ips = sorted({d.entities["src_ip"] for d in group if "src_ip" in d.entities})
    users = sorted({d.entities["username"] for d in group if "username" in d.entities})
    severity = max((d.severity for d in group), key=SEVERITY_ORDER.index)

    if "SUCCESS_AFTER_FAILURES" in rule_ids and ips:
        title = f"Possible account compromise from {ips[0]}"
    else:
        title = group[0].title

    entities: dict[str, list[str]] = {}
    if ips:
        entities["src_ip"] = ips
    if users:
        entities["username"] = users

    digest = hashlib.sha256("|".join(sorted(event_ids)).encode()).hexdigest()[:12]
    return Incident(
        incident_id=f"inc_{digest}",
        title=title,
        severity=severity,
        start_time=min(d.first_seen for d in group),
        end_time=max(d.last_seen for d in group),
        entities=entities,
        rule_ids=rule_ids,
        event_ids=event_ids,
        detections=group,
    )


def correlate(
    detections: Sequence[DetectionResult], gap: timedelta = timedelta(minutes=30)
) -> list[Incident]:
    """Merge detections that share a source IP AND are close in time.
    Detections with no source IP stay separate. Different IPs are never merged."""
    by_ip: dict[str, list[DetectionResult]] = defaultdict(list)
    loose: list[DetectionResult] = []
    for d in detections:
        ip = d.entities.get("src_ip")
        if ip:
            by_ip[ip].append(d)
        else:
            loose.append(d)

    groups: list[list[DetectionResult]] = []
    for dets in by_ip.values():
        dets.sort(key=lambda d: d.first_seen)
        current = [dets[0]]
        end = dets[0].last_seen
        for d in dets[1:]:
            if d.first_seen - end <= gap:
                current.append(d)
                end = max(end, d.last_seen)
            else:
                groups.append(current)
                current = [d]
                end = d.last_seen
        groups.append(current)
    groups.extend([d] for d in loose)

    incidents = [_build(g) for g in groups]
    incidents.sort(key=lambda i: i.start_time)
    return incidents
