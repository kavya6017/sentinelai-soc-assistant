from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Sequence

from app.schemas.detection import DetectionResult
from app.schemas.event import NormalizedEvent


class Rule(ABC):
    rule_id: str

    @abstractmethod
    def evaluate(self, events: Sequence[NormalizedEvent]) -> list[DetectionResult]:
        """Return zero or more detections. Must not call an LLM."""


class DetectionEngine:
    def __init__(self) -> None:
        self._rules: list[Rule] = []

    def register(self, rule: Rule) -> None:
        self._rules.append(rule)

    def run(self, events: Sequence[NormalizedEvent]) -> list[DetectionResult]:
        results: list[DetectionResult] = []
        for rule in self._rules:
            results.extend(rule.evaluate(events))
        return results