from __future__ import annotations

import json
import os
import re
from collections import Counter
from typing import Protocol


class LLMProvider(Protocol):
    name: str

    def complete(self, system: str, user: str) -> str: ...


class MockProvider:
    """Deterministic stand-in so the project runs offline. NOT a real model."""

    name = "mock-provider"

    def complete(self, system: str, user: str) -> str:
        m = re.search(r"<incident_evidence>\s*(.*?)\s*</incident_evidence>", user, re.S)
        packet = json.loads(m.group(1)) if m else {"events": [], "rules": []}
        events = packet.get("events", [])
        counts = Counter(e["event_type"] for e in events)
        mitre = []
        if "BRUTE_FORCE" in packet.get("rules", []):
            mitre.append("T1110 Brute Force (Credential Access)")
        if "SUCCESS_AFTER_FAILURES" in packet.get("rules", []):
            mitre.append("T1078 Valid Accounts (possible)")
        evidence = []
        if events:
            evidence.append({"event_id": events[0]["event_id"], "reason": "First event in the incident."})
            if len(events) > 1:
                evidence.append({"event_id": events[-1]["event_id"], "reason": "Last event in the incident."})
        return json.dumps(
            {
                "summary": f"{packet.get('title', 'Incident')}: {len(events)} events reviewed. (Mock analysis for offline demo.)",
                "severity_assessment": f"Rule-based severity is {packet.get('severity', 'unknown')}.",
                "confidence": 0.5,
                "facts": [f"{n} event(s) of type {t}" for t, n in counts.items()],
                "hypotheses": ["Credentials may have been guessed, but this is not confirmed by the evidence."],
                "evidence": evidence,
                "mitre_mapping": mitre,
                "next_steps": ["Verify with the account owner.", "Review activity after the successful login."],
                "recommended_response": ["Analyst to decide on password reset or IP block (needs human approval)."],
                "unknowns": ["Whether the login was made by the legitimate user."],
            }
        )


class AnthropicProvider:
    """Real LLM. Needs `pip install anthropic` and ANTHROPIC_API_KEY in the environment."""

    def __init__(self, model: str | None = None) -> None:
        import anthropic

        self.client = anthropic.Anthropic(timeout=30.0)
        self.model = model or os.getenv("LLM_MODEL", "claude-sonnet-5-5")
        self.name = self.model

    def complete(self, system: str, user: str) -> str:
        msg = self.client.messages.create(
            model=self.model,
            max_tokens=1500,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        return msg.content[0].text
