"""trace.py — deterministic rule trace accumulator.

Every rule that runs records an entry; nothing may affect the decision without a
trace entry. Entries are sorted deterministically for a stable decision hash.
"""
from __future__ import annotations

from typing import Dict, List

EFFECTS = ("NO_EFFECT", "ADD_SCORE", "WARN", "BLOCK", "INCOMPLETE", "FAILED")
OUTCOMES = ("TRIGGERED", "NOT_TRIGGERED", "NOTED")


class Trace:
    def __init__(self) -> None:
        self._entries: List[Dict] = []

    def add(self, rule_id: str, *, effect: str, outcome: str,
            inputs: Dict | None = None, reason: str = "", rule_version: str = "1") -> None:
        assert effect in EFFECTS, effect
        assert outcome in OUTCOMES, outcome
        self._entries.append({
            "rule_id": rule_id,
            "rule_version": rule_version,
            "outcome": outcome,
            "effect": effect,
            "inputs": inputs or {},
            "reason": reason,
        })

    def triggered(self, effect: str | None = None) -> List[Dict]:
        return [e for e in self._entries
                if e["outcome"] == "TRIGGERED" and (effect is None or e["effect"] == effect)]

    def entries(self) -> List[Dict]:
        # deterministic sort: by rule_id, then canonical inputs, then reason
        import json
        return sorted(self._entries,
                      key=lambda e: (e["rule_id"],
                                     json.dumps(e["inputs"], sort_keys=True),
                                     e["effect"], e["reason"]))
