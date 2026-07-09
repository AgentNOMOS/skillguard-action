"""
redaction.py — output redactor for CP-NOMOS-SKILL-SUPPLYCHAIN-SCANNER-B1.

GUARANTEE: no raw secret value ever leaves this scanner. Every evidence snippet
is passed through redact() before it is placed in a Finding, report, receipt or
terminal line.

Two layers:
  1. Built-in SECRET_VALUE floor (the local_safe.py credential family). Always on.
  2. NOMOS redaction policy bridge: reads the existing field-name policy
     (redaction_rules.json: never_emit + transform_before_emit) READ-ONLY and
     redacts `field = "value"` / `field: value` assignments for those field names.
     Honors the policy `principle`. If the policy file is absent/unreadable the
     floor still applies (fail-safe, never fail-open on secrets).

This module performs NO network, NO execution, NO file writes.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import List, Pattern, Tuple

# Bundled field-name redaction policy (read-only). Overridable; "none" disables
# the bridge. The Action always passes an explicit policy path; this default
# points at the redaction_rules.json bundled next to this scanner package.
DEFAULT_POLICY_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "redaction_rules.json"
)

# Layer 1 — secret VALUE patterns (named). The matched value is replaced by
# [REDACTED:<name>]. Family mirrors agentguard/local_safe.py._SECRET_PATTERNS,
# extended with a few generic high-signal forms. These are DETECTION patterns,
# never secrets themselves.
_SECRET_VALUE_PATTERNS: List[Tuple[str, Pattern]] = [
    ("openai_key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("anthropic_key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("aws_access_key_id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("hex_wallet_or_key", re.compile(r"\b0x[a-fA-F0-9]{40,64}\b")),
    ("generic_long_secret", re.compile(
        r"(?i)\b(api[_-]?key|secret|token|passwd|password|access[_-]?key)\b\s*[:=]\s*"
        r"[\"']?([A-Za-z0-9_\-/+]{16,})[\"']?")),
]

# How much of a single line we ever emit (post-redaction), to avoid leaking bulk content.
MAX_EVIDENCE_CHARS = 240


@dataclass
class Redactor:
    policy_path: str = DEFAULT_POLICY_PATH
    policy_loaded: bool = False
    principle: str = ""
    _field_names: List[str] = field(default_factory=list)
    _field_re: List[Pattern] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.policy_path and self.policy_path != "none":
            self._load_policy(self.policy_path)

    def _load_policy(self, path: str) -> None:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                pol = json.load(fh)
        except Exception:
            # Fail-safe: floor still applies; never fail-open on secrets.
            self.policy_loaded = False
            return
        names = set()
        for x in pol.get("never_emit", []):
            if isinstance(x, str):
                names.add(x)
        tb = pol.get("transform_before_emit", {})
        if isinstance(tb, dict):
            names.update(k for k in tb.keys() if isinstance(k, str))
        self.principle = str(pol.get("principle", ""))[:200]
        self._field_names = sorted(names)
        # Redact `field = "value"` / `field: value` for each policy field name.
        for nm in self._field_names:
            esc = re.escape(nm)
            self._field_re.append(
                re.compile(rf"(?i)\b{esc}\b(\s*[:=]\s*)[\"']?([^\s\"',]{{6,}})")
            )
        self.policy_loaded = True

    def redact(self, text: str) -> str:
        if text is None:
            return ""
        out = text
        # Layer 1: secret VALUE floor.
        for name, rx in _SECRET_VALUE_PATTERNS:
            if name == "generic_long_secret":
                out = rx.sub(lambda m: f"{m.group(1)}=[REDACTED:{name}]", out)
            else:
                out = rx.sub(f"[REDACTED:{name}]", out)
        # Layer 2: NOMOS policy field-name value redaction.
        for rx in self._field_re:
            out = rx.sub(lambda m: f"{m.group(0)[:m.start(2)-m.start(0)]}[REDACTED:policy_field]", out)
        # Hard cap on emitted length.
        out = out.strip()
        if len(out) > MAX_EVIDENCE_CHARS:
            out = out[:MAX_EVIDENCE_CHARS] + " …[truncated]"
        return out

    def contains_secret_value(self, text: str) -> str | None:
        """Return the secret category name if a raw secret value is present, else None."""
        if not text:
            return None
        for name, rx in _SECRET_VALUE_PATTERNS:
            if rx.search(text):
                return name
        return None
