"""redaction.py — central output redaction for unified findings (core layer).

Sits ON TOP of the vendored B1 redactor (defense in depth): every piece of
evidence that enters a unified Finding passes through redact() again, and the
fully serialized ScanResult passes through assert_result_clean() before it is
returned. Guarantee: a finding never carries a recognizable secret value or an
absolute host path. Fail-closed: an unredactable secret raises RedactionError.

Patterns are DETECTION patterns for synthetic/foreign secrets — never secrets
themselves. Tests use fake values only.
"""
from __future__ import annotations

import re
from typing import List, Optional, Pattern, Tuple

from .canonical import normalize_text
from .errors import RedactionError

EVIDENCE_MAX_CHARS = 300

_SECRET_PATTERNS: List[Tuple[str, Pattern]] = [
    ("private_key_block", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?"
        r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)")),
    ("openai_or_anthropic_key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_\-]{16,}")),
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws_secret_pair", re.compile(
        r"(?i)\baws_secret_access_key\b\s*[:=]\s*[\"']?[A-Za-z0-9/+]{30,}[\"']?")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    ("github_fine_token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("jwt", re.compile(
        r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-/+=]{16,}")),
    ("basic_auth_url", re.compile(r"(?i)\b[a-z][a-z0-9+.\-]*://[^/\s:@]{1,64}:[^@\s]{1,256}@")),
    ("wallet_private_hex", re.compile(r"\b0x[a-fA-F0-9]{64}\b")),
    ("eth_addr_or_hash", re.compile(r"\b0x[a-fA-F0-9]{40,63}\b")),
    ("mnemonic_seed", re.compile(
        r"(?i)\b(?:mnemonic|seed[ _-]?phrase|recovery[ _-]?phrase)\b\s*[:=]?\s*"
        r"[\"']?(?:[a-z]{3,12}\s+){11,23}[a-z]{3,12}[\"']?")),
    ("env_secret_assignment", re.compile(
        r"(?i)\b([A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|SEED|MNEMONIC|CREDENTIAL)S?)"
        r"\s*[:=]\s*[\"']?([^\s\"']{8,})[\"']?")),
    ("generic_secret_assignment", re.compile(
        r"(?i)\b(api[_-]?key|secret|token|passwd|password|access[_-]?key|private[_-]?key)\b"
        r"\s*[:=]\s*[\"']?([A-Za-z0-9_\-/+.]{16,})[\"']?")),
]

# Absolute host paths must never leave the core in findings/results.
_HOST_PATH = re.compile(r"(?<![\w@])/(?:root|home|srv|opt|etc|var|tmp)(?:/[\w.@+\-]+)+")

# Our own redaction markers are known-safe; neutralize them before re-scanning so
# a marker like [REDACTED:env_secret_assignment] can never be mistaken for a value.
_REDACTION_MARKER = re.compile(r"\[REDACTED:[a-z_]+\]")


def contains_secret(text: str) -> Optional[str]:
    if not text:
        return None
    scrubbed = _REDACTION_MARKER.sub(" ", text)
    for name, rx in _SECRET_PATTERNS:
        if rx.search(scrubbed):
            return name
    return None


class CoreRedactor:
    """Deterministic evidence redactor + host-path scrubber."""

    def __init__(self, bundle_root: str | None = None,
                 evidence_max_chars: int = EVIDENCE_MAX_CHARS) -> None:
        self.bundle_root = bundle_root.rstrip("/") if bundle_root else None
        self.evidence_max_chars = evidence_max_chars

    def scrub_paths(self, text: str) -> str:
        if not text:
            return ""
        if self.bundle_root:
            text = text.replace(self.bundle_root + "/", "").replace(self.bundle_root, "<bundle>")
        return _HOST_PATH.sub("<host-path>", text)

    def redact(self, text: str) -> str:
        """normalize -> secret-redact -> path-scrub -> cap. Fail-closed check."""
        out = normalize_text(text or "")
        for name, rx in _SECRET_PATTERNS:
            if name in ("env_secret_assignment", "generic_secret_assignment"):
                out = rx.sub(lambda m, n=name: f"{m.group(1)}=[REDACTED:{n}]", out)
            else:
                out = rx.sub(f"[REDACTED:{name}]", out)
        out = self.scrub_paths(out).strip()
        if len(out) > self.evidence_max_chars:
            out = out[: self.evidence_max_chars] + " …[truncated]"
        leftover = contains_secret(out)
        if leftover:
            # Never emit; never fail open.
            raise RedactionError(
                f"evidence still matches secret pattern '{leftover}' after redaction",
                code="UNREDACTABLE_SECRET",
            )
        return out


def safe_message(text: str, bundle_root: str | None = None,
                 max_chars: int = 200) -> str:
    """Best-effort redaction for error messages (never raises).

    Used only on fail paths where redact()'s fail-closed exception would mask
    the original failure. If a secret survives substitution the whole message
    is replaced.
    """
    r = CoreRedactor(bundle_root=bundle_root, evidence_max_chars=max_chars)
    out = normalize_text(text or "")
    for name, rx in _SECRET_PATTERNS:
        if name in ("env_secret_assignment", "generic_secret_assignment"):
            out = rx.sub(lambda m, n=name: f"{m.group(1)}=[REDACTED:{n}]", out)
        else:
            out = rx.sub(f"[REDACTED:{name}]", out)
    out = r.scrub_paths(out).strip()[:max_chars]
    if contains_secret(out):
        return "[REDACTED:unredactable-error-message]"
    return out


def assert_result_clean(serialized: str, bundle_root: str | None = None) -> None:
    """Final egress gate over the canonically serialized ScanResult."""
    hit = contains_secret(serialized)
    if hit:
        raise RedactionError(f"scan result contains secret pattern '{hit}'")
    if bundle_root and bundle_root.rstrip("/") in serialized:
        raise RedactionError("scan result leaks the absolute bundle path")
    if _HOST_PATH.search(serialized):
        raise RedactionError("scan result leaks an absolute host path")
