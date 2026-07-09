"""scribe_adapter.py — SkillGuard NO-SIGN STUB.

The static skill scanner deliberately produces NO receipt of any kind —
neither real nor mock. Signing is out of scope for this static engine.
Any attempt to write a receipt through this stub fails closed so a mock
can never be confused with a signature.
"""
from __future__ import annotations

SIGNING_STATUS = "NOT_IMPLEMENTED_IN_B1"


class NoSignError(RuntimeError):
    """Raised on any receipt-writing attempt in SkillGuard core B1."""


def write_receipt(report, out_path):  # signature-compatible with upstream
    raise NoSignError(
        "SkillGuard core B1 does not produce receipts (mock or real); "
        "signing status: NOT_IMPLEMENTED_IN_B1"
    )
