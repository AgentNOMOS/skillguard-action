"""errors.py — B3 error taxonomy. Every error is fail-closed; no error path may
produce PASS. Most input problems become an INCOMPLETE decision rather than a
raised exception, but hard structural failures raise."""
from __future__ import annotations


class PolicyError(Exception):
    code = "POLICY_ERROR"

    def __init__(self, message: str, *, code: str | None = None):
        super().__init__(message)
        if code:
            self.code = code


class PolicySealError(PolicyError):
    code = "POLICY_SEAL_INVALID"


class PolicyProfileUnknown(PolicyError):
    code = "POLICY_PROFILE_UNKNOWN"


class PolicyHashMismatch(PolicyError):
    code = "POLICY_HASH_MISMATCH"


class RulesetVersionUnknown(PolicyError):
    code = "RULESET_VERSION_UNKNOWN"


class InputValidationError(PolicyError):
    code = "POLICY_INPUT_INVALID"


class UnknownTaxonomyValue(PolicyError):
    """Unknown severity/confidence/category — fail closed (-> INCOMPLETE)."""

    code = "UNKNOWN_TAXONOMY_VALUE"
