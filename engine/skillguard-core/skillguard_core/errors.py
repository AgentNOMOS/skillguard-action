"""errors.py — SkillGuard core B1 error taxonomy. All errors are fail-closed."""
from __future__ import annotations


class SkillGuardError(Exception):
    """Base class. `code` is a stable machine-readable string."""

    code = "SKILLGUARD_ERROR"

    def __init__(self, message: str, *, code: str | None = None):
        super().__init__(message)
        if code:
            self.code = code


class InputValidationError(SkillGuardError):
    code = "INPUT_VALIDATION_ERROR"


class SealVerificationError(SkillGuardError):
    """Core seal invalid — no scan (not even a partial one) may run."""

    code = "CORE_SEAL_INVALID"


class RedactionError(SkillGuardError):
    """Output contained a secret pattern that could not be redacted."""

    code = "UNREDACTABLE_SECRET"


class SchemaValidationError(SkillGuardError):
    code = "SCHEMA_VALIDATION_ERROR"


class ScannerExecutionError(SkillGuardError):
    """A scanner raised; the scan result must never look complete."""

    code = "SCANNER_EXECUTION_ERROR"
