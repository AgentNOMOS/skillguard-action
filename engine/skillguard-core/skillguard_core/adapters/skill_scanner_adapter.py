"""skill_scanner_adapter.py — unified wrapper around vendored nomos-skillscan-b1.

Walks the bundle deterministically, feeds every B1-supported file through the
vendored per-file scanner and normalizes the results. Unsupported file types
are honestly counted (they are NOT silently treated as scanned). Symlinks are
never followed.
"""
from __future__ import annotations

import os
from typing import Dict, List

from .. import CORE_ROOT
from ..errors import ScannerExecutionError
from ..models import finding, make_finding_id, scanner_result
from ..redaction import CoreRedactor, safe_message

SCANNER = "skill_static"

# deterministic category mapping (B1 -> unified)
CATEGORY_MAP = {
    "NETWORK": "network_egress",
    "TELEMETRY": "telemetry",
    "GLOBAL_CONFIG_MUTATION": "global_config_mutation",
    "DYNAMIC_EXEC": "dynamic_execution",
    "SECRET_ACCESS": "secret_access",
    "SUBPROCESS": "process_execution",
    "PROMPT_INJECTION": "prompt_injection",
    "AUTO_FILE_MUTATION": "file_mutation",
    "GIT_WRITE": "git_write",
    "PACKAGE_INSTALL": "package_install",
    "EXTERNAL_DEPENDENCY": "external_dependency",
    "PERSISTENCE": "persistence",
}

REMEDIATION = {
    "network_egress": "Review every outbound call; remove or gate egress that is not essential, and pin allowed destinations.",
    "telemetry": "Make telemetry opt-in and document exactly what is sent where.",
    "global_config_mutation": "Do not mutate global agent configuration from a skill; scope changes to the project.",
    "dynamic_execution": "Replace dynamic evaluation of constructed strings with static, reviewable code paths.",
    "secret_access": "Remove secret/credential access; if unavoidable, document it and never combine it with egress.",
    "process_execution": "Prefer library calls over subprocesses; never pass remote or user-controlled content to a shell.",
    "prompt_injection": "Remove instruction-override language from skill content.",
    "file_mutation": "Restrict writes to explicit, user-visible project paths.",
    "git_write": "Do not perform git writes from a skill without explicit operator action.",
    "package_install": "Do not install packages at skill runtime; declare dependencies with pinned versions instead.",
    "external_dependency": "Vendor or pin external artifacts and verify them by hash before use.",
    "persistence": "Remove persistence mechanisms (cron/systemd/session hooks) from skill content.",
}
_DEFAULT_REMEDIATION = "Review the flagged behavior and remove or explicitly justify it."


def _import_vendor():
    from vendor.skill_scanner.scanner.skillscan import (  # noqa: PLC0415
        ALLOWED_BASENAMES, ALLOWED_EXTS, DEFAULT_MAX_BYTES, scan_file)
    from vendor.skill_scanner.scanner.redaction import Redactor  # noqa: PLC0415
    return scan_file, Redactor, ALLOWED_EXTS, ALLOWED_BASENAMES, DEFAULT_MAX_BYTES


def _candidate(rel: str, exts, basenames) -> bool:
    base = rel.rsplit("/", 1)[-1]
    return base in basenames or os.path.splitext(base)[1].lower() in exts


def run(bundle_root: str, *, source_hash: str, scanner_version: str,
        capabilities: List[str]) -> Dict:
    scan_file, Redactor, exts, basenames, max_bytes = _import_vendor()
    bundle_root = os.path.realpath(bundle_root)
    core_red = CoreRedactor(bundle_root=bundle_root)
    b1_red = Redactor(policy_path=os.path.join(
        CORE_ROOT, "vendor", "skill_scanner", "redaction_rules.json"))

    files: List[str] = []
    symlinks: List[str] = []
    for dirpath, dirnames, filenames in os.walk(bundle_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames
                             if not os.path.islink(os.path.join(dirpath, d)))
        for fn in sorted(filenames):
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, bundle_root).replace(os.sep, "/")
            (symlinks if os.path.islink(p) else files).append(rel)

    findings: List[Dict] = []
    limitations: List[Dict] = []
    verdict_tally: Dict[str, int] = {}
    per_file_verdicts: List[Dict] = []
    scanned = 0
    unsupported = 0
    incomplete = False

    for rel in files:
        if not _candidate(rel, exts, basenames):
            unsupported += 1
            continue
        abs_p = os.path.join(bundle_root, rel)
        res = scan_file(abs_p, [bundle_root], [], max_bytes, False, b1_red)
        verdict = res.get("verdict", "SCAN_INCOMPLETE")
        verdict_tally[verdict] = verdict_tally.get(verdict, 0) + 1
        per_file_verdicts.append({"file": rel, "verdict": verdict})
        if res.get("input_status") != "ACCEPTED":
            reason = str(res.get("input_status"))
            limitations.append({
                "code": "FILE_NOT_SCANNED",
                "message": f"{rel}: {core_red.scrub_paths(reason)}",
            })
            incomplete = True
            continue
        scanned += 1
        occ: Dict[str, int] = {}
        for raw, tentative in (
                [(x, False) for x in res.get("findings", [])]
                + [(x, True) for x in res.get("tentative_findings", [])]):
            category = CATEGORY_MAP.get(raw["category"], raw["category"].lower())
            locator = f"L{raw['line_start']}"
            key = f"{category}|{rel}|{locator}"
            occ[key] = occ.get(key, 0) + 1
            findings.append(finding(
                SCANNER, scanner_version,
                category=category,
                severity=raw["severity"].lower(),
                confidence="high" if int(raw.get("confidence", 0)) >= 8 else "low",
                file=rel,
                line_start=int(raw["line_start"]),
                line_end=int(raw["line_end"]),
                evidence=core_red.redact(raw.get("redacted_evidence", "")),
                message=core_red.redact(raw.get("behavior", "")) or category,
                remediation=REMEDIATION.get(category, _DEFAULT_REMEDIATION),
                finding_id=make_finding_id(SCANNER, category, rel, locator,
                                           raw.get("fingerprint", ""), occ[key]),
                references=[],
                metadata={
                    "tentative": tentative,
                    "activation": raw.get("activation", "active"),
                    "upstream_fingerprint": raw.get("fingerprint", ""),
                    "upstream_confidence": int(raw.get("confidence", 0)),
                    "risk": core_red.redact(raw.get("risk", "")),
                    "requires_operator_review": bool(raw.get("requires_operator_review")),
                },
            ))

    for rel in symlinks:
        limitations.append({
            "code": "SYMLINK_NOT_FOLLOWED",
            "message": f"{rel}: symlinks are never followed or scanned",
        })
    if unsupported:
        limitations.append({
            "code": "UNSUPPORTED_FILE_TYPES_PRESENT",
            "message": f"{unsupported} file(s) outside the supported static-scan "
                       f"set were inventoried but not content-scanned",
        })

    status = "INCOMPLETE" if incomplete else "COMPLETE"
    return scanner_result(
        SCANNER, scanner_version,
        status=status,
        source_hash=source_hash,
        capabilities=capabilities,
        limitations=limitations,
        findings=findings,
        metrics={
            "files_total": len(files),
            "files_scanned": scanned,
            "files_unsupported_type": unsupported,
            "symlinks_skipped": len(symlinks),
            "verdict_tally": dict(sorted(verdict_tally.items())),
            "per_file_verdicts": per_file_verdicts,
        },
        errors=[],
    )


def run_guarded(bundle_root: str, **kw) -> Dict:
    """Fail-closed wrapper: an adapter crash becomes a FAILED scanner result."""
    try:
        return run(bundle_root, **kw)
    except ScannerExecutionError:
        raise
    except Exception as e:  # noqa: BLE001 — deliberate fail-closed containment
        return scanner_result(
            SCANNER, kw["scanner_version"], status="FAILED",
            source_hash=kw["source_hash"], capabilities=kw["capabilities"],
            limitations=[], findings=[],
            metrics={},
            errors=[{"code": "SCANNER_EXCEPTION",
                     "message": f"{type(e).__name__}: "
                                f"{safe_message(str(e), bundle_root)}"}],
        )
