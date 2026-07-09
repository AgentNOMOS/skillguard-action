"""models.py — B3 input adaptation + decision construction + fail-closed validation.

Reads a B1 ScanResult and a B2 IntakeResult (already produced, never re-run),
validates the fields B3 relies on, and normalizes findings WITHOUT altering their
content. Unknown severity/confidence/category fail closed (UnknownTaxonomyValue).
"""
from __future__ import annotations

from typing import Dict, List, Tuple

from .errors import InputValidationError, UnknownTaxonomyValue

SCHEMA_INPUT = "nomos.skillguard.policy_input.v0.1"
SCHEMA_DECISION = "nomos.skillguard.policy_decision.v0.1"

SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("high", "medium", "low")
SCANNER_STATUSES = ("COMPLETE", "INCOMPLETE", "NOT_APPLICABLE", "DISABLED",
                    "FAILED", "STALE_DATA")
B1_OVERALL = ("COMPLETE", "INCOMPLETE", "FAILED")
COVERAGE_STATUS = ("COMPLETE", "INCOMPLETE", "FAILED")
DECISIONS = ("PASS", "WARN", "BLOCK", "INCOMPLETE")

# authoritative per-file B1 skill verdicts (from scanner metrics)
B1_FILE_VERDICTS = ("PASS_NO_RELEVANT_BEHAVIOR", "PASS_WITH_DECLARED_LOCAL_BEHAVIOR",
                    "REVIEW_REQUIRED", "HIGH_RISK_INTEGRATION", "REJECT_EXECUTION",
                    "SCAN_INCOMPLETE")


def validate_scan_result(sr: Dict) -> None:
    """Minimal fail-closed structural check of a B1 ScanResult (B3 does not
    re-run B1; it trusts the sealed core produced this, but validates shape)."""
    if not isinstance(sr, dict):
        raise InputValidationError("scan_result must be an object")
    if sr.get("schema") != "nomos.skillguard.scan_result.v0.1":
        raise InputValidationError("scan_result schema unsupported")
    if sr.get("core_seal_status") != "VALID":
        raise InputValidationError("scan_result core_seal_status != VALID")
    if sr.get("overall_status") not in B1_OVERALL:
        raise InputValidationError(f"unknown B1 overall_status {sr.get('overall_status')!r}")
    if not isinstance(sr.get("scanner_results"), list):
        raise InputValidationError("scan_result.scanner_results missing")
    for s in sr["scanner_results"]:
        if s.get("status") not in SCANNER_STATUSES:
            raise UnknownTaxonomyValue(f"unknown scanner status {s.get('status')!r}")
    if not isinstance(sr.get("findings"), list):
        raise InputValidationError("scan_result.findings missing")
    if sr.get("signing") != {"status": "NOT_IMPLEMENTED_IN_B1", "receipt": None}:
        raise InputValidationError("scan_result carries unexpected signing data")


def normalize_findings(sr: Dict) -> Tuple[List[Dict], Dict]:
    """Validate + dedup findings without changing content. Returns
    (findings, dup_info). Fail-closed on unknown taxonomy values or a duplicate
    finding_id with conflicting content."""
    seen: Dict[str, str] = {}
    out: List[Dict] = []
    from .canonical import canonical_hash
    for f in sr["findings"]:
        sev = f.get("severity")
        conf = f.get("confidence")
        cat = f.get("category")
        if sev not in SEVERITIES:
            raise UnknownTaxonomyValue(f"unknown severity {sev!r}")
        if conf not in CONFIDENCES:
            raise UnknownTaxonomyValue(f"unknown confidence {conf!r}")
        if not isinstance(cat, str) or not cat:
            raise UnknownTaxonomyValue("missing finding category")
        fid = f.get("finding_id")
        if not isinstance(fid, str) or not fid:
            raise InputValidationError("finding missing finding_id")
        chash = canonical_hash(f)
        if fid in seen:
            if seen[fid] != chash:
                raise InputValidationError(
                    f"duplicate finding_id with conflicting content: {fid}")
            continue  # exact duplicate -> dedup
        seen[fid] = chash
        out.append(f)
    # deterministic order
    out.sort(key=lambda f: (f["file"], f.get("line_start", 0), f.get("line_end", 0),
                            f["category"], f["scanner"], f["finding_id"]))
    return out, {"deduped": len(sr["findings"]) - len(out)}


def scanner_map(sr: Dict) -> Dict[str, Dict]:
    return {s["scanner"]: s for s in sr.get("scanner_results", [])}


def skill_file_verdicts(sr: Dict) -> List[str]:
    """Authoritative per-file B1 verdicts from skill_static metrics (if present)."""
    for s in sr.get("scanner_results", []):
        if s["scanner"] == "skill_static":
            pfv = s.get("metrics", {}).get("per_file_verdicts", [])
            verdicts = []
            for v in pfv:
                verd = v.get("verdict")
                if verd not in B1_FILE_VERDICTS:
                    raise UnknownTaxonomyValue(f"unknown B1 file verdict {verd!r}")
                verdicts.append(verd)
            return verdicts
    return []


def finding_summary(findings: List[Dict]) -> Dict[str, int]:
    s = {k: 0 for k in SEVERITIES}
    for f in findings:
        s[f["severity"]] += 1
    return s
