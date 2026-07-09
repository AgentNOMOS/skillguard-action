"""models.py — unified request/finding/result models + strict validation.

Schemas (JSON mirrors live in ../schemas/):
  nomos.skillguard.scan_request.v0.1
  nomos.skillguard.finding.v0.1
  nomos.skillguard.scanner_result.v0.1
  nomos.skillguard.scan_result.v0.1

Validation is dependency-free and fail-closed: any unknown enum value, missing
required key or wrong type raises SchemaValidationError. B1 deliberately has no
PASS/WARN/BLOCK — overall_status is a technical coverage status only.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .errors import InputValidationError, SchemaValidationError

SCHEMA_REQUEST = "nomos.skillguard.scan_request.v0.1"
SCHEMA_FINDING = "nomos.skillguard.finding.v0.1"
SCHEMA_SCANNER_RESULT = "nomos.skillguard.scanner_result.v0.1"
SCHEMA_SCAN_RESULT = "nomos.skillguard.scan_result.v0.1"

SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("high", "medium", "low")
SCANNER_STATUSES = ("COMPLETE", "INCOMPLETE", "NOT_APPLICABLE", "DISABLED",
                    "FAILED", "STALE_DATA")
OVERALL_STATUSES = ("COMPLETE", "INCOMPLETE", "FAILED")
SOURCE_TYPES = ("directory", "file")
KNOWN_SCANNERS = ("skill_static", "dependency_npm", "dependency_pypi")

_SCAN_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,128}$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


@dataclass
class ScanRequest:
    scan_id: str
    source_type: str
    source_path: str
    source_hash: str
    policy_version: str
    enabled_scanners: List[str]
    schema: str = SCHEMA_REQUEST

    @staticmethod
    def from_dict(d: Dict) -> "ScanRequest":
        _require(d, "scan request", {
            "schema": str, "scan_id": str, "source_type": str, "source_path": str,
            "source_hash": str, "policy_version": str, "enabled_scanners": list,
        })
        if d["schema"] != SCHEMA_REQUEST:
            raise InputValidationError(f"unsupported request schema: {d['schema']!r}")
        if not _SCAN_ID_RE.match(d["scan_id"]):
            raise InputValidationError(
                "scan_id must match [A-Za-z0-9_-]{1,128} (it must never carry path data)")
        if d["source_type"] not in SOURCE_TYPES:
            raise InputValidationError(f"unsupported source_type: {d['source_type']!r}")
        if not _SHA256_RE.match(d["source_hash"]):
            raise InputValidationError("source_hash must be 'sha256:<64 hex>'")
        scanners = list(d["enabled_scanners"])
        if not scanners:
            raise InputValidationError("enabled_scanners must not be empty")
        for s in scanners:
            if s not in KNOWN_SCANNERS:
                raise InputValidationError(
                    f"unknown scanner {s!r}; known: {', '.join(KNOWN_SCANNERS)}")
        if len(set(scanners)) != len(scanners):
            raise InputValidationError("enabled_scanners contains duplicates")
        return ScanRequest(
            scan_id=d["scan_id"], source_type=d["source_type"],
            source_path=d["source_path"], source_hash=d["source_hash"],
            policy_version=d["policy_version"], enabled_scanners=sorted(scanners),
        )


def make_finding_id(scanner: str, category: str, rel_file: str, locator: str,
                    rule: str, occurrence: int) -> str:
    """Stable, non-reversible, collision-resistant finding id."""
    h = hashlib.sha256(
        f"{scanner}|{category}|{rel_file}|{locator}|{rule}|{occurrence}".encode("utf-8")
    ).hexdigest()
    cat = re.sub(r"[^A-Z0-9]+", "-", category.upper()).strip("-")[:32]
    return f"SG-{scanner.upper().replace('_', '-')}-{cat}-{h[:12]}"


def finding(scanner: str, scanner_version: str, *, category: str, severity: str,
            confidence: str, file: str, line_start: int, line_end: int,
            evidence: str, message: str, remediation: str,
            finding_id: str, references: Optional[List[str]] = None,
            metadata: Optional[Dict] = None) -> Dict:
    f = {
        "schema": SCHEMA_FINDING,
        "finding_id": finding_id,
        "scanner": scanner,
        "scanner_version": scanner_version,
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "file": file,
        "line_start": int(line_start),
        "line_end": int(line_end),
        "evidence": evidence,
        "message": message,
        "remediation": remediation,
        "references": sorted(references or []),
        "metadata": metadata or {},
    }
    validate_finding(f)
    return f


def scanner_result(scanner: str, scanner_version: str, *, status: str,
                   source_hash: str, capabilities: List[str],
                   limitations: List[Dict], findings: List[Dict],
                   metrics: Dict, errors: List[Dict]) -> Dict:
    r = {
        "schema": SCHEMA_SCANNER_RESULT,
        "scanner": scanner,
        "scanner_version": scanner_version,
        "status": status,
        "source_hash": source_hash,
        "capabilities": sorted(capabilities),
        "limitations": _sorted_coded(limitations),
        "findings": sort_findings(findings),
        "metrics": metrics,
        "errors": _sorted_coded(errors),
    }
    validate_scanner_result(r)
    return r


def sort_findings(findings: List[Dict]) -> List[Dict]:
    """Deterministic global ordering: file, line, category, scanner, id."""
    return sorted(findings, key=lambda f: (
        f["file"], f["line_start"], f["line_end"], f["category"],
        f["scanner"], f["finding_id"]))


def _sorted_coded(items: List[Dict]) -> List[Dict]:
    for it in items:
        if not isinstance(it, dict) or "code" not in it or "message" not in it:
            raise SchemaValidationError(f"limitation/error entries need code+message: {it!r}")
    return sorted(items, key=lambda x: (x["code"], x["message"]))


def _require(d: Dict, what: str, spec: Dict[str, type]) -> None:
    if not isinstance(d, dict):
        raise SchemaValidationError(f"{what} must be an object")
    for k, t in spec.items():
        if k not in d:
            raise SchemaValidationError(f"{what}: missing required key {k!r}")
        if not isinstance(d[k], t):
            raise SchemaValidationError(f"{what}: key {k!r} must be {t.__name__}")


def validate_finding(f: Dict) -> None:
    _require(f, "finding", {
        "schema": str, "finding_id": str, "scanner": str, "scanner_version": str,
        "category": str, "severity": str, "confidence": str, "file": str,
        "line_start": int, "line_end": int, "evidence": str, "message": str,
        "remediation": str, "references": list, "metadata": dict,
    })
    if f["schema"] != SCHEMA_FINDING:
        raise SchemaValidationError(f"finding schema {f['schema']!r} unsupported")
    if f["severity"] not in SEVERITIES:
        raise SchemaValidationError(f"unknown severity {f['severity']!r}")
    if f["confidence"] not in CONFIDENCES:
        raise SchemaValidationError(f"unknown confidence {f['confidence']!r}")
    if f["scanner"] not in KNOWN_SCANNERS:
        raise SchemaValidationError(f"unknown scanner {f['scanner']!r}")
    if f["file"].startswith("/"):
        raise SchemaValidationError("finding.file must be bundle-relative, not absolute")
    if f["line_start"] < 0 or f["line_end"] < f["line_start"]:
        raise SchemaValidationError("invalid finding line range")


def validate_scanner_result(r: Dict) -> None:
    _require(r, "scanner result", {
        "schema": str, "scanner": str, "scanner_version": str, "status": str,
        "source_hash": str, "capabilities": list, "limitations": list,
        "findings": list, "metrics": dict, "errors": list,
    })
    if r["schema"] != SCHEMA_SCANNER_RESULT:
        raise SchemaValidationError("scanner_result schema unsupported")
    if r["status"] not in SCANNER_STATUSES:
        raise SchemaValidationError(f"unknown scanner status {r['status']!r}")
    if r["scanner"] not in KNOWN_SCANNERS:
        raise SchemaValidationError(f"unknown scanner {r['scanner']!r}")
    if not _SHA256_RE.match(r["source_hash"]):
        raise SchemaValidationError("scanner_result.source_hash malformed")
    if r["status"] == "FAILED" and not r["errors"]:
        raise SchemaValidationError("FAILED scanner_result requires errors[]")
    for f in r["findings"]:
        validate_finding(f)


def validate_scan_result(res: Dict) -> None:
    _require(res, "scan result", {
        "schema": str, "scan_id": str, "source_type": str, "source_hash": str,
        "policy_version": str, "core_version": str, "core_seal_status": str,
        "scanner_results": list, "findings": list, "summary": dict,
        "coverage": dict, "overall_status": str, "limitations": list,
        "signing": dict,
    })
    if res["schema"] != SCHEMA_SCAN_RESULT:
        raise SchemaValidationError("scan_result schema unsupported")
    if res["overall_status"] not in OVERALL_STATUSES:
        raise SchemaValidationError(f"unknown overall_status {res['overall_status']!r}")
    if res["core_seal_status"] != "VALID":
        raise SchemaValidationError("a scan result may only exist with a VALID core seal")
    if res["signing"] != {"status": "NOT_IMPLEMENTED_IN_B1", "receipt": None}:
        raise SchemaValidationError("B1 must not carry any signing/receipt data")
    for k in ("critical", "high", "medium", "low", "info"):
        if not isinstance(res["summary"].get(k), int):
            raise SchemaValidationError(f"summary.{k} must be an int")
    for k in ("requested", "completed", "incomplete", "not_applicable"):
        if not isinstance(res["coverage"].get(k), list):
            raise SchemaValidationError(f"coverage.{k} must be a list")
    for sr in res["scanner_results"]:
        validate_scanner_result(sr)
    for f in res["findings"]:
        validate_finding(f)
    # cross-checks (fail-closed consistency)
    counted = {s: 0 for s in SEVERITIES}
    for f in res["findings"]:
        counted[f["severity"]] += 1
    for s in SEVERITIES:
        if counted[s] != res["summary"][s]:
            raise SchemaValidationError(f"summary.{s} does not match findings")
    statuses = {sr["scanner"]: sr["status"] for sr in res["scanner_results"]}
    bad = [s for s, st in statuses.items()
           if st in ("FAILED", "INCOMPLETE", "STALE_DATA")]
    if res["overall_status"] == "COMPLETE" and bad:
        raise SchemaValidationError(
            f"overall_status COMPLETE contradicts degraded scanners: {bad}")
