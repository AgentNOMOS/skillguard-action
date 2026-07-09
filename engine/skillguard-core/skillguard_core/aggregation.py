"""aggregation.py — deterministic merge of ScannerResults into one ScanResult.

B1 scope: technical coverage semantics only. No risk score, no PASS/WARN/BLOCK.
A degraded scanner (FAILED / INCOMPLETE / STALE_DATA) can never be presented as
an unremarkable complete scan: it always degrades overall_status.
"""
from __future__ import annotations

import json
import os
from typing import Dict, List

from . import CORE_ROOT, CORE_VERSION
from .errors import InputValidationError, SchemaValidationError
from .models import (SCHEMA_SCAN_RESULT, SEVERITIES, sort_findings,
                     validate_scan_result)

POLICY_PATH = os.path.join(CORE_ROOT, "policies", "aggregation_policy.v0.1.json")


def load_policy(policy_path: str = POLICY_PATH) -> Dict:
    with open(policy_path, "r", encoding="utf-8") as fh:
        pol = json.load(fh)
    if pol.get("schema") != "nomos.skillguard.aggregation_policy.v0.1":
        raise SchemaValidationError("aggregation policy schema unsupported")
    return pol


def check_policy_version(requested: str, policy: Dict) -> None:
    if requested != policy["policy_version"]:
        raise InputValidationError(
            f"request policy_version {requested!r} != loaded policy "
            f"{policy['policy_version']!r} (no silent policy substitution)")


def map_severity(policy: Dict, table: str, raw: str) -> str:
    m = policy["severity_map"].get(table, {})
    if raw not in m:
        raise SchemaValidationError(
            f"unknown severity {raw!r} for map {table!r} (fail-closed)",
        )
    return m[raw]


def aggregate(request, scanner_results: List[Dict]) -> Dict:
    findings: List[Dict] = []
    limitations: List[Dict] = []
    coverage = {"requested": sorted(request.enabled_scanners),
                "completed": [], "incomplete": [], "not_applicable": []}

    for sr in sorted(scanner_results, key=lambda r: r["scanner"]):
        findings.extend(sr["findings"])
        limitations.extend(
            {"scanner": sr["scanner"], **lim} for lim in sr["limitations"])
        st = sr["status"]
        if st == "COMPLETE":
            coverage["completed"].append(sr["scanner"])
        elif st in ("NOT_APPLICABLE", "DISABLED"):
            coverage["not_applicable"].append(sr["scanner"])
        else:  # INCOMPLETE, FAILED, STALE_DATA
            coverage["incomplete"].append(sr["scanner"])

    statuses = [sr["status"] for sr in scanner_results]
    if "FAILED" in statuses:
        overall = "FAILED"
    elif any(s in ("INCOMPLETE", "STALE_DATA") for s in statuses):
        overall = "INCOMPLETE"
    else:
        overall = "COMPLETE"

    summary = {s: 0 for s in SEVERITIES}
    for f in findings:
        summary[f["severity"]] += 1

    result = {
        "schema": SCHEMA_SCAN_RESULT,
        "scan_id": request.scan_id,
        "source_type": request.source_type,
        "source_hash": request.source_hash,
        "policy_version": request.policy_version,
        "core_version": CORE_VERSION,
        "core_seal_status": "VALID",
        "scanner_results": sorted(scanner_results, key=lambda r: r["scanner"]),
        "findings": sort_findings(findings),
        "summary": summary,
        "coverage": coverage,
        "overall_status": overall,
        "limitations": sorted(limitations,
                              key=lambda x: (x["scanner"], x["code"], x["message"])),
        "signing": {"status": "NOT_IMPLEMENTED_IN_B1", "receipt": None},
        "disclaimer": ("Evidence-based static assessment under the stated policy "
                       "version. Not a guarantee of security. B1 emits coverage "
                       "status only; it makes no install decision."),
    }
    validate_scan_result(result)
    return result
