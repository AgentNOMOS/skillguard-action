"""report.py — deterministic JSON, SARIF 2.1.0, and Markdown job summary.

All outputs are redacted + relative-path only (the sealed egress gate already
guaranteed the scan result carries no secrets or host paths). No source snippets,
no absolute paths, no secrets, no runner environment. Everything is HTML/Markdown/
workflow-command escaped before it reaches a GitHub surface.
"""
from __future__ import annotations

import html
import json
import re
from typing import Dict, List

from . import __version__

SCHEMA = "nomos.skillguard.action_report.v1"
CLAIM = ("A successful scan means the configured static checks completed. It does not certify "
         "that the repository is safe, secure, compliant, or free of vulnerabilities.")
BOUNDARY = "LOCAL_SCAN_RESULT / NOT_A_SIGNED_PRODUCTION_RECEIPT"

_SEV_ORDER = ["critical", "high", "medium", "low", "info"]
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
                "low": "note", "info": "note"}
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")   # strip ANSI/control chars


def _clean(s) -> str:
    return _CTRL.sub("", str(s if s is not None else ""))


def _allow_finding(f: Dict) -> Dict:
    return {
        "finding_id": _clean(f.get("finding_id")),
        "category": _clean(f.get("category")),
        "severity": _clean(f.get("severity")),
        "confidence": _clean(f.get("confidence")),
        "file": _clean(f.get("file")),                 # bundle-relative (egress-gate enforced)
        "line_start": int(f.get("line_start", 0) or 0),
        "line_end": int(f.get("line_end", 0) or 0),
        "message": _clean(f.get("message")),
        "remediation": _clean(f.get("remediation")),
    }


def build_json(scan_result: Dict, decision: Dict, policy: str, stats: Dict, now: str) -> Dict:
    findings = [_allow_finding(f) for f in scan_result.get("findings", [])]
    summary = scan_result.get("summary", {k: 0 for k in _SEV_ORDER})
    high_risk = int(summary.get("critical", 0)) + int(summary.get("high", 0))
    return {
        "schema": SCHEMA,
        "action_version": __version__,
        "generated_at": now,
        "policy": policy,
        "scan_status": _clean(scan_result.get("overall_status")),
        "verdict": _clean(decision.get("risk_decision")),
        "coverage_status": _clean(decision.get("coverage_status")),
        "risk_score": decision.get("risk_score"),
        "score_band": _clean(decision.get("score_band")),
        "scan_digest": _clean(scan_result.get("_scan_digest")),
        "summary": {k: int(summary.get(k, 0)) for k in _SEV_ORDER},
        "finding_count": len(findings),
        "high_risk_count": high_risk,
        "findings": sorted(findings, key=lambda x: (x["file"], x["line_start"], x["finding_id"])),
        "limitations": [{"code": _clean(l.get("code")), "message": _clean(l.get("message"))}
                        for l in scan_result.get("limitations", [])],
        "coverage": {
            "scanners": ["skill_static"],
            "files_scanned": stats.get("files"),
            "symlinks_skipped": stats.get("symlinks"),
            "special_files_skipped": stats.get("special_files_skipped"),
        },
        "boundary": BOUNDARY,
        "claim": CLAIM,
    }


def build_sarif(report: Dict) -> Dict:
    rules: Dict[str, Dict] = {}
    results: List[Dict] = []
    for f in report["findings"]:
        rid = "skillguard/" + (f["category"] or "finding")
        rules.setdefault(rid, {
            "id": rid,
            "name": f["category"],
            "shortDescription": {"text": f["category"]},
            "fullDescription": {"text": f["remediation"] or f["category"]},
            "helpUri": "https://verify.skillguard.agentnomos.com/",
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(f["severity"], "note")},
        })
        results.append({
            "ruleId": rid,
            "level": _SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": f["message"] or f["category"]},
            "partialFingerprints": {"skillguardFindingId": f["finding_id"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file"], "uriBaseId": "SRCROOT"},
                    "region": {"startLine": max(1, f["line_start"]),
                               "endLine": max(1, f["line_end"] or f["line_start"])},
                }
            }],
        })
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "AgentNOMOS Skill Scanner",
                "informationUri": "https://verify.skillguard.agentnomos.com/",
                "version": report["action_version"],
                "rules": [rules[k] for k in sorted(rules)],
            }},
            "columnKind": "utf16CodeUnits",
            "results": results,
            "invocations": [{"executionSuccessful": report["scan_status"] != "FAILED"}],
            "properties": {"verdict": report["verdict"], "coverage_status": report["coverage_status"],
                           "boundary": BOUNDARY},
        }],
    }


_VERDICT_ICON = {"PASS": "✅", "WARN": "⚠️", "BLOCK": "⛔", "INCOMPLETE": "❔"}


def build_summary(report: Dict) -> str:
    e = lambda s: html.escape(_clean(s), quote=True)
    v = report["verdict"]
    s = report["summary"]
    lines = [
        "## AgentNOMOS Skill Scanner scan",
        "",
        f"**Verdict:** {_VERDICT_ICON.get(v, '')} `{e(v)}`  ·  "
        f"**Coverage:** `{e(report['coverage_status'])}`  ·  "
        f"**Policy:** `{e(report['policy'])}`",
        "",
        "| severity | count |",
        "|---|---|",
    ]
    for k in _SEV_ORDER:
        lines.append(f"| {k} | {int(s.get(k, 0))} |")
    lines += [
        "",
        f"Findings: **{report['finding_count']}** (high-risk: {report['high_risk_count']}) · "
        f"Score: `{e(report.get('risk_score'))}` (`{e(report.get('score_band'))}`) · "
        f"Digest: `{e(report.get('scan_digest'))[:23]}…`",
        "",
    ]
    if report["findings"]:
        lines += ["<details><summary>Findings</summary>", "",
                  "| severity | category | file | line | guidance |", "|---|---|---|---|---|"]
        for f in report["findings"][:100]:
            lines.append(f"| {e(f['severity'])} | {e(f['category'])} | `{e(f['file'])}` | "
                         f"{f['line_start']} | {e(f['remediation'])} |")
        if len(report["findings"]) > 100:
            lines.append(f"| … | … | … | … | (+{len(report['findings']) - 100} more in the JSON report) |")
        lines += ["", "</details>", ""]
    lines += [
        "> " + e(CLAIM),
        "",
        f"> **{e(BOUNDARY)}.** When a future signed receipt exists, verify it at "
        "`https://verify.skillguard.agentnomos.com/verify/<receipt_id>`.",
    ]
    return "\n".join(lines) + "\n"


def to_json_bytes(obj: Dict) -> bytes:
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
