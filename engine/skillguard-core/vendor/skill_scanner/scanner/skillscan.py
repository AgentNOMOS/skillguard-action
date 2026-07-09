#!/usr/bin/env python3
"""
skillscan.py — B1 static, local, read-only scanner for explicitly-named
Claude skill / hook / settings files.

It NEVER executes, imports, sources, or resolves analyzed content. It only reads
file bytes and applies static patterns. No network, no package manager, no
subprocess of analyzed files, no mutation outside an explicitly given output path.

Usage:
  skillscan.py FILE [FILE ...] [--allow-root DIR]... [--allow-file FILE]...
                    [--max-bytes N] [--redaction-policy PATH|none]
                    [--report OUT.json] [--receipt OUT.json] [--allow-symlink]

Inputs are ONLY the explicitly-listed files. No auto-discovery, no recursion,
no globbing by the tool, no git history. Directories are rejected.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Dict, List

# Allow running as a script (python3 skillscan.py) or as a module.
try:
    from .findings import build_findings, SCAN_INCOMPLETE
    from .redaction import Redactor, DEFAULT_POLICY_PATH
    from . import scribe_adapter
except ImportError:  # script mode
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from scanner.findings import build_findings, SCAN_INCOMPLETE
    from scanner.redaction import Redactor, DEFAULT_POLICY_PATH
    from scanner import scribe_adapter

# Public default scan roots. The GitHub Action always passes an explicit
# workspace-contained root; this default is only for standalone CLI use.
DEFAULT_ROOTS = [
    ".",
]
ALLOWED_EXTS = {".md", ".markdown", ".json", ".jsonc", ".sh", ".bash",
                ".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}
ALLOWED_BASENAMES = {"SKILL.md"}
DEFAULT_MAX_BYTES = 2_000_000


def _is_allowed_path(real: str, roots: List[str], files: List[str]) -> bool:
    if real in files:
        return True
    for r in roots:
        rr = os.path.realpath(r)
        if real == rr or real.startswith(rr + os.sep):
            return True
    return False


def validate_input(path: str, roots: List[str], allow_files: List[str],
                   max_bytes: int, allow_symlink: bool) -> Dict:
    """Return {'ok': True, 'real': ...} or {'ok': False, 'status': ..., 'reason': ...}."""
    if not os.path.exists(path) and not os.path.islink(path):
        return {"ok": False, "status": SCAN_INCOMPLETE, "reason": "REJECTED_NOT_FOUND"}
    # Reject symlinks by default (check BEFORE realpath resolution).
    if os.path.islink(path) and not allow_symlink:
        return {"ok": False, "status": SCAN_INCOMPLETE, "reason": "REJECTED_SYMLINK"}
    real = os.path.realpath(path)
    if os.path.isdir(real):
        return {"ok": False, "status": SCAN_INCOMPLETE, "reason": "REJECTED_DIRECTORY"}
    if not os.path.isfile(real):
        return {"ok": False, "status": SCAN_INCOMPLETE, "reason": "REJECTED_NOT_A_FILE"}
    # Re-check the REAL path against the allowlist (defeats symlink/.. escapes).
    real_files = [os.path.realpath(f) for f in allow_files]
    if not _is_allowed_path(real, roots, real_files):
        return {"ok": False, "status": SCAN_INCOMPLETE, "reason": "REJECTED_OUTSIDE_ALLOWLIST"}
    base = os.path.basename(real)
    _, ext = os.path.splitext(base)
    if base not in ALLOWED_BASENAMES and ext.lower() not in ALLOWED_EXTS:
        return {"ok": False, "status": SCAN_INCOMPLETE, "reason": "REJECTED_UNSUPPORTED_TYPE"}
    try:
        size = os.path.getsize(real)
    except OSError as e:
        return {"ok": False, "status": SCAN_INCOMPLETE, "reason": f"REJECTED_STAT_ERROR:{e.errno}"}
    if size > max_bytes:
        return {"ok": False, "status": SCAN_INCOMPLETE, "reason": "SKIPPED_TOO_LARGE",
                "size": size, "max_bytes": max_bytes}
    return {"ok": True, "real": real, "size": size}


def scan_file(path: str, roots: List[str], allow_files: List[str], max_bytes: int,
              allow_symlink: bool, redactor: Redactor) -> Dict:
    v = validate_input(path, roots, allow_files, max_bytes, allow_symlink)
    if not v["ok"]:
        return {"file": path, "verdict": v["status"], "input_status": v["reason"],
                "findings": [], "tentative_findings": [], "categories": [],
                "runtime_coupling_categories": [], **{k: v[k] for k in v if k in ("size", "max_bytes")}}
    real = v["real"]
    try:
        with open(real, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as e:
        return {"file": path, "verdict": SCAN_INCOMPLETE,
                "input_status": f"REJECTED_READ_ERROR:{e.errno}",
                "findings": [], "tentative_findings": [], "categories": [],
                "runtime_coupling_categories": []}
    result = build_findings(real, text, redactor)
    result["input_status"] = "ACCEPTED"
    result["file"] = real
    return result


def run(argv: List[str]) -> Dict:
    ap = argparse.ArgumentParser(description="B1 static skill/hook/settings scanner (read-only).")
    ap.add_argument("files", nargs="*", help="explicitly named files to scan (no discovery/recursion)")
    ap.add_argument("--allow-root", action="append", default=[],
                    help="add an explicit local review root (e.g. /tmp/gstack_review)")
    ap.add_argument("--allow-file", action="append", default=[],
                    help="permit one specific file outside the roots (e.g. a named settings.json)")
    ap.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    ap.add_argument("--redaction-policy", default=DEFAULT_POLICY_PATH,
                    help="NOMOS redaction policy path, or 'none'")
    ap.add_argument("--allow-symlink", action="store_true", help="(discouraged) permit symlinks")
    ap.add_argument("--report", default=None, help="write the JSON report to this path")
    ap.add_argument("--receipt", default=None, help="write a MOCK SCRIBE receipt to this path")
    ap.add_argument("--print-json", action="store_true")
    args = ap.parse_args(argv)

    roots = DEFAULT_ROOTS + [os.path.abspath(r) for r in args.allow_root]
    redactor = Redactor(policy_path=args.redaction_policy)

    per_file: List[Dict] = []
    for f in args.files:
        per_file.append(scan_file(f, roots, args.allow_file, args.max_bytes,
                                  args.allow_symlink, redactor))

    tally: Dict[str, int] = {}
    for r in per_file:
        tally[r["verdict"]] = tally.get(r["verdict"], 0) + 1

    report = {
        "tool": "nomos-skillscan-b1",
        "mode": "static_read_only_offline",
        "disclaimer": "Risk classification only. This tool does NOT make an install decision.",
        "redaction_policy_loaded": redactor.policy_loaded,
        "redaction_principle": redactor.principle,
        "roots": roots,
        "allow_files": [os.path.realpath(x) for x in args.allow_file],
        "max_bytes": args.max_bytes,
        "files_scanned": len(per_file),
        "verdict_tally": tally,
        "results": per_file,
    }

    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False)
    if args.receipt:
        scribe_adapter.write_receipt(report, args.receipt)
    if args.print_json or not args.report:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    return report


if __name__ == "__main__":
    run(sys.argv[1:])
