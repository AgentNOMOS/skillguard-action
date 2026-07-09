"""api.py — the single public entry point of B3.

    evaluate(scan_result, intake_result, policy_profile="default.v0.1") -> PolicyDecision

Local, synchronous, offline, LLM-free, no signing. Verifies the policy seal +
policy hash, binds source/workspace/scan-result hashes, and runs the engine.
B1 and B2 are never modified or re-run; only their existing results are read.
"""
from __future__ import annotations

from typing import Dict, Optional

import copy

from .canonical import canonical_hash
from .engine import evaluate as _engine_evaluate
from .errors import InputValidationError
from .validation import load_policy, verify_policy_hash


def _canonical_scan_hash(scan_result: dict) -> str:
    """Order-invariant, content-sensitive hash of a scan_result.

    B1 already emits findings + scanner_results in sorted order, so this matches
    B2's declared canonical_hash for untampered output; re-sorting here additionally
    makes the bound hash independent of artificial input reordering while still
    detecting any content change (tamper).
    """
    def _fkey(f):
        return (str(f.get("file", "")), f.get("line_start", 0), f.get("line_end", 0),
                str(f.get("category", "")), str(f.get("scanner", "")),
                str(f.get("finding_id", "")))

    sr = copy.deepcopy(scan_result)
    if isinstance(sr.get("findings"), list):
        sr["findings"] = sorted(sr["findings"], key=_fkey)
    if isinstance(sr.get("scanner_results"), list):
        for s in sr["scanner_results"]:
            if isinstance(s, dict) and isinstance(s.get("findings"), list):
                s["findings"] = sorted(s["findings"], key=_fkey)
        sr["scanner_results"] = sorted(
            sr["scanner_results"], key=lambda s: str(s.get("scanner", "")))
    return canonical_hash(sr)


def evaluate(scan_result: Dict, intake_result: Dict, *,
             policy_profile: str = "default.v0.1",
             requested_scanners: Optional[list] = None,
             expected_policy_hash: Optional[str] = None,
             verify_seal: bool = True,
             policy_root: Optional[str] = None) -> Dict:
    kw = {"verify_seal": verify_seal}
    if policy_root:
        kw["policy_root"] = policy_root
    loaded = load_policy(policy_profile, **kw)          # raises on seal/profile/hash/ruleset failure
    if expected_policy_hash is not None:
        verify_policy_hash(loaded, expected_policy_hash)

    if not isinstance(scan_result, dict) or not isinstance(intake_result, dict):
        raise InputValidationError("scan_result and intake_result must be objects")

    # Bind hashes. Prefer the hashes B2 already recorded in core_handoff; also
    # recompute the scan_result hash to detect tampering (fail-closed on mismatch).
    handoff = intake_result.get("core_handoff") or {}
    workspace_hash = (handoff.get("workspace_hash")
                      or intake_result.get("normalized_workspace_hash"))
    source_hash = scan_result.get("source_hash")
    recomputed = _canonical_scan_hash(scan_result)
    declared = handoff.get("scan_result_hash")
    if declared is not None and declared != recomputed:
        raise InputValidationError("scan_result_hash mismatch (tamper detected)")
    scan_result_hash = recomputed

    if requested_scanners is None:
        requested_scanners = sorted(scan_result.get("coverage", {}).get("requested", []))

    return _engine_evaluate(
        loaded, scan_result, intake_result,
        requested_scanners=requested_scanners,
        source_hash=source_hash, workspace_hash=workspace_hash,
        scan_result_hash=scan_result_hash)


def build_policy_input(scan_result: Dict, intake_result: Dict, loaded) -> Dict:
    """Construct a nomos.skillguard.policy_input.v0.1 record (for record-keeping)."""
    handoff = intake_result.get("core_handoff") or {}
    return {
        "schema": "nomos.skillguard.policy_input.v0.1",
        "scan_result_schema": scan_result.get("schema"),
        "intake_manifest_hash": handoff.get("intake_manifest_hash"),
        "workspace_hash": handoff.get("workspace_hash") or intake_result.get("normalized_workspace_hash"),
        "scan_result_hash": handoff.get("scan_result_hash") or canonical_hash(scan_result),
        "requested_scanners": sorted(scan_result.get("coverage", {}).get("requested", [])),
        "policy_profile": loaded.profile_name,
        "policy_hash": loaded.policy_hash,
    }
