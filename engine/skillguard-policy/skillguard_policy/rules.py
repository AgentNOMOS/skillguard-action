"""rules.py — hard BLOCK rules + WARN rules (evidence-backed, deterministic).

BLOCK requires a documented combination (category + severity + confidence, or
B1's own authoritative per-file verdict). A single weak regex hit can never
BLOCK: skill_static findings that are tentative (confidence 'low', i.e. B1
confidence < 8) are excluded from block eligibility. Every rule records a trace
entry whether or not it triggers.
"""
from __future__ import annotations

from typing import Dict, List

from .trace import Trace

# ── BLOCK rule implementations. Each returns True if it fires. ──

def _confident_main(findings: List[Dict], category: str, severity: str) -> List[Dict]:
    return [f for f in findings
            if f["category"] == category and f["severity"] == severity
            and f["confidence"] == "high"
            and not f.get("metadata", {}).get("tentative", False)]


def apply_block_rules(profile: Dict, findings: List[Dict], file_verdicts: List[str],
                      score: int, trace: Trace) -> bool:
    enabled = set(profile.get("block_rules", []))
    thresholds = profile.get("decision_thresholds", {})
    blocked = False

    # 1. B1's own authoritative proximate exfil / download-and-run verdict.
    rid = "SG-BLOCK-B1-REJECT-EXECUTION-001"
    if rid in enabled:
        hit = "REJECT_EXECUTION" in file_verdicts
        trace.add(rid, effect="BLOCK", outcome="TRIGGERED" if hit else "NOT_TRIGGERED",
                  inputs={"reject_execution_files": file_verdicts.count("REJECT_EXECUTION")},
                  reason="B1 flagged a data-flow-proximate credential/network exfiltration or "
                         "remote-content-to-shell execution shape.")
        blocked = blocked or hit

    # 2. Hardcoded secret VALUE (B1 CRITICAL secret_access).
    rid = "SG-BLOCK-SECRET-VALUE-001"
    if rid in enabled:
        hits = _confident_main(findings, "secret_access", "critical")
        trace.add(rid, effect="BLOCK", outcome="TRIGGERED" if hits else "NOT_TRIGGERED",
                  inputs={"count": len(hits)},
                  reason="A hardcoded secret value (critical, high-confidence) was detected.")
        blocked = blocked or bool(hits)

    # 3. Critical known dependency vulnerability (high-confidence version match).
    rid = "SG-BLOCK-CRITICAL-DEP-001"
    if rid in enabled:
        hits = _confident_main(findings, "known_vulnerable_dependency", "critical")
        trace.add(rid, effect="BLOCK", outcome="TRIGGERED" if hits else "NOT_TRIGGERED",
                  inputs={"count": len(hits)},
                  reason="A resolved dependency matches a critical advisory (high-confidence version match).")
        blocked = blocked or bool(hits)

    # 4. (strict) High-severity known dependency vulnerability.
    rid = "SG-BLOCK-HIGH-DEP-001"
    if rid in enabled:
        hits = _confident_main(findings, "known_vulnerable_dependency", "high")
        trace.add(rid, effect="BLOCK", outcome="TRIGGERED" if hits else "NOT_TRIGGERED",
                  inputs={"count": len(hits)},
                  reason="A resolved dependency matches a high advisory (strict profile).")
        blocked = blocked or bool(hits)

    # 5. (strict) Score ceiling — only if the profile explicitly sets one.
    rid = "SG-BLOCK-SCORE-CEILING-001"
    if rid in enabled:
        ceil = thresholds.get("score_only_block")
        hit = ceil is not None and score is not None and score >= ceil
        trace.add(rid, effect="BLOCK", outcome="TRIGGERED" if hit else "NOT_TRIGGERED",
                  inputs={"score": score, "ceiling": ceil},
                  reason="Risk score reached the profile's explicit score-only block ceiling.")
        blocked = blocked or hit

    return blocked


def apply_warn_rules(profile: Dict, findings: List[Dict], file_verdicts: List[str],
                     score: int, score_band: str, summary: Dict, trace: Trace) -> bool:
    enabled = set(profile.get("warn_rules", []))
    thresholds = profile.get("decision_thresholds", {})
    warned = False

    rid = "SG-WARN-B1-HIGH-RISK-INTEGRATION-001"
    if rid in enabled:
        hit = "HIGH_RISK_INTEGRATION" in file_verdicts
        trace.add(rid, effect="WARN", outcome="TRIGGERED" if hit else "NOT_TRIGGERED",
                  inputs={"files": file_verdicts.count("HIGH_RISK_INTEGRATION")},
                  reason="B1 flagged a runtime-coupled, stateful integration.")
        warned = warned or hit

    rid = "SG-WARN-B1-REVIEW-REQUIRED-001"
    if rid in enabled:
        hit = "REVIEW_REQUIRED" in file_verdicts
        trace.add(rid, effect="WARN", outcome="TRIGGERED" if hit else "NOT_TRIGGERED",
                  inputs={"files": file_verdicts.count("REVIEW_REQUIRED")},
                  reason="B1 flagged review-worthy behavior.")
        warned = warned or hit

    rid = "SG-WARN-HIGH-FINDING-001"
    if rid in enabled:
        hits = [f for f in findings if f["severity"] == "high"
                and not f.get("metadata", {}).get("tentative", False)]
        trace.add(rid, effect="WARN", outcome="TRIGGERED" if hits else "NOT_TRIGGERED",
                  inputs={"count": len(hits)}, reason="At least one high-severity finding.")
        warned = warned or bool(hits)

    rid = "SG-WARN-MULTIPLE-MEDIUM-001"
    if rid in enabled:
        thr = int(profile.get("warn_multiple_medium_threshold", 2))
        n = summary.get("medium", 0)
        hit = n >= thr
        trace.add(rid, effect="WARN", outcome="TRIGGERED" if hit else "NOT_TRIGGERED",
                  inputs={"medium": n, "threshold": thr},
                  reason="Multiple medium-severity findings.")
        warned = warned or hit

    rid = "SG-WARN-KNOWN-VULN-001"
    if rid in enabled:
        hits = [f for f in findings if f["category"] == "known_vulnerable_dependency"]
        trace.add(rid, effect="WARN", outcome="TRIGGERED" if hits else "NOT_TRIGGERED",
                  inputs={"count": len(hits)}, reason="Known dependency advisory match(es).")
        warned = warned or bool(hits)

    rid = "SG-WARN-UNKNOWN-BINARY-001"
    if rid in enabled:
        hits = [f for f in findings if f["category"] == "external_dependency"]
        trace.add(rid, effect="WARN", outcome="TRIGGERED" if hits else "NOT_TRIGGERED",
                  inputs={"count": len(hits)}, reason="External/unknown dependency reference (strict).")
        warned = warned or bool(hits)

    rid = "SG-WARN-UNPINNED-REMOTE-DEP-001"
    if rid in enabled:
        cats = {"remote_url_dependency", "git_dependency", "unpinned_dependency", "broad_version_range"}
        hits = [f for f in findings if f["category"] in cats]
        trace.add(rid, effect="WARN", outcome="TRIGGERED" if hits else "NOT_TRIGGERED",
                  inputs={"count": len(hits)}, reason="Unpinned / remote dependency configuration (strict).")
        warned = warned or bool(hits)

    rid = "SG-WARN-SCORE-BAND-001"
    if rid in enabled:
        warn_min = thresholds.get("warn_min_score")
        hit = warn_min is not None and score is not None and score >= warn_min
        trace.add(rid, effect="WARN", outcome="TRIGGERED" if hit else "NOT_TRIGGERED",
                  inputs={"score": score, "warn_min_score": warn_min, "band": score_band},
                  reason="Risk score reached the profile's WARN threshold.")
        warned = warned or hit

    return warned
