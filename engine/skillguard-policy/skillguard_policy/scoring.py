"""scoring.py — deterministic integer risk score (0–100) with anti-gaming.

Integer-only arithmetic (multipliers are x100 ints) → byte-stable across hosts.
Per-finding points = base_weight[severity] * conf_mult(x100) * group_mult(x100)
// 10000. Anti-gaming: per-group cap, dedup of identical evidence, total cap 100.
Tentative (metadata.tentative=true) findings still score at their (low)
confidence weight. coverage_signal findings score 0. Score never drives BLOCK
by itself in the default profile (handled in rules/engine).
"""
from __future__ import annotations

from typing import Dict, List, Tuple

from .canonical import canonical_hash
from .errors import UnknownTaxonomyValue


def score_findings(findings: List[Dict], sev_weights: Dict, cat_weights: Dict
                   ) -> Tuple[int, List[Dict], Dict[str, int]]:
    """Return (total_score, per_finding_trace, per_group_applied)."""
    base = sev_weights["severity_base_weight"]
    conf_mult = sev_weights["confidence_multiplier_x100"]
    cat_to_group = cat_weights["category_to_group"]
    group_mult = cat_weights["group_multiplier_x100"]
    group_cap = cat_weights["group_score_cap"]
    max_total = int(cat_weights["max_total_score"])

    per_group: Dict[str, int] = {}
    seen_evidence: set = set()
    lines: List[Dict] = []

    for f in findings:
        sev = f["severity"]; conf = f["confidence"]; cat = f["category"]
        if cat not in cat_to_group:
            raise UnknownTaxonomyValue(f"unknown finding category (unmapped): {cat}")
        group = cat_to_group[cat]
        if sev not in base:
            raise UnknownTaxonomyValue(f"unknown severity in scoring: {sev}")
        if conf not in conf_mult:
            raise UnknownTaxonomyValue(f"unknown confidence in scoring: {conf}")
        # dedup identical evidence (same group+file+evidence) -> count once
        ev_key = (group, f.get("file", ""), f.get("evidence", ""), sev, conf)
        raw = base[sev] * conf_mult[conf] * group_mult[group]  # integer
        raw_points = raw // 10000
        applied = raw_points
        cap_reason = None
        if ev_key in seen_evidence:
            applied = 0
            cap_reason = "duplicate_evidence"
        else:
            seen_evidence.add(ev_key)
            cur = per_group.get(group, 0)
            cap = group_cap.get(group, 0)
            if cur + applied > cap:
                applied = max(0, cap - cur)
                cap_reason = "group_cap"
            per_group[group] = cur + applied
        lines.append({
            "finding_id": f["finding_id"],
            "category": cat,
            "group": group,
            "severity": sev,
            "confidence": conf,
            "base_weight": base[sev],
            "confidence_multiplier_x100": conf_mult[conf],
            "category_multiplier_x100": group_mult[group],
            "raw_points": raw_points,
            "applied_points": applied,
            "cap_reason": cap_reason,
        })

    total = sum(per_group.values())
    capped_total = min(total, max_total)
    if capped_total != total:
        lines.append({"finding_id": "__total_cap__", "category": None, "group": None,
                      "raw_points": total, "applied_points": capped_total,
                      "cap_reason": "max_total_score"})
    lines.sort(key=lambda x: (x["finding_id"], x["category"] or "", x["applied_points"]))
    return capped_total, lines, dict(sorted(per_group.items()))


def score_band(score: int, bands: List[Dict]) -> str:
    for b in bands:
        if b["min"] <= score <= b["max"]:
            return b["band"]
    return "NOT_SCORED"
