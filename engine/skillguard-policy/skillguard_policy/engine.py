"""engine.py — the decision engine. Enforces the mandatory precedence:

  1. input & schema integrity
  2. coverage & scanner status
  3. data freshness
  4. hard block rules
  5. warn rules
  6. PASS

INCOMPLETE (from coverage/taxonomy) outranks everything; an incomplete scan can
never yield PASS. BLOCK (hard rules) outranks WARN/PASS. Score is computed only
when coverage is COMPLETE and is reported separately from the decision.
"""
from __future__ import annotations

from typing import Dict

from . import POLICY_ENGINE_VERSION
from .canonical import canonical_hash, scrub_host_paths
from .claims import claim_text, lint_claim
from .coverage import evaluate_coverage
from .errors import InputValidationError, UnknownTaxonomyValue
from .models import (SCHEMA_DECISION, finding_summary, normalize_findings,
                     skill_file_verdicts, validate_scan_result)
from .rules import apply_block_rules, apply_warn_rules
from .scoring import score_band, score_findings
from .trace import Trace
from .validation import LoadedPolicy


def _category_summary(findings, cat_weights) -> Dict[str, int]:
    c2g = cat_weights["category_to_group"]
    out: Dict[str, int] = {}
    for f in findings:
        g = c2g.get(f["category"], "unknown")
        out[g] = out.get(g, 0) + 1
    return dict(sorted(out.items()))


def _build_decision(loaded: LoadedPolicy, *, coverage_status, risk_decision,
                    risk_score, band, trace: Trace, summary, category_summary,
                    limitations, source_hash, workspace_hash, scan_result_hash,
                    score_trace=None) -> Dict:
    text = claim_text(risk_decision)
    decision = {
        "schema": SCHEMA_DECISION,
        "policy_profile": loaded.profile_name,
        "policy_version": loaded.profile.get("policy_version", POLICY_ENGINE_VERSION),
        "policy_hash": loaded.policy_hash,
        "ruleset_version": loaded.ruleset_version,
        "source_hash": source_hash,
        "workspace_hash": workspace_hash,
        "scan_result_hash": scan_result_hash,
        "coverage_status": coverage_status,
        "risk_decision": risk_decision,
        "risk_score": risk_score,
        "score_band": band,
        "triggered_rules": [e["rule_id"] for e in trace.triggered()],
        "decision_reasons": [
            {"rule_id": e["rule_id"], "effect": e["effect"], "reason": e["reason"]}
            for e in trace.entries() if e["outcome"] == "TRIGGERED"
        ],
        "rule_trace": trace.entries(),
        "finding_summary": summary,
        "category_summary": category_summary,
        "limitations": limitations,
        "claim_text": text,
    }
    if score_trace is not None:
        decision["score_trace"] = score_trace
    # claim text must be clean (no forbidden marketing/assurance claims)
    if lint_claim(text):
        raise ValueError("decision claim_text failed lint")
    # decision_hash binds the whole decision (computed over all keys so far)
    decision["decision_hash"] = canonical_hash(decision)
    return decision


def evaluate(loaded: LoadedPolicy, scan_result: Dict, intake_result: Dict,
             *, requested_scanners, source_hash, workspace_hash, scan_result_hash) -> Dict:
    trace = Trace()

    # ── 1. input & schema integrity (fail-closed -> INCOMPLETE decision) ──
    try:
        validate_scan_result(scan_result)
        findings, _dup = normalize_findings(scan_result)
        file_verdicts = skill_file_verdicts(scan_result)
    except (UnknownTaxonomyValue, InputValidationError) as e:
        # finding/schema/taxonomy problems fail closed to INCOMPLETE (never PASS);
        # binding/tamper/policy errors are raised earlier in api.evaluate.
        trace.add("SG-INPUT-TAXONOMY-001", effect="INCOMPLETE", outcome="TRIGGERED",
                  inputs={"error": e.code}, reason=scrub_host_paths(str(e)))
        return _incomplete(loaded, trace, {}, {}, source_hash, workspace_hash,
                           scan_result_hash, extra_limit={"code": "UNKNOWN_TAXONOMY_VALUE",
                           "message": scrub_host_paths(str(e))[:200]})
    summary = finding_summary(findings)
    category_summary = _category_summary(findings, loaded.category_weights)

    # ── 2+3. coverage & freshness ──
    coverage_status, limitations = evaluate_coverage(
        scan_result, intake_result, loaded.profile, requested_scanners, trace)

    if coverage_status != "COMPLETE":
        # INCOMPLETE/FAILED outrank any risk decision; no score.
        return _build_decision(
            loaded, coverage_status=coverage_status, risk_decision="INCOMPLETE",
            risk_score=None, band="NOT_SCORED", trace=trace, summary=summary,
            category_summary=category_summary, limitations=limitations,
            source_hash=source_hash, workspace_hash=workspace_hash,
            scan_result_hash=scan_result_hash)

    # ── score (only on COMPLETE coverage) ──
    try:
        score, score_trace, _per_group = score_findings(
            findings, loaded.severity_weights, loaded.category_weights)
    except UnknownTaxonomyValue as e:
        trace.add("SG-SCORE-TAXONOMY-001", effect="INCOMPLETE", outcome="TRIGGERED",
                  inputs={"error": e.code}, reason=scrub_host_paths(str(e)))
        limitations = sorted(limitations + [{"code": "UNKNOWN_FINDING_CATEGORY",
                             "message": scrub_host_paths(str(e))[:200]}],
                             key=lambda l: (l["code"], l["message"]))
        return _build_decision(
            loaded, coverage_status="INCOMPLETE", risk_decision="INCOMPLETE",
            risk_score=None, band="NOT_SCORED", trace=trace, summary=summary,
            category_summary=category_summary, limitations=limitations,
            source_hash=source_hash, workspace_hash=workspace_hash,
            scan_result_hash=scan_result_hash)
    band = score_band(score, loaded.profile["score_bands"])

    # ── 4. hard block rules ──
    blocked = apply_block_rules(loaded.profile, findings, file_verdicts, score, trace)
    # ── 5. warn rules ──
    warned = apply_warn_rules(loaded.profile, findings, file_verdicts, score, band,
                              summary, trace)

    if blocked:
        risk_decision = "BLOCK"
    elif warned:
        risk_decision = "WARN"
    else:
        trace.add("SG-PASS-001", effect="NO_EFFECT", outcome="TRIGGERED",
                  inputs={"score": score}, reason="No block or warn rule triggered under the applied policy.")
        risk_decision = "PASS"

    return _build_decision(
        loaded, coverage_status="COMPLETE", risk_decision=risk_decision,
        risk_score=score, band=band, trace=trace, summary=summary,
        category_summary=category_summary, limitations=limitations,
        source_hash=source_hash, workspace_hash=workspace_hash,
        scan_result_hash=scan_result_hash, score_trace=score_trace)


def _incomplete(loaded, trace, summary, category_summary, source_hash,
                workspace_hash, scan_result_hash, extra_limit=None) -> Dict:
    limits = [extra_limit] if extra_limit else []
    return _build_decision(
        loaded, coverage_status="INCOMPLETE", risk_decision="INCOMPLETE",
        risk_score=None, band="NOT_SCORED", trace=trace, summary=summary or {},
        category_summary=category_summary or {}, limitations=limits,
        source_hash=source_hash, workspace_hash=workspace_hash,
        scan_result_hash=scan_result_hash)
