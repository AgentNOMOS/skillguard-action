"""
findings.py — Finding model, pre-emit gate, per-file verdict for B1.

Pre-emit gate (mirrors /cso P12, NOMOS-native):
  * A finding MUST carry a concrete motivating line (file:line + redacted evidence).
  * No motivating evidence  -> dropped (cannot substantiate).
  * confidence < 8          -> demoted to tentative_findings (not main findings).
  * NEVER assert "remote code execution" for a mere update-check / download /
    local subprocess. Capability and actually-activated path are reported
    separately; off-by-default features are marked dormant.

The scanner classifies risk. It MUST NOT make an install/no-install decision.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, asdict
from typing import Dict, List

from .detectors import RawMatch, scan_text, dormancy
from .redaction import Redactor

CONFIDENCE_MAIN_GATE = 8

# Per-file verdicts (exactly one).
PASS_NO_RELEVANT_BEHAVIOR = "PASS_NO_RELEVANT_BEHAVIOR"
PASS_WITH_DECLARED_LOCAL_BEHAVIOR = "PASS_WITH_DECLARED_LOCAL_BEHAVIOR"
REVIEW_REQUIRED = "REVIEW_REQUIRED"
HIGH_RISK_INTEGRATION = "HIGH_RISK_INTEGRATION"
REJECT_EXECUTION = "REJECT_EXECUTION"
SCAN_INCOMPLETE = "SCAN_INCOMPLETE"

_RUNTIME_COUPLING = {
    "NETWORK", "TELEMETRY", "GLOBAL_CONFIG_MUTATION", "DYNAMIC_EXEC",
    "SUBPROCESS", "AUTO_FILE_MUTATION", "GIT_WRITE", "PACKAGE_INSTALL",
    "EXTERNAL_DEPENDENCY", "PERSISTENCE",
}


@dataclass
class Finding:
    finding_id: str
    category: str
    severity: str
    confidence: int
    file: str
    line_start: int
    line_end: int
    redacted_evidence: str
    behavior: str
    risk: str
    external_dependency: bool
    requires_operator_review: bool
    fingerprint: str
    # B1 extensions (honest capability-vs-activation reporting):
    activation: str          # "active" | "dormant" | "capability_only"
    tentative: bool
    notes: str


def _fingerprint(category: str, file: str, title: str) -> str:
    h = hashlib.sha256(f"{category}|{file}|{title}".encode("utf-8")).hexdigest()
    return f"fp_{h[:16]}"  # non-reversible, stable


def build_findings(file_label: str, text: str, redactor: Redactor) -> Dict:
    lines = text.splitlines()
    raw: List[RawMatch] = scan_text(text)

    main: List[Finding] = []
    tentative: List[Finding] = []
    seen = set()

    for i, m in enumerate(raw, start=1):
        evidence_red = redactor.redact(m.line_text)
        # Pre-emit gate: require a concrete motivating line.
        if not evidence_red.strip():
            continue
        dormant = dormancy(lines, m.line_no) and m.rule.category in ("NETWORK", "TELEMETRY")
        activation = "dormant" if dormant else "active"
        # NETWORK/SUBPROCESS without an active call site stay "capability".
        title = f"{m.rule.category}:{m.rule.key}"
        fp = _fingerprint(m.rule.category, file_label, title)
        # Dedup identical (category,key,line) — deterministic.
        dedup_key = (m.rule.key, m.line_no)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        conf = m.rule.base_confidence
        note = ""
        if dormant:
            note = "off-by-default / conditionally gated: capability present, path not active by default."
            conf = max(3, conf - 3)

        f = Finding(
            finding_id=f"{file_label.rsplit('/',1)[-1]}#{i:03d}",
            category=m.rule.category,
            severity=m.rule.severity,
            confidence=conf,
            file=file_label,
            line_start=m.line_no,
            line_end=m.line_no,
            redacted_evidence=evidence_red,
            behavior=m.rule.behavior,
            risk=m.rule.risk,
            external_dependency=m.rule.external_dependency,
            requires_operator_review=m.rule.requires_operator_review,
            fingerprint=fp,
            activation=activation,
            tentative=conf < CONFIDENCE_MAIN_GATE,
            notes=note,
        )
        if f.tentative:
            tentative.append(f)
        else:
            main.append(f)

    verdict = _verdict(main, tentative)
    return {
        "file": file_label,
        "verdict": verdict,
        "findings": [asdict(x) for x in main],
        "tentative_findings": [asdict(x) for x in tentative],
        "categories": sorted({x.category for x in main}),
        "runtime_coupling_categories": sorted(
            {x.category for x in main if x.category in _RUNTIME_COUPLING}),
    }


# Categories that, when present (even dormant/tentative), warrant operator review.
# SUBPROCESS is deliberately excluded: a plain declared local subprocess is benign.
_REVIEW_TRIGGER = (_RUNTIME_COUPLING - {"SUBPROCESS"}) | {"SECRET_ACCESS", "PROMPT_INJECTION"}


def _verdict(main: List[Finding], tentative: List[Finding]) -> str:
    if not main and not tentative:
        return PASS_NO_RELEVANT_BEHAVIOR

    active = [f for f in main if f.activation == "active"]
    cats_main = {f.category for f in main}
    cats_any = {f.category for f in (main + tentative)}

    # REJECT_EXECUTION: strongest signal, and deliberately NARROW to avoid the
    # "secret mention + network mention somewhere in a big file" overclaim. We
    # require the credential access and the network egress (or dynamic-exec and
    # network) to be data-flow-PROXIMATE (<= PROXIMITY lines apart) — the actual
    # exfiltration / download-and-run shape, not two unrelated capabilities.
    PROXIMITY = 4

    def lines_of(cat):
        return [f.line_start for f in active if f.category == cat]

    def proximate(a, b):
        return any(abs(x - y) <= PROXIMITY for x in a for y in b)

    secret_l, net_l, exec_l = lines_of("SECRET_ACCESS"), lines_of("NETWORK"), lines_of("DYNAMIC_EXEC")
    if (secret_l and net_l and proximate(secret_l, net_l)) or \
       (exec_l and net_l and proximate(exec_l, net_l)):
        return REJECT_EXECUTION

    # HIGH_RISK_INTEGRATION: runtime-coupled, stateful integration
    # (>=3 distinct runtime-coupling categories among confirmed main findings).
    if len(cats_main & _RUNTIME_COUPLING) >= 3:
        return HIGH_RISK_INTEGRATION

    # REVIEW_REQUIRED: any review-worthy signal, including dormant/tentative
    # capabilities (e.g. a default-off telemetry egress still gets a look).
    if any(f.requires_operator_review for f in main) or (cats_any & _REVIEW_TRIGGER):
        return REVIEW_REQUIRED

    # PASS_WITH_DECLARED_LOCAL_BEHAVIOR: only benign local behavior remains
    # (e.g. a plain local subprocess, no egress/secret/exec-of-remote).
    return PASS_WITH_DECLARED_LOCAL_BEHAVIOR
