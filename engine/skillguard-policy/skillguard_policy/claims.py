"""claims.py — claim-safe decision texts + a forbidden-claim linter.

The canonical machine value stays language-neutral (the decision enum). The
`claim_text` is a fixed English string per decision. A lint refuses any text
containing a forbidden marketing/assurance claim, so no output can over-promise.
"""
from __future__ import annotations

import re

FORBIDDEN_CLAIMS = [
    "certified", "approved", "secure", "safe", "compliant", "guaranteed",
    "trusted by default", "malware-free", "malware free", "risk-free",
    "risk free", "fully secure", "100% secure",
]

CLAIM_TEXT = {
    "PASS": ("No findings requiring warning or blocking were detected under the "
             "applied policy and available scanner coverage. This is not a "
             "guarantee of security."),
    "WARN": ("Relevant risk indicators were detected and should be reviewed "
             "before installation or execution. This assessment is not a "
             "security guarantee."),
    "BLOCK": ("One or more high-risk policy conditions were detected. Automatic "
              "installation or execution is not recommended without remediation "
              "and human review."),
    "INCOMPLETE": ("The assessment could not be completed with the required "
                   "scanner coverage or data freshness. No security conclusion "
                   "should be drawn from this result."),
}

# Supplementary (non-canonical) German texts, documented only.
CLAIM_TEXT_DE = {
    "PASS": ("Unter der angewandten Policy und der verfügbaren Scanner-Abdeckung "
             "wurden keine Findings festgestellt, die eine Warnung oder "
             "Blockierung auslösen. Dies ist keine Sicherheitsgarantie."),
    "WARN": ("Es wurden relevante Risikoindikatoren festgestellt, die vor Nutzung "
             "geprüft werden sollten. Dies ist keine Sicherheitsgarantie."),
    "BLOCK": ("Mindestens eine Hochrisiko-Policy-Bedingung wurde festgestellt. "
              "Automatische Installation/Ausführung wird ohne Remediation und "
              "menschliche Prüfung nicht empfohlen."),
    "INCOMPLETE": ("Die Bewertung konnte nicht mit der erforderlichen Abdeckung "
                   "oder Datenaktualität abgeschlossen werden. Es sollte keine "
                   "Sicherheitsaussage abgeleitet werden."),
}

_WORD = re.compile(r"[a-z0-9%\-]+")


def lint_claim(text: str) -> list:
    """Return the list of forbidden claim phrases found in `text` (case-insensitive,
    word/phrase boundary aware). Empty list = clean."""
    low = " " + text.lower() + " "
    hits = []
    for phrase in FORBIDDEN_CLAIMS:
        # boundary-aware: the phrase must not be part of a larger word
        pat = r"(?<![a-z0-9])" + re.escape(phrase) + r"(?![a-z0-9])"
        if re.search(pat, low):
            hits.append(phrase)
    return sorted(set(hits))


def claim_text(decision: str) -> str:
    text = CLAIM_TEXT[decision]
    bad = lint_claim(text)
    if bad:  # fail-closed: our own texts must never contain forbidden claims
        raise ValueError(f"claim_text for {decision} contains forbidden claims: {bad}")
    return text
