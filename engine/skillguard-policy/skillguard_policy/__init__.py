"""skillguard_policy — deterministic SkillGuard Policy Engine (CP B3).

Turns a sealed B1 ScanResult + B2 IntakeResult into exactly one product
decision — PASS / WARN / BLOCK / INCOMPLETE — with a separate coverage_status
and risk_score, a full rule trace, and claim-safe text. Deterministic,
reproducible, fully explainable, fail-closed, LLM-free, offline, no signing.

Hard invariants (all test-enforced): INCOMPLETE outranks PASS; an incomplete
scan can never yield PASS; BLOCK comes from evidence-backed hard rules, never
from score alone (default profile); unknown severity/confidence/category fail
closed; no exception path falls back to PASS; B1 and B2 are never modified.
"""
from __future__ import annotations

POLICY_ENGINE_VERSION = "0.1.0"
