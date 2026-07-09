"""validation.py — policy-seal verification, profile/weights loading, policy hash.

Fail-closed: before any evaluation the sealed policy area is verified against
seals/POLICY_MANIFEST.json (every file present, hashes match, no unexpected
file). The policy_hash binds the loaded profile + weight tables + ruleset
version + rule-id set + claim texts, so a tampered policy can never evaluate.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Dict

from . import POLICY_ENGINE_VERSION
from .canonical import canonical_hash, sha256_file
from .claims import CLAIM_TEXT, FORBIDDEN_CLAIMS
from .errors import (PolicyHashMismatch, PolicyProfileUnknown, PolicySealError,
                     RulesetVersionUnknown)

POLICY_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICIES_DIR = os.path.join(POLICY_ROOT, "policies")
SEAL_PATH = os.path.join(POLICY_ROOT, "seals", "POLICY_MANIFEST.json")

KNOWN_RULESET_VERSIONS = {"1"}
KNOWN_PROFILES = {"default.v0.1", "strict.v0.1"}

# result statuses (surfaced in limitations / raised)
POLICY_SEAL_VALID = "POLICY_SEAL_VALID"


@dataclass
class LoadedPolicy:
    profile_name: str
    profile: Dict
    severity_weights: Dict
    category_weights: Dict
    policy_hash: str
    ruleset_version: str
    seal_status: str = POLICY_SEAL_VALID


def _sha(path: str) -> str:
    return sha256_file(path).split(":")[1]


def verify_policy_seal(policy_root: str = POLICY_ROOT) -> None:
    """Raise PolicySealError unless the sealed policy area matches the manifest
    exactly (present, hashes, no unexpected files)."""
    seal_path = os.path.join(policy_root, "seals", "POLICY_MANIFEST.json")
    try:
        man = json.load(open(seal_path, encoding="utf-8"))
    except Exception as e:
        raise PolicySealError(f"policy manifest unreadable: {type(e).__name__}")
    if man.get("schema") != "nomos.skillguard.policy_manifest.v0.1":
        raise PolicySealError("policy manifest schema invalid")
    expected = man.get("files", {})
    if not expected:
        raise PolicySealError("policy manifest empty")
    cur = {}
    for dp, dn, fn in os.walk(policy_root):
        dn[:] = [d for d in dn if d not in ("__pycache__", ".pytest_cache", "seals", "tests")]
        for f in sorted(fn):
            p = os.path.join(dp, f)
            cur[os.path.relpath(p, policy_root)] = p
    for rel in sorted(expected):
        if rel not in cur:
            raise PolicySealError(f"sealed policy file missing: {rel}")
        if _sha(cur[rel]) != expected[rel]["sha256"]:
            raise PolicySealError(f"policy file hash mismatch: {rel}")
    for rel in sorted(cur):
        if rel not in expected:
            raise PolicySealError(f"unexpected file in sealed policy area: {rel}")


def _load_json(name: str) -> Dict:
    return json.load(open(os.path.join(POLICIES_DIR, name), encoding="utf-8"))


def compute_policy_hash(profile: Dict, sev: Dict, cat: Dict) -> str:
    """Deterministic hash binding profile + weights + ruleset + rules + claims."""
    payload = {
        "engine_version": POLICY_ENGINE_VERSION,
        "profile": profile,
        "severity_weights": sev,
        "category_weights": cat,
        "block_rules": sorted(profile.get("block_rules", [])),
        "warn_rules": sorted(profile.get("warn_rules", [])),
        "claim_text": CLAIM_TEXT,
        "forbidden_claims": sorted(FORBIDDEN_CLAIMS),
    }
    return canonical_hash(payload)


def load_policy(profile_name: str = "default.v0.1", *, verify_seal: bool = True,
                policy_root: str = POLICY_ROOT) -> LoadedPolicy:
    if profile_name not in KNOWN_PROFILES:
        raise PolicyProfileUnknown(f"unknown policy profile: {profile_name!r}")
    if verify_seal:
        verify_policy_seal(policy_root)
    # profile files are named default.v0.1.json / strict.v0.1.json
    profile = _load_json(profile_name + ".json")
    if profile.get("schema") != "nomos.skillguard.policy_profile.v0.1":
        raise PolicySealError("policy profile schema invalid")
    if profile.get("policy_profile") != profile_name:
        raise PolicySealError("policy profile name mismatch")
    rsv = str(profile.get("ruleset_version"))
    if rsv not in KNOWN_RULESET_VERSIONS:
        raise RulesetVersionUnknown(f"unknown ruleset_version: {rsv!r}")
    sev = _load_json("severity_weights.v0.1.json")
    cat = _load_json("category_weights.v0.1.json")
    if profile.get("severity_weights") != sev.get("policy"):
        raise PolicySealError("severity weights policy mismatch")
    if profile.get("category_weights") != cat.get("policy"):
        raise PolicySealError("category weights policy mismatch")
    phash = compute_policy_hash(profile, sev, cat)
    return LoadedPolicy(profile_name=profile_name, profile=profile,
                        severity_weights=sev, category_weights=cat,
                        policy_hash=phash, ruleset_version=rsv)


def verify_policy_hash(loaded: LoadedPolicy, expected_hash: str) -> None:
    if expected_hash != loaded.policy_hash:
        raise PolicyHashMismatch(
            f"policy hash mismatch: expected {expected_hash[:20]}…, "
            f"got {loaded.policy_hash[:20]}…")
