"""engine_integrity.py — fail-closed integrity check of the vendored sealed engine.

The action ships a public-safe SkillGuard skill_static engine + policy engine whose
detection rules and policy semantics are proven equivalent to the SkillGuard engine.
Before scanning, every runtime engine file is re-hashed and compared against the
bundled `engine/INTEGRITY.sha256`. Any drift → EngineIntegrityError → no scan.

This provides a byte-identity guarantee for exactly the files this Action executes,
independent of any dependency-scanner / supply-chain provenance that is out of scope
for a skill-only static Action.
"""
from __future__ import annotations

import hashlib
import os
from typing import Dict, List


class EngineIntegrityError(Exception):
    code = "ENGINE_INTEGRITY_INVALID"


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_manifest(manifest_path: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    with open(manifest_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            digest, rel = line.split("  ", 1)
            out[rel] = digest
    if not out:
        raise EngineIntegrityError("empty integrity manifest")
    return out


def verify(vendor_root: str, manifest_path: str) -> int:
    """Verify every vendored file against the manifest. Returns count; raises on drift."""
    expected = load_manifest(manifest_path)
    # 1. every expected file present + byte-identical, no symlinks
    for rel, digest in expected.items():
        p = os.path.join(vendor_root, rel)
        if os.path.islink(p):
            raise EngineIntegrityError(f"vendored file is a symlink: {rel}")
        if not os.path.isfile(p):
            raise EngineIntegrityError(f"vendored file missing: {rel}")
        if _sha256(p) != digest:
            raise EngineIntegrityError(f"vendored file hash mismatch: {rel}")
    # 2. no unexpected runtime file under the vendored packages
    present: List[str] = []
    for base in ("skillguard-core", "skillguard-policy"):
        root = os.path.join(vendor_root, base)
        for dp, dns, fns in os.walk(root, followlinks=False):
            dns[:] = [d for d in dns if d != "__pycache__"]
            for fn in fns:
                rel = os.path.relpath(os.path.join(dp, fn), vendor_root).replace(os.sep, "/")
                present.append(rel)
    for rel in present:
        if rel not in expected:
            raise EngineIntegrityError(f"unexpected vendored file: {rel}")
    return len(expected)
