"""skillguard_core — NOMOS SkillGuard core unification layer (CP B1).

Deterministic, offline, read-only unification of the sealed NOMOS scanners
(nomos-skillscan-b1, nomos-depscan-c1, nomos-depscan-c4c) behind one internal
interface:  scan(request) -> ScanResult.

B1 guarantees:
  * never executes, imports, installs or resolves scanned content
  * no network access (scanners are offline by construction; tests block sockets)
  * fail-closed start-seal verification of all vendored components
  * no signature of any kind (signing.status = NOT_IMPLEMENTED_IN_B1)
  * no PASS/WARN/BLOCK product decision (that is a later policy-engine CP)
"""
from __future__ import annotations

import os
import sys

CORE_VERSION = "0.1.0"
CORE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Make the vendored packages importable as `vendor.*` regardless of CWD.
if CORE_ROOT not in sys.path:
    sys.path.insert(0, CORE_ROOT)
