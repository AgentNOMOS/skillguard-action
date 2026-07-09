"""coverage.py — coverage & data-freshness evaluation (fail-closed).

Decides coverage_status ∈ {COMPLETE, INCOMPLETE, FAILED} and emits coverage rule
traces + limitations. INCOMPLETE always outranks any risk decision. A required
scanner that is FAILED/INCOMPLETE/STALE_DATA/missing/DISABLED → INCOMPLETE; an
optional scanner that is absent → limitation only (unless it is in the requested
scope, per profile). NOT_APPLICABLE never forces INCOMPLETE on its own.
"""
from __future__ import annotations

from typing import Dict, List, Tuple

from .models import scanner_map
from .trace import Trace


def _npm_lockfile_present(intake_result: Dict) -> bool:
    man = (intake_result or {}).get("manifest") or {}
    for f in man.get("files", []):
        base = f["path"].rsplit("/", 1)[-1]
        if base in ("package-lock.json", "npm-shrinkwrap.json") or f.get("classification") == "lockfile" and base.startswith("package"):
            return True
    return False


def _python_deps_present(intake_result: Dict) -> bool:
    man = (intake_result or {}).get("manifest") or {}
    py = ("requirements.txt", "setup.py", "pyproject.toml", "poetry.lock",
          "uv.lock", "Pipfile", "Pipfile.lock")
    for f in man.get("files", []):
        base = f["path"].rsplit("/", 1)[-1]
        if base in py or base.startswith("requirements"):
            return True
    return False


def evaluate_coverage(scan_result: Dict, intake_result: Dict, profile: Dict,
                      requested_scanners: List[str], trace: Trace
                      ) -> Tuple[str, List[Dict]]:
    """Return (coverage_status, limitations)."""
    limits: List[Dict] = []
    smap = scanner_map(scan_result)
    incomplete = False
    failed = False

    # 0. intake must have completed as a scannable workspace
    istatus = (intake_result or {}).get("status")
    if istatus not in ("SCANNED", "READY_FOR_SCAN"):
        trace.add("SG-COVERAGE-INTAKE-001", effect="INCOMPLETE", outcome="TRIGGERED",
                  inputs={"intake_status": istatus},
                  reason="Intake did not complete as a scannable workspace.")
        incomplete = True
    # 1. B1 overall status
    overall = scan_result.get("overall_status")
    if overall == "FAILED":
        trace.add("SG-COVERAGE-B1-FAILED-001", effect="FAILED", outcome="TRIGGERED",
                  inputs={"overall_status": overall},
                  reason="B1 core reported FAILED.")
        failed = True
    elif overall == "INCOMPLETE":
        trace.add("SG-COVERAGE-B1-INCOMPLETE-001", effect="INCOMPLETE", outcome="TRIGGERED",
                  inputs={"overall_status": overall},
                  reason="B1 core reported INCOMPLETE.")
        incomplete = True

    # 2. core seal must be VALID (from scan_result)
    if scan_result.get("core_seal_status") != "VALID":
        trace.add("SG-COVERAGE-CORE-SEAL-001", effect="INCOMPLETE", outcome="TRIGGERED",
                  inputs={"core_seal_status": scan_result.get("core_seal_status")},
                  reason="B1 core seal not VALID.")
        incomplete = True

    # 3. required scanners
    required = list(profile.get("required_scanners", []))
    cond = profile.get("conditionally_required_scanners", {})
    if "dependency_npm" in cond and cond["dependency_npm"] == "npm_lockfile_present" \
            and _npm_lockfile_present(intake_result):
        required.append("dependency_npm")
    required = sorted(set(required))

    for scanner in required:
        s = smap.get(scanner)
        if s is None:
            trace.add("SG-COVERAGE-REQ-MISSING-001", effect="INCOMPLETE", outcome="TRIGGERED",
                      inputs={"scanner": scanner}, reason="Required scanner result missing.")
            incomplete = True
            continue
        st = s["status"]
        if st == "FAILED":
            trace.add("SG-COVERAGE-REQ-FAILED-001", effect="FAILED", outcome="TRIGGERED",
                      inputs={"scanner": scanner, "status": st},
                      reason="Required scanner FAILED.")
            failed = True
        elif st in ("INCOMPLETE",):
            trace.add("SG-COVERAGE-REQ-INCOMPLETE-001", effect="INCOMPLETE", outcome="TRIGGERED",
                      inputs={"scanner": scanner, "status": st},
                      reason="Required scanner INCOMPLETE.")
            incomplete = True
        elif st == "STALE_DATA":
            trace.add("SG-COVERAGE-STALE-001", effect="INCOMPLETE", outcome="TRIGGERED",
                      inputs={"scanner": scanner, "status": st},
                      reason="Required advisory data is older than the policy threshold.")
            incomplete = True
        elif st == "DISABLED":
            trace.add("SG-COVERAGE-REQ-DISABLED-001", effect="INCOMPLETE", outcome="TRIGGERED",
                      inputs={"scanner": scanner, "status": st},
                      reason="Required scanner is DISABLED.")
            incomplete = True
        elif st == "NOT_APPLICABLE":
            # required-but-not-applicable: e.g. npm required via lockfile detection
            # yet scanner says N/A -> inconsistent input -> INCOMPLETE (fail-closed)
            trace.add("SG-COVERAGE-REQ-NA-001", effect="INCOMPLETE", outcome="TRIGGERED",
                      inputs={"scanner": scanner, "status": st},
                      reason="Required scanner reported NOT_APPLICABLE.")
            incomplete = True
        # COMPLETE -> no effect

    # 4. optional / scope scanners (pypi honesty)
    pypi = smap.get("dependency_pypi")
    if pypi is not None and pypi["status"] in ("DISABLED", "NOT_APPLICABLE"):
        if _python_deps_present(intake_result):
            limits.append({"code": "PYPI_ADVISORY_MATCHING_NOT_ENABLED",
                           "message": "Python dependencies present but PyPI advisory matching is not enabled."})
            if "dependency_pypi" in requested_scanners and \
                    profile.get("pypi_incomplete_if_in_scope", True):
                trace.add("SG-COVERAGE-PYPI-SCOPE-001", effect="INCOMPLETE", outcome="TRIGGERED",
                          inputs={"scanner": "dependency_pypi", "status": pypi["status"]},
                          reason="Python dependency security was in requested scope but not available.")
                incomplete = True
            else:
                trace.add("SG-COVERAGE-PYPI-LIMIT-001", effect="NO_EFFECT", outcome="NOTED",
                          inputs={"scanner": "dependency_pypi", "status": pypi["status"]},
                          reason="PyPI matching unavailable; recorded as limitation (not in required scope).")

    # 5. surface any scanner-level limitations honestly
    for s in scan_result.get("scanner_results", []):
        for lim in s.get("limitations", []):
            limits.append({"code": lim.get("code", "SCANNER_LIMITATION"),
                           "message": f"{s['scanner']}: {lim.get('message','')}"[:200]})

    status = "FAILED" if failed else ("INCOMPLETE" if incomplete else "COMPLETE")
    # dedup + sort limitations deterministically
    uniq = {(l["code"], l["message"]): l for l in limits}
    return status, sorted(uniq.values(), key=lambda l: (l["code"], l["message"]))
