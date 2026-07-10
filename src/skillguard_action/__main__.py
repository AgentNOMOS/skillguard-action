"""__main__.py — AgentNOMOS Skill Scanner Action entrypoint.

Reads inputs from the environment (INPUT_*), verifies the bundled engine, runs a
local static scan, writes the JSON/summary/optional-SARIF reports, sets step
outputs, and exits per the Action exit contract (§15).
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone

from . import __version__, engine_integrity, ghio, report, runner


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fail(verdict: str, code: int, msg: str) -> int:
    ghio.error(f"AgentNOMOS Skill Scanner: {msg}")
    ghio.set_output("verdict", verdict)
    ghio.set_output("exit-code", code)
    ghio.set_output("report-path", "")
    ghio.set_output("sarif-path", "")
    ghio.set_output("finding-count", 0)
    ghio.set_output("high-risk-count", 0)
    return code


def main() -> int:
    env = os.environ
    try:
        cfg = runner.Config.from_env(env)
        cfg.validate()
    except (runner.ConfigError, ValueError) as e:
        return _fail("CONFIG_ERROR", runner.EXIT_CONFIG, f"invalid configuration: {e}")

    try:
        count = engine_integrity.verify(runner.ENGINE_ROOT, runner.INTEGRITY_MANIFEST)
    except engine_integrity.EngineIntegrityError as e:
        return _fail("ENGINE_ERROR", runner.EXIT_INTERNAL, f"engine integrity failed: {e}")

    now = _now()
    try:
        scan_result, decision, stats = runner.scan_workspace(cfg, now)
    except runner.ConfigError as e:
        return _fail("CONFIG_ERROR", runner.EXIT_CONFIG, str(e))
    except runner.ResourceLimitError as e:
        return _fail("RESOURCE_LIMIT", runner.EXIT_RESOURCE, f"resource limit exceeded: {e}")
    except Exception as e:  # noqa: BLE001 — fail-closed, never leak internals
        return _fail("INTERNAL_ERROR", runner.EXIT_INTERNAL, f"internal scanner error: {type(e).__name__}")

    rep = report.build_json(scan_result, decision, cfg.policy, stats, now)

    report_path = os.path.join(cfg.report_dir, "skillguard-report.json")
    with open(report_path, "wb") as fh:
        fh.write(report.to_json_bytes(rep))
    sarif_path = ""
    if cfg.sarif:
        sarif_path = os.path.join(cfg.report_dir, "skillguard.sarif")
        with open(sarif_path, "wb") as fh:
            fh.write(report.to_json_bytes(report.build_sarif(rep)))

    if cfg.output_format in ("summary", "both"):
        ghio.write_summary(report.build_summary(rep))

    verdict = rep["verdict"]
    code = runner.exit_code_for(verdict, cfg.fail_on)
    ghio.set_output("verdict", verdict)
    ghio.set_output("exit-code", code)
    ghio.set_output("report-path", report_path)
    ghio.set_output("sarif-path", sarif_path)
    ghio.set_output("scan-digest", rep["scan_digest"])
    ghio.set_output("finding-count", rep["finding_count"])
    ghio.set_output("high-risk-count", rep["high_risk_count"])

    line = (f"verdict {verdict} · coverage {rep['coverage_status']} · "
            f"{rep['finding_count']} findings (engine files verified: {count}). "
            "Not a certification; valid != safe.")
    (ghio.warning if code else ghio.notice)("AgentNOMOS Skill Scanner " + line)
    return code


if __name__ == "__main__":
    sys.exit(main())
