# Changelog

All notable changes to the SkillGuard GitHub Action are documented here.
This project adheres to Semantic Versioning.

## [0.1.0] — 2026-07-09
Initial public release.

- Composite GitHub Action running a public-safe repackage of the SkillGuard `skill_static`
  engine + policy engine. Detection rules and policy verdicts are proven equivalent to the
  SkillGuard engine over a fixture matrix (`PUBLIC_SAFE_ENGINE_EQUIVALENCE_PASS`); the packaged
  engine contains no internal paths, hostnames, or secrets.
- Local, static, offline scan of the checked-out workspace; never executes, imports, installs,
  or fetches repository code.
- Inputs: `path`, `policy`, `fail-on`, `output-format`, `sarif`, `exclude`, `max-files`,
  `max-file-size`.
- Outputs: `verdict`, `exit-code`, `report-path`, `sarif-path`, `scan-digest`, `finding-count`,
  `high-risk-count`. No `verified` / `safe` output.
- JSON report (`nomos.skillguard.action_report.v1`), Markdown job summary, optional SARIF 2.1.0.
- Fail-closed engine-integrity verification (`engine/INTEGRITY.sha256`); workspace/path safety +
  resource limits; GitHub-command-injection-safe I/O; fork-PR-safe defaults.
- No source upload, no telemetry, no secrets required. Produces a local scan result, **not** a
  signed production receipt.
