# Changelog

All notable changes to the AgentNOMOS Skill Scanner GitHub Action (previously SkillGuard) are documented here.
This project adheres to Semantic Versioning.

## [0.2.1] — 2026-07-11
Version-stamp correction (no scanner-engine, policy, or receipt-schema change).

- Corrected `__version__` from `0.1.1` to `0.2.1` so the emitted JSON report (`action_version`)
  and SARIF (`driver.version`) self-report the actual released version. In v0.2.0 these fields
  still reported `0.1.1` because the version constant was not bumped during the public rename.
- No engine, policy, schema, output-format, or behavior change; the sealed engine is UNCHANGED
  (`PUBLIC_SAFE_ENGINE_SEAL` and `engine/INTEGRITY.sha256` unchanged). The example workflow pins
  and the dist package manifest are updated to `v0.2.1`; `dist/SHA256SUMS` is regenerated for the
  changed public-facing files.
- Tags `v0.1.0`, `v0.1.1`, and `v0.2.0` remain immutable and unchanged.

## [0.2.0] — 2026-07-10
Public product rename (no scanner-engine, policy, or receipt-schema change).

- Public product name changed from **SkillGuard** to **AgentNOMOS Skill Scanner** to avoid a public
  name collision and align with the AgentNOMOS parent brand.
- Repository path (`AgentNOMOS/skillguard-action`), Action usage path, verification endpoints, receipt
  IDs, signing domain, and package/module names are **unchanged for backward compatibility**.
- Existing signed receipts and technical namespaces remain valid and unchanged; no new receipt issued.
- No scanner-engine, policy, or receipt-schema change; no customer receipt issuance.

## [0.1.1] — 2026-07-10
Pre-launch remediation (docs + input enforcement; no scanner-engine behavior change).

- **`max-file-size` is now enforced.** When set, the scan fails with exit 4 (resource limit) if any
  single file exceeds it; when unset, no per-file size cap is applied (previously the input was
  accepted but had no effect). Both `max-files` and `max-file-size` are now strictly bounded.
- Coordinated Vulnerability Disclosure policy expanded in `SECURITY.md` (private reporting channels,
  scope, what to include, no bug-bounty/no-SLA).
- Documentation/claim consistency: clarified that SkillGuard uploads no repository source to NOMOS,
  while a GitHub artifact/SARIF upload you configure yourself goes to GitHub under your configuration
  (not "no data ever leaves the runner"); public-scope wording matches the local-scan + public
  verification-infrastructure reality (customer receipt issuance is not publicly available).
- Copyright/operator identity corrected to Murat Keskin, trading as FeedOracle Technologies
  (SkillGuard/AgentNOMOS are product/brand names, not separate legal entities). License unchanged (MIT-0).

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
