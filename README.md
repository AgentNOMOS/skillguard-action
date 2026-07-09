# SkillGuard GitHub Action

Local, **static** security scan for AI-agent skills and repositories. It runs a public-safe
repackage of the SkillGuard `skill_static` engine + policy engine — proven equivalent in detection
rules and policy verdicts — **entirely on the GitHub runner**.

> **Claim boundary.** SkillGuard reports static indicators and policy findings. It does **not** certify
> a repository as safe, secure, vulnerability-free, or legally compliant. **Valid ≠ safe.**

## 1. What SkillGuard scans
Text/source files in the checked-out workspace (`.md .py .js .ts .mjs .cjs .jsx .tsx .sh .bash .json`
and `SKILL.md`) for static risk indicators: network egress, telemetry, dynamic execution, subprocess/
shell execution, secret access, package install, git writes, file mutation, persistence, prompt
injection, external dependencies, global-config mutation.

## 2. What it does NOT scan
Binaries and unknown types are inventoried but not content-scanned; archives are not extracted; there
is no dependency-CVE/OSV lookup in this Action (skill_static only); no runtime/dynamic analysis.

## 3. Static analysis, no code execution
The Action **never** executes, imports, installs, builds, tests, or fetches repository code. It reads
file bytes and applies static patterns. No `npm install`, no `pip install`, no Makefile, no git hooks,
no workflow files are run. Enforced and tested (`tests/test_action.py`).

## 4. Installation
Add the workflow from [`examples/workflows/skillguard.yml`](examples/workflows/skillguard.yml). No
account, no API key, no SkillGuard server is required.

## 5. Inputs
| input | default | meaning |
|---|---|---|
| `path` | `.` | relative path inside `GITHUB_WORKSPACE` to scan |
| `policy` | `default.v0.1` | sealed policy profile (`default.v0.1` or `strict.v0.1`) |
| `fail-on` | `block` | exit non-zero at this verdict: `never` / `block` / `warn` / `incomplete` |
| `output-format` | `both` | `json` / `summary` / `both` |
| `sarif` | `false` | also emit SARIF 2.1.0 |
| `exclude` | – | optional relative glob patterns to skip |
| `max-files`, `max-file-size` | – | optional resource caps |

There are deliberately **no** `remote-url`, `access-token`, `signing-key`, or `shell-command` inputs.

## 6. Outputs
`verdict` (PASS/WARN/BLOCK/INCOMPLETE) · `exit-code` · `report-path` · `sarif-path` · `scan-digest` ·
`finding-count` · `high-risk-count`. There is no `verified` or `safe` output.

## 7. Exit codes
`0` scan completed & verdict below `fail-on` · `1` verdict crosses `fail-on` · `2` invalid
configuration/input · `3` internal scanner error · `4` resource limit exceeded. (The sealed policy
verdict vocabulary is unchanged; the exit code is the Action's threshold contract.)

## 8. Example workflow
See [`examples/workflows/skillguard.yml`](examples/workflows/skillguard.yml).

## 9. Optional SARIF
See [`examples/workflows/skillguard-sarif.yml`](examples/workflows/skillguard-sarif.yml). SARIF upload
needs `security-events: write` (granted only on trusted events, never on untrusted fork PRs).

## 10. Fork-PR security model
Use `on: pull_request` (never `pull_request_target`) with `permissions: contents: read`. The Action
needs no secrets and no write scopes; fork PRs cannot exfiltrate secrets through it. Checkout with
`persist-credentials: false`.

## 11. Privacy
No source is uploaded anywhere. Reports stay in the runner workspace. No cookies, no tracking.

## 12. No repository uploads
`NO_SOURCE_UPLOAD`. The scan is local; nothing is sent to NOMOS/SkillGuard or any third party.

## 13. No telemetry
`NO_TELEMETRY`. No network calls, DNS, update checks, or analytics at scan time.

## 14. No secrets required
The Action requires no GitHub secret, no OIDC token, and forwards no token to SkillGuard.

## 15. No production receipt in this release
This Action produces a **local scan result**, `NOT_A_SIGNED_PRODUCTION_RECEIPT`. It does not call the
production signer or issue a receipt.

## 16. Verify link for future receipts
When a future signed receipt exists, verify it at
`https://verify.skillguard.agentnomos.com/verify/<receipt_id>` (public keys:
`https://verify.skillguard.agentnomos.com/.well-known/jwks.json`).

## 17. Limitations
Static/regex analysis (not AST); skill_static coverage only (no dependency-CVE scan here); allowlisted
file types; per-file 2 MB cap; findings are indicators requiring review, not proof of safety.

## 18. Versioning
Semantic version starting at `0.1.0` (see `CHANGELOG.md`). Third-party actions are pinned to full
commit SHAs.

## 19. Security reporting
See [`SECURITY.md`](SECURITY.md).

## 20. Claim boundary
> SkillGuard reports static indicators and policy findings. It does not certify a repository as safe,
> secure, vulnerability-free, or legally compliant.
