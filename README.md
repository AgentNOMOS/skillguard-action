# AgentNOMOS Skill Scanner (GitHub Action)

> Formerly developed under the technical name **SkillGuard**. The repository path
> `AgentNOMOS/skillguard-action`, the Action usage path, the verification endpoints,
> receipt IDs, the signing domain, and the package/module names are **unchanged for
> backward compatibility**.

Local, **static** security scan for AI-agent skills and repositories. It runs a public-safe
repackage of the AgentNOMOS Skill Scanner `skill_static` engine + policy engine — proven equivalent in detection
rules and policy verdicts — **entirely on the GitHub runner**.

> **Claim boundary.** AgentNOMOS Skill Scanner reports static indicators and policy findings. It does **not** certify
> a repository as safe, secure, vulnerability-free, or legally compliant. **Valid ≠ safe.**

## 1. What AgentNOMOS Skill Scanner scans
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
account, no API key, no AgentNOMOS Skill Scanner server is required.

## 5. Inputs
| input | default | meaning |
|---|---|---|
| `path` | `.` | relative path inside `GITHUB_WORKSPACE` to scan |
| `policy` | `default.v0.1` | sealed policy profile (`default.v0.1` or `strict.v0.1`) |
| `fail-on` | `block` | exit non-zero at this verdict: `never` / `block` / `warn` / `incomplete` |
| `output-format` | `both` | `json` / `summary` / `both` |
| `sarif` | `false` | also emit SARIF 2.1.0 |
| `exclude` | – | optional relative glob patterns to skip |
| `max-files` | – | optional cap on the number of files; the scan fails (exit 4) if exceeded |
| `max-file-size` | – | optional cap on the size in bytes of any single file; the scan fails (exit 4) if exceeded. Unset = no per-file size cap (the total-volume and file-count ceilings still apply) |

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
AgentNOMOS Skill Scanner runs the scan in the GitHub runner and uploads **no repository source code to
NOMOS**. Reports stay in the runner workspace by default. No cookies, no tracking.
If your workflow separately enables a GitHub artifact or SARIF upload (see §9), that **report**
data is sent to GitHub under your repository's configuration — not to NOMOS.

## 12. No repository uploads to NOMOS
`NO_SOURCE_UPLOAD_TO_NOMOS`. The Action performs analysis locally in the runner and sends no
repository source code to NOMOS. This is **not** a claim that "no data ever leaves the
runner": if you configure a GitHub artifact/SARIF upload step, that report data goes to **GitHub**
under your own configuration.

## 13. No telemetry
`NO_TELEMETRY`. No network calls, DNS, update checks, or analytics at scan time.

## 14. No secrets required
The Action requires no GitHub secret, no OIDC token, and forwards no token to NOMOS.

## 15. No production receipt in this release
This Action produces a **local scan result**, `NOT_A_SIGNED_PRODUCTION_RECEIPT`. It does not call the
production signer or issue a receipt.

## 16. Public verification infrastructure
The public verification service is operational, and a synthetic **non-customer** canary receipt has
demonstrated the signed verification path end-to-end. **Customer receipt issuance is not publicly
available in this release** — this Action produces a local scan result, not a signed receipt (§15).
When you are given a signed receipt id, verify it at
`https://verify.skillguard.agentnomos.com/verify/<receipt_id>` (public keys:
`https://verify.skillguard.agentnomos.com/.well-known/jwks.json`). A valid receipt confirms the
signature and bound public fields verify against the published key — it does **not** mean the assessed
software is safe, vulnerability-free, certified, or legally compliant. **Valid ≠ safe.**

## 17. Limitations
Static/regex analysis (not AST); skill_static coverage only (no dependency-CVE scan here); allowlisted
file types; per-file 2 MB cap; findings are indicators requiring review, not proof of safety.

## 18. Versioning
Semantic version starting at `0.1.0` (see `CHANGELOG.md`). Third-party actions are pinned to full
commit SHAs.

## 19. Security reporting
See [`SECURITY.md`](SECURITY.md).

## 20. Claim boundary
> AgentNOMOS Skill Scanner reports static indicators and policy findings. It does not certify a repository as safe,
> secure, vulnerability-free, or legally compliant.

## 21. License and copyright
Licensed under **MIT No Attribution** (`SPDX-License-Identifier: MIT-0`); see [`LICENSE`](LICENSE).
Copyright (c) 2026 Murat Keskin, trading as FeedOracle Technologies. **AgentNOMOS Skill Scanner** (formerly **SkillGuard**) and **AgentNOMOS**
are product/brand names of the copyright holder and are not separate legal entities. This is not a
trademark-clearance statement.
