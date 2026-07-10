# Security policy — AgentNOMOS Skill Scanner

## Supported versions
Only the latest published release of the AgentNOMOS Skill Scanner GitHub Action receives security fixes.

| Version | Supported |
|---|---|
| latest release (`v0.1.x`) | ✅ |
| older tags | ❌ |

## Security model
- **Static only.** The Action never executes, imports, installs, builds, or fetches scanned repository
  code. No package-manager, subprocess of target files, git hooks, or workflow execution.
- **Offline.** No outbound network, DNS, telemetry, or update checks at scan time.
- **No secrets.** The Action requires no GitHub secret or OIDC token and forwards none.
- **Fork-PR safe.** Designed for `on: pull_request` with `permissions: contents: read`; never
  `pull_request_target`. Untrusted PRs cannot obtain secrets or write scopes through it.
- **No source upload to NOMOS.** Reports remain in the runner workspace; AgentNOMOS Skill Scanner uploads no
  repository source to NOMOS. (A GitHub artifact/SARIF upload you configure yourself goes to GitHub
  under your configuration.)
- **Injection-hardened.** Untrusted file names / finding text are escaped before reaching
  `$GITHUB_OUTPUT`, `$GITHUB_STEP_SUMMARY`, and workflow annotations (random heredoc delimiters,
  control-char stripping, `::`-marker neutralization).
- **Integrity.** The bundled engine is re-hashed against `engine/INTEGRITY.sha256` before every
  scan; any drift fails closed.
- **Supply chain.** stdlib-only runtime, no unpinned/`latest` dependencies, no dynamic downloads;
  third-party actions pinned to full commit SHAs.

## Reporting a vulnerability
Please report suspected vulnerabilities **privately**. Do not open a public issue, PR, or discussion
for an undisclosed vulnerability.

- **Preferred:** open a private [GitHub Security Advisory](https://github.com/AgentNOMOS/skillguard-action/security/advisories/new)
  on this repository.
- **Alternative:** email **info@agentnomos.com** with subject `AgentNOMOS Skill Scanner security report`.

Please include, where possible: the affected version/commit, a clear description and impact, minimal
reproduction steps or a proof of concept, and any relevant logs — **with secrets, tokens, and personal
data removed**. Do **not** include secrets, credentials, or personal data in a report.

## Scope
In scope: the AgentNOMOS Skill Scanner Action code and bundled engine in this repository (input handling, path/
resource safety, injection hardening, engine-integrity verification, report generation).

Out of scope: GitHub Actions platform issues; vulnerabilities in *your* workflow configuration
(e.g. `pull_request_target`, over-broad `permissions`, or third-party upload steps you add); findings
that require a malicious self-hosted runner; social engineering.

## Coordinated disclosure
We ask reporters to give us a reasonable opportunity to remediate before public disclosure, and we
will coordinate a disclosure timeline with you. We aim to **acknowledge** a valid report within a few
business days — a good-faith target, **not** a guaranteed response or fix time.

Good-faith security research conducted in line with this policy is welcome; this is a statement of
intent to work with reporters, not a waiver of any legal rights or a grant of legal immunity. There is
**no bug-bounty program and no payment** for reports.

## Claim boundary
A successful scan means the configured static checks completed. It is **not** a certification that the
scanned repository is safe, secure, compliant, or free of vulnerabilities. This policy is not legal
advice and makes no compliance guarantee.
