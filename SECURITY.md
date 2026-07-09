# Security policy

## Security model
- **Static only.** The Action never executes, imports, installs, builds, or fetches scanned repository
  code. No package-manager, subprocess of target files, git hooks, or workflow execution.
- **Offline.** No outbound network, DNS, telemetry, or update checks at scan time.
- **No secrets.** The Action requires no GitHub secret or OIDC token and forwards none.
- **Fork-PR safe.** Designed for `on: pull_request` with `permissions: contents: read`; never
  `pull_request_target`. Untrusted PRs cannot obtain secrets or write scopes through it.
- **No source upload.** Reports remain in the runner workspace; nothing is transmitted.
- **Injection-hardened.** Untrusted file names / finding text are escaped before reaching
  `$GITHUB_OUTPUT`, `$GITHUB_STEP_SUMMARY`, and workflow annotations (random heredoc delimiters,
  control-char stripping, `::`-marker neutralization).
- **Integrity.** The bundled engine is re-hashed against `engine/INTEGRITY.sha256` before every
  scan; any drift fails closed.
- **Supply chain.** stdlib-only runtime, no unpinned/`latest` dependencies, no dynamic downloads;
  third-party actions pinned to full commit SHAs.

## Reporting a vulnerability
Please report suspected vulnerabilities privately via GitHub Security Advisories on the published
repository, or to the maintainer contact listed there. Do not open a public issue for undisclosed
vulnerabilities. We aim to acknowledge within a few business days.

## Claim boundary
A successful scan means the configured static checks completed. It is **not** a certification that the
repository is safe, secure, compliant, or free of vulnerabilities.
