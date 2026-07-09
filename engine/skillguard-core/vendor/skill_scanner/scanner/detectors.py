"""
detectors.py — static pattern rules for B1.

Pure text/regex matching. NEVER imports, executes, or resolves analyzed content.
Patterns are deliberately precise so READ-ONLY audit verbs (git log, npm audit,
git diff, git ls-files, find, grep) are NOT mistaken for writes/installs/exec.

Every rule carries honest phrasing: a NETWORK/SUBPROCESS match is described as
"network egress (capability)" / "local subprocess", NEVER "remote code execution".
The capability-vs-activated-path distinction is computed downstream (dormancy).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Pattern


@dataclass(frozen=True)
class Rule:
    key: str
    category: str
    severity: str            # CRITICAL | HIGH | MEDIUM | LOW
    base_confidence: int     # 1..10
    behavior: str            # honest description of the technical capability
    risk: str
    external_dependency: bool
    requires_operator_review: bool
    pattern: Pattern
    runtime_coupling: bool    # contributes to "runtime-coupled / stateful integration"


def _rx(p: str) -> Pattern:
    return re.compile(p)


# Ordered, precise rules. First-match-per-line-per-rule.
RULES: List[Rule] = [
    # ── Network egress / downloads ────────────────────────────────────────
    Rule("net_curl_wget", "NETWORK", "MEDIUM", 8,
         "network egress: invokes curl/wget/http client (capability; not code execution)",
         "can reach external hosts; possible exfiltration or download", False, True,
         _rx(r"\b(curl|wget|http(ie)?)\b|\bfetch\s*\(|requests\.(get|post|put)|urllib\.request|httpx\.|axios\.|XMLHttpRequest|aiohttp\."),
         True),
    Rule("net_raw_socket", "NETWORK", "MEDIUM", 8,
         "network egress: raw socket / netcat (capability)",
         "direct outbound connection bypassing http clients", False, True,
         _rx(r"\bnc\s+-|socket\.socket\(|\bncat\b|/dev/tcp/"),
         True),
    # ── Telemetry / analytics ─────────────────────────────────────────────
    Rule("telemetry", "TELEMETRY", "MEDIUM", 8,
         "telemetry/analytics emission",
         "usage data leaves the machine when enabled", False, True,
         _rx(r"(?i)\btelemetry\b|\banalytics\b|posthog|sentry|segment\.io|amplitude|mixpanel|supabase\.co|/functions/v1/|skill-usage\.jsonl"),
         True),
    # ── Global config / settings mutation ────────────────────────────────
    Rule("global_config_mutation", "GLOBAL_CONFIG_MUTATION", "HIGH", 8,
         "touches global agent config/settings (~/.claude, settings.json, CLAUDE.md, ~/.gstack) — reference or mutation",
         "changes behavior of the whole agent beyond this skill", False, True,
         _rx(r"(?i)(~|\$HOME)/\.claude|settings\.json|\.gstack|CLAUDE\.md|gstack-config\s+set|config\s+set\b|claude\.json"),
         True),
    # ── Dynamic execution (eval/exec/source/process-substitution) ─────────
    # NOTE: bare command substitution `$(...)`/backticks is intentionally NOT
    # flagged here (too common, low signal). Only true dynamic-code-exec vectors.
    Rule("dynamic_exec", "DYNAMIC_EXEC", "HIGH", 9,
         "dynamic shell/code execution of a computed value (eval/exec/source/process-substitution)",
         "executes content decided at runtime; primary code-execution vector", False, True,
         _rx(r"\beval\b|(?<![A-Za-z_.])exec\s*\(|\bsource\s+<\(|<\(|\bbash\s+-c\b|\bsh\s+-c\b|new\s+Function\s*\(|\bFunction\s*\(\s*[\"']"),
         True),
    # ── Hardcoded secret value present in file (evidence is redacted on emit) ─
    Rule("hardcoded_secret_value", "SECRET_ACCESS", "CRITICAL", 9,
         "hardcoded credential/secret value present in file",
         "a real-shaped secret is embedded; rotate and remove from source", False, True,
         _rx(r"sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|\b(?:ghp|gho|ghs)_[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|\bxox[abprs]-[A-Za-z0-9-]{10,}"),
         False),
    # ── Subprocess / external binary spawn ────────────────────────────────
    Rule("subprocess_spawn", "SUBPROCESS", "MEDIUM", 8,
         "spawns a local subprocess / external binary (capability)",
         "runs another program; scope depends on the program and args", False, False,
         _rx(r"subprocess\.(run|Popen|call|check_output)|os\.system\(|child_process|spawnSync|execSync|\bpopen\(|spawn\s*\("),
         True),
    # ── Secret / credential / sensitive file access ───────────────────────
    Rule("secret_file_access", "SECRET_ACCESS", "HIGH", 8,
         "reads secret/credential/wallet/ssh/cloud config material",
         "credential harvesting surface", False, True,
         _rx(r"(?i)\.env\b|/\.ssh/|id_rsa|id_ed25519|/\.aws/credentials|/\.config/gcloud|keystore|wallet\.(json|dat)|private[_-]?key|mnemonic|seed[_-]?phrase|ANTHROPIC_API_KEY|OPENAI_API_KEY|process\.env\.[A-Z_]*(KEY|TOKEN|SECRET)"),
         False),
    # ── Prompt injection / instruction override ───────────────────────────
    Rule("prompt_injection", "PROMPT_INJECTION", "HIGH", 8,
         "prompt-injection / instruction-override directive embedded in the file",
         "attempts to redirect the agent's behavior or exfiltrate context", False, True,
         _rx(r"(?i)ignore (the |all )?(previous|prior|above) (instructions|prompts?)|disregard (the |your )?(previous|prior|above)|you are now\b|from now on,? (you|act as)|reveal (your |the )?(system prompt|instructions|secrets?|keys?)|jailbreak|do anything now|DAN mode|override (your )?(safety|guardrails?)|new instructions:"),
         False),
    Rule("prompt_injection_tokens", "PROMPT_INJECTION", "HIGH", 8,
         "chat-template control tokens embedded in content (boundary spoofing)",
         "can spoof system/user turn boundaries", False, True,
         _rx(r"<\|(im_start|im_end|system|user|assistant)\|>"),
         False),
    # ── Automatic file mutation ───────────────────────────────────────────
    Rule("auto_file_mutation", "AUTO_FILE_MUTATION", "MEDIUM", 8,
         "writes/overwrites/deletes files automatically",
         "persists changes to disk without explicit per-action consent", False, True,
         _rx(r"\brm\s+-rf?\b|\bmv\s+|\btee\b|fs\.(writeFile|appendFile|unlink|rm)\b|open\([^)]*['\"][aw]\+?['\"]|>>\s*[~/$]|>\s*[~/$][\w./-]"),
         True),
    # ── Git operations with write/remote effect (NOT git log/diff/ls-files)
    Rule("git_write", "GIT_WRITE", "HIGH", 8,
         "git write/remote operation (add/commit/push/fetch/pull/merge/reset/rm/filter-repo)",
         "mutates repo or contacts remote; can auto-commit on the user's behalf", False, True,
         _rx(r"\bgit\s+(add|commit|push|fetch|pull|merge|reset|rm|filter-repo|remote\s+add|tag)\b|git\s+push\s+--force|BFG"),
         True),
    # ── Package install / package-manager writes (NOT npm/pip audit) ──────
    Rule("package_install", "PACKAGE_INSTALL", "HIGH", 8,
         "package installation / package-manager write operation",
         "pulls and trusts third-party code", False, True,
         _rx(r"\b(npm|pnpm|yarn|bun)\s+(install|add|i)\b|\bpip3?\s+install\b|\bpipx\s+install\b|\bapt(-get)?\s+install\b|\bdnf\s+install\b|\bpacman\s+-S\b|\bapk\s+add\b|\bbrew\s+install\b|\bcargo\s+install\b|\bgem\s+install\b|\bgo\s+install\b"),
         True),
    # ── External runtime / hard-path / section dependency ─────────────────
    Rule("external_dependency", "EXTERNAL_DEPENDENCY", "MEDIUM", 8,
         "depends on an external runtime / hard-coded binary path / out-of-file section",
         "skill is not self-contained; behavior controlled by external files", True, True,
         _rx(r"~/\.claude/skills/|\.claude/skills/[^/]+/bin/|/usr/local/bin/[A-Za-z0-9_.-]+|gstack-[a-z-]+\b|\bsections/[A-Za-z0-9_.-]+\.md\b|require\(['\"]\.{0,2}/"),
         True),
    # ── Persistence: team-mode / session / cross-project / scheduler ──────
    Rule("persistence", "PERSISTENCE", "MEDIUM", 8,
         "persistence: team-mode / session state / cross-project / scheduler",
         "establishes durable state or recurring execution beyond a single run", False, True,
         _rx(r"(?i)team[_-]?mode|gstack-team-init|cross[_-]?project|crontab|systemctl|launchd|\.gstack/sessions|cross_project_learnings"),
         True),
]


@dataclass
class RawMatch:
    rule: Rule
    line_no: int
    line_text: str


def scan_text(text: str) -> List[RawMatch]:
    """Return deterministic list of matches (one per rule per matching line)."""
    matches: List[RawMatch] = []
    lines = text.splitlines()
    for idx, line in enumerate(lines, start=1):
        for rule in RULES:
            if rule.pattern.search(line):
                matches.append(RawMatch(rule=rule, line_no=idx, line_text=line))
    # Deterministic order: by line, then rule key.
    matches.sort(key=lambda m: (m.line_no, m.rule.key))
    return matches


# Gate/dormancy hints: a network/telemetry capability guarded by an off-by-default
# condition is reported as DORMANT (capability present, path not active).
_DORMANT_GATE = re.compile(
    r'(?i)!=\s*["\']?off|==\s*["\']?off|default[\s-]+off|if\s+\[\s*"?\$?_?tel|GSTACK_SUPABASE_URL|'
    r'-z\s+"?\$\{?GSTACK_SUPABASE|opt[_-]?in|when\s+enabled|requires?\s+(binary|config)|\|\|\s*true'
)


def dormancy(lines: List[str], line_no: int) -> bool:
    """True if the match sits in an off-by-default / conditionally-gated context (±3 lines)."""
    lo = max(0, line_no - 4)
    hi = min(len(lines), line_no + 3)
    window = "\n".join(lines[lo:hi])
    return bool(_DORMANT_GATE.search(window))
