"""runner.py — AgentNOMOS Skill Scanner Action orchestration (local, static, offline).

Pipeline: verify vendored engine integrity → resolve + contain the workspace path
→ §9 path-safety + resource-limit preflight (no symlink follow; skip special files;
enforce max files/size/depth) → run the skill_static engine + aggregation +
egress gate → SEALED policy verdict → map to the Action exit contract.

Never executes, imports, installs, or fetches the scanned repository.
"""
from __future__ import annotations

import json
import os
import stat
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

ACTION_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ENGINE_ROOT = os.path.join(ACTION_ROOT, "engine")
CORE_DIR = os.path.join(ENGINE_ROOT, "skillguard-core")
POLICY_DIR = os.path.join(ENGINE_ROOT, "skillguard-policy")
INTEGRITY_MANIFEST = os.path.join(ENGINE_ROOT, "INTEGRITY.sha256")

# Action exit contract (§15). The sealed policy verdict vocabulary is unchanged;
# the exit code is the Action's fail-on threshold contract.
EXIT_OK = 0            # scan completed, verdict does not cross fail-on
EXIT_THRESHOLD = 1     # scan completed, verdict crosses fail-on
EXIT_CONFIG = 2        # invalid configuration / input
EXIT_INTERNAL = 3      # internal scanner error
EXIT_RESOURCE = 4      # resource limit exceeded

VALID_POLICIES = {"default.v0.1", "strict.v0.1"}
VALID_FAIL_ON = {"never", "block", "warn", "incomplete"}
VALID_FORMATS = {"json", "summary", "both"}

# resource ceilings (subset of the sealed intake limits; some caller-overridable)
DEFAULT_MAX_FILES = 10000
DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024      # 10 MiB
DEFAULT_MAX_TOTAL_BYTES = 200 * 1024 * 1024    # 200 MiB
DEFAULT_MAX_DEPTH = 20
DEFAULT_MAX_PATH_LEN = 300
MAX_FILES_CEILING = 1_000_000                  # hard upper bound for the max-files input


class ConfigError(Exception):
    pass


class ResourceLimitError(Exception):
    def __init__(self, msg, code="RESOURCE_LIMIT_EXCEEDED"):
        super().__init__(msg)
        self.code = code


@dataclass
class Config:
    workspace: str
    path: str = "."
    policy: str = "default.v0.1"
    fail_on: str = "block"
    output_format: str = "both"
    sarif: bool = False
    exclude: List[str] = field(default_factory=list)
    max_files: int = DEFAULT_MAX_FILES
    # None = no per-file size ceiling (default). When the max-file-size input is set,
    # this is the largest permitted single file; a file exceeding it fails the scan
    # (exit 4, resource limit). Enforced in preflight_workspace before any file is read.
    max_file_bytes: Optional[int] = None
    report_dir: str = "."

    @staticmethod
    def _bool(v: Optional[str]) -> bool:
        return str(v).strip().lower() in ("true", "1", "yes", "on")

    @classmethod
    def from_env(cls, env: Dict[str, str]) -> "Config":
        ws = env.get("GITHUB_WORKSPACE") or os.getcwd()
        c = cls(workspace=os.path.realpath(ws))
        c.path = (env.get("INPUT_PATH") or ".").strip() or "."
        c.policy = (env.get("INPUT_POLICY") or "default.v0.1").strip()
        c.fail_on = (env.get("INPUT_FAIL-ON") or env.get("INPUT_FAIL_ON") or "block").strip().lower()
        c.output_format = (env.get("INPUT_OUTPUT-FORMAT") or env.get("INPUT_OUTPUT_FORMAT") or "both").strip().lower()
        c.sarif = cls._bool(env.get("INPUT_SARIF"))
        exc = (env.get("INPUT_EXCLUDE") or "").replace(",", "\n")
        c.exclude = [x.strip() for x in exc.splitlines() if x.strip()]
        mf = (env.get("INPUT_MAX-FILES") or env.get("INPUT_MAX_FILES") or "").strip()
        if mf:
            c.max_files = int(mf)
        mfs = (env.get("INPUT_MAX-FILE-SIZE") or env.get("INPUT_MAX_FILE_SIZE") or "").strip()
        if mfs:
            c.max_file_bytes = int(mfs)
        c.report_dir = env.get("RUNNER_TEMP") or ws
        return c

    def validate(self) -> None:
        if self.policy not in VALID_POLICIES:
            raise ConfigError(f"unknown policy '{self.policy}' (allowed: {sorted(VALID_POLICIES)})")
        if self.fail_on not in VALID_FAIL_ON:
            raise ConfigError(f"unknown fail-on '{self.fail_on}' (allowed: {sorted(VALID_FAIL_ON)})")
        if self.output_format not in VALID_FORMATS:
            raise ConfigError(f"unknown output-format '{self.output_format}'")
        if not (0 < self.max_files <= MAX_FILES_CEILING):
            raise ConfigError(f"max-files must be a positive integer <= {MAX_FILES_CEILING}")
        if self.max_file_bytes is not None and not (0 < self.max_file_bytes <= DEFAULT_MAX_TOTAL_BYTES):
            raise ConfigError(
                f"max-file-size must be a positive integer <= {DEFAULT_MAX_TOTAL_BYTES} bytes")


# --------------------------------------------------------------- path safety --
def resolve_scan_root(cfg: Config) -> str:
    """Resolve INPUT_PATH strictly inside GITHUB_WORKSPACE (reject traversal/symlink escape)."""
    if os.path.isabs(cfg.path):
        raise ConfigError("path must be relative to the workspace")
    if len(cfg.path) > DEFAULT_MAX_PATH_LEN:
        raise ConfigError("path too long")
    candidate = os.path.normpath(os.path.join(cfg.workspace, cfg.path))
    real = os.path.realpath(candidate)
    ws = os.path.realpath(cfg.workspace)
    if real != ws and not real.startswith(ws + os.sep):
        raise ConfigError("path escapes the workspace")
    # reject a symlink at any component from workspace down to the target
    probe = ws
    rel = os.path.relpath(real, ws)
    if rel != ".":
        for comp in rel.split(os.sep):
            probe = os.path.join(probe, comp)
            if os.path.islink(probe):
                raise ConfigError(f"symlink in scan path is not allowed: {comp}")
    if not os.path.exists(real):
        raise ConfigError("scan path does not exist")
    if not os.path.isdir(real):
        raise ConfigError("scan path is not a directory")
    return real


def _excluded(rel: str, patterns: List[str]) -> bool:
    import fnmatch
    return any(fnmatch.fnmatch(rel, pat) or rel.startswith(pat.rstrip("/*") + "/") for pat in patterns)


def preflight_workspace(root: str, cfg: Config) -> Dict:
    """Walk the tree (no symlink follow); enforce §9 safety + resource limits."""
    files = 0
    total = 0
    symlinks = 0
    special = 0
    skipped_excluded = 0
    max_depth_seen = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        depth = dirpath[len(root):].count(os.sep)
        max_depth_seen = max(max_depth_seen, depth)
        if depth > DEFAULT_MAX_DEPTH:
            raise ResourceLimitError(f"directory nesting exceeds {DEFAULT_MAX_DEPTH}")
        # never descend into symlinked dirs (followlinks=False already prevents this)
        dirnames[:] = [d for d in sorted(dirnames)
                       if not os.path.islink(os.path.join(dirpath, d))]
        for fn in sorted(filenames):
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            if os.path.islink(p):
                symlinks += 1
                continue
            try:
                st = os.lstat(p)
            except OSError:
                special += 1
                continue
            m = st.st_mode
            if stat.S_ISFIFO(m) or stat.S_ISSOCK(m) or stat.S_ISBLK(m) or stat.S_ISCHR(m):
                special += 1                     # named pipe / socket / device — skipped, never opened
                continue
            if not stat.S_ISREG(m):
                special += 1
                continue
            if cfg.exclude and _excluded(rel, cfg.exclude):
                skipped_excluded += 1
                continue
            files += 1
            if files > cfg.max_files:
                raise ResourceLimitError(f"file count exceeds {cfg.max_files}")
            # per-file size ceiling (enforced only when the max-file-size input is set);
            # checked on the file's own size before it is opened/read.
            if cfg.max_file_bytes is not None and st.st_size > cfg.max_file_bytes:
                raise ResourceLimitError(
                    f"single file exceeds max-file-size ({cfg.max_file_bytes} bytes): {rel}",
                    code="FILE_TOO_LARGE")
            total += st.st_size
            if total > DEFAULT_MAX_TOTAL_BYTES:
                raise ResourceLimitError(f"total scan volume exceeds {DEFAULT_MAX_TOTAL_BYTES} bytes")
    return {"files": files, "total_bytes": total, "symlinks": symlinks,
            "special_files_skipped": special, "excluded": skipped_excluded,
            "max_depth": max_depth_seen}


# --------------------------------------------------------------- orchestration --
def _import_sealed():
    for p in (CORE_DIR, POLICY_DIR):
        if p not in sys.path:
            sys.path.insert(0, p)
    # skill_static path only — no api/seal_verify/dependency-scanner imports (those cover
    # dependency/supply-chain provenance out of scope for a skill-only static scan).
    from skillguard_core.canonical import hash_source, canonical_json, canonical_hash  # noqa
    from skillguard_core.aggregation import aggregate, load_policy, check_policy_version  # noqa
    from skillguard_core.redaction import assert_result_clean                # noqa
    from skillguard_core.models import SCHEMA_REQUEST, ScanRequest           # noqa
    from skillguard_core.adapters import skill_scanner_adapter as skill_adapter  # noqa
    from skillguard_policy.api import evaluate                               # noqa
    return dict(hash_source=hash_source,
                canonical_json=canonical_json, canonical_hash=canonical_hash,
                aggregate=aggregate, load_policy=load_policy,
                check_policy_version=check_policy_version,
                assert_result_clean=assert_result_clean, SCHEMA_REQUEST=SCHEMA_REQUEST,
                ScanRequest=ScanRequest, skill_adapter=skill_adapter, evaluate=evaluate)


def scan_workspace(cfg: Config, now_utc: str) -> Tuple[Dict, Dict, Dict]:
    """Returns (scan_result, policy_decision, preflight_stats). Reuses sealed components only."""
    s = _import_sealed()
    root = resolve_scan_root(cfg)
    stats = preflight_workspace(root, cfg)
    agg_policy = s["load_policy"](os.path.join(CORE_DIR, "policies", "aggregation_policy.v0.1.json"))
    source_hash, _f, _sy = s["hash_source"](root)
    req = s["ScanRequest"].from_dict({
        "schema": s["SCHEMA_REQUEST"], "scan_id": "gha_scan", "source_type": "directory",
        "source_path": root, "source_hash": source_hash,
        "policy_version": agg_policy["policy_version"], "enabled_scanners": ["skill_static"],
    })
    s["check_policy_version"](req.policy_version, agg_policy)
    real = root  # resolve_scan_root already enforced absolute + in-workspace + no symlink-in-path
    caps = json.load(open(os.path.join(CORE_DIR, "manifests", "scanner_capabilities.json"),
                          encoding="utf-8"))["scanners"]["skill_static"]
    common = {"source_hash": req.source_hash,
              "scanner_version": caps.get("scanner_version", ""),
              "capabilities": list(caps.get("capabilities", []))}
    scanner = s["skill_adapter"].run_guarded(real, **common)
    scan_result = s["aggregate"](req, [scanner])
    # egress gate: serialized result must never leak secrets or host paths
    s["assert_result_clean"](s["canonical_json"](scan_result), bundle_root=real)
    decision = s["evaluate"](scan_result, {"status": "SCANNED",
                                           "normalized_workspace_hash": source_hash,
                                           "manifest": {"files": []}},
                             policy_profile=cfg.policy)
    scan_digest = s["canonical_hash"](scan_result)
    scan_result["_scan_digest"] = scan_digest
    return scan_result, decision, stats


# ------------------------------------------------------------- exit mapping --
_FAIL_SETS = {
    "never": set(),
    "block": {"BLOCK"},
    "warn": {"WARN", "BLOCK"},
    "incomplete": {"INCOMPLETE", "WARN", "BLOCK"},
}


def exit_code_for(verdict: str, fail_on: str) -> int:
    return EXIT_THRESHOLD if verdict in _FAIL_SETS.get(fail_on, {"BLOCK"}) else EXIT_OK
