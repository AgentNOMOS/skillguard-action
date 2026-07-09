"""canonical.py — canonical JSON + hashing (identical algorithm to B1/B2).

Determinism: UTF-8, sort_keys, ensure_ascii, (",",":") separators. The canonical
decision must contain no wall-clock, host paths, PID, temp job-id, randomness,
mtime, uid/gid, or unordered structures — enforced by construction in the engine.
"""
from __future__ import annotations

import hashlib
import json
import re

_HOST_PATH = re.compile(r"(?<![\w@])/(?:root|home|srv|opt|etc|var|tmp|mnt)(?:/[\w.@+\-]+)*")


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def canonical_hash(obj) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def scrub_host_paths(text: str) -> str:
    return _HOST_PATH.sub("<path>", text or "")


def contains_host_path(text: str) -> bool:
    return bool(_HOST_PATH.search(text or ""))
