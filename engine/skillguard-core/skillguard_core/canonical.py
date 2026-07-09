"""canonical.py — canonical serialization, text normalization and hashing.

Determinism contract (B1):
  * canonical JSON: UTF-8 input, `sort_keys=True`, `ensure_ascii=True`,
    separators (",", ":") — byte-stable across hosts and locales.
  * text normalization: Unicode NFC, CRLF/CR -> LF, C0 control characters
    (except \\n and \\t) and DEL replaced by U+FFFD.
  * directory hash: sorted walk over regular files; symlinks are never
    followed (reported separately); digest binds POSIX relpath + per-file
    sha256. mtime, owner, mode and inode data are deliberately NOT part of
    the hash (content-only, reproducible across copies).
  * no wall-clock, no randomness, no PIDs anywhere in this module.
"""
from __future__ import annotations

import hashlib
import json
import os
import unicodedata
from typing import Dict, List, Tuple

_CTRL = {c: "�" for c in range(0x00, 0x20) if c not in (0x09, 0x0A)}
_CTRL[0x7F] = "�"
_CTRL_TABLE = str.maketrans(_CTRL)


def normalize_text(text: str) -> str:
    """NFC + newline normalization + control-character neutralization."""
    if text is None:
        return ""
    text = unicodedata.normalize("NFC", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text.translate(_CTRL_TABLE)


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def canonical_hash(obj) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_directory(root: str) -> Tuple[str, List[str], List[str]]:
    """Content hash of a directory tree.

    Returns (source_hash, rel_files_sorted, skipped_symlinks_sorted).
    Symlinks (files or dirs) are NEVER followed; they are recorded and excluded
    from the hash so a link cannot smuggle out-of-tree content into the scan.
    """
    root = os.path.realpath(root)
    rels: Dict[str, str] = {}
    symlinks: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        # deterministic order; prune symlinked dirs
        pruned = []
        for d in sorted(dirnames):
            if os.path.islink(os.path.join(dirpath, d)):
                symlinks.append(_rel(root, os.path.join(dirpath, d)) + "/")
            else:
                pruned.append(d)
        dirnames[:] = pruned
        for fn in sorted(filenames):
            p = os.path.join(dirpath, fn)
            rel = _rel(root, p)
            if os.path.islink(p):
                symlinks.append(rel)
                continue
            if not os.path.isfile(p):
                continue
            rels[rel] = sha256_file(p)
    blob = "".join(f"{r}\x00{rels[r]}\n" for r in sorted(rels))
    digest = hashlib.sha256(blob.encode("utf-8")).hexdigest()
    return f"sha256:{digest}", sorted(rels), sorted(symlinks)


def hash_source(path: str) -> Tuple[str, List[str], List[str]]:
    """Hash a scan source (file or directory) with the same fail-closed rules."""
    real = os.path.realpath(path)
    if os.path.isdir(real):
        return hash_directory(real)
    return "sha256:" + sha256_file(real), [os.path.basename(real)], []


def _rel(root: str, path: str) -> str:
    return os.path.relpath(path, root).replace(os.sep, "/")
