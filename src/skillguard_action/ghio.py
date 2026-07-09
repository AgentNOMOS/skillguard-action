"""ghio.py — injection-safe GitHub Actions I/O.

Untrusted content (scan verdicts, file names, findings) is NEVER written raw into
$GITHUB_OUTPUT / $GITHUB_STEP_SUMMARY / workflow commands. Multiline outputs use a
random, collision-checked heredoc delimiter; single-line values strip CR/LF/control
chars; workflow annotations strip the `::` and newline markers.
"""
from __future__ import annotations

import os
import re
import secrets

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _one_line(v) -> str:
    return _CTRL.sub("", str(v)).replace("\r", " ").replace("\n", " ")


def _delim() -> str:
    return "SKILLGUARD_EOF_" + secrets.token_hex(16)


def set_output(name: str, value) -> None:
    """Write a step output safely (handles multiline via a random, non-colliding delimiter)."""
    out = os.environ.get("GITHUB_OUTPUT")
    val = str(value)
    if "\n" in val or "\r" in val:
        d = _delim()
        while d in val:
            d = _delim()
        block = f"{name}<<{d}\n{val}\n{d}\n"
    else:
        block = f"{name}={_one_line(val)}\n"
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(block)
    else:  # local/dev fallback
        import sys
        sys.stderr.write("[output] " + block)


def write_summary(markdown: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(markdown)
    else:
        import sys
        sys.stderr.write(markdown)


def _annotate(level: str, message: str) -> None:
    # strip anything that could break/inject a workflow command
    msg = _one_line(message).replace("::", ":").replace("%", "%25")
    import sys
    sys.stdout.write(f"::{level}::{msg}\n")


def notice(msg: str) -> None:
    _annotate("notice", msg)


def warning(msg: str) -> None:
    _annotate("warning", msg)


def error(msg: str) -> None:
    _annotate("error", msg)
