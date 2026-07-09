"""Adapters wrapping the vendored, hash-pinned scanner copies.

Each adapter converts an upstream report into the unified
nomos.skillguard.scanner_result.v0.1 shape. Adapters never execute scanned
content, never touch the network, never write files and never call the
(no-sign-stubbed) scribe adapters.
"""
