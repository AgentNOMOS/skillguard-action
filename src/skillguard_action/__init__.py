"""SkillGuard GitHub Action — local static scan adapter (D1).

Reuses the byte-identical sealed SkillGuard skill_static engine + policy engine.
Local, offline, static-only: never executes, imports, installs, or fetches the
scanned repository. No source upload, no telemetry, no secrets required.
"""
__version__ = "0.1.1"
