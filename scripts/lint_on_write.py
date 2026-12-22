#!/usr/bin/env python3
"""PostToolUse hook on Edit/Write/MultiEdit: lint the touched file now.

Evidence-backed replacement for "always run the linter" as an advisory
CLAUDE.md instruction: instructions degrade as context fills; a hook
fires identically on session 1 and session 200. Errors are returned on
exit code 2, which Claude Code feeds back to the agent as context so it
fixes the problem in its next action — at write time, not commit time.

Wired in .claude/settings.json:

  PostToolUse (matcher: Edit|Write|MultiEdit) -> lint_on_write.py

Linter resolution per extension, first available wins; a missing linter
is a silent pass (this hook must work in polyglot repos and never block
on environment gaps):

  .py                  ruff check  (the project's through uv, the substrate
                       venv's, one on PATH, else the kit's pinned one if uv
                       already has it)
  .js .jsx .ts .tsx    npx eslint  (only if an eslint config exists)
  .go                  gofmt -l

A linter that ran and has something to say exits 1. Any other failure is the
linter's own: a missing tool, a config it cannot read. The agent cannot fix that
by editing the file, so it is a silent pass too, recorded as "unlinted".
`uv run ruff` where the project does not declare ruff exits 2 with "Failed to
spawn", and was handed back as lint errors on every write (v3.15.10).

Skips files outside the project root and gitignored paths are not
special-cased — if the agent writes it, it gets linted.

Exit codes: 0 clean/skip | 2 lint errors (stderr fed back to agent).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# v3.8.43 (round-26): shared guarded file-IO helpers. Fallbacks fail CLOSED —
# a reader yields None (no usable content) and a writer RAISES; neither
# degrades to an unguarded operation.

try:
    from _doc_common import safe_read_text as _safe_read_text
except Exception:  # pragma: no cover - stripped install
    def _safe_read_text(path, root=None, max_bytes=None, tail_bytes=None):
        return None
try:
    from _substrate_root import substrate_root as _sr
    ROOT = _sr()
except Exception:
    ROOT = Path.cwd()
TIMEOUT = 45


# lint() result when no linter ran: not installed, crashed, or timed out.
NO_LINTER = None


def _run(cmd: list[str]) -> tuple[int | None, str]:
    try:
        p = subprocess.run(
            cmd, cwd=ROOT, capture_output=True, text=True, timeout=TIMEOUT
        )
        # A linter's findings are on stdout. With nothing there, exit 1 is the tool that would
        # start it: `uv run` ends so when the project's dependencies do not resolve.
        if p.returncode == 1 and not p.stdout.strip():
            return NO_LINTER, ""
        return p.returncode, (p.stdout + p.stderr).strip()
    except FileNotFoundError:
        return NO_LINTER, ""  # linter not installed -> silent pass
    except Exception as e:
        print(f"lint-on-write: {cmd[0]} failed to run: {e}", file=sys.stderr)
        return NO_LINTER, ""


def _ruff_pin() -> str:
    """`ruff==X` from the kit's pin file, or ""."""
    text = _safe_read_text(ROOT / "scripts" / "substrate-requirements.txt", ROOT, max_bytes=1 << 20) or ""
    return next((ln.split()[0] for ln in text.splitlines() if ln.startswith("ruff==")), "")


def _eslint_config_exists() -> bool:
    candidates = [
        "eslint.config.js", "eslint.config.mjs", "eslint.config.cjs",
        ".eslintrc", ".eslintrc.js", ".eslintrc.cjs", ".eslintrc.json",
        ".eslintrc.yaml", ".eslintrc.yml",
    ]
    if any((ROOT / c).exists() for c in candidates):
        return True
    pkg = ROOT / "package.json"
    if pkg.is_file():
        try:
            return "eslintConfig" in json.loads(_safe_read_text(pkg, ROOT, max_bytes=8 << 20) or "{}")
        except Exception:
            return False
    return False


def lint(path: Path) -> tuple[int | None, str]:
    suffix = path.suffix.lower()
    rel = str(path)
    if suffix == ".py":
        # SUBSTRATE_LINT_DIRECT=1 forces direct ruff (no `uv run`, which
        # would create/sync a venv). Used by hermetic tests to stay fast
        # and offline; also honored when a substrate venv ruff exists.
        # --force-exclude honors [tool.ruff] extend-exclude for explicitly
        # passed paths (same rationale as run_python_gate.sh) — substrate-owned
        # dirs are governed by their own chain, not this hook.
        direct = os.environ.get("SUBSTRATE_LINT_DIRECT", "") in ("1", "true", "yes")
        subruff = ROOT / ".substrate" / "venv" / "bin" / "ruff"
        through_uv = not direct and shutil.which("uv") and (ROOT / "pyproject.toml").exists()
        tries = []
        if through_uv:
            tries.append(["uv", "run", "ruff"])
        if subruff.exists():
            tries.append([str(subruff)])
        if shutil.which("ruff"):
            tries.append(["ruff"])
        if through_uv and (pin := _ruff_pin()):
            tries.append(["uv", "run", "--offline", "--with", pin, "ruff"])  # never fetches here
        for cmd in tries:
            rc, out = _run([*cmd, "check", "--quiet", "--force-exclude", rel])
            if rc in (0, 1):
                return rc, out
        return NO_LINTER, ""
    if suffix in (".js", ".jsx", ".ts", ".tsx"):
        if shutil.which("npx") and _eslint_config_exists():
            rc, out = _run(["npx", "--no-install", "eslint", rel])
            return (rc, out) if rc in (0, 1) else (NO_LINTER, "")   # 2: its config, not the file
        return NO_LINTER, ""
    if suffix == ".go":
        if shutil.which("gofmt"):
            rc, out = _run(["gofmt", "-l", rel])
            if rc == 0 and out:
                return 1, f"gofmt: needs formatting: {out}"
            return rc, out if rc else ""
        return NO_LINTER, ""
    return NO_LINTER, ""


_LINTER = {".py": "ruff", ".js": "eslint", ".jsx": "eslint", ".ts": "eslint",
           ".tsx": "eslint", ".go": "gofmt"}


def _usage(outcome: str, linter: str, started: float) -> None:
    """One usage event per write in the project (v3.11.0): which linter ran, or
    "unlinted" when none did, and whether it found anything; never the path or
    the findings. Best-effort."""
    try:
        import harness_usage
        harness_usage.record("lint-on-write", outcome, linter, root=ROOT,
                             ms=int((time.monotonic() - started) * 1000))
    except Exception:  # noqa: BLE001 - observability never decides
        pass


def main() -> int:
    started = time.monotonic()
    try:
        raw = sys.stdin.read()
        hook = json.loads(raw) if raw.strip() else {}
    except Exception:
        return 0
    if not isinstance(hook, dict):
        return 0
    tool_input = hook.get("tool_input")
    if not isinstance(tool_input, dict):
        return 0
    file_path = tool_input.get("file_path") or tool_input.get("notebook_path")
    if not file_path:
        return 0
    path = Path(str(file_path))
    try:
        path.resolve().relative_to(ROOT.resolve())
    except ValueError:
        return 0  # outside project root -> not ours to lint
    if not path.is_file():
        return 0
    rc, out = lint(path)
    linter = _LINTER.get(path.suffix.lower(), "unlinted")
    if rc not in (0, NO_LINTER) and out:
        print(
            f"lint-on-write: {path} has lint errors — fix before moving on:\n{out}",
            file=sys.stderr,
        )
        _usage("findings", linter, started)
        return 2
    # Only a linter that ran and exited 0 has passed the file. A write no linter
    # looked at, or one whose linter failed with nothing to say, is recorded as
    # "unlinted", never as a clean run of the linter that should have looked.
    _usage("ok", linter if rc == 0 else "unlinted", started)
    return 0


if __name__ == "__main__":
    sys.exit(main())
