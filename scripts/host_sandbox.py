#!/usr/bin/env python3
"""Switch on Claude Code's own OS sandbox for this project, from the kit's policy file.

Claude Code can run every shell command inside an OS sandbox (Seatbelt on macOS,
bubblewrap on Linux and WSL2). It is off until a settings file says
`sandbox.enabled: true`. This tool builds that block from `.substrate/sandbox.json`,
the same policy file the kit's own sandbox tier reads, and merges it into
`.claude/settings.local.json`.

    host_sandbox.py [--plan]     show the block and what it changes (default)
    host_sandbox.py --write      merge it into .claude/settings.local.json
    host_sandbox.py --check      exit 0 on, 1 off (or open under a strict profile)

    --strict              also close the unsandboxed retry and refuse to run
                          without a sandbox (always on under the strict profile)
    --allow-write PATH    a path outside the project that commands may write
                          (repeatable), such as a tool cache

Why the local file. `.claude/settings.json` is the kit's file and an upgrade
replaces it whole, so a block written there would not last. The local file is
the project's own, Claude Code applies it over the shared one, and the sandbox
is a per-machine fact in any case: native Windows has none.

The merge only adds. It sets `enabled`, appends list entries that are missing,
and under strict sets the two strict keys. It never removes an entry or reopens
a retry the file already closed.

What the sandbox does not cover: file tools, connectors and hooks run outside
it, so the shell guard and the read-deny rules still matter.

Stdlib only.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sandbox_detect  # noqa: E402
from _doc_common import (  # noqa: E402
    repo_root,
    safe_atomic_write,
    safe_read_text,
    substrate_profile,
)

LOCAL = ".claude/settings.local.json"
SHARED = ".claude/settings.json"
MAX_BYTES = 8 << 20


def _sandbox_of(raw: str | None, present: bool) -> dict | None:
    """A settings file's `sandbox` object: {} when the file is absent or has none,
    None when the file is there but cannot be read the way Claude Code reads it."""
    if raw is None:
        return None if present else {}
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    sb = data.get("sandbox", {})
    return sb if isinstance(sb, dict) else None


def _user_settings(home: Path | None) -> Path:
    """Claude Code keeps user settings in CLAUDE_CONFIG_DIR when started with it."""
    if home is not None:
        return Path(home) / ".claude" / "settings.json"
    return Path(os.environ.get("CLAUDE_CONFIG_DIR") or (Path.home() / ".claude")) / "settings.json"


def effective(root: Path, home: Path | None = None) -> dict:
    """What the settings files say Claude Code will do, by its own precedence:
    project local over project shared over user. `check_exfil_guard` holds the
    same rule for its containment proof; a test keeps the two in step.

    This reads configuration. Managed settings and a `--settings` flag sit above
    all three files and cannot be seen from here."""
    root = Path(root)
    blocks = []
    for rel in (LOCAL, SHARED):
        p = root / rel
        sb = _sandbox_of(safe_read_text(p, root, max_bytes=MAX_BYTES), os.path.lexists(p))
        if sb is None:
            return {"enabled": False, "strict": False, "open": "",
                    "why": f"{rel} is present but is not a plain JSON settings file"}
        blocks.append(sb)
    # Outside the repository, so no containment root. Present but unreadable may
    # hide the `false` that wins, so that is "cannot tell" too.
    up = _user_settings(home)
    user = _sandbox_of(safe_read_text(up, None, max_bytes=MAX_BYTES), os.path.lexists(up))
    if user is None:
        return {"enabled": False, "strict": False, "open": "",
                "why": "the user's Claude settings file is present but is not a plain JSON file"}
    blocks.append(user)

    def first(key: str):
        return next((sb[key] for sb in blocks if key in sb), None)

    # A `false` in the user's own settings holds over a project's `true`.
    enabled = first("enabled") is True and user.get("enabled") is not False
    retry_closed = first("allowUnsandboxedCommands") is False
    # Excluded commands run outside the sandbox, and the lists add up across files.
    excluded = any(sb.get("excludedCommands") for sb in blocks)
    strict = enabled and retry_closed and not excluded
    open_by = "" if strict or not enabled else ("excluded" if retry_closed else "retry")
    return {"enabled": enabled, "strict": strict, "why": "", "open": open_by}


def wanted(root: Path, strict: bool, allow_write: list[str]) -> dict:
    """The block the kit's policy file asks for. Raises ValueError on a bad policy."""
    cfg = sandbox_detect._load_config(Path(root))
    for path in allow_write:
        bare = path.rstrip("/")
        if bare in ("", "~") or "*" in path:
            raise ValueError(f"--allow-write {path!r} is too wide: name one directory")
        for denied in cfg["deny_read"]:
            d = denied.rstrip("/")
            if bare == d or bare.startswith(d + "/") or d.startswith(bare + "/"):
                raise ValueError(f"--allow-write {path!r} overlaps the read-denied {denied!r}")
    if "*" in cfg["allowed_domains"]:
        raise ValueError("allowed_domains in .substrate/sandbox.json holds a bare `*`, "
                         "which allows every host")
    block: dict = {"enabled": True, "filesystem": {"denyRead": list(cfg["deny_read"])}}
    if allow_write:
        block["filesystem"]["allowWrite"] = list(allow_write)
    if cfg["network"] == "allowlist" and cfg["allowed_domains"]:
        block["network"] = {"allowedDomains": list(cfg["allowed_domains"])}
    if strict:
        block["allowUnsandboxedCommands"] = False
        block["failIfUnavailable"] = True
    return block


def merge(existing: dict, block: dict) -> dict:
    """`existing` with `block` added. Raises ValueError where the two cannot be
    combined without dropping something the file already holds."""
    out = copy.deepcopy(existing)
    for key, value in block.items():
        if isinstance(value, dict):
            have = out.setdefault(key, {})
            if not isinstance(have, dict):
                raise ValueError(f"sandbox.{key} is not an object")
            for sub, items in value.items():
                got = have.setdefault(sub, [])
                if not isinstance(got, list):
                    raise ValueError(f"sandbox.{key}.{sub} is not a list")
                got.extend(x for x in items if x not in got)
        else:
            out[key] = value
    return out


def _is_strict_profile(root: Path) -> bool:
    raw = safe_read_text(root / ".substrate" / "config", root, max_bytes=1 << 20) or ""
    return substrate_profile(raw) == "strict"


_NOTES = """\
What changes for shell commands once this is on:
  - a write outside this folder and the temp folder fails (add a path with --allow-write)
  - the denyRead paths cannot be read, so `gh` and git over ssh need the unsandboxed
    retry, which asks first (under --strict there is no retry)
  - a host missing from network.allowedDomains asks first, or is refused in a mode
    that cannot ask
File tools, connectors and hooks are not sandboxed; the guard still covers those.
Apply with: ./manage.sh enable host-sandbox --write"""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--plan", action="store_true", help="show the block (default)")
    mode.add_argument("--write", action="store_true", help="merge it into " + LOCAL)
    mode.add_argument("--check", action="store_true", help="exit 1 when the sandbox is off")
    ap.add_argument("--strict", action="store_true",
                    help="close the unsandboxed retry (always on under the strict profile)")
    ap.add_argument("--allow-write", action="append", default=[], metavar="PATH",
                    help="a path outside the project that commands may write (repeatable)")
    ap.add_argument("--root", default=None, help="repository root (default: this repo)")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve() if a.root else repo_root()
    strict = a.strict or _is_strict_profile(root)

    if a.check:
        now = effective(root)
        if now["why"]:
            print(f"host sandbox: cannot tell ({now['why']})")
            return 1
        if not now["enabled"]:
            print("host sandbox: off. ./manage.sh enable host-sandbox --plan")
            return 1
        if strict and not now["strict"]:
            what = ("`excludedCommands` lets some commands run outside it"
                    if now["open"] == "excluded" else "the unsandboxed retry is open")
            print(f"host sandbox: on, but {what} and strict was asked for. "
                  "./manage.sh enable host-sandbox --plan")
            return 1
        print("host sandbox: on" + (" (strict: no unsandboxed retry)" if now["strict"] else ""))
        return 0

    target = root / LOCAL
    raw = safe_read_text(target, root, max_bytes=MAX_BYTES)
    if raw is None and os.path.lexists(target):
        print(f"host sandbox: {LOCAL} is not a plain file inside this repository; "
              "nothing was changed", file=sys.stderr)
        return 2
    try:
        settings = json.loads(raw) if raw is not None else {}
        if not isinstance(settings, dict):
            raise ValueError("it is not a JSON object")
        have = settings.get("sandbox", {})
        if not isinstance(have, dict):
            raise ValueError("its `sandbox` value is not an object")
        merged = merge(have, wanted(root, strict, a.allow_write))
    except ValueError as e:
        print(f"host sandbox: cannot merge into {LOCAL} ({e}); nothing was changed",
              file=sys.stderr)
        return 2

    if not a.write:
        print(f"host sandbox: the `sandbox` block {LOCAL} would hold "
              "(this machine only; Claude Code applies it over .claude/settings.json):")
        print(json.dumps({"sandbox": merged}, indent=2))
        if sys.platform not in ("darwin", "linux"):
            print("Note: Claude Code has no sandbox on this platform; the block would do nothing.")
        print(_NOTES)
        return 0

    if merged == have and raw is not None:
        print(f"host sandbox: {LOCAL} already holds this block.")
        return 0
    settings["sandbox"] = merged
    try:
        safe_atomic_write(target, json.dumps(settings, indent=2) + "\n", root,
                          tmp_prefix=".hsb-", make_parents=True)
    except OSError as e:
        print(f"host sandbox: not written ({e})", file=sys.stderr)
        return 2
    print(f"host sandbox: on in {LOCAL}" + (" (strict)" if strict else "")
          + ". The next shell command in this project runs sandboxed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
