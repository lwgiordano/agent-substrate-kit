#!/usr/bin/env python3
"""Take the kit's current instruction text into AGENTS.md, keeping the project's part.

AGENTS.md has two parts. Everything above the line
`## Project-specific instructions` is the kit's text; that line and everything
after it belong to the project. An upgrade never overwrites AGENTS.md, so the
kit's text there stays as old as the install. Each install and upgrade also
writes the kit's current text to `.substrate/AGENTS.md.kit`; this tool swaps
the kit part of AGENTS.md for the kit part of that copy.

    agent_instructions.py [--plan]   show the change; write nothing (default)
    agent_instructions.py --write    apply it; the old file is kept at
                                     .substrate/AGENTS.md.previous, or at
                                     .previous.2, .3 ... when an earlier backup
                                     is already there: none is overwritten
    agent_instructions.py --check    exit 0 current, 1 behind, 2 cannot tell

A line the project added above its own section is part of the kit's text as far
as this tool can tell, and `--write` drops it. `--plan` shows it as a removed
line: move it below the heading first.

The kit copy is as writable as AGENTS.md itself, so it is no more trusted:
`--plan` is the review, and `--write` prints how many lines went and came.

Stdlib only. Reads and writes go through the leaf-checked helpers, so a linked
AGENTS.md is refused, not followed.
"""
from __future__ import annotations

import argparse
import difflib
import os
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _doc_common import repo_root, safe_atomic_write, safe_read_bytes  # noqa: E402

HEADING = "## Project-specific instructions"
TARGET = "AGENTS.md"
KIT_COPY = ".substrate/AGENTS.md.kit"
PREVIOUS = ".substrate/AGENTS.md.previous"
MAX_BACKUPS = 20
MAX_BYTES = 1 << 20
# AGENTS.md loads every turn. Past this many estimated tokens (bytes / 4) the
# doctor and `context-report --budget` warn. The kit's own part stays 500 under
# it (a test holds that), so the rest is the project's to spend.
TOKEN_BUDGET = 1500

_WHY = {
    "unreadable": f"{TARGET} is missing or is not a plain file inside this repository",
    "no-kit-copy": (f"{KIT_COPY} is missing: ./manage.sh upgrade writes it "
                    "(an install older than this tool has none yet)"),
    "no-heading": (f"{TARGET} has no line `{HEADING}`, so the kit's text cannot be told "
                   "from the project's; nothing was changed"),
    "bad-kit-copy": (f"{KIT_COPY} has no line `{HEADING}`: ./manage.sh upgrade "
                     "writes a whole one"),
    "not-utf8": (f"{TARGET} or {KIT_COPY} holds bytes that are not UTF-8; rewriting "
                 "would alter them, so nothing was changed"),
}


def split(text: str) -> tuple[str, str] | None:
    """(kit part, project part), cut at the first line that is exactly the heading."""
    pos = 0
    for line in text.splitlines(keepends=True):
        if line.rstrip("\r\n") == HEADING:
            return text[:pos], text[pos:]
        pos += len(line)
    return None


def _text(root: Path, rel: str) -> str | None | bool:
    """The file's exact text; None when absent or not a plain file here; False
    when its bytes are not UTF-8 (a lossy decode would rewrite them on the way out)."""
    raw = safe_read_bytes(root / rel, root, max_bytes=MAX_BYTES)
    if raw is None:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return False


def _load(root: Path) -> tuple[str, str | None, str | None]:
    """(state, current AGENTS.md text, merged text). State is one of: current,
    behind, unreadable, no-kit-copy, no-heading, bad-kit-copy, not-utf8."""
    mine = _text(root, TARGET)
    if mine is None:
        return "unreadable", None, None
    kit = _text(root, KIT_COPY)
    if mine is False or kit is False:
        return "not-utf8", None, None
    if kit is None:
        return "no-kit-copy", mine, None
    kit_parts = split(kit)
    if kit_parts is None:
        return "bad-kit-copy", mine, None
    my_parts = split(mine)
    if my_parts is None:
        return "no-heading", mine, None
    kit_part = kit_parts[0]
    if "\r\n" in mine:  # a file kept with Windows line endings stays that way
        kit_part = kit_part.replace("\r\n", "\n").replace("\n", "\r\n")
    merged = kit_part + my_parts[1]
    return ("current" if merged == mine else "behind"), mine, merged


def status(root: Path) -> str:
    return _load(Path(root))[0]


def _tokens(text: str) -> int:
    return len(text.encode("utf-8")) // 4


def warnings(root: Path) -> list[str]:
    """What the doctor says about AGENTS.md: older kit text, and size."""
    state, mine, _ = _load(Path(root))
    out = []
    if state == "behind":
        out.append(f"{TARGET} carries older kit text: ./manage.sh instructions --plan")
    if mine is not None and _tokens(mine) > TOKEN_BUDGET:
        out.append(f"{TARGET} is ~{_tokens(mine)} tokens and loads every turn; "
                   f"keep it under ~{TOKEN_BUDGET} (move detail to docs/knowledge/)")
    return out


def _changed(old: str, new: str) -> tuple[int, int]:
    """(lines removed, lines added)."""
    ops = [d[0] for d in difflib.ndiff(old.splitlines(), new.splitlines())]
    return ops.count("-"), ops.count("+")


def _diff(old: str, new: str) -> str:
    return "".join(difflib.unified_diff(
        old.splitlines(keepends=True), new.splitlines(keepends=True),
        fromfile=f"{TARGET} (now)", tofile=f"{TARGET} (with the kit's current text)"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--plan", action="store_true", help="show the change (default)")
    mode.add_argument("--write", action="store_true", help="apply the change")
    mode.add_argument("--check", action="store_true", help="exit 1 when behind")
    ap.add_argument("--root", default=None, help="repository root (default: this repo)")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve() if a.root else repo_root()

    state, mine, merged = _load(root)
    if state in _WHY:
        print(f"instructions: {_WHY[state]}", file=sys.stderr)
        return 2
    assert mine is not None and merged is not None
    if state == "current":
        print(f"instructions: {TARGET} carries the kit's current text.")
        return 0
    if a.check:
        print(f"instructions: {TARGET} carries older kit text "
              f"(~{_tokens(mine)} tokens now, ~{_tokens(merged)} with the current text): "
              "./manage.sh instructions --plan")
        return 1
    if not a.write:
        sys.stdout.write(_diff(mine, merged))
        print(f"\ninstructions: ~{_tokens(mine)} tokens now, ~{_tokens(merged)} after. "
              f"Everything from `{HEADING}` down is kept as it is.\n"
              "A removed line you wrote yourself is dropped by --write: move it below "
              "that heading first.\n"
              "Apply with: ./manage.sh instructions --write")
        return 0
    try:
        kept = _backup_slot(root, mine)
        if kept is None:
            raise OSError(f"{MAX_BACKUPS} earlier backups are in the way; remove some of "
                          f"{PREVIOUS}*")
        safe_atomic_write(root / kept, mine, root, tmp_prefix=".instr-prev-")
        safe_atomic_write(root / TARGET, merged, root, tmp_prefix=".instr-")
    except OSError as e:
        print(f"instructions: not written ({e})", file=sys.stderr)
        return 2
    gone, came = _changed(mine, merged)
    print(f"instructions: {TARGET} now carries the kit's current text: "
          f"{gone} lines removed, {came} added "
          f"(~{_tokens(mine)} -> ~{_tokens(merged)} tokens). Old file: {kept}")
    return 0


def _backup_slot(root: Path, text: str) -> str | None:
    """Where the outgoing AGENTS.md is kept: PREVIOUS, or PREVIOUS.2, .3 and so on
    when an earlier backup with other content already has that name. A second
    update must not destroy the first backup: it can hold the only copy of the
    lines a project wrote above the heading. A slot that already holds this
    exact text is used again. A slot that is a link is not a backup: the write
    replaces the link and never follows it. Anything else that is there and
    cannot be read as a plain file (a file with a second hard link, one over
    the size cap, a folder) may still be someone's data, so it is left alone
    and the next slot is tried. None when every slot is taken."""
    want = text.encode("utf-8")
    for n in range(1, MAX_BACKUPS + 1):
        rel = PREVIOUS if n == 1 else f"{PREVIOUS}.{n}"
        slot = root / rel
        held = safe_read_bytes(slot, root, max_bytes=MAX_BYTES)
        if held == want:
            return rel
        if held is None and (os.path.islink(slot) or not os.path.lexists(slot)):
            return rel
    return None


if __name__ == "__main__":
    sys.exit(main())
