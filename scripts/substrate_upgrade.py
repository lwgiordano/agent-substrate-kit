#!/usr/bin/env python3
"""In-place substrate upgrade engine (v3.7.14, installer/upgrade Phase 1b).

`./manage.sh upgrade --from <signed-zip|dir> [--plan|--write] [--force] [--allow-unverified]`

Flow (fail-closed):
  1. VERIFY the source. A .zip is verified with scripts/verify_release.py against the repo's
     trusted minisign key BEFORE anything is read from it (skip only with --allow-unverified,
     which warns loudly — for a local dir or a deliberately unsigned build).
  2. DRIFT-GATE. Machinery files whose local hash no longer matches the .substrate/install.json
     baseline are "drifted" (someone edited a substrate-owned file). --write refuses to clobber
     them unless --force.
  3. APPLY (via the NEW kit's own bootstrap.sh --force — the real, correct renderer) wrapped in
     BACKUP -> force -> RESTORE of the user-content set, so machinery refreshes while AGENTS.md,
     CLAUDE.md, pyproject.toml, .substrate/config, the required_* LOCKS, sandbox.json and the docs
     narrative are never clobbered. Project (non-substrate) files are never touched at all.
  4. RE-RECORD .substrate/install.json (new version/commit + fresh hashes).

--plan (default) mutates nothing: it verifies, shows the version delta, drift, and the
preserve list. Managed-region merge of AGENTS.md/CLAUDE.md is deferred to Phase 3 (Copier);
1b preserves those files whole.
"""
from __future__ import annotations

import argparse
import ast
import functools
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import NamedTuple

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
    from _doc_common import safe_atomic_write as _safe_atomic_write
except Exception:  # pragma: no cover - stripped install
    def _safe_atomic_write(*a, **k):
        raise OSError("safe_atomic_write unavailable — refusing an unguarded write")

try:
    from _doc_common import refuse_linked_leaf as _refuse_linked_leaf
except Exception:  # pragma: no cover - stripped install
    def _refuse_linked_leaf(path):
        return "guard unavailable"

try:
    from _doc_common import safe_read_bytes as _safe_read_bytes
except Exception:  # pragma: no cover - stripped install
    def _safe_read_bytes(path, root=None, max_bytes=None, tail_bytes=None):
        return None
from _doc_common import read_lock as _dc_read_lock  # noqa: E402


def _load_verify(root: Path | None = None):
    """Import the multi-backend verifier LAZILY, only when a source is actually being verified
    (v3.8.23 / upgrade:32). A module-level `from _verify_backends import verify` executed that
    sibling at interpreter start — before argument parsing, before source verification, and before
    the drift gate could refuse — so `upgrade --plan` on a repo with a locally-modified
    `_verify_backends.py` ran the modification even when the source was then REJECTED. Deferring it
    means the rejection paths (unverified directory source, bad args, drift refusal in --plan) never
    execute it.

    v3.8.24 (upgrade:209): deferral alone still let a MODIFIED verifier approve an unsigned zip —
    a `verify()` stubbed to return rc=0 made an unsigned source print "verified". Verification is
    the trust anchor for the source, so before importing it we require the helper to match the drift
    baseline whenever the engine is running FROM the target tree (the only case where the baseline
    describes this file) and the baseline vouches for it. A mismatch aborts instead of trusting a
    tampered verifier. Honest limits: the baseline is itself agent-writable (see the documented
    limitation for upgrade:220), and running the TARGET's `scripts/substrate_upgrade.py` is already
    trusted-by-execution — an attacker who edits BOTH the helper and the baseline (or the engine
    itself) is outside what any in-process check can catch; the real anchors are the signed release
    and the remote trusted-base freeze."""
    eng = Path(__file__).resolve().parent
    if root is not None:
        try:
            same_tree = eng == (root / "scripts").resolve()
        except Exception:
            same_tree = False
        if same_tree:
            # v3.8.25 (upgrade:63 + _verify_backends:29): pin the verifier's whole DEPENDENCY
            # CLOSURE, and FAIL CLOSED when the baseline cannot vouch for it. v3.8.24 pinned only
            # the wrapper and skipped the check whenever the owned-map entry was missing/non-string
            # — so deleting one entry (or poisoning `_minisign.py`, which the wrapper imports)
            # restored a fully-trusted forged verification. A trust anchor may not fail open.
            _b = _load_install_json(root)
            _owned = (_b.get("owned_file_sha256") or {}) if _b else {}
            for _name in _VERIFIER_CLOSURE:
                _rel = f"scripts/{_name}"
                _want = _owned.get(_rel)
                if not isinstance(_want, str):
                    raise SystemExit(
                        f"upgrade: refusing — the drift baseline does not vouch for {_rel}, so "
                        "source verification cannot be trusted (a missing/!str owned-map entry is "
                        "NOT a pass). Re-install the kit to rebuild the baseline, or re-run with "
                        "--allow-unverified to skip verification explicitly.")
                try:
                    _got = _sha256(eng / _name)
                except Exception as e:
                    raise SystemExit(f"upgrade: refusing — cannot hash {_rel} to check it against "
                                     f"the drift baseline: {e}")
                if _got is None:
                    raise SystemExit(
                        f"upgrade: refusing — {_rel} is missing or is an unsafe leaf "
                        "(symlink/hard link/FIFO), so it cannot be checked against the "
                        "drift baseline.")
                if _got != _want:
                    raise SystemExit(
                        f"upgrade: refusing — {_rel} does not match the drift baseline, so source "
                        "verification cannot be trusted. Restore it (re-install the kit) or, if "
                        "you intend to skip verification entirely, re-run with --allow-unverified.")
    # Execute the EXACT BYTES we just hashed (v3.8.25 / upgrade:79). A normal `import` consults
    # `__pycache__`, and a PEP 552 UNCHECKED hash-based .pyc is used WITHOUT validating it against
    # the source — so hash-pinning the .py while importing normally verified bytes Python never
    # ran. `__pycache__` is gitignored, so neither the drift gate nor the memory signature covered
    # it. Compiling the source ourselves closes the gap: hash-then-execute the same bytes.
    # `_minisign` is pre-loaded the same way so the wrapper's `from _minisign import ...` binds our
    # trusted module instead of re-entering the import machinery (and its pyc).
    _saved = list(sys.path)
    _saved_mods = {n: sys.modules.get(n) for n in ("_minisign", "_verify_backends")}
    try:
        sys.path.insert(0, str(eng))
        mod = None
        for _name in _VERIFIER_CLOSURE:
            mod = _exec_module_from_source(eng / _name)
        return mod.verify
    finally:
        sys.path[:] = _saved
        # Restore sys.modules so these trusted-but-privately-loaded modules do not linger under
        # common names for a later in-process importer (v3.8.25 auditor). The returned `verify`
        # keeps working: its globals reference the still-live module dict.
        for _n, _prev in _saved_mods.items():
            if _prev is None:
                sys.modules.pop(_n, None)
            else:
                sys.modules[_n] = _prev


# The verifier's dependency closure, in import order: `_minisign` first so it is already in
# sys.modules when `_verify_backends` does `from _minisign import ...`.
_VERIFIER_CLOSURE = ("_minisign.py", "_verify_backends.py")


def _exec_module_from_source(path: Path):
    """Compile and execute a module from its SOURCE BYTES, bypassing the bytecode cache entirely,
    and register it in sys.modules under its stem so sibling imports bind to it (v3.8.25)."""
    name = path.stem
    # v3.8.47 (round-30 P2, found by the sweep): this COMPILES AND EXECUTES
    # the bytes it reads. Reading code to run through an unguarded path is
    # the highest-value instance of this class in the kit — a symlinked or
    # hard-linked engine module would execute outside bytes with the
    # upgrader's privileges.
    _src = _safe_read_bytes(path, max_bytes=None)
    if _src is None:
        raise OSError(f"refusing to execute a module from an unsafe or "
                      f"unreadable source: {path}")
    code = compile(_src, str(path), "exec")
    mod = types.ModuleType(name)
    mod.__file__ = str(path)
    sys.modules[name] = mod
    exec(code, mod.__dict__)
    return mod

# User-content / operator-owned surfaces: NEVER overwritten by an upgrade (backed up
# then restored around the bootstrap --force). Includes the required_* LOCKS so an
# upgrade can never silently lower a profile/sandbox/remote requirement.
PRESERVE_FILES = [
    "AGENTS.md", "CLAUDE.md", "GEMINI.md", "pyproject.toml",
    ".substrate/config", ".substrate/required_profile", ".substrate/required_sandbox",
    ".substrate/required_remote_governance", ".substrate/sandbox.json",
    ".github/dependabot.yml",
    "docs/ARCHITECTURE.md", "docs/INTENT.md", "docs/HISTORY.md", "docs/REJECTED.md",
    "docs/README.md",
    # v3.9.1: the bus is append-only project coordination state like HISTORY. It was
    # baselined but not preserved, so every consumer whose bus had grown saw its
    # upgrade refuse on "locally modified" drift.
    "AGENT_BUS.md",
    # v3.9.1: the project's own fixtures, loaded by the substrate-owned conftest.py.
    "tests/conftest_project.py",
    # v3.15.10: a starting text the project fills in (whom to write to, how to
    # contribute). They were outside the baseline, so a change to one was never
    # drift, and every upgrade put the starting text back without a word.
    *(_PROJECT_DOCS := ("SECURITY.md", "CONTRIBUTING.md", ".github/pull_request_template.md")),
]
PRESERVE_DIRS = ["design-system", "docs/decisions", "docs/postmortems"]
# Those of them that hold the answers to an install's options: the installer sets these itself.
_ANSWERS = (".substrate/config", ".substrate/required_profile", ".substrate/required_sandbox",
            ".substrate/required_remote_governance")

# Never drift-check the provenance file itself — it is rewritten every upgrade and is
# excluded from its own baseline (see write_install_json._BASELINE_EXCLUDE). v3.7.16 P1.
#
# v3.15.2: nor the three files the render never overwrites. `.gitignore` and
# `.gitattributes` are appended to, by the install, by the vault and by anyone
# who adds a line. `.claude/settings.local.json` is the machine's own: Claude Code
# writes it each time a permission is saved, and the kit only merges its sandbox
# block in. All three were hash-baselined, so the first ordinary change to one
# refused every later upgrade as "locally-modified machinery". A change to them
# is not something a render can lose. write_install_json no longer hashes them;
# they are listed here as well because an older baseline still holds their hashes.
_RESERVED = (".substrate/",)
APPENDED_TO = (".gitignore", ".gitattributes")
NEVER_OVERWRITTEN = (*APPENDED_TO, ".claude/settings.local.json")
_DRIFT_EXCLUDE = {".substrate/install.json", *NEVER_OVERWRITTEN}

def _retired_knowledge_baseline_entry(rel: str, coverage: set[str] | None) -> bool:
    """Whether NEW-kit ownership retires an old recursive knowledge entry.

    Coverage comes from the selected kit's canonical provenance writer. None is
    fail-closed: if that trusted calculation cannot run, no old entry is retired.
    Restricting migration to the intentionally mixed knowledge directory avoids
    treating unrelated inventory mistakes as authorization to ignore drift.
    """
    return (
        coverage is not None
        and rel.startswith("docs/knowledge/")
        and rel not in coverage
    )


KIT_VERSION_DIR = ".substrate/kit-version"


def _preserved(rel: str) -> bool:
    """Whether an upgrade keeps this path as it is, whatever it holds."""
    return rel in PRESERVE_FILES or any(rel.startswith(d + "/") for d in PRESERVE_DIRS)


def _claimable(rel: str) -> bool:
    """Whether a path may be the project's at all. The record is a file an agent
    can write, and a path in it is a file an upgrade will not restore, so the
    reserved ones cannot be claimed (write_install_json holds the same rule)."""
    parts = rel.split("/")
    return bool(rel) and not rel.startswith("/") and "\\" not in rel \
        and not any(p in ("", ".", "..") for p in parts) \
        and parts[0] not in ("scripts", ".substrate", ".git") and rel != "manage.sh"


def _would_replace(kit: Path):
    """A test for "the render would overwrite or delete this path"."""
    exact = _kit_overwrite_set(kit)
    dirs = tuple(d + "/" for d in _kit_replaced_dirs(kit))
    return lambda rel: rel in exact or rel.startswith(dirs)


def _tree(root: Path, commit: str) -> set[str]:
    """The files (from `root`) in one commit. Empty when git cannot say."""
    return {x for x in _git_out(root, "ls-tree", "-r", "-z", "--name-only", commit).split("\0") if x}


# Files only the kit has. The oldest commit that added one is the one that brought it in:
# `.substrate/` alone dated it too late when the kit was committed in parts.
_KIT_MARKS = (".substrate/config", ".substrate/required_profile", "scripts/check_agent_harness.py",
              ".claude/skills/self-audit/SKILL.md", ".claude/agents/harness-auditor.md",
              "docs/blind-spot-checklists/regex.md")


def _git_out(root: Path, *args: str) -> str:
    """What git printed, or "" when it failed."""
    r = _run(["git", *args], cwd=root)
    return r.stdout.strip() if r.returncode == 0 else ""


def _before_the_kit(root: Path) -> tuple[str, bool]:
    """(the commit just before the one that brought the kit in, whether git holds the
    whole history). The commit is "" when there is none."""
    commits = _git_out(root, "log", "--diff-filter=A", "--format=%H", "--", *_KIT_MARKS).split()
    if not commits:                     # never committed: the last commit is from before it
        return _git_out(root, "rev-parse", "--verify", "--quiet", "HEAD"), True
    before = _git_out(root, "rev-parse", "--verify", "--quiet", commits[-1] + "^")
    return before, bool(before) or _git_out(root, "rev-parse", "--is-shallow-repository") != "true"


class _Theirs(NamedTuple):
    """Whose the files are that both the project and the kit ship."""
    mine: list[str]             # the project's own, never replaced
    replaced: dict[str, str]    # were the project's and hold the kit's text; the commit with theirs
    known: str                  # "recorded" | "git" | "by text" | "partial history"
    changed: list[str]          # the kit's, changed here, whatever the record says of them


def _blobs(repo: Path, ids) -> dict[str, bytes]:
    """The text of many blobs, from one git process."""
    ids = sorted({i for i in ids if i.strip("0")})
    if not ids:
        return {}
    r = subprocess.run(["git", "cat-file", "--batch"], cwd=repo, capture_output=True,
                       input="".join(i + "\n" for i in ids).encode())
    out, at = {}, 0
    for i in ids:
        head, nl, _ = r.stdout[at:at + 200].partition(b"\n")
        parts = head.split()
        if not nl or len(parts) != 3:       # "<id> missing": a clone without that text
            at += len(head) + 1
            continue
        start = at + len(head) + 1
        out[i] = r.stdout[start:start + int(parts[2])]
        at = start + int(parts[2]) + 1
    return out


def _versions(repo: Path, paths, *revs: str) -> dict[str, list[tuple[str, str]]]:
    """Each path's committed versions, oldest first, as (commit, blob). A deletion clears
    what came before it: a file that was gone when the kit came was not the kit's to replace.
    `-m` is for the versions a log of one file leaves out: those on a branch whose side of a
    merge was not taken, and those a merge made. v3.14.0 shipped one that a merge had made."""
    out: dict[str, list[tuple[str, str]]] = {}
    if not paths:
        return out
    r = _run(["git", "log", "--topo-order", "--reverse", "--format=%x01%H", "--raw", "-z", "--no-abbrev",
              "--no-renames", "-m", "--relative", *(revs or ("HEAD",)), "--",
              *(f":(literal){x}" for x in sorted(paths))], cwd=repo)
    commit, words = "", iter(r.stdout.split("\0") if r.returncode == 0 else [])
    for w in words:
        w = w.strip("\n")
        if w.startswith("\x01"):
            commit = w[1:]
        elif w.startswith(":"):
            path, blob = next(words, ""), w.split()[3]
            if blob.strip("0"):
                out.setdefault(path, []).append((commit, blob))
            else:
                out.pop(path, None)
    return out


def _lines(text: bytes) -> set[bytes]:
    return {ln.strip() for ln in text.splitlines()} - {b""}


# What the installer fills in, and with what. `${{ x }}` is GitHub's.
_FILLS = {b"RUN_PREFIX": rb"(?:uv run|poetry run)?", b"PY": rb"\.substrate/venv/bin/python",
          b"PROJECT_SLUG": rb"[a-z0-9._-]+", b"WORKFLOW": rb"[a-z]+", b"UI_ENABLED": rb"(?:yes|no)",
          b"RUNNER": rb"[a-z]+", b"PROFILE": rb"[a-z]+", b"LANG": rb"[a-z]+"}
_BLANK = re.compile(rb"\{\{([A-Z_]+)\}\}")
_BLOCK = re.compile(rb"\s*# (>>>|<<<) \S+$")      # around what only some profiles or languages get


def _solid(text: bytes) -> list[bytes]:
    """The lines that are not empty, without the space at their ends: what a checkout with
    CRLF or a hook that trims a file changes is not a change."""
    return [ln for ln in (x.rstrip() for x in text.splitlines()) if ln]


def _is_render_of(source: bytes, text: bytes) -> bool:
    """Whether `text` is what the installer makes of `source`: its lines, in their order and as
    far in as they were. The same lines in another order are another program, and a guard with
    `return 0` said once more, higher up, passed for the kit's (v3.15.10)."""
    if source == text:
        return True
    want, has = _solid(source), _solid(text)
    if not any(_BLANK.search(ln) or _BLOCK.match(ln) for ln in want):
        return want == has
    form = []
    for ln in want:
        block = _BLOCK.match(ln)
        if block:
            form.append(b"(?:" if block[1] == b">>>" else b")?")
            continue
        parts = _BLANK.split(ln)            # text, name, text, name, text
        form.append(b"".join(_FILLS.get(x, rb"[^\n]*") if k % 2 else re.escape(x)
                             for k, x in enumerate(parts)) + rb"[ \t]*\n")
    try:
        return re.fullmatch(b"".join(form), b"".join(ln + b"\n" for ln in has)) is not None
    except re.error:                        # a block that is not closed
        return False


# The one doc the installer makes up: a date, and the names in scripts/.
_MADE_UP = {"docs/knowledge/00_substrate.md": re.compile(
    rb"---\npurpose: Universal Agent Substrate Kit v3 files installed in this repo\.\nlast_human_reviewed: [0-9-]+\n"
    rb"covers:\n(?:  - scripts/[^\n]+\n)+---\n\n# Substrate\n\n"
    rb"This document covers the installed AI/self-audit substrate scripts\.\n")}


class _KitTexts:
    """What the kit has ever written at a path.

    With the kit's own Git history at hand (`exact`) a text is compared with every version of
    its source. Without it (a release archive, a shallow clone) only the version at hand can be
    asked, and a text counts as the kit's if one in three of its lines is from there."""

    def __init__(self, kit: Path, commit, version=None) -> None:
        """`commit` and `version` say what was installed. An install from an unpacked archive
        knows no commit: then the version has to be one this history has had."""
        self.kit, self.sources, self.past, self.revs = kit, _kit_sources(kit), {}, ()
        if _git_out(kit, "rev-parse", "--show-toplevel") == str(kit.resolve()) \
                and _git_out(kit, "rev-parse", "--is-shallow-repository") == "false":
            if isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{7,40}", commit):
                if _git_out(kit, "rev-parse", "--verify", "--quiet", commit + "^{commit}"):
                    self.revs = ("HEAD", commit)
            elif isinstance(version, str) and version.encode() in {
                    was.strip() for was in self._all_of(kit / "VERSION")}:
                self.revs = ("HEAD",)
        self.exact = bool(self.revs)
        self.installed = (commit, version)

    def _all_of(self, *sources: Path) -> list[bytes]:
        """Every text the first of `sources` ever had. The rest are read in the same go."""
        new = {s.relative_to(self.kit).as_posix(): s for s in sources if s not in self.past}
        if new:
            seen = _versions(self.kit, new, *self.revs)
            texts = _blobs(self.kit, [b for past in seen.values() for _, b in past])
            self.past.update({s: [texts[b] for _, b in seen.get(rel, []) if b in texts] for rel, s in new.items()})
        return self.past[sources[0]]

    def share(self, rel: str, text: bytes) -> float:
        """How much of a text is lines of the kit's version of today. Lines of 20 characters
        or more, if it has any: `runs-on: ubuntu-latest` and the like are in every project's.
        Measured on installs of v3.7.19, v3.7.24, v3.10.1, v3.11.0 and v3.15.9: what the kit
        wrote then has half or more of them today."""
        source = self.sources.get(rel)
        now = source and _safe_read_bytes(source, self.kit, max_bytes=8 << 20)
        lines = _lines(text)
        lines = {ln for ln in lines if len(ln) >= 20} or lines
        return len(lines & _lines(now)) / len(lines) if now and lines else 0.0

    def holds(self, names, root: Path) -> set[str]:
        """Those of `names` that hold what the kit writes there today, or what the version that is
        installed wrote. An older version's text is a change: it may be from before a fix. So is
        a file that only some profiles get whole: which it should be, this cannot tell."""
        asked = {rel: self.sources[rel] for rel in names if self.sources.get(rel)}
        then = self._installed(set(asked.values()))
        out = {rel for rel, form in _MADE_UP.items() if rel in names
               and form.fullmatch(_safe_read_bytes(root / rel, root, max_bytes=8 << 20) or b"")}
        for rel, source in asked.items():
            text = _safe_read_bytes(root / rel, root, max_bytes=8 << 20)
            now = _safe_read_bytes(source, self.kit, max_bytes=8 << 20)
            if text is not None and any(
                    _is_render_of(was, text) and not any(map(_BLOCK.match, was.splitlines()))
                    for was in (*([now] if now is not None else []), *then.get(source, []))):
                out.add(rel)
        return out

    def _installed(self, sources: set[Path]) -> dict[Path, list[bytes]]:
        """What the installed version has at each of `sources`. An install from an archive has
        "none" for its commit, and its number: then it is each commit that set that number."""
        if not self.exact or not sources:
            return {}
        commit, version = self.installed
        if not re.fullmatch(r"[0-9a-f]{7,40}", str(commit)):
            seen = _versions(self.kit, ["VERSION"], *self.revs).get("VERSION", [])
            texts = _blobs(self.kit, [b for _, b in seen])
            commits = [c for c, b in seen if texts.get(b, b"").strip() == str(version).encode()]
        else:
            commits = [commit]
        blobs: dict[Path, set[str]] = {}
        for c in commits:
            for entry in _git_out(self.kit, "ls-tree", "-r", "-z", c).split("\0"):
                head, _, path = entry.partition("\t")
                if path and self.kit / path in sources:
                    blobs.setdefault(self.kit / path, set()).add(head.split()[2])
        texts = _blobs(self.kit, {b for ids in blobs.values() for b in ids})
        return {src: [texts[b] for b in ids if b in texts] for src, ids in blobs.items()}

    def wrote(self, rel: str, text: bytes) -> bool:
        """Whether a text is one the kit wrote at that path."""
        if rel not in self.sources:         # in a folder the kit replaces, and never a file of the kit's
            return False
        source = self.sources[rel]
        if source is None:                  # the installer makes it up as it goes: nothing to compare
            return True
        now = _safe_read_bytes(source, self.kit, max_bytes=8 << 20)
        if now is not None and _is_render_of(now, text):
            return True
        if not self.exact:
            return 3 * self.share(rel, text) >= 1
        return any(_is_render_of(was, text) for was in self._all_of(source))


def _unfinished(root: Path) -> set[str]:
    """What an install or an upgrade that was stopped had written and nobody changed since.
    bootstrap.sh names each file in `.substrate/.installing` before it writes it, with the Git
    hash of the text, or `-` for one it makes up as it goes: that one is told by its date."""
    mark = root / ".substrate" / ".installing"
    text = _safe_read_text(mark, root, max_bytes=1 << 20)
    if not text:
        return set()
    out, lines = set(), [ln for ln in text.split("\n")[1:] if ln]
    for ln in lines:
        of, _, rel = ln.partition(" ")
        data = _safe_read_bytes(root / rel, root, max_bytes=8 << 20) if rel and of != "~" else None
        if data is None:
            continue
        if of == "-":
            same = ln == lines[-1] or (root / rel).stat().st_mtime_ns <= mark.stat().st_mtime_ns
        else:
            how = hashlib.sha256 if len(of) == 64 else lambda b: hashlib.sha1(b, usedforsecurity=False)
            same = how(b"blob %d\0" % len(data) + data).hexdigest() == of
        if same:
            out.add(rel)
    return out


def _project_files(root: Path, baseline: dict | None, kit: Path, asked=()) -> _Theirs:
    """Whose each file is that is here and that a render of `kit` would replace.

    A record of v3.15.10 or later names the project's files and what the kit wrote. Then only
    the files it names nowhere are a question (a path the kit ships from this version on), and
    those in `asked` (`--keep`). For an older one, or one that says it is not settled, all are.
    It hashed the kit's whole folders, whoever the files were by, so the hash says only that a
    file is as it was at the last install or upgrade. The answer is in the file's history:
      Its first version is not one the kit wrote: it was the project's. It still is while no
      later version is the kit's, or when it holds one of the project's again. Holding the
      kit's text it was `replaced`; anything else is a changed file of the kit's.
      Its first version is the kit's: it is the kit's, and what is not the kit's text is a
      change, also when running the installer again had put that change on record.
      It has no history: its text decides.
    "It was the project's" is certain for a file that was there before the kit. A first version
    from after it may be a changed file of the kit's: nobody committed the kit's own. So then the
    text has to be one with little of the kit's in it, and the record may not say otherwise."""
    replaces, kits = _would_replace(kit), _KitTexts(
        kit, (baseline or {}).get("kit_commit"), (baseline or {}).get("kit_version"))
    preserved = set(PRESERVE_FILES) - set(_PROJECT_DOCS)    # an upgrade did replace the three documents
    owned = (baseline or {}).get("owned_file_sha256")
    owned = owned if isinstance(owned, dict) else {}
    recorded = (baseline or {}).get("project_files")
    settled = isinstance(recorded, list) and not (baseline or {}).get("project_files_unsettled")
    beside = (baseline or {}).get("kit_version_sha256")
    beside = beside if isinstance(beside, dict) else {}
    mine: set[str] = set()
    for rel in {r for r in recorded or [] if isinstance(r, str)} if isinstance(recorded, list) else ():
        if not _claimable(rel) or not (root / rel).is_file() or (root / rel).is_symlink():
            continue
        if isinstance(beside.get(rel), str) and beside[rel] == _sha256(root / rel, root):
            owned[rel] = beside[rel]        # its owner took the kit's version: the kit's now
        else:
            mine.add(rel)
    here = set()
    for rel in _kit_overwrite_set(kit) | {p.relative_to(root).as_posix() for d in _kit_replaced_dirs(kit)
                                         if (root / d).is_dir() and not (root / d).is_symlink()
                                         for p in (root / d).rglob("*")
                                         if not _SYMLINK_SCAN_SKIP & set(p.relative_to(root).parts)}:
        if _claimable(rel) and replaces(rel) and not any(rel.startswith(d + "/") for d in PRESERVE_DIRS) \
                and (root / rel).is_file() and not (root / rel).is_symlink():
            here.add(rel)
    here -= mine
    # v3.15.10 took over what an older record said of scripts/, the project's own among them.
    trusted = settled and (baseline or {}).get("kit_version") != "3.15.10"
    if settled:
        here = {rel for rel in here if rel not in owned or rel in asked}
        if not here and trusted:
            return _Theirs(sorted(mine), {}, "recorded", [])
    before, whole = _before_the_kit(root)
    known = "recorded" if settled else "partial history" if not (before or whole) else "git" if kits.exact else "by text"
    early = _tree(root, before) if before else set()
    old = set(_git_out(root, "rev-list", before).split()) if before else set()
    history = _versions(root, here)
    replaced, changed = {}, []
    for rel in sorted(here):
        now = _safe_read_bytes(root / rel, root, max_bytes=8 << 20)
        if now is None:
            continue
        past = history.get(rel, [])
        texts = _blobs(root, [b for _, b in past])
        if any(b not in texts for _, b in past):
            known = "partial history"       # a clone without that file's text cannot say
            continue
        def kits_text(blob: str, rel=rel, texts=texts) -> bool:
            return kits.wrote(rel, texts[blob])
        # The project's versions: those from before the kit, then each until one is the kit's.
        n = sure = max((i + 1 for i, (c, b) in enumerate(past) if c in old
                        and not (kits.exact and kits.sources.get(rel) and kits_text(b))), default=0) \
            if rel in early else 0
        while n < len(past) and not kits_text(past[n][1]):
            n += 1
        if rel in _PROJECT_DOCS:            # a starting text: any text but the kit's is the project's
            n = sure = max((i + 1 for i, (_, b) in enumerate(past) if not kits_text(b)), default=0)
        same = owned.get(rel) == hashlib.sha256(now).hexdigest()
        little = 2 * kits.share(rel, now) < 1       # of the kit's is in it
        if n and rel in preserved:          # no upgrade ever replaced one
            mine.add(rel)
        elif n:
            own = {x for _, b in past[:n] for x in (texts[b], texts[b].replace(b"\n", b"\r\n"))}
            as_recorded = same or rel not in owned or owned[rel] in {hashlib.sha256(x).hexdigest() for x in own}
            if now in own and (sure or (as_recorded and little)):
                mine.add(rel)
            elif kits.wrote(rel, now) and (same or rel not in owned):
                replaced[rel] = past[n - 1][0][:12]
            elif n == len(past) and ((as_recorded or little) if sure else (as_recorded and little)):
                mine.add(rel)
            else:
                changed.append(rel)
        elif past:
            if (same or rel not in owned) and not kits.wrote(rel, now):
                changed.append(rel)
        elif (same or rel not in owned) and not kits.wrote(rel, now):
            # Never committed. It was here at the last install, or nothing knows it: then it is asked about.
            (mine.add if same and little else changed.append)(rel)
    if kits.exact and not trusted:
        # A reserved path is never the project's. All the same it may hold a text of the project's,
        # with a hash on record: an install skipped what was there and then hashed it.
        ours = [rel for rel, src in kits.sources.items() if src and rel.startswith(("scripts/", "manage.sh"))
                and rel in owned and owned[rel] == _sha256(root / rel, root)]
        if ours:
            kits._all_of(*{kits.sources[rel] for rel in ours})
        changed += [rel for rel in ours
                    if not kits.wrote(rel, _safe_read_bytes(root / rel, root, max_bytes=8 << 20) or b"")]
    # A file no render writes over cannot be lost to one, whoever changed it (AGENTS.md).
    return _Theirs(sorted(mine), replaced, known, [rel for rel in changed if not _preserved(rel)])


def _their_manifest(root: Path) -> str:
    """The commit that has the project's own docs/manifest.json, if an install from before
    v3.15.10 put the kit's index in its place."""
    before, _ = _before_the_kit(root)
    text = _git_bytes(root, before, "docs/manifest.json") if before else None
    if not text:
        return ""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        data = None
    return "" if isinstance(data, dict) and {"decisions", "knowledge_docs"} <= set(data) else before[:12]


def _shown(rel: str) -> str:
    """A path as it can be printed: a file name need not be UTF-8, and may hold a newline,
    which would start a line of its own in the plan."""
    text = rel.encode("utf-8", "backslashreplace").decode("utf-8")
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in text)


def _unsure(root: Path, kit: Path, baseline: dict | None, theirs: "_Theirs") -> set[str]:
    """The files a render replaces with another text, where a kit without its history cannot tell
    for certain whose the text is that they hold. Told by its text a short file of the project's
    can pass for the kit's. In scripts/ it is one with little of the kit's in it."""
    if theirs.known != "by text" or (baseline or {}).get("schema") == 2:
        return set()
    out, kits = set(), _KitTexts(kit, None)
    for rel, source in _kit_sources(kit).items():
        now = _safe_read_bytes(root / rel, root, max_bytes=8 << 20) if (root / rel).is_file() else None
        new = source and _safe_read_bytes(source, kit, max_bytes=8 << 20)
        if now is None or new is None or _preserved(rel) or rel.startswith(".substrate/") or _is_render_of(new, now):
            continue
        if _claimable(rel) or 3 * kits.share(rel, now) < 1:
            out.add(rel)
    return out - set(theirs.mine) - set(theirs.changed)


def _not_in_git(root: Path, names: list[str]) -> list[str]:
    """Those of `names` whose text is not the committed one."""
    if not names:
        return []
    r = _run(["git", "status", "--porcelain", "-z", "--untracked-files=all", "--ignored", "--",
              *(f":(literal){n}" for n in names)], cwd=root)
    if r.returncode != 0:
        return names
    said = {rec[3:] for rec in r.stdout.split("\0") if len(rec) > 3}
    return [n for n in names if n in said]


def _git_bytes(root: Path, commit: str, rel: str) -> bytes | None:
    r = subprocess.run(["git", "show", f"{commit}:./{rel}"], cwd=root, capture_output=True)
    return r.stdout if r.returncode == 0 else None


def _bring_back(root: Path, rel: str, commit: str) -> bool:
    """Put back the project's own version of a file a render replaced."""
    data = _git_bytes(root, commit, rel)
    if data is None:
        return False
    _safe_atomic_write(root / rel, data, root=root)
    print(f"  brought back {rel} from commit {commit} (what it held until now is in your last commit)")
    return True


def _run(cmd, cwd=None, env=None):
    # surrogateescape: a file name git prints need not be UTF-8, and one that was not
    # ended the upgrade in a traceback.
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="surrogateescape", env=env)


def _load_install_json(root: Path) -> dict | None:
    p = root / ".substrate" / "install.json"
    if p.is_file():
        try:
            data = json.loads(_safe_read_text(p, root, max_bytes=8 << 20) or "null")
        except Exception:
            return None
        # install.json is agent-writable and drift-EXCLUDED, so a hostile/garbled shape
        # (e.g. a bare JSON string) must not crash the upgrade with an AttributeError when
        # `.get()`/`dict()` are called on it — treat any non-mapping as absent (v3.8.10).
        if not isinstance(data, dict):
            return None
        # Drift protection can only be trusted with a VALID drift map. A MISSING or non-dict
        # owned_file_sha256 makes the baseline UNTRUSTED / ABSENT — so --write requires --force
        # — never a proof of zero drift that would silently overwrite locally-modified owned
        # files (v3.8.13 non-dict; v3.8.14 also the missing/incomplete-key case / P2).
        if not isinstance(data.get("owned_file_sha256"), dict):
            return None
        return data
    return None


def _parse_config_text(text: str) -> dict:
    """Comment-aware, quote-aware parse of .substrate/config TEXT, mirroring
    check_substrate_config (v3.8.9): strips bootstrap's inline `# ...` comments and ONE
    layer of surrounding quotes. The old `.strip('"')` left the comment IN the value, so
    `SUBSTRATE_REMOTE_GOVERNANCE="1"   # ...` parsed to `1"   # ...` and was treated as
    OFF — dropping the trusted-base workflow once live config became the render authority."""
    vals: dict[str, str] = {}
    # Lines split on "\n" only, as the shell loader's `read` does: splitlines()
    # also breaks on VT/FF/NEL/LS/PS (the round-39 parser divergence, v3.10.5).
    for raw in text.split("\n"):
        line = raw
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        line = line.split("  #", 1)[0].rstrip()
        if " #" in line:
            line = line.split(" #", 1)[0].rstrip()
        if not line.startswith("SUBSTRATE_") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        vals[k] = v
    return vals


def _parse_config(root: Path) -> dict:
    try:
        return _parse_config_text(
            _safe_read_text(root / ".substrate" / "config", root, max_bytes=1 << 20) or "")
    except Exception:
        return {}


def _answers_from_vals(vals: dict) -> dict:
    return {
        "profile": vals.get("SUBSTRATE_PROFILE", "standard"),
        "lang": vals.get("SUBSTRATE_LANG", "auto"),
        "runner": vals.get("SUBSTRATE_RUNNER", "auto"),
        "ui": "no", "workflow": "superpowers",
        "sandbox": vals.get("SUBSTRATE_SANDBOX", "0"),
        "remote_governance": vals.get("SUBSTRATE_REMOTE_GOVERNANCE", "0"),
    }


def _answers_from_config(root: Path) -> dict:
    """Answers derived from live .substrate/config (the render authority for every
    config-backed tier). Uses the comment-aware parser above."""
    return _answers_from_vals(_parse_config(root))


def _answers_from_snapshot(auth: dict) -> dict:
    """Answers derived EXCLUSIVELY from an authority snapshot's config bytes (v3.8.13):
    deriving from the SAME snapshot the abort-check compares against closes the gap where
    a concurrent config/lock change between derive-time and snapshot-time yielded stale
    answers accepted as fresh."""
    text = (auth.get("config") or b"").decode("utf-8", "replace")
    return _answers_from_vals(_parse_config_text(text))


def _lock_from_snapshot(auth: dict, name: str) -> str:
    b = auth.get(name)
    return b.decode("utf-8", "replace").strip() if isinstance(b, (bytes, bytearray)) else ""


def _lock_ge(a: str, b: str) -> str:
    """RAISE-only max of two lock values — profile ranks for required_profile, else the
    binary '1' wins over '0'/anything (v3.8.14). Used to reconcile a concurrent raise that
    landed just before the render so the upgrade never LOWERS it."""
    if a in _PROF_RANK and b in _PROF_RANK:
        return a if _PROF_RANK[a] >= _PROF_RANK[b] else b
    if a == "1" or b == "1":
        return "1"
    return a or b


def _profile_alias(ans: dict) -> str:
    base = ans.get("profile") or "standard"
    if str(ans.get("sandbox", "0")) == "1":
        base += "+sandbox"
    if str(ans.get("remote_governance", "0")) == "1":
        base += "+remote"
    return base


def _sha256(p: Path, root: Path | None = None) -> str | None:
    """Guarded hash: None when the leaf is absent or unsafe (link/FIFO/escape).

    v3.8.44 (round-27, surfaced by the gate's new interprocedural pass): this
    was a raw read_bytes() on whatever path it was handed, and every caller
    compares the result to a baseline hash. Hashing OUTSIDE bytes through a
    planted link makes a tampered file compare clean, which is the one thing a
    drift check must not do. None is never equal to a recorded hash, so an
    unreadable leaf now reads as DRIFT rather than as a match.
    """
    import hashlib
    raw = _safe_read_bytes(p, root, max_bytes=None)
    return None if raw is None else hashlib.sha256(raw).hexdigest()


def _resolve_kit(src: Path, root: Path, allow_unverified: bool, tmp: Path) -> tuple[Path, str, str | None]:
    """Return (kit_dir, verify_note, verified_commit). Verifies a .zip against the trusted
    key first; the commit is parsed from the VERIFIED trusted comment (tamper-evident) so a
    .zip install/upgrade records exact provenance even with no .git tree (v3.7.16 P2b)."""
    if src.is_dir():
        if not allow_unverified:
            raise SystemExit("upgrade: a directory source is unverified — pass --allow-unverified "
                             "to use it (a signed .zip is the trusted path).")
        kit = src if (src / "bootstrap.sh").is_file() else None
        if kit is None:
            for d in src.iterdir():
                if (d / "bootstrap.sh").is_file():
                    kit = d
                    break
        if kit is None:
            raise SystemExit(f"upgrade: no bootstrap.sh found under {src}")
        return kit, "UNVERIFIED (directory source)", None
    # a file → treat as a release zip
    commit = None
    if not allow_unverified:
        # Multi-backend, fail-closed — same policy as verify_release / substrate-init (v3.7.19),
        # so the upgrade engine verifies FOR ITSELF (the auto-upgrade workflow no longer needs
        # --allow-unverified). minisign yields a commit from the trusted comment; keyless doesn't.
        pub = root / ".substrate" / "trust" / "minisign.pub"
        r = _load_verify(root)(src, minisign_pub=pub, root=root, require=True)
        if r.rc != 0:
            raise SystemExit(f"upgrade: signature verification FAILED (fail-closed): {r.detail}")
        commit = r.commit
        note = f"verified ({r.backend})"
    else:
        note = "UNVERIFIED (--allow-unverified)"
    ex = tmp / "extract"
    ex.mkdir(parents=True, exist_ok=True)
    shutil.unpack_archive(str(src), str(ex))
    for d in ex.rglob("bootstrap.sh"):
        return d.parent, note, commit
    raise SystemExit("upgrade: extracted archive has no bootstrap.sh")


def _retire_lines(kit: Path) -> list[list[str]]:
    """The words of each `_retire` line in the kit's bootstrap.sh: the path, what took its
    place, and the Git hash of each text the kit gave it."""
    text = _safe_read_text(kit / "bootstrap.sh", kit, max_bytes=8 << 20) or ""
    lines = [line.split() for line in text.splitlines()]
    return [words[1:] for words in lines if len(words) > 3 and words[0] == "_retire"]


def _retired_scripts(root: Path, kit: Path) -> set[str]:
    """The files the kit's installer takes out because the kit no longer ships them: each path
    of a `_retire` line that holds, here, a text that line names."""
    return {rel for rel, _, *texts in _retire_lines(kit)
            if (root / rel).is_file() and not (root / rel).is_symlink()
            and _git_out(root, "hash-object", "--no-filters", "--", rel) in texts}


def _own_scripts(root: Path, kit: Path) -> list[str]:
    """The files in scripts/ that no render writes: the project's."""
    base, replaces = root / "scripts", _would_replace(kit)
    if not base.is_dir() or base.is_symlink():
        return []
    names = sorted(p.relative_to(root).as_posix() for p in base.rglob("*") if p.is_file()
                   and not _SYMLINK_SCAN_SKIP & set(p.relative_to(root).parts))
    gone = _retired_scripts(root, kit)
    return [rel for rel in names if rel not in gone and not replaces(rel)]


@functools.lru_cache(maxsize=4)
def _imported(kit: Path) -> frozenset[str]:
    """The names a script of the kit can mean by an import."""
    out = set(sys.stdlib_module_names)
    for rel, source in _kit_sources(kit).items():
        if not source or not rel.startswith("scripts/") or not rel.endswith(".py"):
            continue
        out.add(source.stem)        # run_smoke_verification.py imports by a name in a string
        try:
            tree = ast.parse(_safe_read_bytes(source, kit, max_bytes=8 << 20) or b"")
        except (SyntaxError, ValueError, RecursionError):
            raise SystemExit(f"upgrade: this Python cannot read the kit's {rel}, so nothing was changed") from None
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                out |= {one.name.split(".")[0] for one in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                out.add(node.module.split(".")[0])
    return frozenset(out)


def _in_the_way(root: Path, kit: Path) -> list[str]:
    """Those of them a script of the kit would import in place of what it means: scripts/ comes
    first on its path. That is a module, compiled or not, or a package with the name of one of
    Python's, of one of the kit's, or of one a script of the kit imports (`yaml`)."""
    base, replaces, out = root / "scripts", _would_replace(kit), []
    if not base.is_dir() or base.is_symlink():
        return []
    for p in sorted(base.iterdir()):
        for f in ([p / f"__init__{end}" for end in _IMPORTABLE] if p.is_dir() else [p]):
            rel = f.relative_to(root).as_posix()
            if f.suffix in _IMPORTABLE and not replaces(rel) and p.name.split(".")[0] in _imported(kit) and f.is_file():
                out.append(rel)
    return out


def _drifted(root: Path, baseline: dict | None, kit: Path,
             coverage: set[str], project_files=(), changed=()) -> list[str]:
    """Machinery files whose local hash differs from the baseline (user edited a substrate
    file). Preserve-set files are excluded — they are expected to differ. When `kit` is given,
    completeness is also cross-checked against the NEW kit's exact overwrite set (v3.8.19)."""
    if not baseline:
        return sorted(set(changed))     # nothing to compare with, and what Git says still counts
    owned = baseline.get("owned_file_sha256", {})
    if not isinstance(owned, dict):
        return []   # malformed agent-writable provenance -> no drift claims (v3.8.11 P2:
                    # the old `.items()` crashed on a list/scalar owned_file_sha256)
    # The project's own files are left alone, so a change to one is not drift.
    preserve = set(PRESERVE_FILES) | set(project_files)
    # What a stopped render had written is the kit's text, and is written again.
    stopped = _unfinished(root)
    # The baseline is taken over whole folders (tests/, .github/workflows/, .claude/), and
    # the project keeps files of its own in them. Only one the render would replace can be
    # lost to it: a changed test of the project's own refused every later upgrade as
    # "locally-modified machinery" (v3.15.10).
    replaces = _would_replace(kit)
    out, unvouched = [rel for rel in changed if rel not in preserve], []
    for rel, want in owned.items():
        if not isinstance(rel, str) or not isinstance(want, str) or rel in stopped:
            continue
        if _retired_knowledge_baseline_entry(rel, coverage):
            continue
        if rel in preserve or rel in _DRIFT_EXCLUDE or any(rel.startswith(d + "/") for d in PRESERVE_DIRS):
            continue
        if not replaces(rel) and not rel.startswith(_RESERVED) and rel not in _COMPLETENESS_SCAN_FILES:
            continue
        p = root / rel
        # is_file()/_sha256 follow symlinks — but a symlinked owned dest is a hard tamper
        # condition handled by _unsafe_owned_dests (abort), so here we only compare regular
        # files' content.
        if p.is_file() and not p.is_symlink() and _sha256(p, root) != want:
            out.append(rel)
    # A script the project had in scripts/ at the install, where this kit brings one of that name.
    theirs = baseline.get("project_scripts")
    out += [rel for rel in theirs if isinstance(rel, str) and replaces(rel) and (root / rel).is_file()
            and rel.startswith("scripts/")] if isinstance(theirs, list) else []
    # Completeness cross-check (v3.8.15 / P2): the owned map is agent-writable, so an attacker
    # can EDIT an owned file AND DELETE its entry so the hash loop above never sees it. Scan the
    # security-critical managed dir(s): any regular file present that the render would overwrite
    # but that has NO baseline hash is UNVERIFIABLE -> flag as drift (needs --force).
    # Only a well-formed path/hash pair vouches for content. A null/list hash is
    # skipped by the comparison loop above and must stay absent here too; counting
    # its key as vouched lets forged provenance suppress the completeness check.
    ownkeys = {
        rel for rel, want in owned.items()
        if isinstance(rel, str)
        and isinstance(want, str)
        and not _retired_knowledge_baseline_entry(rel, coverage)
    }
    for d in _COMPLETENESS_SCAN_DIRS:
        base = root / d
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.is_symlink() or p.suffix not in _COMPLETENESS_SCAN_EXTS:
                continue
            rel = p.relative_to(root).as_posix()
            if replaces(rel) and rel not in ownkeys and rel not in stopped:
                unvouched.append(rel)   # present under a managed dir but unvouched by the baseline
    # The other files there are the project's, and no render writes or deletes them. Until
    # v3.15.11 each .py and .sh among them stopped every upgrade, those `./manage.sh
    # new-validator` makes too, and so did a change to one that was there at the install.
    out += _in_the_way(root, kit)
    # v3.8.17 (P2, finding upgrade:252): the dir scan above missed RESERVED top-level managed
    # FILES (e.g. `manage.sh`) — an attacker could edit manage.sh AND delete its owned-map entry
    # and the completeness cross-check would never see it (it lives under no scanned dir). Extend
    # to the reserved top-level files a project NEVER authors. This deliberately does NOT scan the
    # whole write_install_json owned set (tests/, .claude/, .github/workflows/, docs/knowledge/):
    # projects legitimately add their own files there, so an unvouched file is expected, not
    # tamper — scanning them would FALSE-FLAG a well-behaved repo (cut functionality). Only
    # substrate-RESERVED surfaces (the kit's names in scripts/, plus the fixed entrypoints below)
    # are safe to treat "present-but-unvouched" as drift.
    for rel in _COMPLETENESS_SCAN_FILES:
        if rel in preserve or rel in _DRIFT_EXCLUDE:
            continue
        p = root / rel
        if p.is_file() and not p.is_symlink() and rel not in ownkeys and rel not in stopped:
            unvouched.append(rel)   # a reserved managed entrypoint present but unvouched by the baseline
    # v3.8.19 (P2, finding upgrade:258): cross-check the NEW KIT's EXACT overwrite set. The
    # scans above cover the reserved surfaces (scripts/, manage.sh), but bootstrap --force
    # also overwrites .pre-commit-config.yaml, pytest.ini, .github/workflows/*, agent configs,
    # skills, docs templates, ... — an attacker who edits any of those AND deletes its baseline
    # entry evaded the hash loop AND the reserved-surface scans, and --write without --force
    # silently clobbered the edit. Flag any render target that exists locally, is INSIDE the
    # baseline's vouch surface (write_install_json.owned_files — what hash_owned enumerates),
    # yet has no baseline hash: that combination means a DELETED/FORGED entry or a file added
    # since install, never a legitimate state. Kit dests OUTSIDE the vouch surface (e.g. the
    # dormant .substrate/ staged templates) are NOT flagged — the baseline never hashed those,
    # so "unvouched" is their normal state and flagging them would false-drift every upgrade
    # (a pre-existing coverage gap, documented, not a regression).
    for rel in _kit_overwrite_set(kit):
        if rel in preserve or rel in _DRIFT_EXCLUDE or any(rel.startswith(pd + "/") for pd in PRESERVE_DIRS):
            continue
        p = root / rel
        if p.is_file() and not p.is_symlink() and rel not in ownkeys and rel not in stopped \
                and rel in coverage and not any(d.is_symlink() for d in list(p.parents)[:rel.count("/")]):
            unvouched.append(rel)   # render target the baseline should vouch for, but doesn't
    # v3.8.20/v3.8.21 (P2, findings upgrade:350 + upgrade:296): the leaf set above misses
    # DELETION effects. bootstrap replaces skill dirs WHOLESALE (`rm -rf` + `cp -R`), so
    # ANYTHING under one of those dirs that is not vouched by the baseline is silently
    # destroyed — a local FILE (350) or a local SYMLINK / other non-regular entry (296,
    # which the earlier is_file-only scan skipped even though rm -rf deletes it too). The
    # whole subtree dies, so the rule is not "in the render overwrite set" but simply
    # "present + unvouched": any entry under a replaced dir whose path the baseline does
    # not vouch for is drift (needs --force). After a clean install every kit skill file
    # IS in ownkeys, so a well-behaved repo is not flagged; ephemeral build artifacts are
    # skipped so they never force --force.
    for d in _kit_replaced_dirs(kit):
        base = root / d
        # v3.8.22 (upgrade:298): if the replaced-dir ROOT is itself a symlink, bootstrap's
        # `rm -rf "$dest"` deletes the link and `cp -R` writes a fresh dir — so the operator's
        # symlink is destroyed. The v3.8.21 scan `continue`d on a symlinked base and missed it;
        # flag the root itself as drift (needs --force) unless the baseline already vouches it.
        if base.is_symlink():
            if d not in preserve and d not in ownkeys \
               and not any(d.startswith(pd + "/") for pd in PRESERVE_DIRS):
                out.append(d)
            continue
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if p.is_dir() and not p.is_symlink():
                continue   # a real subdir carries no content of its own; its entries are walked
            relp = p.relative_to(root)
            if any(part in _SYMLINK_SCAN_SKIP for part in relp.parts):
                continue   # __pycache__/.pytest_cache/... — build noise, never force --force
            rel = relp.as_posix()
            if rel in preserve or rel in _DRIFT_EXCLUDE or any(rel.startswith(pd + "/") for pd in PRESERVE_DIRS):
                continue
            if rel not in ownkeys and rel not in stopped:
                unvouched.append(rel)   # present under a wholesale-replaced dir, unvouched -> would be DELETED
    # The record can be short without anyone's edit: `enable remote` of an older kit put its workflow
    # on no list, and an older install in a folder called venv recorded 18 files (v3.15.10). A file
    # with the kit's own text is not a change, so what counts is the text and not the missing entry.
    if unvouched:
        kits = _KitTexts(kit, baseline.get("kit_commit"), baseline.get("kit_version"))
        links = {rel for rel in unvouched if (root / rel).is_symlink()}
        out += set(unvouched) - kits.holds(set(unvouched) - links, root)
    return sorted(set(out))


def _baseline_coverage(root: Path, kit: Path) -> set[str] | None:
    """The baseline's vouch surface: the exact file set hash_owned() would enumerate for this
    root (write_install_json.owned_files). Loaded from the TRUSTED KIT copy, not the target's
    `scripts/write_install_json.py` (v3.8.22 / upgrade:320): a bare `from write_install_json
    import` resolves to the target's (possibly locally-modified) module and RUNS its top-level
    code — during `upgrade --plan`, before drift is even refused. Exec the kit's file in an
    isolated module and restore sys.path so a kit-side `sys.path.insert` has no lasting effect.
    None if unavailable; the caller treats that as a hard pre-render failure."""
    scripts = kit / "scripts"
    surfaces_src = scripts / "_substrate_surfaces.py"
    src = scripts / "write_install_json.py"
    if not surfaces_src.is_file() or not src.is_file():
        return None
    _saved_path = list(sys.path)
    _saved_mods = {
        name: sys.modules.get(name)
        for name in ("_substrate_surfaces", "write_install_json")
    }
    try:
        sys.path.insert(0, str(src.parent))
        # Compile from source rather than importlib (v3.8.25): same bytecode-cache bypass as the
        # verifier loader, so a planted `__pycache__` .pyc can never stand in for the kit's source.
        surfaces = _exec_module_from_source(surfaces_src)
        mod = _exec_module_from_source(src)   # trusted kit code, never the target's
        raw = mod.owned_files(root)
        # Treat this as a security oracle, not an arbitrary iterable. Validate
        # both serialization shape and exact parity with the inventory constants
        # the selected kit's writer imported. Empty, absolute, parent-traversing,
        # duplicate, or irrelevant-only results are unavailable coverage.
        if not isinstance(raw, list) or not raw:
            return None

        def _valid_rel(rel) -> bool:
            if not isinstance(rel, str) or not rel or "\\" in rel:
                return False
            posix = PurePosixPath(rel)
            return not posix.is_absolute() and ".." not in posix.parts \
                and rel == posix.as_posix()

        if not all(_valid_rel(rel) for rel in raw) or raw != sorted(set(raw)):
            return None
        groups = [getattr(mod, name, None) for name in (
            "OWNED_FILES", "OPTIONAL_FILES", "OWNED_DIRS", "OPTIONAL_DIRS",
        )]
        skip = getattr(mod, "COVERAGE_SKIP_PARTS", None)
        canonical_groups = [getattr(surfaces, name, None) for name in (
            "OWNED_FILES", "OPTIONAL_FILES", "OWNED_DIRS", "OPTIONAL_DIRS",
        )]
        canonical_skip = getattr(surfaces, "COVERAGE_SKIP_PARTS", None)
        if groups != canonical_groups or skip != canonical_skip:
            return None
        if any(not isinstance(group, list) or not all(_valid_rel(x) for x in group)
               for group in groups):
            return None
        if not isinstance(skip, set) or not all(isinstance(x, str) for x in skip):
            return None
        expected = {rel for rel in groups[0] + groups[1] if (root / rel).is_file()}
        # v3.9.1: skip nested linked worktrees exactly as write_install_json does, or a
        # session worktree open during the upgrade makes this re-derivation disagree
        # with the recorded coverage and the upgrade fails closed for no reason.
        from _substrate_surfaces import nested_worktrees, under
        trees = nested_worktrees(root)
        for rel in groups[2] + groups[3]:
            base = root / rel
            if not base.is_dir():
                continue
            for path in base.rglob("*"):
                if path.is_file() and not any(part in skip for part in path.relative_to(root).parts):
                    prel = path.relative_to(root).as_posix()
                    if trees and under(prel, trees):
                        continue
                    expected.add(prel)
        coverage = set(raw)
        return coverage if coverage == expected else None
    except Exception:
        return None
    finally:
        sys.path[:] = _saved_path   # undo any sys.path.insert the kit module did at import
        for name, previous in _saved_mods.items():
            if previous is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous


_IMPORTABLE = (".py", ".pyc", ".so", ".pyd")
_COMPLETENESS_SCAN_DIRS = ("scripts",)
_COMPLETENESS_SCAN_EXTS = (".py", ".sh")
# Reserved top-level managed files a project never authors (unlike tests/ or .claude/), so a
# present-but-unvouched instance is tamper, not a legitimate project file. `manage.sh` is the
# substrate CLI entrypoint; bootstrap --force overwrites it, so an upgrade must gate on it too.
_COMPLETENESS_SCAN_FILES = ("manage.sh",)


def _kit_sources(kit: Path) -> dict[str, Path | None]:
    """Repo-relative destinations the NEW kit's `bootstrap.sh --force` MAY overwrite, derived
    from the kit's own contents (v3.8.19 / upgrade:258). This is the correct completeness
    surface: the v3.8.17 scripts/+manage.sh heuristic missed real overwrite targets
    (.pre-commit-config.yaml, pytest.ini, .github/workflows/ci.yml, ...) — a project file the
    render WILL clobber must be baseline-vouched or flagged as drift, REGARDLESS of who authored
    it (the earlier "projects author files there -> never flag" reasoning conflated ownership
    with overwrite risk). Deliberately OVER-inclusive (profile/lang/remote conditionals ignored:
    extras, pyproject.toml, trusted-base always included) — over-inclusion only widens drift
    protection, and preserve-set filtering in _drifted removes the operator-owned surfaces.
    Mirrors bootstrap.sh's dest mapping; test_upgrade_overwrite_set_parity_with_bootstrap runs
    the REAL bootstrap --force and fails if this map ever drifts from it.

    Each with the kit file it is rendered from; None for what the installer writes itself."""
    out: dict[str, Path | None] = {}

    def _names(sub: str, pattern: str = "*"):
        base = kit / sub
        if base.is_dir():
            for p in sorted(base.glob(pattern)):
                if p.is_file():
                    yield p

    for src in _names("scripts"):
        out[f"scripts/{src.name}"] = src
    for src in _names("extras", "*.py"):
        out[f"scripts/{src.name}"] = out[f".substrate/extras/{src.name}"] = src
    for src in _names("tests", "*.py"):
        out[f"tests/{src.name}"] = src
    for src in _names("agents/claude"):
        out[f".claude/agents/{src.name}"] = src
    for src in _names("agents/codex"):
        out[f".codex/agents/{src.name}"] = src
    for src in _names("templates/blind-spot-checklists", "*.md"):
        out[f"docs/blind-spot-checklists/{src.name}"] = src
    for src in _names("templates/github", "*.instructions.md"):
        out[f".github/instructions/{src.name}"] = src
    skills = kit / "skills"
    if skills.is_dir():
        for sd in sorted(skills.iterdir()):
            if not sd.is_dir():
                continue
            for p in sorted(sd.rglob("*")):
                if p.is_file():
                    rel = p.relative_to(skills).as_posix()
                    out[f".claude/skills/{rel}"] = out[f".agents/skills/{rel}"] = p
    for wf in ("ci.yml", "scheduled-audit.yml", "agent-config-audit.yml", "trusted-base-audit.yml"):
        if (kit / "workflows" / f"{wf}.template").is_file():
            out[f".github/workflows/{wf}"] = kit / "workflows" / f"{wf}.template"
    for rt in ("trusted-base-audit.yml.template", "release-ci-minisign.yml.template",
               "release-keyless.yml.template", "auto-upgrade.yml.template"):
        if (kit / "workflows" / rt).is_file():
            out[f".substrate/{rt}"] = kit / "workflows" / rt
    # Fixed template-rendered / copied destinations (kit-source -> dest).
    for src, dest in (
        ("templates/AGENTS.md", "AGENTS.md"),
        ("templates/AGENTS.md", ".substrate/AGENTS.md.kit"),
        ("templates/CLAUDE.md", "CLAUDE.md"),
        ("templates/pyproject.toml.template", "pyproject.toml"),
        ("templates/pre-commit-config.yaml.template", ".pre-commit-config.yaml"),
        ("templates/pre-commit-config.yaml.template", ".substrate/pre-commit-config.yaml.template"),
        ("templates/manage.sh.template", "manage.sh"),
        ("templates/pytest.ini.template", "pytest.ini"),
        ("templates/codex/config.toml.template", ".codex/config.toml"),
        ("templates/codex/hooks.json.template", ".codex/hooks.json"),
        ("templates/claude/settings.json.template", ".claude/settings.json"),
        ("templates/0000-adr-template.md", "docs/decisions/0000-template.md"),
        ("templates/postmortem_template.md", "docs/postmortems/_template.md"),
        ("templates/knowledge_doc_template.md", "docs/knowledge/_template.md"),
        ("templates/finding_response.md", "docs/templates/finding_response.md"),
        ("templates/diy_ultrareview_prompts.md", "docs/templates/diy_ultrareview_prompts.md"),
        ("templates/pull_request_template.md", ".github/pull_request_template.md"),
        ("templates/CODEOWNERS.template", ".github/CODEOWNERS.suggested"),
        ("templates/SECURITY.md", "SECURITY.md"),
        ("templates/CONTRIBUTING.md", "CONTRIBUTING.md"),
        ("templates/copilot-instructions.md", ".github/copilot-instructions.md"),
        ("templates/github/exfil-guard.hook.json", ".github/hooks/exfil-guard.json"),
        (".substrate/trust/minisign.pub", ".substrate/trust/minisign.pub"),
    ):
        if (kit / src).is_file():
            out[dest] = kit / src
    # Direct-write regenerated files (force-overwritten by bootstrap's redirection sites).
    out.update(dict.fromkeys((".substrate/config", ".substrate/required_profile", ".substrate/required_sandbox",
                ".substrate/required_remote_governance", ".substrate/sandbox.json",
                "docs/HISTORY.md", "docs/REJECTED.md", "docs/README.md",
                "docs/knowledge/00_substrate.md",
                ".github/dependabot.yml")))
    return out


def _kit_overwrite_set(kit: Path) -> set[str]:
    """Every path of `_kit_sources`: what the render MAY overwrite."""
    return set(_kit_sources(kit))


def _kit_replaced_dirs(kit: Path) -> set[str]:
    """Dirs the new kit's bootstrap --force replaces WHOLESALE (`rm -rf` + `cp -R`) rather than
    file-by-file, so EVERY local file under them is deleted/replaced — not only the new kit's
    leaves (v3.8.20 / upgrade:350). Mirrors bootstrap.sh's skills loop."""
    out: set[str] = set()
    skills = kit / "skills"
    if skills.is_dir():
        for sd in sorted(skills.iterdir()):
            if sd.is_dir():
                out.add(f".claude/skills/{sd.name}")
                out.add(f".agents/skills/{sd.name}")
    return out


_SYMLINK_SCAN_SKIP = {".git", "venv", ".venv", "node_modules", "__pycache__", ".DS_Store",
                      ".pytest_cache", ".ruff_cache", ".mypy_cache"}


def _unsafe_owned_dests(root: Path, baseline: dict | None,
                        coverage: set[str], written=()) -> list[str]:
    """Destinations a render `cp`/`sed >` would FOLLOW to write outside the repo (P1).
    bootstrap's copy()/render() follow a symlinked destination, and they write to EVERY
    rendered path — not just the ones the OLD baseline recorded — so a v3.8.11 check of
    only the baseline+preserve set missed a symlink planted at a NEW-version path. This
    now does THREE things (v3.8.12; 3 added v3.8.20):
      1. Flag any SYMLINK at a baseline-owned / preserve path (even one pointing in-repo).
      2. Whole-tree scan: flag ANY symlink anywhere under root whose target ESCAPES root —
         the external-write vector, regardless of whether the path is in the baseline.
         And any at a path in `written` (what this render writes): the baseline never
         holds a link, so one there was replaced by a file without a word (v3.15.10).
      3. Flag any owned/preserve path whose RESOLVED path differs from its literal path
         (a symlinked ANCESTOR aliasing it, e.g. `.substrate -> .git`) — backup/restore and
         the render would silently read/write through the alias into the aliased target.
    Hard tamper condition — refused even with --force."""
    rootr = root.resolve()
    bad, seen = [], set()

    def _flag(rel):
        if rel not in seen:
            seen.add(rel)
            bad.append(rel)

    owned = baseline.get("owned_file_sha256", {}) if isinstance(baseline, dict) else {}
    for rel in [
        r for r in owned
        if isinstance(r, str) and not _retired_knowledge_baseline_entry(r, coverage)
    ] + list(PRESERVE_FILES) + list(APPENDED_TO) + [r for r in written if (root / r).is_symlink()]:
        p = root / rel
        try:
            if p.is_symlink():
                _flag(rel)
            elif p.exists():
                rp = p.resolve()
                if rp != rootr and rootr not in rp.parents:
                    _flag(rel)   # a path component escapes root
                elif rp != rootr / rel and str(rp).casefold() != str(rootr / rel).casefold():
                    _flag(rel)   # ALIASED path component (e.g. `.substrate -> .git`): resolves
                    #              in-repo but NOT to its literal path, so backup/restore and the
                    #              render would read/write through the alias (v3.8.20, the
                    #              upgrade-side companion to bootstrap's exact-parent _safe_dest).
                    #              casefold: on a case-INSENSITIVE fs (macOS APFS) resolve() may
                    #              return canonical casing for a NON-aliased file — a case-only
                    #              difference is never an alias (aliases differ in components),
                    #              so it must not hard-brick the upgrade (v3.8.20 auditor WARN).
        except Exception:
            _flag(rel)           # unresolvable -> unsafe, fail closed
    # Whole-tree escaping-symlink scan (followlinks=False so we never descend a link).
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in _SYMLINK_SCAN_SKIP]
        for name in list(dirnames) + filenames:
            p = Path(dirpath) / name
            if not p.is_symlink():
                continue
            rel = os.path.relpath(p, root)
            try:
                rp = p.resolve()
                if rp != rootr and rootr not in rp.parents:
                    _flag(rel)
            except Exception:
                _flag(rel)       # dangling / unresolvable link -> unsafe, fail closed
    return sorted(bad)


def _backup(root: Path, dest: Path, project_files=()) -> list[str]:
    saved = []
    for rel in (*PRESERVE_FILES, *project_files):
        src = root / rel
        if src.is_file():
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest / rel)
            saved.append(rel)
    for d in PRESERVE_DIRS:
        src = root / d
        if src.is_dir():
            shutil.copytree(src, dest / d, dirs_exist_ok=True)
            saved.append(d + "/")
    return saved


def _files_in(root: Path, saved: list[str]) -> list[str]:
    """The files `_backup` saved, those in its folders one by one."""
    out = []
    for rel in saved:
        out += [p.relative_to(root).as_posix() for p in (root / rel).rglob("*") if p.is_file()] \
            if rel.endswith("/") else [rel]
    return out


def _set_beside(root: Path, project_files, backup: Path) -> None:
    """The render's version of each of the project's own files, kept beside it
    under .substrate/kit-version/ before the project's is put back. The installer
    does this itself from v3.15.10 on and leaves the file alone; an older kit's
    replaced it."""
    base = root / KIT_VERSION_DIR
    for rel in project_files:
        data = _safe_read_bytes(root / rel, root, max_bytes=8 << 20)
        if data is not None and data != _safe_read_bytes(backup / rel, backup, max_bytes=8 << 20):
            _safe_atomic_write(base / rel, data, root=root, make_parents=True)


def _restore(root: Path, backup: Path, saved: list[str], project_files=()) -> None:
    for rel in (*PRESERVE_FILES, *project_files):
        b = backup / rel
        if b.is_file():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(b, root / rel)
    for d in PRESERVE_DIRS:
        b = backup / d
        if b.is_dir():
            shutil.copytree(b, root / d, dirs_exist_ok=True)


_PROF_RANK = {"starter": 0, "standard": 1, "strict": 2}


def _read_cfg_profile(root: Path) -> str:
    # comment-aware parse (v3.8.9) — an inline `# ...` on the profile line previously
    # leaked into the value via `.strip('"')`.
    return _parse_config(root).get("SUBSTRATE_PROFILE", "standard")


def _read_lock_or_refuse(root: Path, name: str, allowed: set, absent: str) -> str:
    """Read a frozen `.substrate/<name>` lock for render authority (v3.8.33).

    ABSENT file → `absent` (no lock was ever pinned). PRESENT but unreadable or
    holding a value outside `allowed` → REFUSE THE UPGRADE. The old readers
    fell back to the LOWEST tier on any error, so an unreadable lock let the
    render silently drop a required tier — the same 'trust anchor may not fail
    open' class as v3.8.25. SystemExit surfaces as a nonzero refusal.

    v3.8.36: delegates to the canonical reader — is_file() treated a DIRECTORY
    lock as absent (Codex reproduced a --plan run sailing past a
    required_sandbox/ directory) and followed symlinked locks; both now refuse."""
    state, val, reason = _dc_read_lock(root / ".substrate" / name, allowed, root=root)
    if state == "absent":
        return absent
    if state == "bad":
        raise SystemExit(
            f"substrate-upgrade: refusing — .substrate/{name}: {reason}; a malformed "
            f"lock must not lower the render authority. Fix the lock and re-run.")
    return val


def _read_required_profile(root: Path) -> str:
    return _read_lock_or_refuse(root, "required_profile", set(_PROF_RANK), "starter")


def _read_required_remote_governance(root: Path) -> str:
    """The frozen remote-governance lock. "1" means the repo REQUIRES remote
    governance (the trusted-base workflow), so the render must never turn it off
    regardless of what the agent-writable install.json/config claims (v3.8.7)."""
    return _read_lock_or_refuse(root, "required_remote_governance", {"0", "1"}, "")


def _read_required_sandbox(root: Path) -> str:
    """The frozen egress-containment lock. "1" means the repo REQUIRES the sandbox,
    so the render must never turn it off regardless of provenance/config (v3.8.8)."""
    return _read_lock_or_refuse(root, "required_sandbox", {"0", "1"}, "")


def _authority_snapshot(root: Path) -> dict:
    """Byte-snapshot of the render AUTHORITY — live config + every frozen required_*
    lock. The render answers are derived from these BEFORE source resolution
    (_resolve_kit can be slow / involve verification), so re-comparing this snapshot
    just before the write catches a lock/config change mid-run that would otherwise
    render a stale, inconsistent state (v3.8.10 / P1 TOCTOU)."""
    # v3.8.36: VALIDATE the locks before snapshotting them (Codex round-19 —
    # the render answers derive from these bytes, and the refusing readers were
    # never on this path, so a directory/symlink/undecodable lock sailed into
    # `--plan`/render as "no lock"). A "bad" lock state refuses the upgrade
    # here, before any derivation; the byte snapshot below is unchanged and
    # still backs the pre-write TOCTOU re-compare.
    _lock_domains = {"required_profile": set(_PROF_RANK),
                     "required_remote_governance": {"0", "1"},
                     "required_sandbox": {"0", "1"}}
    for rel, dom in _lock_domains.items():
        state, _v, reason = _dc_read_lock(root / ".substrate" / rel, dom, root=root)
        if state == "bad":
            raise SystemExit(
                f"substrate-upgrade: refusing — .substrate/{rel}: {reason}; a malformed "
                f"lock must not enter the render authority. Fix the lock and re-run.")
    snap = {}
    for rel in ("config", "required_profile", "required_remote_governance", "required_sandbox"):
        # v3.8.43 (round-26): snapshotting THROUGH a link would capture outside
        # bytes as the pre-render state of a trust anchor. None is the existing
        # "no usable value" path, so an unsafe leaf takes it.
        try:
            if _refuse_linked_leaf(root / ".substrate" / rel) is not None:
                snap[rel] = None
            else:
                snap[rel] = (root / ".substrate" / rel).read_bytes()
        except Exception:
            snap[rel] = None
    return snap


def _apply_profile_ratchet(root: Path, target: str) -> None:
    """Re-apply the profile raise AFTER _restore(): .substrate/config and
    required_profile are in PRESERVE_FILES, so the bootstrap's fresh values
    get overwritten by the preserved (old-profile) copies. RAISE-only: the
    required_profile lock is written to max(existing, target), never lowered
    (v3.8.4 — an unconditional write let a stale-provenance upgrade lower a
    strict lock)."""
    cfg = root / ".substrate" / "config"
    try:
        lines = (_safe_read_text(cfg, root, max_bytes=1 << 20) or "").splitlines()
        # Rewrite EVERY assignment, not the first (v3.8.57, round-39 sweep). The
        # loader takes the LAST one, so rewriting the first and breaking left a
        # later duplicate winning — an upgrade that raised the profile would not
        # have taken effect. Rewriting all of them also removes the ambiguity
        # rather than preserving it.
        seen = False
        for i, line in enumerate(lines):
            if line.strip().startswith("SUBSTRATE_PROFILE="):
                lines[i] = f'SUBSTRATE_PROFILE="{target}"'
                seen = True
        if not seen:
            lines.append(f'SUBSTRATE_PROFILE="{target}"')
        _safe_atomic_write(cfg, "\n".join(lines) + "\n", root=root)
        req = root / ".substrate" / "required_profile"
        prev = _read_required_profile(root)
        locked = target if _PROF_RANK[target] >= _PROF_RANK.get(prev, 0) else prev
        _safe_atomic_write(req, locked + "\n", root=root)
        print(f"upgrade: profile ratcheted to {target} (required_profile lock={locked})")
    except Exception as e:
        print(f"upgrade: WARNING could not apply the profile ratchet: {e}", file=sys.stderr)


def _apply_capability_floor(root: Path) -> None:
    """Raise .substrate/config's SUBSTRATE_REMOTE_GOVERNANCE / SUBSTRATE_SANDBOX to "1" when the
    matching frozen required_* lock is "1" (v3.8.22). config is PRESERVED (restored from the
    pre-upgrade backup), so a repo whose lock=1 but whose preserved config line said 0 ends up
    internally INCONSISTENT — the render honored the lock (workflow/sandbox rendered) but the
    config still claims the capability off, which check_substrate_config rejects. This mirrors
    _apply_profile_ratchet for the two capability flags: RAISE-only (only 0->1 to match a lock the
    render already honored), inline comments preserved, never lowers a value."""
    cfg = root / ".substrate" / "config"
    pairs = (("required_remote_governance", "SUBSTRATE_REMOTE_GOVERNANCE"),
             ("required_sandbox", "SUBSTRATE_SANDBOX"))
    try:
        want = set()
        for lock, key in pairs:
            lp = root / ".substrate" / lock
            if (_safe_read_text(lp, root, max_bytes=1 << 16) or "").strip() == "1":
                want.add(key)
        if not want:
            return
        lines = (_safe_read_text(cfg, root, max_bytes=1 << 20) or "").splitlines()
        seen = set()
        for i, line in enumerate(lines):
            key = line.split("=", 1)[0].strip() if "=" in line else ""
            if key in want:
                comment = ("   " + line[line.index("#"):]) if "#" in line else ""
                lines[i] = f'{key}="1"{comment}'
                seen.add(key)
        for key in want - seen:
            lines.append(f'{key}="1"')
        _safe_atomic_write(cfg, "\n".join(lines) + "\n", root=root)
    except Exception as e:
        print(f"upgrade: WARNING could not floor capability config lines: {e}", file=sys.stderr)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="In-place substrate upgrade (fail-closed).")
    ap.add_argument("--from", dest="src", required=True, help="signed release .zip (trusted) or a kit directory (needs --allow-unverified)")
    ap.add_argument("--root", default=".")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--plan", action="store_true", help="show what would change; mutate nothing (default)")
    g.add_argument("--write", action="store_true", help="apply the upgrade")
    ap.add_argument("--force", action="store_true", help="overwrite locally-modified machinery files")
    ap.add_argument("--keep", action="append", metavar="PATH",
                    help="PATH is the project's own file: never replace it. If an earlier upgrade "
                         "replaced it, bring the project's version back from Git history (repeatable)")
    ap.add_argument("--own-files", action="store_true",
                    help="only print the project's own files, one per line, for the installer. Exit 0: "
                         "recorded; 4: worked out from Git; 3: this clone's history cannot say")
    ap.add_argument("--into", metavar="DIR", default=None,
                    help="with --own-files: also write DIR/leave (the files an upgrade never touches) and "
                         "DIR/changed (changed files of the kit's that the record calls unchanged), DIR/loose "
                         "(files whose text only this project has, and nobody can say whose it is) and "
                         "DIR/drifted (the other changed files)")
    ap.add_argument("--allow-unverified", action="store_true", help="skip signature verification (dir/unsigned source)")
    ap.add_argument("--profile", choices=["standard", "strict"],
                    help="RAISE the governance profile during the upgrade (raise-only)")
    a = ap.parse_args(argv)
    try:
        return _main_after_args(a)
    except KeyboardInterrupt:
        return 130
    except SystemExit as e:
        # v3.8.36: the fail-closed lock readers signal refusal via SystemExit;
        # at the CLI boundary that is exit code 2, never an uncaught traceback,
        # even when a lock is truncated mid-run (TOCTOU) so the refusal fires
        # from a later _authority_snapshot rather than the first read.
        if isinstance(e.code, int):
            return e.code
        print(str(e.code), file=sys.stderr)
        return 2


def _main_after_args(a) -> int:
    root = Path(a.root).resolve()
    src = Path(a.src).resolve()
    if not src.exists():
        print(f"upgrade: source not found: {src}", file=sys.stderr)
        return 2

    baseline = _load_install_json(root)
    if a.own_files:
        theirs = _project_files(root, baseline, src)
        sys.stdout.buffer.write(os.fsencode("".join(rel + "\n" for rel in theirs.mine)))
        sys.stdout.flush()
        if a.into:
            owned = (baseline or {}).get("owned_file_sha256") or {}
            half = _unfinished(root)
            stay = [rel for rel in _files_in(root, [*PRESERVE_FILES, *(d + "/" for d in PRESERVE_DIRS)])
                    if (root / rel).is_file() and rel not in half and rel not in theirs.mine and rel not in _ANSWERS]
            told = [rel for rel in theirs.changed if rel not in owned or owned[rel] == _sha256(root / rel, root)]
            loose = _not_in_git(root, sorted(_unsure(root, src, baseline, theirs) - half))
            coverage = _baseline_coverage(root, src)
            drift = [rel for rel in _drifted(root, baseline, src, coverage, theirs.mine, theirs.changed)
                     if rel not in told and not (root / rel).is_symlink()] if coverage else []
            for name, rels in (("leave", stay), ("changed", told), ("loose", loose), ("drifted", drift)):
                with (Path(a.into) / name).open("ab") as f:
                    f.write(os.fsencode("".join(rel + "\n" for rel in rels)))
        return {"recorded": 0, "partial history": 3}.get(theirs.known, 4)
    # Snapshot the render AUTHORITY (live config + frozen locks) FIRST, then derive ALL
    # answers EXCLUSIVELY from that snapshot (v3.8.13 / P1): deriving from the same bytes
    # the pre-write abort-check compares against closes the gap where a concurrent
    # config/lock change between derive-time and snapshot-time yielded stale answers then
    # accepted as fresh. required_* locks are also read from the snapshot, not fresh disk.
    _auth0 = _authority_snapshot(root)
    _cfg_answers = _answers_from_snapshot(_auth0)
    _raw_ans = (baseline or {}).get("answers")
    prov = dict(_raw_ans) if isinstance(_raw_ans, dict) else {}   # answers shape is agent-writable
    answers = dict(prov)
    # EVERY config-backed render tier comes from LIVE CONFIG (the snapshot), never agent-
    # writable provenance (v3.8.7/v3.8.8 — a forged profile/lang/runner/sandbox/remote would
    # else drop the matching hooks/workflow). ui/workflow are NOT in config, so provenance
    # supplies them, coerced to a STRING (a forged ui=[] would else reach subprocess argv).
    for _k in ("profile", "lang", "runner", "sandbox", "remote_governance"):
        answers[_k] = _cfg_answers[_k]
    for _k in ("ui", "workflow"):
        _v = answers.get(_k, _cfg_answers[_k])
        answers[_k] = _v if isinstance(_v, str) else _cfg_answers[_k]
    cur_ver = (baseline or {}).get("kit_version", "unknown")
    _rk = {"starter": 0, "standard": 1, "strict": 2}
    _names = {0: "starter", 1: "standard", 2: "strict"}
    _lock_profile = _lock_from_snapshot(_auth0, "required_profile")
    if a.profile:
        # Two INDEPENDENT constraints, both anchored on the SNAPSHOT (v3.8.4/v3.8.5/v3.8.13):
        #   (a) refuse target < required_profile lock   (never below the floor)
        #   (b) refuse target <= current live profile   (raise-only)
        lock_rank = _rk.get(_lock_profile, -1)
        current_rank = _rk.get(_cfg_answers["profile"], 1)   # live config, from the snapshot
        target_rank = _rk[a.profile]
        if target_rank < lock_rank:
            print(f"upgrade: --profile {a.profile} is below the required_profile lock "
                  f"({_names[lock_rank]}) — the ratchet never lowers a lock.", file=sys.stderr)
            return 2
        if target_rank <= current_rank:
            print(f"upgrade: --profile {a.profile} would not RAISE above the current profile "
                  f"({_names[current_rank]}) — the ratchet is raise-only.", file=sys.stderr)
            return 2
        answers["profile"] = a.profile

    # Never RENDER below the frozen required_* locks (all from the SNAPSHOT), even on a plain
    # upgrade — forged provenance/config must not drop the hooks/workflow the locks promise.
    if _lock_profile and _rk.get(_lock_profile, -1) > _rk.get(answers.get("profile") or "standard", 1):
        answers["profile"] = _lock_profile
    if _lock_from_snapshot(_auth0, "required_remote_governance") == "1":
        answers["remote_governance"] = "1"
    if _lock_from_snapshot(_auth0, "required_sandbox") == "1":
        answers["sandbox"] = "1"

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        try:
            kit, vnote, verified_commit = _resolve_kit(src, root, a.allow_unverified, tmp)
        except SystemExit as e:
            print(str(e), file=sys.stderr)
            return 2
        new_ver = (kit / "VERSION").read_text(encoding="utf-8").strip() if (kit / "VERSION").is_file() else "unknown"
        coverage = _baseline_coverage(root, kit)
        if coverage is None:
            print("upgrade: refusing — the selected kit cannot establish baseline coverage "
                  "from scripts/write_install_json.py. No render was attempted; restore a "
                  "complete kit and re-run.", file=sys.stderr)
            return 2
        asked = sorted({k.removeprefix("./").strip() for k in (a.keep or [])})
        whose = _project_files(root, baseline, kit, asked)
        mine, replaced, known, changed = whose
        bad = [k for k in asked if not _claimable(k) or not _would_replace(kit)(k)]
        if bad:
            print(f"upgrade: --keep {bad[0]}: not a file the kit would replace, or one it reserves "
                  "(scripts/, manage.sh, .substrate/)", file=sys.stderr)
            return 2
        links = [k for k in asked if (root / k).is_symlink()]
        if links:
            print(f"upgrade: --keep {links[0]}: that is a link, and the kit does not write through links. "
                  "Make it a regular file, or move it out of the way.", file=sys.stderr)
            return 2
        gone = [k for k in asked if not (root / k).is_file()]
        if gone:
            print(f"upgrade: --keep {gone[0]}: there is no such file here, so there is nothing to keep",
                  file=sys.stderr)
            return 2
        if a.profile and ".pre-commit-config.yaml" in mine:
            print(f"upgrade: --profile {a.profile}: .pre-commit-config.yaml is yours, and the gates of {a.profile} "
                  "live in that file. Nothing was changed. Upgrade without --profile first. Then "
                  f"`./manage.sh enable profile {a.profile} --write` says how to take the kit's hooks.",
                  file=sys.stderr)
            return 2
        bring_back = [k for k in asked if k in replaced]
        mine = sorted({*mine, *asked})
        drift = _drifted(root, baseline, kit, coverage, mine, changed)

        print(f"substrate upgrade: {cur_ver} -> {new_ver}  [source: {vnote}]")
        if not baseline:
            print("  note: no .substrate/install.json baseline (pre-1b install) — drift cannot be "
                  "checked; --write requires --force.")
        if drift:
            block = set(_in_the_way(root, kit)) & set(drift)
            if set(drift) - block:
                print(f"  DRIFT: {len(set(drift) - block)} locally-modified machinery file(s) would be overwritten:")
            for d in drift:
                if d not in block:
                    print(f"    ~ {_shown(d)}" + ("   (a link)" if (root / d).is_symlink() else ""))
            if block:
                print(f"  IN THE WAY: {len(block)} file(s) of yours in scripts/ that the kit's scripts would import "
                      "in place of\n    the module they mean:")
                for d in sorted(block):
                    print(f"    ~ {_shown(d)}")
            if any(_claimable(d) and not (root / d).is_symlink() for d in drift):
                print("    If one of them is your own file, keep it with:  --keep PATH")
            if any(d.startswith("scripts/") for d in drift):
                print("    scripts/ is the kit's by name. If one there is your own, move it to tools/ first.")
            if any((root / d).is_symlink() for d in drift):
                print("    The kit does not write through links: move a link out of the folder, or make it a file.")
        print(f"  preserved (never overwritten): {', '.join(PRESERVE_FILES)} + {', '.join(d + '/' for d in PRESERVE_DIRS)}")
        if mine:
            print(f"  yours, left as they are: {', '.join(map(_shown, mine))}\n"
                  f"    (the kit's version of each goes to {KIT_VERSION_DIR}/; delete yours to take it)")
        stay = [rel for rel in _own_scripts(root, kit) if rel not in drift]
        if stay:
            print(f"  yours in scripts/, left as they are: {', '.join(map(_shown, stay[:8]))}"
                  + (f" and {len(stay) - 8} more" if len(stay) > 8 else ""))
        lost = [rel for rel in replaced if rel not in bring_back]
        if lost:
            print(f"  REPLACED BEFORE: {len(lost)} file(s) held a text of yours and hold the kit's now. Before "
                  "v3.15.10\n    an upgrade did that without saying so. If it was not you, yours are in Git:")
            for rel in lost:
                print(f"    ! {_shown(rel)}   (see it: git show {replaced[rel]}:./{_shown(rel)})")
            print("    To put one back and keep it from now on, add:  --keep PATH")
        theirs = _their_manifest(root) if known in ("git", "by text") else ""
        if theirs:
            print("  docs/manifest.json: the index the kit generates took the place of yours. To have yours back "
                  f"under\n    another name:  git show {theirs}:./docs/manifest.json > docs/OTHER-NAME.json")
        if known == "partial history":
            print("  note: this clone has only part of the Git history, so which files were yours before "
                  "the kit cannot be told.\n    Run `git fetch --unshallow`, then this again.")
        elif known == "by text":
            print("  note: this copy of the kit does not have the Git history of the version installed here, so a "
                  "file that was yours before\n    the kit is told by its text and by your own history. If one is "
                  "missing above, keep it with:  --keep PATH")
        unsure = sorted(_unsure(root, kit, baseline, whose) - set(mine) - set(drift))
        if unsure:
            print(f"  these {len(unsure)} get the kit's text of today, and whose the text they hold is cannot be told "
                  f"for sure:\n    {', '.join(map(_shown, unsure))}")

        if not a.write:
            print("  (plan only — nothing changed; re-run with --write to apply)")
            return 0

        # --write from here
        if known == "partial history" and not a.force:
            print("upgrade: refusing to write while it is not known which files are yours: this clone has "
                  "only part of the Git history. Run `git fetch --unshallow` first, or pass --force to "
                  "take the kit's version of every file.", file=sys.stderr)
            return 2
        # Told by its text a short file of the project's can pass for the kit's. Nothing is lost
        # for good while Git has it, so then a file Git does not have as it is stops the upgrade.
        loose = _not_in_git(root, unsure) if baseline else []
        if loose and not a.force:
            print(f"upgrade: refusing to replace {len(loose)} file(s) that Git does not have as they are now: "
                  f"{', '.join(map(_shown, loose[:8]))}{' ...' if len(loose) > 8 else ''}. It cannot be told for "
                  "sure whose they are. Commit them, which keeps them (`git add -f` for a file your .gitignore "
                  "names), or say whose they are: --keep PATH for one of yours, --force for the kit's version "
                  "of the rest. Then run this again.",
                  file=sys.stderr)
            return 2
        unsaved = [k for k in bring_back if _run(["git", "status", "--porcelain", "--", k], cwd=root).stdout.strip()]
        if unsaved:
            print(f"upgrade: --keep {unsaved[0]}: it has changes that are not committed, and bringing your "
                  "earlier version back would lose them. Commit or undo them first.", file=sys.stderr)
            return 2
        if drift and not a.force and set(drift) <= set(_in_the_way(root, kit)):
            print("upgrade: refusing while a file of yours in scripts/ would be imported in place of a module "
                  "the kit's scripts mean. Move it to tools/, or pass --force to leave it there.", file=sys.stderr)
            return 2
        if drift and not a.force:
            print("upgrade: refusing to overwrite locally-modified machinery files without --force "
                  "(review them, or pass --force).", file=sys.stderr)
            return 2
        if not baseline and not a.force:
            print("upgrade: no install.json baseline — re-run with --force to apply without drift "
                  "protection.", file=sys.stderr)
            return 2

        # Authority TOCTOU guard (v3.8.10 / P1): if .substrate config or any frozen
        # required_* lock changed since we derived `answers` (e.g. during _resolve_kit),
        # those answers are stale — abort BEFORE any mutation rather than render an
        # inconsistent state (e.g. a raised lock with the old config).
        if _authority_snapshot(root) != _auth0:
            print("upgrade: .substrate authority (config / required_* locks) changed during "
                  "source resolution — aborting to avoid rendering a stale, inconsistent state. "
                  "Nothing was changed; re-run.", file=sys.stderr)
            return 2

        # External-write guard (v3.8.11 / P1): refuse if any owned destination is a symlink
        # or resolves outside root — the render's `cp` would FOLLOW it and overwrite a file
        # outside the repo. Hard tamper condition: refused even with --force.
        unsafe = _unsafe_owned_dests(root, baseline, coverage, sorted(_kit_overwrite_set(kit)))
        if unsafe:
            print("upgrade: refusing — owned destination(s) are symlinks or resolve outside "
                  f"the repo (a render would write outside root): {', '.join(unsafe[:8])}"
                  + (" …" if len(unsafe) > 8 else "") + ". Restore them to regular in-repo "
                  "files and re-run.", file=sys.stderr)
            return 2

        for rel in bring_back:
            if not _bring_back(root, rel, replaced[rel]):
                print(f"upgrade: could not read {rel} from commit {replaced[rel]}; nothing was rendered.",
                      file=sys.stderr)
                return 2
        backup = tmp / "preserve"
        saved = _backup(root, backup, mine)
        # Final authority re-check immediately before the mutating render (v3.8.13 / P1):
        # root is still UNMUTATED here (_backup only COPIED it), so if the authority changed
        # since _auth0 we simply abort — no stale render, and no lock is ever lowered. The
        # backup was captured with authority == _auth0 (just verified), so the post-render
        # _restore reconstitutes exactly the state the answers were derived from. (This
        # replaces the v3.8.12 transactional overwrite, which could LOWER a concurrently
        # raised lock — violating raise-only.)
        if _authority_snapshot(root) != _auth0:
            print("upgrade: .substrate authority (config / required_* locks) changed before "
                  "the render — aborting; nothing was mutated. Re-run.", file=sys.stderr)
            return 2
        alias = _profile_alias(answers)
        cmd = ["bash", str(kit / "bootstrap.sh"), "--target", str(root), "--force", "--no-doctor",
               "--profile", alias, "--lang", answers.get("lang", "auto"),
               "--runner", answers.get("runner", "auto"), "--workflow", answers.get("workflow", "superpowers"),
               "--ui", answers.get("ui", "no")]
        # The render must not decide the sandbox. A kit from before v3.15.10 writes
        # .substrate/config afresh and the project's own is restored after it, so an
        # opt-out there would not count. The upgrade decides once, after the restore
        # (below). A kit too old for the flag has no sandbox step to skip.
        _renderer = _safe_read_text(kit / "bootstrap.sh", kit, max_bytes=8 << 20) or ""
        if "--no-host-sandbox" in _renderer:
            cmd.append("--no-host-sandbox")
        had_file = tmp / "project-files"
        had_file.write_bytes(os.fsencode("".join(rel + "\n" for rel in mine)))
        if "--own-files-from" in _renderer:
            cmd += ["--own-files-from", str(had_file)]
        if "--leave-from" in _renderer:
            # What this upgrade preserves is not written at all. It was, and then put back: an
            # upgrade stopped in between left a starting text where the project's AGENTS.md was.
            stays = tmp / "stays"
            stays.write_bytes(os.fsencode("".join(
                rel + "\n" for rel in _files_in(root, saved) if rel not in mine)))
            cmd += ["--leave-from", str(stays)]
        # Capture the required_* lock values as the LAST read before the mutation (v3.8.14 / P1):
        # a concurrent RAISE landing between the check above and the render would be clobbered by
        # bootstrap+restore, so we reconcile raise-only after restore (never lower it). The
        # residual sub-ms window — a raw non-cooperating writer between this read and bootstrap's
        # first write — is documented, not silently claimed closed (a mandatory lock the substrate
        # cannot impose on arbitrary processes would be required to fully close it).
        _lock_names = ("required_profile", "required_remote_governance", "required_sandbox")
        _snap_pre = _authority_snapshot(root)
        _locks_pre = {_n: _lock_from_snapshot(_snap_pre, _n) for _n in _lock_names}
        # The renderer's process context is the target, not whichever checkout or
        # shell directory launched the engine. `--target` controls bootstrap's
        # intended destinations; cwd=root also contains any relative auxiliary
        # writes made by the selected renderer and matches the finalizer context.
        try:
            r = _run(cmd, cwd=root)
        except BaseException:       # Ctrl-C reaches the renderer too
            _restore(root, backup, saved, mine)
            print("upgrade: stopped. Your own files are as they were, and some of the kit's are already "
                  "the new ones: run the same command again to finish.", file=sys.stderr)
            raise
        if r.returncode != 0:
            _restore(root, backup, saved, mine)
            print(f"upgrade: bootstrap --force FAILED; restored preserved files.\n{r.stderr[-1500:]}",
                  file=sys.stderr)
            return 2
        for ln in (r.stdout or "").splitlines():
            if ln.startswith(("    FIX ", "    LOOK ")):
                print(_shown(ln))
        _set_beside(root, mine, backup)
        _restore(root, backup, saved, mine)
        if a.profile:
            _apply_profile_ratchet(root, a.profile)
        # Floor the config's capability flags to the frozen locks (v3.8.22): the render already
        # honored required_remote_governance/required_sandbox, but the PRESERVED config line may
        # still say 0 — raise it so the end state is consistent (else check_substrate_config, and
        # the v3.8.22 postcondition config-validity gate, correctly reject it).
        _apply_capability_floor(root)
        # Raise-only lock reconciliation (v3.8.14 / P1): never leave a required_* lock LOWER than
        # the value observed just before the render — a concurrent raise that landed in the
        # check->render window must survive (bootstrap+restore would otherwise clobber it down).
        _reconciled = False
        for _n in _lock_names:
            _cur = _lock_from_snapshot(_authority_snapshot(root), _n)
            _want = _lock_ge(_cur or "", _locks_pre.get(_n) or "")
            if _want and _want != _cur:
                try:
                    _safe_atomic_write(root / ".substrate" / _n, _want + "\n", root=root)
                    print(f"upgrade: raise-only reconcile: {_n} {_cur or '(unset)'} -> {_want}",
                          file=sys.stderr)
                    _reconciled = True
                except Exception:
                    pass
        # A reconciliation means a concurrent RAISE landed after our render answers were fixed,
        # so the freshly rendered config/hooks are STALE relative to the now-higher lock (e.g.
        # required_profile=strict but SUBSTRATE_PROFILE="standard" and no strict hook). Do NOT
        # claim success with that internally-inconsistent state — fail so the operator re-runs,
        # which will render consistently against the raised lock (v3.8.15 / P1). The lock is
        # preserved raised (never lowered); only fresh provenance is skipped.
        if _reconciled:
            print("upgrade: a required_* lock was RAISED concurrently during the render — the "
                  "rendered config/hooks are stale relative to the new lock. The raise was "
                  "preserved; re-run `upgrade --write` to render consistently.", file=sys.stderr)
            return 2

        # POST-CONDITION authority check (v3.8.19 / P1, finding upgrade:593): the v3.8.15
        # `_reconciled` failure only fires when the reconcile loop itself had to WRITE a lock
        # back up — a raise landing after _restore but BEFORE the reconcile read leaves
        # _cur == the raised value, _reconciled stays False, and the upgrade claimed success
        # with config/hooks stale vs the lock. Success must be a property of the END STATE,
        # not of how we got there: re-derive the render answers from the CURRENT on-disk
        # authority (config + locks, floored exactly like the pre-render derivation) and
        # compare with the answers actually rendered. Any mismatch means the render is stale
        # relative to the authority as it exists NOW -> fail (rc 2) so a re-run renders
        # consistently. (Residual: a raise between THIS read and process exit remains, as
        # documented — no smaller window exists without OS-level locking.)
        # v3.8.20 (P1, finding upgrade:750): _answers_from_snapshot treats a MISSING config as
        # b"" -> {} -> all-DEFAULT answers, so when the rendered answers equal the defaults
        # (a plain standard install), an authority file DELETED after _restore compared EQUAL
        # ("default-equivalent absence") and the upgrade returned 0 with no config on disk.
        # Success must first require the CONCRETE end state: every authority file present as a
        # regular (non-symlink) file with readable snapshot bytes, config carrying an explicit
        # SUBSTRATE_PROFILE line, and each lock holding a value bootstrap could have written.
        # v3.8.21 (P1, finding upgrade:846): this ran only ONCE, BEFORE the finalizers — a lock
        # raise landing DURING update_manifest/write_install_json still claimed success. It is
        # now a reusable closure re-evaluated AFTER the finalizers too (the last read before exit,
        # shrinking the window to the documented irreducible residual).
        def _authority_postcondition():
            _an = _authority_snapshot(root)
            _bk = []
            for _n in ("config", "required_profile", "required_remote_governance", "required_sandbox"):
                _p = root / ".substrate" / _n
                if _an.get(_n) is None or not _p.is_file() or _p.is_symlink():
                    _bk.append(_n)
            if "SUBSTRATE_PROFILE" not in _parse_config_text(
                    (_an.get("config") or b"").decode("utf-8", "replace")):
                _bk.append("config:SUBSTRATE_PROFILE")
            if _lock_from_snapshot(_an, "required_profile") not in _PROF_RANK:
                _bk.append("required_profile:value")
            for _n in ("required_remote_governance", "required_sandbox"):
                if _lock_from_snapshot(_an, _n) not in ("0", "1"):
                    _bk.append(_n + ":value")
            if _bk:
                return ("upgrade: authority END STATE is invalid — missing/symlinked/unreadable/"
                        f"invalid-value: {', '.join(sorted(set(_bk)))}. Refusing to claim success "
                        "without a concrete on-disk authority; restore .substrate and re-run "
                        "`upgrade --write`.")
            _f = _answers_from_snapshot(_an)
            _flp = _lock_from_snapshot(_an, "required_profile")
            if _flp and _rk.get(_flp, -1) > _rk.get(_f.get("profile") or "standard", 1):
                _f["profile"] = _flp
            if _lock_from_snapshot(_an, "required_remote_governance") == "1":
                _f["remote_governance"] = "1"
            if _lock_from_snapshot(_an, "required_sandbox") == "1":
                _f["sandbox"] = "1"
            _st = [k for k in ("profile", "lang", "runner", "sandbox", "remote_governance")
                   if str(_f.get(k)) != str(answers.get(k))]
            if _st:
                return ("upgrade: the .substrate authority changed during the render "
                        f"(stale render keys: {', '.join(_st)}) — the rendered config/hooks do not "
                        "match the authority as it now stands. Locks were never lowered; re-run "
                        "`upgrade --write` to render consistently.")
            # Canonical config validity (v3.8.22 / upgrade:812): the answer/lock checks above do
            # not catch a config that `check_substrate_config.py` (what `manage.sh check` runs)
            # rejects — e.g. an unknown key or a dangerous command value preserved from the old
            # config. Run the canonical validator (root/scripts/ is the freshly force-rendered kit
            # copy in the upgrade path; ROOT=cwd, so it validates the target's config). Only block
            # on a real validation failure (rc 2), not an execution/env error (traceback), so a
            # missing venv can never false-fail a legitimate upgrade.
            # v3.8.23 (P1, upgrade:916): the v3.8.22 gate ran the TARGET's validator and failed
            # OPEN on a crash (`rc == 2 and "Traceback" not in out`), so a concurrent writer that
            # replaced `scripts/check_substrate_config.py` with a crashing file made the check
            # silently pass — and rc 1 (dangerous command values) was never covered at all. Now:
            # run the KIT's trusted copy (its `__file__`-relative siblings — harness_patterns.json,
            # sandbox_detect.py — resolve inside the kit, and cwd=root keeps the TARGET's config as
            # the subject), and treat ANY nonzero rc as a failure. Trusted stdlib-only code that
            # cannot run is itself a real problem, so there is no fail-open path left.
            _ckit = kit / "scripts" / "check_substrate_config.py"
            _cpath = _ckit if _ckit.is_file() else (root / "scripts" / "check_substrate_config.py")
            # Pin the validator's notion of the repo to THIS root (v3.8.23 auditor): the validator
            # resolves its root via _substrate_root, which honors SUBSTRATE_PROJECT_DIR /
            # CLAUDE_PROJECT_DIR BEFORE cwd — in an agent session whose env points at a different
            # tree, cwd=root alone would validate the WRONG repo's config.
            _cenv = dict(os.environ)
            _cenv["SUBSTRATE_PROJECT_DIR"] = str(root)
            _cenv.pop("CLAUDE_PROJECT_DIR", None)
            _cc = _run([sys.executable, "-I", str(_cpath)], cwd=root, env=_cenv)
            _ccout = ((_cc.stdout or "") + (_cc.stderr or "")).strip()
            if _cc.returncode != 0:
                return ("upgrade: the rendered .substrate/config fails canonical validation "
                        f"(check_substrate_config rc={_cc.returncode}: {_ccout[-300:]}) — the same "
                        "check `manage.sh check` enforces. Fix .substrate/config and re-run.")
            return None

        _pc = _authority_postcondition()
        if _pc:
            print(_pc, file=sys.stderr)
            return 2

        # consistency + fresh provenance — run the KIT's copies (v3.8.24 / upgrade:961): these ran
        # the TARGET's `root/scripts/*.py` AFTER the drift gate, so a concurrent replacement landing
        # in that window executed target code and still produced a "successful" upgrade. The kit is
        # verified/resolved by now, so its copies are the trusted ones; cwd=root (+ the pinned
        # SUBSTRATE_PROJECT_DIR below, and write_install_json's explicit --root) keeps the TARGET as
        # the subject. Falls back to root's copy only if the kit lacks the file.
        def _tool(name: str) -> str:
            kp = kit / "scripts" / name
            return str(kp if kp.is_file() else (root / "scripts" / name))
        _tenv = dict(os.environ)
        _tenv["SUBSTRATE_PROJECT_DIR"] = str(root)
        _tenv.pop("CLAUDE_PROJECT_DIR", None)
        mf = _run([sys.executable, "-I", _tool("update_manifest.py"), "--fix"], cwd=root, env=_tenv)
        # Prefer the commit parsed from the VERIFIED trusted comment (a .zip extract has no
        # .git, so git rev-parse would record 'none' — v3.7.16 P2b). Fall back to git for a
        # directory source that IS a checkout.
        commit = verified_commit or "none"
        if commit == "none":
            gc = _run(["git", "rev-parse", "--short", "HEAD"], cwd=kit)
            if gc.returncode == 0:
                commit = gc.stdout.strip()
        # An older kit's writer has no `project_files`; this engine then says so by not asking.
        # The installer has recorded what it wrote, and the writer leaves that as it is.
        _writer = _safe_read_text(_tool("write_install_json.py"), kit, max_bytes=1 << 20) or ""
        had = ["--project-files-from", str(had_file)] if "--project-files-from" in _writer else []
        if had and known not in ("recorded", "git") and "--unsettled" in _writer:
            had.append("--unsettled")       # the next upgrade asks Git again
        wj = _run([sys.executable, "-I", _tool("write_install_json.py"),
              "--root", str(root), "--version", new_ver, "--commit", commit, *had,
              "--source", str(src), "--installed-at", datetime.now(timezone.utc).isoformat(),
              "--profile", answers.get("profile", "standard"), "--lang", answers.get("lang", "auto"),
              "--runner", answers.get("runner", "auto"), "--ui", answers.get("ui", "no"),
              "--workflow", answers.get("workflow", "superpowers"),
              "--sandbox", str(answers.get("sandbox", "0")),
              "--remote-governance", str(answers.get("remote_governance", "0"))], cwd=root, env=_tenv)
        # Do NOT claim success if a finalizer failed (v3.8.10 / P2): a failed
        # write_install_json (e.g. install.json is a directory) leaves drift protection /
        # fresh provenance absent, yet the kit files were already applied — surface it.
        # Trust the RESULT on disk, not just the finalizer rc (v3.8.11 / P2): write_install_json
        # can exit 0 yet not have written (e.g. .substrate/install.json is a DIRECTORY), leaving
        # provenance/drift-protection silently absent. Verify install.json is now a regular file
        # carrying the new version.
        prov_ok = False
        ij = root / ".substrate" / "install.json"
        try:
            if ij.is_file() and not ij.is_symlink():
                _pj = json.loads(_safe_read_text(ij, root, max_bytes=8 << 20) or "null")
                prov_ok = isinstance(_pj, dict) and _pj.get("kit_version") == new_ver
        except Exception:
            prov_ok = False
        if mf.returncode != 0 or wj.returncode != 0 or not prov_ok:
            print(f"upgrade: kit files applied, but a FINALIZER FAILED (manifest rc={mf.returncode}, "
                  f"provenance rc={wj.returncode}, provenance_written={prov_ok}) — drift protection / "
                  f"fresh provenance may be incomplete. Review and re-run.\n"
                  f"{((wj.stderr or '') + (mf.stderr or ''))[-800:]}", file=sys.stderr)
            return 2
        # Re-check the authority AFTER the finalizers (v3.8.21 / upgrade:846): a lock raise landing
        # during update_manifest/write_install_json would otherwise slip past the pre-finalizer
        # check and claim success with a stale render. This is the last read before exit.
        _pc2 = _authority_postcondition()
        if _pc2:
            print(_pc2, file=sys.stderr)
            return 2
        # Claude Code's own sandbox, on by default where this machine has it
        # (v3.15.0). The KIT's copy runs, as install runs it: this engine is the
        # target's own, and so is the copy beside it. It never fails the upgrade,
        # and SUBSTRATE_HOST_SANDBOX="off" leaves it alone.
        _hs = kit / "scripts" / "host_sandbox.py"
        if _hs.is_file():
            try:
                _r = subprocess.run([sys.executable, "-I", str(_hs), "--auto", "--root", str(root)],
                                    capture_output=True, text=True, timeout=120)
                _lines = [ln for ln in (_r.stdout or "").splitlines() if ln.startswith("host sandbox:")]
                if _lines:
                    print(_lines[-1])
            except (OSError, subprocess.TimeoutExpired):
                print("host sandbox: not checked (the tool did not answer); ./manage.sh enable host-sandbox --plan")
        print(f"substrate upgrade: applied {new_ver}. Review `git diff`, run `./manage.sh check`, then commit.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
