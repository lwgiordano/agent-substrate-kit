#!/usr/bin/env python3
"""Validate that every HISTORY.md entry header REFERENCES A
RESOLVABLE git commit.

The header format (see scripts/append_history.py) is:

    ## <ISO timestamp> — <ULID> — <git-sha-short | "WORKING" | "Correction*">

What this validator catches (claims it CAN make):
  - SHA references where `git cat-file -e <sha>^{commit}` fails —
    typo, branch deleted, forgotten rebase, or aspirational SHA
    (entry written but commit never made it).
  - Headers whose third field doesn't match the documented format
    (allowed: 7-40 hex chars; "WORKING" for bootstrap; "Correction"
    or any text starting with "Correction" for explicit correction
    entries that don't pin a fresh SHA).
  - Correction entries that supersede nothing: one naming a SHA no
    entry references, or naming a SHA that RESOLVES (so the entry it
    claims to correct was never broken). Without these the escape
    hatch below would be a silencer.

CORRECTING A BAD SHA (v3.8.49). HISTORY is append-only, so a wrong
SHA cannot be edited out — the remedy has to be additive. Append an
entry whose third field is `Correction-of-<bad-sha>`; that supersedes
the unresolvable-SHA finding for every EARLIER entry naming that SHA (a
repeated typo needs one correction, not one per occurrence), and the body should
name the right commit for human readers. This gate PRINTED that advice
from the start but never implemented the pairing: the marker was
counted and skipped, so following the printed instruction changed
nothing and a repo that hit it stayed red with no permitted way out.
The supersede applies ONLY to "does not resolve" — a future-dated SHA
is a different finding and is never silenced this way.
  - Commits whose author date is FUTURE relative to the entry
    timestamp — heuristic catch for a future-dated SHA snuck into
    HISTORY (rare but real).

What this validator EXPLICITLY DOES NOT catch: an entry referencing
the WRONG real commit. The off-by-one class — where
append_history.py was invoked BEFORE git commit and captured the
parent commit — leaves the entry pointing at a real SHA that ALSO
touched the same files (both parent and child often do during
HISTORY-only commits). The validator can't disambiguate without
out-of-band knowledge of which commit the entry intends to
document. The structural fix lives at the AUTHORING layer (the
--commit-hash flag in append_history.py + the AGENTS.md
"commit first, then append HISTORY" workflow rule), not here.

ENTRIES ARE KEPT WHOLE. `.gitattributes` merges HISTORY with git's union
driver, and that driver works line by line, not by entry: when both sides of a
merge end with the same lines (every entry written before the fields were
reordered ends with `**Outcome:** <label>` and a blank line) it keeps one copy,
so the first side's last entry loses those lines. A rebase or cherry-pick
replays commits through the same driver. Only a checkout with a memory chain
noticed (RECORD MISMATCH); CI and a fresh clone have none, and the outcome check
only warned about the missing label. So every entry that the base branch
has, or that a commit on this branch added, must still be in the working file
with its committed text, no damaged copy of one may remain, and no entry may be
there a second time because a merge wrote it again. The commits
compared are those not on the base branch (see _base_commit), or the last
_NO_BASE_WINDOW commits when a checkout has no base at all; in CI with no base,
or with a base HEAD shares no history with, the check stops with exit 2, as
the provenance check does. The base branch's entries are read at the newest
base commit HEAD holds, so a branch is not held to text the base has since
changed. The working file counts
as a merge of HEAD and MERGE_HEAD while a merge is in progress. A commit that
drops an entry can be repaired by a later one: only the working file has to be
whole. `--repair` rewrites it that way, putting each entry back as committed
where its damaged copy stood and removing a second copy, and then runs the check.

Exit codes: 0 ok | 1 drift detected | 2 environment problem.

Usage (prefix with `uv run` / `poetry run` per your dep manager):
    python scripts/check_history_sha.py
    python scripts/check_history_sha.py --verbose
    python scripts/check_history_sha.py --repair
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

_REPO = Path(__file__).resolve().parents[1]
_HISTORY = _REPO / "docs" / "HISTORY.md"

sys.path.insert(0, str(Path(__file__).resolve().parent))
# v3.8.43 (round-26 sweep): HISTORY.md is agent-writable and append-only, so the
# SHA gate must not read it through a link or block on a FIFO. Found by
# check_raw_file_io.py, not by an external audit round.
try:
    from _doc_common import safe_read_text as _safe_read_text
except Exception:  # pragma: no cover - stripped install
    def _safe_read_text(path, root=None, max_bytes=None, tail_bytes=None):
        return None
# v3.9.0: the outcome rule is the one append_history enforces at write time —
# imported, not restated. No fallback: a validator that cannot load the rule must
# not pass labelled entries unchecked.
from _doc_common import HISTORY_OUTCOME_LINE_RE as _OUTCOME_LINE_RE  # noqa: E402
from _doc_common import history_entries as _history_entries  # noqa: E402
from _doc_common import history_entry_outcome as _entry_outcome  # noqa: E402
from _doc_common import history_unit as _history_unit  # noqa: E402
from _doc_common import history_malformed_outcome_lines as _malformed  # noqa: E402
from _doc_common import history_outcome_problem as _outcome_problem  # noqa: E402
from _doc_common import release_evidence_status as _release_evidence_status  # noqa: E402

# `## <ts> — <token> — <sha|WORKING|Correction...>` with em-dash
# separators. The token is usually a ULID (uppercase Crockford-32:
# 0-9 + A-Z minus I,L,O,U) but can also be `NO_SESSION` when
# append_history runs without an active CURRENT_SESSION.md, OR a
# project-specific token shape. Accept any [0-9A-Z_]+ to cover both.
_HEADER_RE = re.compile(
    r"^## (?P<ts>\S+) — (?P<ulid>[0-9A-Z_]+) — (?P<sha>.+)$",
    re.MULTILINE,
)
_SHA_HEX_RE = re.compile(r"^[0-9a-f]{7,40}$")
# A correction entry that names WHICH SHA it supersedes, so the pairing is
# machine-checkable rather than operator-readable prose. Separators are
# liberal (`-`, `_`, `:`, space) because this is hand-typed under pressure,
# but the target must be a bare hex SHA — anything else stays a plain
# `Correction` marker, which is still accepted and supersedes nothing.
_CORRECTION_OF_RE = re.compile(
    r"^correction[-_: ]*of[-_: ]+(?P<sha>[0-9a-fA-F]{7,40})$",
    re.IGNORECASE,
)


def _entry_units(text: str) -> list[str]:
    """Whole entries, ignoring only separator newlines added by union merges."""
    headers = list(_HEADER_RE.finditer(text))
    return [text[m.start():(headers[i + 1].start() if i + 1 < len(headers) else len(text))]
            .rstrip("\n") for i, m in enumerate(headers)]


_GIT_ENV: dict | None = None


def _git_env() -> dict:
    """os.environ without git's repo-routing and config-injection variables, so
    every read below sees this repository's own objects."""
    global _GIT_ENV
    if _GIT_ENV is None:
        try:
            from memory_log import _clean_env
            env = _clean_env()
        except ImportError:  # a copy without the memory chain: drop every GIT_ variable
            env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0")
        _GIT_ENV = env
    return _GIT_ENV


def _git_run(*args: str, stdin: bytes | None = None, check: bool = True):
    return subprocess.run(["git", "-c", "core.fsmonitor=false", *args], cwd=_REPO,
                          env=_git_env(), input=stdin, capture_output=True, timeout=30,
                          check=check)


def _git(*args: str) -> str:
    return _git_run(*args).stdout.decode("utf-8")


def _git_try(*args: str) -> str | None:
    p = _git_run(*args, check=False)
    return p.stdout.decode("utf-8") if p.returncode == 0 else None


def _merge_heads() -> list[str]:
    """Full ids of the commits an in-progress merge brings in. Git worktrees keep
    MERGE_HEAD in their own administration directory. Unreadable is an error,
    never "no merge"."""
    admin = Path(_git("rev-parse", "--absolute-git-dir").strip())
    merge_path = admin / "MERGE_HEAD"
    if not os.path.lexists(merge_path):
        return []
    raw = _safe_read_text(merge_path, admin, max_bytes=65536)
    if not raw or not raw.strip():
        raise ValueError("unreadable MERGE_HEAD")
    heads = []
    for sha in raw.splitlines():
        if not re.fullmatch(r"[0-9a-f]{40,64}", sha):
            raise ValueError("malformed MERGE_HEAD")
        heads.append(_git("rev-parse", "--verify", f"{sha}^{{commit}}").strip())
    return heads


_EVENT_CAP = 4 << 20  # bytes of the Actions event payload this reads


def _event_default_branch() -> str:
    """The repository's default branch as the Actions event payload names it, or "".

    A push run has no GITHUB_BASE_REF and actions/checkout sets no origin/HEAD, so
    a project whose default branch is not called main or master had no base in CI
    and every push stopped with exit 2. The runner writes the payload outside the
    repository; a name from it is used only after the same checks as the other two."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return ""
    try:
        with open(os.environ.get("GITHUB_EVENT_PATH", ""), "rb") as fh:
            raw = fh.read(_EVENT_CAP + 1)
        if len(raw) > _EVENT_CAP:
            return ""
        name = json.loads(raw)["repository"]["default_branch"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return ""
    return name if isinstance(name, str) else ""


def _base_commit(git_try) -> tuple[str, str] | None:
    """(merge-base of HEAD with the upstream base branch, its ref), or None.

    v3.10.5: "imported" meant "committed at HEAD", and in CI HEAD contains the
    pull request itself, so a forged shipped-green entry committed with
    --no-verify passed as imported. An entry is imported only if the base branch
    already had it: the PR's base in Actions, else origin's default branch."""
    wanted = []
    chosen = os.environ.get("SUBSTRATE_HISTORY_BASE", "")
    for name in (chosen, os.environ.get("GITHUB_BASE_REF", ""), _event_default_branch()):
        name = name.strip()
        if name and re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", name) and ".." not in name \
                and not name.startswith("-"):
            wanted.append(f"refs/remotes/origin/{name}")
            if name == chosen.strip() and "/" in name:
                # In a fork the base is another remote's branch: `upstream/main`.
                # With origin's stale copy as the base, upstream's own commits
                # counted as this branch's. Only the variable the person sets
                # may name another remote.
                wanted.append(f"refs/remotes/{name}")
    wanted += ["refs/remotes/origin/HEAD", "refs/remotes/origin/main", "refs/remotes/origin/master"]
    for ref in wanted:
        tip = git_try("rev-parse", "--verify", "-q", f"{ref}^{{commit}}")
        if tip:
            base = git_try("merge-base", "HEAD", tip.strip())
            if not base:
                # Unknown is not "everything at HEAD is imported" (v3.10.5 audit).
                raise ValueError(f"HEAD shares no history with {ref}; if this branch is "
                                 "unrelated on purpose, set SUBSTRATE_HISTORY_BASE to its "
                                 "own branch on the remote")
            return base.strip(), ref
    if os.environ.get("GITHUB_ACTIONS") == "true":
        raise ValueError("no base branch to compare HISTORY with in CI; "
                         "set SUBSTRATE_HISTORY_BASE to the base branch name")
    return None


def _committed_history_entries() -> tuple[Counter, Counter | None, str | None]:
    """Reported provenance, NEVER release proof. Fail if Git cannot answer.

    Returns (imported, at_head, base_ref). With an upstream base branch, imported
    entries are those the base already had and at_head holds what HEAD commits;
    with none (a clone without origin), imported is what HEAD commits and at_head
    is None. A merge can bring unchanged entries from either parent. Counter union
    takes the maximum multiplicity across parents, not their sum: the common
    ancestor must not authorize an extra identical success entry.
    """
    git, git_try = _git, _git_try
    if _git_try("rev-parse", "--verify", "-q", "HEAD^{commit}") is None and _head_is_unborn():
        # Nothing is committed on this branch, so no claim in the file is an
        # imported one. This used to stop the check with exit 2.
        return Counter(), Counter(), None
    refs = [git("rev-parse", "--verify", "HEAD^{commit}").strip(), *_merge_heads()]

    def entries_at(commits):
        entries = Counter()
        for ref in commits:
            listing = git("ls-tree", "-z", ref, "--", "docs/HISTORY.md")
            if not listing:
                continue
            metadata, path = listing.rstrip("\0").split("\t", 1)
            mode, kind, oid = metadata.split()
            if mode not in ("100644", "100755") or kind != "blob" or path != "docs/HISTORY.md":
                raise ValueError("committed HISTORY is not a regular blob")
            size = int(git("cat-file", "-s", oid).strip())
            if size > 64 << 20:
                raise ValueError("committed HISTORY exceeds read limit")
            entries |= Counter(_entry_units(git("cat-file", "blob", oid)))
        return entries

    at_head = entries_at(refs)
    base = _base_commit(git_try)
    if base is None:
        return at_head, None, None
    # Each parent of an in-progress merge counts for what the base BRANCH has of it.
    # Measured against base[0], the fork point, this added nothing: merging the
    # base branch into a pull request's branch read the base's newer entries as new.
    tip = git("rev-parse", "--verify", f"{base[1]}^{{commit}}").strip()
    bases = [base[0]] + [mb.strip() for mb in (git_try("merge-base", r, tip) for r in refs[1:])
                         if mb]
    return entries_at(bases), at_head, base[1]


# --- Entries are kept whole (see the module docstring) ------------------------
_NO_BASE_WINDOW = 50
_WORKTREE = "WORKTREE"  # the node that stands for the working file


def _history_oids(commits: list[str]) -> dict[str, str | None]:
    """Blob id of docs/HISTORY.md at each commit, None where the commit has none.
    `cat-file --batch-check` says "missing" both for a path the tree lacks and for
    a blob whose object is gone, so each such answer is checked against the tree:
    a lost object is an error, never "no HISTORY here"."""
    if not commits:
        return {}
    names = "".join(f"{c}:docs/HISTORY.md\n" for c in commits).encode()
    lines = _git_run("cat-file", "--batch-check", stdin=names).stdout.decode().splitlines()
    if len(lines) != len(commits):
        raise ValueError("git cat-file answered out of step")
    oids: dict[str, str | None] = {}
    for c, line in zip(commits, lines):
        parts = line.split()
        if len(parts) == 2 and parts[1] == "missing":
            if _git("ls-tree", c, "--", "docs/HISTORY.md").strip():
                raise ValueError(f"committed HISTORY blob at {c[:12]} is missing")
            oids[c] = None
            continue
        if len(parts) != 3 or parts[1] != "blob":
            raise ValueError("committed HISTORY is not a regular blob")
        if int(parts[2]) > 64 << 20:
            raise ValueError("committed HISTORY exceeds read limit")
        oids[c] = parts[0]
    return oids


_READ_CAP = 128 << 20  # bytes of committed HISTORY one run may compare


def _history_texts(oids) -> dict[str, str]:
    """Text of each blob id, read in one `cat-file --batch`. More than _READ_CAP
    bytes in all is an error, so a pre-commit run cannot be made to hang."""
    want = sorted({o for o in oids if o})
    if not want:
        return {}
    sizes = _git_run("cat-file", "--batch-check=%(objectsize)",
                     stdin="".join(o + "\n" for o in want).encode()).stdout.split()
    if len(sizes) != len(want) or not all(s.isdigit() for s in sizes):
        raise ValueError("unreadable committed HISTORY blob")
    if sum(int(s) for s in sizes) > _READ_CAP:
        raise ValueError(f"the HISTORY versions to compare exceed {_READ_CAP >> 20} MiB")
    raw = _git_run("cat-file", "--batch", stdin="".join(o + "\n" for o in want).encode()).stdout
    texts: dict[str, str] = {}
    pos = 0
    for o in want:
        nl = raw.index(b"\n", pos)
        head = raw[pos:nl].decode().split()
        if len(head) != 3 or head[0] != o or head[1] != "blob":
            raise ValueError("unreadable committed HISTORY blob")
        start = nl + 1
        size = int(head[2])
        texts[o] = raw[start:start + size].decode("utf-8", errors="replace")
        pos = start + size + 1
    return texts


def _first_line(unit: str) -> str:
    return unit.split("\n", 1)[0]


class _Damage:
    """What the working file lost: `missing` entries it must hold again, `left`
    damaged copies it must not hold, `extra` copies of an entry a merge wrote
    again, the node that lost or made each, and the committed text of every
    entry seen, for --repair."""

    def __init__(self):
        self.missing: Counter = Counter()
        self.left: Counter = Counter()
        self.extra: Counter = Counter()
        self.copied_at: dict[str, str] = {}
        self.lost_at: dict[str, str] = {}
        self.made_at: dict[str, str] = {}
        self.raw: dict[str, str] = {}
        self.rank: dict[str, int] = {}
        self.parents: dict[str, list[str]] = {}
        self.merging = False

    def __bool__(self):
        return bool(self.missing or self.left or self.extra)


def _head_is_unborn() -> bool:
    """True when HEAD names a branch that has no commit yet: a new repository, an
    orphan branch, or a clone fetched before its first commit. Nothing is
    committed on it, so there is no committed entry for it to lose. A HEAD that
    names a commit Git cannot read is not this, and stays an error."""
    name = _git_try("symbolic-ref", "-q", "HEAD")
    if not name or not name.strip():
        return False
    # Exit 1 is "no such ref". A ref that names a commit object Git cannot find
    # ends with another code, and that is a broken repository, not a new branch.
    return _git_run("show-ref", "--verify", "-q", name.strip(), check=False).returncode == 1


def _window():
    """(commits oldest first, their parents, HEAD, MERGE_HEADs, the base commit or
    None, the commits among them that are on the base branch), or None when
    nothing is committed on HEAD yet. The commits are those not on the base
    branch, or the last _NO_BASE_WINDOW from HEAD when no base branch can be
    found."""
    head = _git_try("rev-parse", "--verify", "-q", "HEAD^{commit}")
    if not head:
        if _head_is_unborn():
            return None
        raise ValueError("HEAD does not resolve to a commit")
    head = head.strip()
    merging = _merge_heads()
    # In CI with no base, or with a base HEAD shares no history with, this raises:
    # a narrower window there would be a weaker check that still exits 0.
    base = _base_commit(_git_try)
    if base is not None:
        spec = [head, *merging, "--not", base[0]]
    else:
        spec = [f"--max-count={_NO_BASE_WINDOW}", head]
    rows = [r.split() for r in _git("rev-list", "--parents", "--topo-order", *spec).splitlines()]
    nodes = [r[0] for r in reversed(rows) if r]
    parents = {r[0]: r[1:] for r in rows if r}
    on_base: set[str] = set()
    if base is not None:
        # A merge that brings in the base branch puts the base's newer commits in
        # the window. What they did to an entry is the base's own record.
        tip = _git("rev-parse", "--verify", f"{base[1]}^{{commit}}").strip()
        newer = set(_git("rev-list", tip, "--not", base[0]).split())
        on_base = newer.intersection(nodes)
    return nodes, parents, head, merging, (base[0] if base is not None else None), on_base


def _entry_damage(final_text: str) -> _Damage:
    """Compare the working file with the committed versions of HISTORY.

    An entry is original when the base branch has it, or when a commit in the
    window adds it under a header no entry it lost had. An entry a commit adds
    under the header of one it lost is a damaged copy. Every original must be in
    the working file; no damaged copy may be.

    The base branch's record is its own. Its entries are read at the newest base
    commit HEAD holds, not at every older one a commit here forked from: the
    base may have changed an entry since (a repair, or damage that landed
    there), and a branch is not held to the older text as well. A base commit a
    merge brings into the window is read the same way.

    An entry is required once, however often a commit holds it. A union merge
    after a squash merge can write an entry twice; requiring the second copy
    left no state that passed, because a labelled duplicate fails too."""
    damage = _Damage()
    window = _window()
    if window is None:
        return damage
    nodes, parents, head, merging, base, on_base = window
    damage.merging = bool(merging)
    parents[_WORKTREE] = [head, *merging]
    damage.parents = parents
    inside = set(nodes) | {_WORKTREE}
    boundary = sorted({p for n in [*nodes, _WORKTREE] for p in parents[n] if p not in inside})
    seeds = [base] if base is not None else boundary
    oids = _history_oids([*nodes, *[b for b in sorted({*boundary, *seeds}) if b not in nodes]])

    def changed(n):
        if not parents[n]:
            return oids[n] is not None
        return any(oids[p] != oids[n] for p in parents[n])

    touched = [n for n in nodes if changed(n)]
    texts = _history_texts([oids[n] for n in [*boundary, *seeds, *touched, *parents[_WORKTREE]]]
                           + [oids[p] for n in touched for p in parents[n]])
    worktree_changed = (any(oids[p] != oids[head] for p in parents[_WORKTREE])
                        or texts.get(oids[head]) != final_text)
    if not touched and not worktree_changed:
        return damage  # no commit in the window changed HISTORY, nor did the working file

    cache: dict[str | None, Counter] = {}

    def units_of(key, text=None):
        if key not in cache:
            if text is None:
                text = texts.get(key, "") if key else ""
            units = Counter()
            for raw in _history_entries(text)[1]:
                u = _history_unit(raw)
                units[u] += 1
                damage.raw.setdefault(u, raw)
                damage.rank.setdefault(u, len(damage.rank))
            cache[key] = units
        return cache[key]

    originals: set[str] = set()
    held = Counter()  # how often the base holds an entry: its record, kept as it is
    for s in seeds:
        originals |= set(units_of(oids[s]))
        held |= units_of(oids[s])
    altered: set[str] = set()
    for n in [*touched, *([_WORKTREE] if worktree_changed else [])]:
        inherited: set[str] = set()
        for p in parents[n]:
            inherited |= set(units_of(oids[p]))
        mine = set(units_of(_WORKTREE, final_text) if n == _WORKTREE else units_of(oids[n]))
        dropped = inherited - mine
        added = mine - inherited
        if n in on_base:
            # The base changed its own record: what it dropped is no longer
            # required, and what it wrote in its place is.
            originals -= dropped
            originals |= added
            altered -= added
            held |= units_of(oids[n])
            continue
        counts = units_of(_WORKTREE, final_text) if n == _WORKTREE else units_of(oids[n])
        for u in mine & inherited:
            if counts[u] > max(units_of(oids[p])[u] for p in parents[n]):
                # A union merge after a squash merge writes an entry again.
                damage.copied_at.setdefault(u, n)
        lost_heads = {_first_line(u) for u in dropped}
        for u in dropped:
            damage.lost_at.setdefault(u, n)
        for u in added:
            if _first_line(u) in lost_heads:
                altered.add(u)
                damage.made_at.setdefault(u, n)
            else:
                originals.add(u)
    final = units_of(_WORKTREE, final_text)
    damage.missing = Counter({u: 1 for u in originals if not final[u]})
    damage.left = Counter({u: final[u] for u in altered if u not in originals and final[u]})
    damage.extra = Counter({u: final[u] - max(1, held[u]) for u in damage.copied_at
                            if final[u] > max(1, held[u])})
    return damage


_FINDINGS_SHOWN = 20


def _damage_findings(damage: _Damage) -> list[str]:
    """One finding per damaged entry, by header, the first _FINDINGS_SHOWN shown."""
    def where(node):
        if node is None:
            return "a commit on this branch"
        if node == _WORKTREE:
            return "the merge in progress" if damage.merging else "the working file"
        kind = ", a merge" if len(damage.parents.get(node, [])) > 1 else ""
        return f"commit {node[:12]}{kind}"

    seen: dict[str, str] = {}
    for u in sorted(damage.missing, key=lambda u: damage.rank.get(u, 0)):
        seen.setdefault(_first_line(u), f"was lost or changed by {where(damage.lost_at.get(u))}")
    for u in sorted(damage.left, key=lambda u: damage.rank.get(u, 0)):
        seen.setdefault(_first_line(u), "has a damaged copy, made by "
                                        f"{where(damage.made_at.get(u))}, still in the file")
    for u in sorted(damage.extra, key=lambda u: damage.rank.get(u, 0)):
        seen.setdefault(_first_line(u), "is in the file more than once: "
                                        f"{where(damage.copied_at.get(u))} wrote it again")
    out = []
    for header, what in list(seen.items())[:_FINDINGS_SHOWN]:
        m = _HEADER_RE.match(header)
        label = m.group("ts") if m else header[:40]
        label = label if label.isprintable() else repr(label)
        out.append(f"{label}: the entry {header[3:][:120]!r} {what}")
    if len(seen) > _FINDINGS_SHOWN:
        out.append(f"... and {len(seen) - _FINDINGS_SHOWN} more entries lost or changed")
    return out


def _repaired(text: str, damage: _Damage) -> str:
    """`text` with each damaged copy replaced by the committed entries that share
    its header, and any other lost entry appended, each ending in one blank line
    as append_history writes it. Every other entry is kept as it stands."""
    preamble, entries = _history_entries(text)
    restore: dict[str, list[str]] = {}
    for u in sorted(damage.missing.elements(), key=lambda u: damage.rank.get(u, 0)):
        restore.setdefault(_first_line(u), []).append(u)
    drop = Counter(damage.left)
    held = Counter(_history_unit(raw) for raw in entries)
    # Where an entry is there too often, the copies that stay are the first ones:
    # a merge writes its copy after the ones the file already held.
    keep = {u: held[u] - n for u, n in damage.extra.items()}
    seen: Counter = Counter()
    out = []
    for raw in entries:
        u = _history_unit(raw)
        seen[u] += 1
        if drop[u] > 0:
            drop[u] -= 1
            out.extend(damage.raw[m] for m in restore.pop(_first_line(u), []))
        elif u in keep and seen[u] > keep[u]:
            continue
        else:
            out.append(raw)
    for units in restore.values():
        out.extend(damage.raw[m] for m in units)
    return preamble + "".join(e if e.endswith("\n\n") else e.rstrip("\n") + "\n\n" for e in out)


_DAMAGE_REMEDY = (
    "\nHISTORY entries are never edited, and a merge must keep each one whole. Git's "
    "union merge works line by line: when both sides end with the same lines it keeps "
    "one copy, so the first side's last entry loses them. Run `python "
    "scripts/check_history_sha.py --repair` to put every entry back as committed, "
    "remove its damaged copy and any second copy a merge wrote, then commit "
    "docs/HISTORY.md.")


def _print_findings(findings: list[str], counts: str) -> None:
    print("check-history-sha: HISTORY SHA DRIFT DETECTED", file=sys.stderr)
    print("=" * 72, file=sys.stderr)
    for f in findings:
        # HISTORY text is repository data: `::` would start a workflow
        # command in an Actions log (v3.10.5).
        print(f"  {f}".replace("::", ": :"), file=sys.stderr)
    print(f"\n{len(findings)} drift issue(s){counts}.", file=sys.stderr)


def _repair(text: str, damage: _Damage) -> tuple[str, _Damage]:
    """Write the repaired file, if the repair leaves nothing lost or damaged."""
    if not damage:
        print("check-history-sha: --repair: every committed entry is whole; nothing to repair.")
        return text, damage
    fixed = _repaired(text, damage)
    after = _entry_damage(fixed)
    if after:
        print("check-history-sha: --repair could not put every entry back; "
              "docs/HISTORY.md was not changed.", file=sys.stderr)
        return text, damage
    from _doc_common import safe_atomic_write
    safe_atomic_write(_HISTORY, fixed, root=_REPO, tmp_prefix=".HISTORY.")
    put, gone = sum(damage.missing.values()), sum(damage.left.values())
    twice = sum(damage.extra.values())
    print(f"check-history-sha: --repair put back {put} committed entr{'y' if put == 1 else 'ies'}, "
          f"removed {gone} damaged cop{'y' if gone == 1 else 'ies'} and {twice} second "
          f"cop{'y' if twice == 1 else 'ies'}. Review `git diff docs/HISTORY.md`, then commit it.")
    return fixed, after


def _all_commits() -> dict[str, str]:
    """Return a dict mapping every FULL 40-char SHA in this repo's
    history to its commit ISO-8601 author date. ONE subprocess call
    (vs O(N) `git cat-file -e` calls); critical on slow filesystems
    (Google Drive checkouts can take hundreds of ms per spawn).

    the audit tool P2c7-audit-r3 Finding 3: prior implementation indexed by
    `%h` (default short, usually 7 chars). HISTORY entries with an
    8/12/40-char SHA — all valid by the header regex — would miss
    the table and report as unresolved. Indexing by `%H` (full)
    plus a prefix-match lookup (`_resolve_commit` below) handles
    every length.
    """
    out = subprocess.run(
        ["git", "log", "--all", "--pretty=format:%H %aI"],
        cwd=_REPO,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout
    table: dict[str, str] = {}
    for line in out.splitlines():
        if " " not in line:
            continue
        full, iso = line.split(" ", 1)
        table[full] = iso
    return table


def _resolve_commit(short_or_full: str, commits: dict[str, str]) -> str | None:
    """Return the commit's ISO date if `short_or_full` matches any
    full SHA in the table by exact match OR prefix. Returns None
    if no match. Linear scan; N is the repo's commit count and the
    constant is small."""
    if short_or_full in commits:
        return commits[short_or_full]
    matches = [iso for full, iso in commits.items() if full.startswith(short_or_full)]
    if len(matches) != 1:
        # 0 matches → unknown; >1 matches → ambiguous (extremely
        # rare; only happens with a SHA prefix shorter than the
        # collision floor for this repo). Both treated as "unresolved"
        # to keep the validator strict.
        return None
    return matches[0]


def _is_future_dated(commit_iso: str, entry_ts: str) -> bool:
    """Return True iff the commit's author date is more than 24h AFTER
    the entry's recorded timestamp. The HISTORY entry is appended
    AFTER the commit lands, so its timestamp should be at-or-after
    the commit's author date. A 24h grace allows for tz/clock skew
    and the legitimate case where the entry is appended a day later.
    """
    from datetime import datetime, timedelta
    try:
        ct = datetime.fromisoformat(commit_iso.replace("Z", "+00:00"))
        et = datetime.fromisoformat(entry_ts.replace("Z", "+00:00"))
    except ValueError:
        return False
    return ct - et > timedelta(hours=24)


def _is_shallow_clone() -> bool:
    """True when git reports a shallow repository. Errors (no git, no repo) are
    NOT shallow: those surface as their own failures downstream, and this must
    never turn a real gate result into a silent skip."""
    try:
        r = subprocess.run(
            ["git", "rev-parse", "--is-shallow-repository"],
            cwd=_REPO, capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and r.stdout.strip() == "true"


def _header_lines() -> set[str]:
    """The lines append_history writes above the first entry of a new file."""
    try:
        from append_history import HISTORY_HEADER
    except Exception:  # noqa: BLE001 - a stripped install: the count below still decides
        return set()
    return set(HISTORY_HEADER.splitlines())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="print every checked entry, not just findings",
    )
    parser.add_argument(
        "--repair", action="store_true",
        help="put back every committed entry a merge, rebase or edit lost or changed, "
             "remove its damaged copy, then check",
    )
    args = parser.parse_args()

    # v3.8.51 (self-audit P2): in a SHALLOW clone every SHA older than the
    # fetch boundary is simply absent, and this gate reported each one as
    # "does not resolve" with the standard remedy — append Correction-of-<sha>.
    # Following that advice in a shallow checkout corrupts HISTORY permanently:
    # in every full clone those corrections then name SHAs that RESOLVE, which
    # the v3.8.50 guard rightly treats as drift, on an append-only file that
    # cannot be edited back. GitHub Actions checks out depth=1 by default; this
    # kit's CI only avoided the trap via fetch-depth: 0, and the workaround had
    # been recorded in a knowledge note instead of in the gate. Refuse to judge
    # what cannot be seen, and name the real remedy.
    if _is_shallow_clone():
        print(
            "check-history-sha: SHALLOW CLONE — commit history is truncated, so "
            "HISTORY SHAs cannot be verified here. This is not drift. Run "
            "`git fetch --unshallow` (or check out with fetch-depth: 0) and re-run. "
            "Do NOT append Correction entries in this state.",
            file=sys.stderr,
        )
        return 2

    if not _HISTORY.is_file():
        print(f"check-history-sha: missing {_HISTORY}", file=sys.stderr)
        return 2

    text = _safe_read_text(_HISTORY, _REPO, max_bytes=64 << 20)
    if text is None:
        print(f"check-history-sha: {_HISTORY} is unreadable or not a private "
              "regular file", file=sys.stderr)
        return 2
    # ENTRIES ARE KEPT WHOLE (module docstring). Checked before the headers are
    # read, because a file that lost every entry has no header left to check.
    try:
        damage = _entry_damage(text)
        if args.repair:
            text, damage = _repair(text, damage)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("check-history-sha: cannot read committed HISTORY "
              f"({type(exc).__name__}: {str(exc)[:200]})".replace("::", ": :"), file=sys.stderr)
        return 2
    damage_findings = _damage_findings(damage)
    headers = list(_HEADER_RE.finditer(text))
    if not headers and damage_findings:
        _print_findings(damage_findings, "")
        print(_DAMAGE_REMEDY, file=sys.stderr)
        return 1
    if not headers:
        # Two indistinguishable cases: a bootstrapped repo with no
        # HISTORY entries yet, or a HISTORY whose entry headers have
        # all drifted away from the format. Distinguish heuristically:
        # if the file is short enough to be just the bootstrap header,
        # treat as "no entries yet" (exit 0). Otherwise treat as drift
        # (exit 1).
        body_lines = [
            line for line in text.splitlines()
            if line.strip() and not line.startswith("#") and not line.startswith("**")
        ]
        # The header append_history itself writes has more lines than bootstrap's.
        body_lines = [line for line in body_lines if line not in _header_lines()]
        if len(body_lines) <= 2:
            print(
                "check-history-sha: HISTORY.md has no entries yet — fresh "
                "bootstrap. The first append_history.py call lands the "
                "first entry."
            )
            return 0
        print(
            "check-history-sha: 0 headers parsed but HISTORY.md has body "
            "content — format may have drifted from the canonical "
            "`## YYYY-MM-DDTHH:MM:SSZ — <token> — <sha>` shape.",
            file=sys.stderr,
        )
        return 1

    # Batch ALL commits + their dates in one subprocess. Per-entry
    # `git cat-file` would invoke ~50 subprocesses on a slow FS
    # (Google Drive observed at ~2s per spawn → 100s+ total).
    try:
        commits = _all_commits()
    except subprocess.CalledProcessError as e:
        print(
            f"check-history-sha: `git log` failed: {e}",
            file=sys.stderr,
        )
        return 2

    # PRE-PASS: which SHAs does a Correction entry supersede?
    #
    # v3.8.49: this gate printed "Fix by appending a 'Correction' entry that
    # names the right SHA" and then ignored the entry — a correction marker
    # was counted and `continue`d past with no pairing to what it corrected.
    # Because HISTORY is append-only (AGENTS.md hard rule) the prior entry
    # cannot be edited, so the ONLY permitted remedy was a no-op and a repo
    # that hit this was red forever. Observed for real on v3.8.48: an entry
    # named a pre-rebase SHA that never landed, and the branch could not go
    # green by any route the tooling allowed.
    #
    # The pairing is deliberately narrow so the escape hatch cannot become a
    # silencer: a correction supersedes ONLY the "does not resolve" finding,
    # never the future-dated one, and a correction that does not correspond
    # to a real broken entry is itself a finding (see below).
    #
    # v3.8.50 (round-32 P2) — the v3.8.49 pre-pass keyed corrections by SHA
    # ALONE, with no entry-order binding, so it retired matching entries
    # anywhere in the file. Two ways that silenced a live finding: a
    # `Correction-of-X` written BEFORE any X entry pre-forgave a bad SHA that
    # had not been recorded yet, and an X entry appended AFTER a correction
    # for an earlier X reused the same retirement. HISTORY is append-only and
    # chronological, so a correction can only speak to what was already
    # written: superseding is now bound to entry ORDER — a correction at
    # index j clears an unresolvable entry only at index i < j.
    #
    # The same defect, in the same shape, as v3.8.47's binding pre-pass: an
    # identity-keyed lookup built without the document order that gives the
    # identity meaning. That one was mine too, two releases earlier.
    entry_shas = [m.group("sha").strip() for m in headers]
    corrections: list[tuple[int, str]] = []
    for idx, marker in enumerate(entry_shas):
        cm = _CORRECTION_OF_RE.match(marker)
        if cm:
            corrections.append((idx, cm.group("sha").lower()))

    def _superseding_correction(i: int, sha_l: str):
        """The first correction that appears strictly AFTER entry `i`."""
        for j, target in corrections:
            if j > i and target == sha_l:
                return j
        return None

    findings: list[str] = list(damage_findings)
    n_sha = n_working = n_correction = 0
    for entry_i, m in enumerate(headers):
        ts = m.group("ts")
        sha = m.group("sha").strip()

        # 1) Bootstrap entries (genuinely no HEAD yet)
        if sha == "WORKING":
            n_working += 1
            if args.verbose:
                print(f"  {ts} {sha} (bootstrap; no commit to verify)")
            continue

        # 2) Explicit correction entries — the third field starts with
        #    "Correction" and signals that a prior entry's SHA was off.
        #    The body of the entry should explain which entry was wrong;
        #    we don't enforce that here (operator-readable).
        if sha.lower().startswith("correction"):
            n_correction += 1
            cm = _CORRECTION_OF_RE.match(sha)
            if cm:
                # A correction that supersedes nothing is itself drift: it
                # would let anyone append `Correction-of-<sha>` and quietly
                # retire a SHA that was never broken. Both guards fail CLOSED.
                target = cm.group("sha").lower()
                # ORDER-BOUND (v3.8.50): only entries written BEFORE this
                # correction count. A correction cannot pre-forgive a SHA that
                # has not been recorded yet.
                matches = [
                    s for s in entry_shas[:entry_i] if s.lower() == target
                ]
                if not matches:
                    findings.append(
                        f"{ts}: correction {sha!r} names a SHA that no EARLIER "
                        "HISTORY entry references. A correction supersedes an "
                        "entry already written above it — check the SHA, and "
                        "check that you appended the correction AFTER it."
                    )
                elif all(_resolve_commit(s, commits) is not None for s in matches):
                    findings.append(
                        f"{ts}: correction {sha!r} names a SHA that RESOLVES, "
                        "so the entry it corrects was never broken. "
                        "Corrections supersede unresolvable SHAs only; they "
                        "cannot retire a live finding."
                    )
            if args.verbose:
                print(f"  {ts} {sha} (correction entry; SHA-less by design)")
            continue

        # 3) Real SHA — must look like a hex SHA AND resolve in this repo.
        if not _SHA_HEX_RE.match(sha):
            findings.append(
                f"{ts}: third field {sha!r} is neither a hex SHA, "
                "'WORKING', nor a 'Correction*' marker."
            )
            continue
        commit_iso = _resolve_commit(sha, commits)
        if commit_iso is None:
            corr_j = _superseding_correction(entry_i, sha.lower())
            if corr_j is not None:
                # Superseded by a correction appended AFTER this entry — the
                # documented, append-only remedy, which this gate now actually
                # honours. Counted on the correction entry itself, not here, so
                # the summary still reports one correction per correction.
                if args.verbose:
                    print(
                        f"  {ts} {sha} unresolvable but superseded by the "
                        f"correction at entry {corr_j + 1}"
                    )
                continue
            findings.append(
                f"{ts}: SHA {sha!r} does not resolve to a commit. "
                "Possible causes: typo, branch deleted, rebase moved the "
                "commit, or the entry was written before the commit landed. "
                f"Fix by appending an entry whose third field is "
                f"'Correction-of-{sha}' and whose body names the right SHA — "
                "never edit prior entries (AGENTS.md hard rule)."
            )
            continue
        # Future-dated SHA heuristic — see module docstring. The
        # validator cannot detect parent-vs-child off-by-one (real
        # SHA, both touch same files) but it CAN reject obviously
        # future-dated SHAs. False-positive rate is low because
        # entries timestamp themselves at append-time, after commit.
        if _is_future_dated(commit_iso, ts):
            findings.append(
                f"{ts}: SHA {sha!r} resolves but its commit date "
                f"({commit_iso}) is more than 24h AFTER the entry's "
                "timestamp. Likely a future-dated SHA from a different "
                "branch or a clock-skew bug; double-check the entry."
            )
            continue
        n_sha += 1
        if args.verbose:
            print(f"  {ts} {sha} ok")

    # OUTCOME LABELS (v3.9.0; v3.9.3 polices claims, not silence). Every label an
    # entry carries must pass the rule append_history applied when it was written,
    # so a hand-appended `shipped-green` with no release-pass behind it is drift, and
    # an entry with two labels is drift. An entry with NO label claims nothing and
    # reads as `unverified` (history_entry_outcome); it is reported, not failed.
    # v3.9.0 failed it once any earlier entry was labelled, and that rule could not
    # survive a union merge: a branch forked before the upgrade appends entries
    # written by the old tool BELOW the first labelled one, HISTORY entries may never
    # be edited, and nothing appended could clear it (domain-lookup, 2026-09-28).
    # Leaving a label off gains nothing: only a label can claim success.
    # append_history still writes one on every entry.
    n_outcome = n_unverifiable = n_locally_verified = n_invalid = 0
    imported = at_head = base_ref = None
    base_headers: set[str] = set()
    pending: list[str] = []
    has_chain = os.path.lexists(_REPO / ".substrate" / "memory" / "events.jsonl")
    units = _entry_units(text)
    unlabelled: list[str] = []
    bodies = [text[m.end():(headers[i + 1].start() if i + 1 < len(headers) else len(text))]
              for i, m in enumerate(headers)]
    # Every entry, labelled or not, before the first label or after: a near-miss
    # label shows a reader a claim the gate would otherwise read as silence.
    for i, b in enumerate(bodies):
        bad = _malformed(b)
        if bad:
            findings.append(
                f"{headers[i].group('ts')}: malformed outcome line {bad[0].strip()[:80]!r} — "
                "write exactly `**Outcome:** <label>`")
    first = next((i for i, b in enumerate(bodies) if _OUTCOME_LINE_RE.search(b)), None)
    if first is not None:
        for i in range(first, len(headers)):
            ts = headers[i].group("ts")
            claim = _entry_outcome(bodies[i])
            if claim is None:
                findings.append(
                    f"{ts}: {len(_OUTCOME_LINE_RE.findall(bodies[i]))} **Outcome:** lines — "
                    "an entry makes at most one outcome claim")
                continue
            if not _OUTCOME_LINE_RE.search(bodies[i]):
                unlabelled.append(ts)
                continue
            # Every entry that carries a label is counted here. Counted at the
            # end of the loop, the entries that leave it early (imported from the
            # base, or new and awaiting review) were left out, and a history of
            # 32 labelled entries reported 6 (v3.15.4).
            n_outcome += 1
            if claim == "shipped-green":
                state, problem = _release_evidence_status(_REPO, entry_shas[i])
                if state == "unavailable":
                    if imported is None:
                        try:
                            imported, at_head, base_ref = _committed_history_entries()
                            base_headers = ({u.split("\n", 1)[0] for u in imported}
                                            if at_head is not None else set())
                        except (OSError, ValueError, subprocess.SubprocessError) as exc:
                            print("check-history-sha: cannot read committed HISTORY provenance "
                                  f"({type(exc).__name__}: {str(exc)[:200]})".replace("::", ": :"),
                                  file=sys.stderr)
                            return 2
                    if imported[units[i]] > 0:
                        imported[units[i]] -= 1
                        n_unverifiable += 1
                        continue
                    if units[i].split("\n", 1)[0] in base_headers:
                        # HISTORY is append-only: the base already has an entry with
                        # this header and different text (v3.10.5 audit).
                        n_invalid += 1
                        findings.append(f"{ts}: edits a shipped-green entry already on "
                                        f"{base_ref}; HISTORY entries are never edited")
                        continue
                    if at_head is not None and at_head[units[i]] > 0 and not has_chain:
                        # New on this branch, in a checkout that cannot hold release
                        # proof (CI, a fresh clone): named for review, never imported.
                        at_head[units[i]] -= 1
                        pending.append(f"{ts} ({entry_shas[i]})")
                        continue
                    problem = "new or modified shipped-green entry needs local proof: " + problem
                elif state == "verified":
                    n_locally_verified += 1
                    problem = None
            else:
                problem = _outcome_problem(claim, entry_shas[i], entry_shas[:i], _REPO)
            if problem:
                n_invalid += 1
                findings.append(f"{ts}: {problem}")
                continue

    if findings:
        _print_findings(findings, (
            f" ({n_sha} sha-verified / {n_working} bootstrap / "
            f"{n_correction} correction; {n_unverifiable} imported-unverified / "
            f"{n_locally_verified} locally-verified / {n_invalid} invalid outcome)"))
        if damage_findings:
            print(_DAMAGE_REMEDY, file=sys.stderr)
        return 1

    total = n_sha + n_working + n_correction
    print(
        f"check-history-sha: {total} entries checked "
        f"({n_sha} sha-resolved / {n_working} bootstrap / "
        f"{n_correction} correction; {n_outcome} outcome-labelled; "
        f"{n_unverifiable} imported-unverified / {n_locally_verified} locally-verified / "
        f"{len(pending)} new-unverified / {n_invalid} invalid outcome)."
    )
    if pending:
        where = f"not on {base_ref}" if base_ref else "new"
        for item in pending:
            line = (f"shipped-green entry {item} is {where} and this checkout has no memory "
                    "chain to prove it: a reviewer must confirm the release gate passed on "
                    "that commit").replace("::", ": :")
            if os.environ.get("GITHUB_ACTIONS") == "true":
                print(f"::warning title=Unverified shipped-green::{line}")
            else:
                print(f"check-history-sha: WARNING — {line}")
    if unlabelled:
        print(f"check-history-sha: WARNING — {len(unlabelled)} entr"
              f"{'y' if len(unlabelled) == 1 else 'ies'} after the first labelled one "
              f"carr{'ies' if len(unlabelled) == 1 else 'y'} no **Outcome:** line and "
              f"read{'s' if len(unlabelled) == 1 else ''} as unverified "
              f"({', '.join(unlabelled[:3])}{'…' if len(unlabelled) > 3 else ''}); "
              "append_history labels every entry it writes.")
    if n_unverifiable:
        print(f"check-history-sha: {n_unverifiable} shipped-green label(s) NOT verifiable in "
              "this checkout — unchanged committed claims without matching local proof "
              "(.substrate/memory/ is gitignored). Committed provenance is NOT release evidence.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
