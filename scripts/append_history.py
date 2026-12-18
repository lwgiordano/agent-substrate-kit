#!/usr/bin/env python3
"""Append a four-field entry to docs/HISTORY.md.

CLI:
  python scripts/append_history.py \\
    --summary  "<one-line>"        \\
    --files    "<comma,separated>" \\
    --intent   "<why>"             \\
    --knowledge "<what next sessions need>" \\
    [--commit-hash <short-sha>] \\
    [--outcome shipped-green|unverified|wip|abandoned|reverts:<sha>|supersedes:<sha>]

--outcome (v3.9.0, default `unverified`) says whether the change WORKED.
`shipped-green` is the only label that claims success and the only one that
needs evidence: a release-pass event for that commit in a memory chain that
verifies, from a release gate that started on a clean tree. reverts/supersedes
must name an earlier entry. The new entry is then recorded in the memory chain,
so a later edit to it is a BREAK.

Each field is required and must be >= 10 characters (M15).

a prior audit (2026-04-28): the captured `<sha>` in the entry header
should be the commit this entry documents. Default behavior is to use
`git rev-parse --short HEAD` at script-run time — which captures the
PARENT commit when the script runs before `git commit` (the historical
workflow). Pass `--commit-hash <sha>` explicitly if you know the actual
commit SHA the entry refers to (typical post-commit usage:
`append_history.py --commit-hash $(git rev-parse --short HEAD)` after
the commit is made; the HISTORY entry then lands in a follow-up commit
or a future amend). In a repo with no commit yet the entry is written with
the bootstrap marker WORKING and no flag is needed.

Exit codes: 0 ok | 1 invalid args | 2 file I/O error.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

# Explicit local import path so this works under `python -I` (isolated mode
# does NOT auto-prepend the script dir). Stdlib imports above resolve first.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _doc_common import (
    HISTORY_OUTCOME_LINE_RE,
    git_short_sha,
    history_outcome_problem,
    locked_atomic_append,
    record_in_chain,
    repo_root,
    safe_read_text,
    utc_now_iso,
)


def _other_files_dirty(root: Path) -> list[str]:
    """Return modified-or-staged repo-relative paths that are NOT
    docs/HISTORY.md. Used by the off-by-one guard.

    Empty list means: working tree is either clean or only has the
    HISTORY.md edit append_history.py is about to make — safe to
    fall back to git HEAD as the documented SHA. Non-empty means:
    user is mid-commit; refuse the fallback (forces --commit-hash)."""
    # timeout=30 per blind-spot-checklists/commit-msg-hooks.md #14.
    try:
        result = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=root, check=True, capture_output=True, text=True,
            timeout=30,
        )
    except (subprocess.CalledProcessError, FileNotFoundError,
            subprocess.TimeoutExpired):
        # Unknown is not clean (v3.10.5): a failed or timed-out status used to
        # return [] and disarm the off-by-one guard. Without --commit-hash the
        # caller now refuses, as it does for a dirty tree.
        return ["(git status unavailable)"]
    dirty: list[str] = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        # porcelain format: 2-char status + space + path
        path = line[3:].strip()
        if path == "docs/HISTORY.md":
            continue
        # Manifest auto-regenerates from append_history; allow.
        if path == "docs/manifest.json":
            continue
        dirty.append(path)
    return dirty


def _no_commit_yet(root: Path) -> bool:
    """True only when git itself says this work tree has no commit (an unborn
    HEAD). There is then no parent to record by mistake, so the off-by-one guard
    has nothing to protect, and the entry carries the bootstrap marker WORKING.

    Every file in such a repo is untracked, which the guard read as "mid-commit"
    and refused; WORKING, which `git_short_sha` and check_history_sha both
    document, could be reached only by typing it as --commit-hash.

    Unknown is not unborn: no git, not a work tree, a timeout or any other
    failure all return False, and the guard decides as before. An unresolvable
    HEAD alone is not enough either, since rev-parse exits 1 for a deleted or
    damaged branch ref too. HEAD must be a branch that does not exist yet in a
    repository that holds no ref at all."""
    def git(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", *args], cwd=root, capture_output=True,
                              text=True, timeout=30)
    try:
        inside = git("rev-parse", "--is-inside-work-tree")
        if inside.returncode != 0 or inside.stdout.strip() != "true":
            return False
        if git("symbolic-ref", "--quiet", "HEAD").returncode != 0:
            return False
        refs = git("for-each-ref", "--count=1")
        if refs.returncode != 0 or refs.stdout.strip():
            return False
        head = git("rev-parse", "--verify", "--quiet", "HEAD")
    except (OSError, subprocess.TimeoutExpired):
        return False
    return head.returncode == 1 and not head.stdout.strip()


def _stale_text_refusal(text: str, root: Path) -> str | None:
    """Why the doc-consistency suite would fail on this entry once recorded, or
    None (v3.11.3). Asked BEFORE the append, since an entry is never edited."""
    try:
        import _stale_text
    except ImportError:  # pragma: no cover - stripped install
        return None
    return _stale_text.refusal(text, root)


def _damage_refusal(existing: str, root: Path) -> str | None:
    """Why the file has to be repaired before anything is appended to it, or None.

    An entry appended to a file a merge has damaged is recorded in the memory
    chain together with the damaged copy. `--repair` then takes that copy out,
    and the chain reports a record mismatch that nothing can clear.

    Only damage that was found refuses. Where the comparison cannot be made (CI
    with no base branch, a clone too shallow to hold the fork point) there is
    nothing to report, and refusing there stopped every append in a scratch
    repository under CI: the check itself says so when it next runs."""
    try:
        import check_history_sha as chs
    except Exception:  # pragma: no cover - stripped install
        return None
    if Path(chs._REPO).resolve() != Path(root).resolve():
        return None  # that check reads the repository it sits in, and this is another
    try:
        damage = chs._entry_damage(existing)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if not damage:
        return None
    return ("docs/HISTORY.md holds an entry a merge or an edit damaged ("
            + "; ".join(chs._damage_findings(damage)[:2])
            + "). Run `python scripts/check_history_sha.py --repair`, commit the file, then append")


def _withheld_at_session_start(summary: str, knowledge: str) -> list[str]:
    """Which parts of the entry the next session would never see. Session start
    shows the summary and the lead sentence of the knowledge field through the
    context filter, which withholds a line that reads as a command or instruction."""
    try:
        import session_handoff as sh
    except Exception:  # pragma: no cover - stripped install
        return []
    out = []
    if sh._was_stripped(sh._safe_history_line(summary, sh._HISTORY_SUMMARY_CHARS)):
        out.append("summary")
    lead = sh._SENTENCE_END.split(" ".join(knowledge.split()), maxsplit=1)[0]
    if sh._was_stripped(sh._safe_history_line(lead, sh._KNOWLEDGE_SENTENCE_CHARS)):
        out.append("lead sentence of the knowledge field")
    return out


SESSION_TOKEN_RE = re.compile(r"^\*\*Session token:\*\*\s+(\S+)\s*$", re.MULTILINE)
# v3.8.42 (round-25 P2): the token is copied verbatim into an append-only HISTORY
# header, so it must be a machine-token shape and nothing else. `(\S+)` alone
# accepts anything non-space — including the U+FFFD run that lossy-decoding
# undecodable bytes produces — which would embed garbage in the log permanently.
_SAFE_SESSION_TOKEN_RE = re.compile(r"\A[A-Za-z0-9._:@+-]{1,128}\Z")
HISTORY_HEADER = """\
# HISTORY.md — Append-only project changelog

**DO NOT EDIT prior entries.** Update only via `scripts/append_history.py`.
This file is `merge=union` in `.gitattributes`: concurrent branches' entries
combine without conflicts. The union merge works line by line, so
`scripts/check_history_sha.py` fails if a merge damages an entry, and
`--repair` puts it back.

"""


def read_session_token(history_root: Path) -> str:
    session_file = history_root / "docs" / "CURRENT_SESSION.md"
    if not session_file.exists():
        return "NO_SESSION"
    # v3.8.41 (round-24 P2): CURRENT_SESSION.md is agent-writable, untrusted
    # state. A symlinked OR hard-linked leaf would read an OUTSIDE file and copy
    # its `**Session token:**` value verbatim into the append-only HISTORY entry.
    # v3.8.42 (round-25 P2): the leaf guard ran but the read that FOLLOWED it was
    # still a bare read_text — so a FIFO hung and undecodable bytes raised
    # UnicodeDecodeError out of the CLI. safe_read_text does the guard AND the
    # read as one operation (O_NOFOLLOW|O_NONBLOCK, S_ISREG, bounded, lossy
    # decode), so every unsafe shape degrades to NO_SESSION instead.
    text = safe_read_text(session_file, history_root, max_bytes=256 * 1024)
    if text is None:
        return "NO_SESSION"
    m = SESSION_TOKEN_RE.search(text)
    if not m or not _SAFE_SESSION_TOKEN_RE.match(m.group(1)):
        return "NO_SESSION"
    return m.group(1)


def compose_entry(
    timestamp: str,
    token: str,
    sha: str,
    summary: str,
    files: str,
    intent: str,
    knowledge: str,
    outcome: str | None = None,
) -> str:
    """The entry's own free text comes last. Git merges HISTORY with the union
    driver, which works line by line: when two branches' new entries end with
    the same lines, it keeps one copy and the first entry loses them. Every entry
    that ended with its `**Outcome:**` label could lose it that way, so the label
    now sits before the Knowledge field. check_history_sha fails on any entry a
    merge still damages."""
    return (
        f"## {timestamp} — {token} — {sha}\n"
        f"**Summary:** {summary}\n"
        f"**Files:** {files}\n"
        f"**Intent:** {intent}\n"
        + (f"**Outcome:** {outcome}\n" if outcome is not None else "")
        + f"**Knowledge:** {knowledge}\n"
        "\n"
    )


def atomic_append(target: Path, entry: str) -> None:
    """Serialized atomic append — see _doc_common.locked_atomic_append.

    v3.8.31: the previous read/mkstemp/replace here was atomic for readers but
    raced concurrent WRITERS — two simultaneous appends kept only one entry
    (Codex reproduced it against append_rejected, which had mirrored this
    function verbatim). Both appenders now share the one flock-serialized
    implementation."""
    locked_atomic_append(target, entry, HISTORY_HEADER, ".HISTORY.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--summary", required=True, help="One-line index summary")
    parser.add_argument("--files", required=True, help="Comma-separated paths touched")
    parser.add_argument("--intent", required=True, help="The WHY (>=10 chars)")
    parser.add_argument(
        "--knowledge",
        required=True,
        help="Non-obvious facts for future sessions (>=10 chars)",
    )
    parser.add_argument(
        "--commit-hash",
        default=None,
        help="Short SHA the entry documents (overrides git HEAD capture). "
             "Use post-commit to avoid the parent-vs-current off-by-one.",
    )
    parser.add_argument(
        "--outcome",
        default="unverified",
        help="Did it work? shipped-green (needs a release-pass for the commit), "
             "unverified (default), wip, abandoned, reverts:<sha>, supersedes:<sha>",
    )
    args = parser.parse_args()

    fields = {
        "summary": args.summary.strip(),
        "files": args.files.strip(),
        "intent": args.intent.strip(),
        "knowledge": args.knowledge.strip(),
    }
    # Length contract differs by field. `files` is a path list — a
    # single short path (e.g., "a.py") is valid. The narrative fields
    # (summary/intent/knowledge) need length to ensure substantive
    # content; without it, future-session searches return junk.
    empty = [name for name, value in fields.items() if not value]
    too_short_narrative = [
        name for name in ("summary", "intent", "knowledge")
        if len(fields[name]) < 10
    ]
    if empty:
        print(
            "append_history: required field is empty: "
            + ", ".join(empty),
            file=sys.stderr,
        )
        return 1
    if too_short_narrative:
        print(
            "append_history: narrative field must be >=10 characters. "
            "Too short: " + ", ".join(too_short_narrative),
            file=sys.stderr,
        )
        return 1

    # v3.10.5: refused while it can still be rephrased, since entries are never
    # edited. Before this, an entry naming e.g. setup-node or a .sh file reached
    # the next session as a strip placeholder, or not at all.
    withheld = _withheld_at_session_start(fields["summary"], fields["knowledge"])
    if withheld:
        print("append_history: the session-start context filter would withhold the "
              + " and the ".join(withheld) + ". It reads a shell tool name standing as "
              "a word of its own (node, python3, bash, sh, curl), a script name such as "
              "x.sh, `$(`, a backtick, or an instruction-like lead as a command; rephrase.",
              file=sys.stderr)
        return 1

    root = repo_root()
    timestamp = utc_now_iso()

    # refuse the parent-of-current fallback when dirty.
    # The off-by-one (a prior audit finding) happens when append_history
    # is invoked BEFORE `git commit`, so git HEAD is the PARENT of the
    # commit being documented. Caller's intent is "document the commit
    # I'm about to make" — but we capture HEAD, which is the commit
    # BEFORE that. Result: 130+ HISTORY entries with off-by-one SHAs.
    #
    # Detection: if --commit-hash is not provided AND the working tree
    # has non-HISTORY files modified, the user is mid-commit. Refuse
    # the fallback and force them to use --commit-hash explicitly.
    #
    # A repo with no commit has no parent to capture: the fallback there is
    # the bootstrap marker WORKING, so the guard is skipped (_no_commit_yet).
    if not args.commit_hash and not _no_commit_yet(root):
        non_history_dirty = _other_files_dirty(root)
        if non_history_dirty:
            print(
                "append_history: working tree has non-HISTORY files modified "
                "AND --commit-hash was omitted.\n"
                "  This is the parent-vs-current off-by-one trap.\n"
                "  Workflow: commit first, then run:\n"
                "    python scripts/append_history.py "
                "--commit-hash $(git rev-parse --short HEAD) ...\n"
                f"  Modified non-HISTORY files: {sorted(non_history_dirty)[:5]}",
                file=sys.stderr,
            )
            return 1
    sha = args.commit_hash.strip() if args.commit_hash else git_short_sha(cwd=root)
    token = read_session_token(root)
    target = root / "docs" / "HISTORY.md"
    outcome = args.outcome.strip()
    existing = safe_read_text(target, root, max_bytes=64 << 20) or ""
    earlier = [m.group(1).strip() for m in re.finditer(r"^## \S+ — \S+ — (.+)$", existing, re.M)]
    problem = history_outcome_problem(outcome, sha, earlier, root)
    if problem:
        print(f"append_history: {problem}", file=sys.stderr)
        return 1
    entry = compose_entry(timestamp, token, sha, **fields, outcome=outcome)
    if len(HISTORY_OUTCOME_LINE_RE.findall(entry)) != 1:
        print("append_history: a field may not contain its own **Outcome:** line",
              file=sys.stderr)
        return 1
    # v3.11.3: the second reader that judges an entry only after it is recorded.
    # Releasing v3.11.2, an entry failed a doc-consistency scan once it was in the
    # file, could not be reworded, and cost the release-gate run behind it.
    stale = _stale_text_refusal(entry, root)
    if stale:
        print(f"append_history: nothing was recorded: {stale}", file=sys.stderr)
        return 1
    damaged = _damage_refusal(existing, root)
    if damaged:
        print(f"append_history: nothing was recorded: {damaged}".replace("::", ": :"),
              file=sys.stderr)
        return 1

    try:
        atomic_append(target, entry)
    except OSError as e:
        print(f"append_history: file I/O error: {e}", file=sys.stderr)
        return 2

    sys.stdout.write(entry)
    rc, out = record_in_chain(root, "docs/HISTORY.md")
    if rc != 0:
        print(f"append_history: entry APPENDED but NOT recorded in the memory chain "
              f"({out}). Run `./manage.sh memory record docs/HISTORY.md`.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
