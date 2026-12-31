---
purpose: Tamper-evident memory, session restore, completion, and append-only logs.
asserts:
  - scripts/memory_log.py::_raw_tracked_hash
  - scripts/memory_log.py::_write_tree_oid
  - scripts/_doc_common.py::locked_atomic_append
  - scripts/session_handoff.py::_safe_history_line
  - scripts/session_handoff.py::_rejected_block
  - scripts/session_handoff.py::(?<!\w-)
  - scripts/append_history.py::def _withheld_at_session_start
  - scripts/append_history.py::def _no_commit_yet
  - scripts/append_history.py::def _damage_refusal
  - scripts/memory_log.py::def _no_commit_branch
last_human_reviewed: 2026-12-31
covers:
  - manage.sh
  - scripts/_doc_common.py
  - scripts/append_history.py
  - scripts/append_rejected.py
  - scripts/completion_gate.py
  - scripts/lint_on_write.py
  - scripts/memory_log.py
  - scripts/session_handoff.py
  - scripts/todo_state_hook.py
---

# Memory and sessions

[Back to the substrate map](00_substrate.md).

The durable event log is hash-chained. Verification checks sequence, previous
hash, event hash, and any optional Git-note anchor. An absent anchor is distinct
from a broken or mismatched anchor; go-live reports those states separately.

The anchor itself — what `verify --anchor` requires, why advancing it is
monotonic, where remote confirmation comes from, the reported tiers, and how a
release publishes it — has its own doc: [the memory trust
anchor](08_memory_anchor.md). It moved there in v3.8.54 because the anchor
material had grown to half of this file and this file to the top of its size
budget, and a doc that cannot take its next paragraph is one nobody updates.

## Verified skill evidence

`memory skill-run <name> --verify` records a verified result only when the
deterministic check passes and the repository identity stays stable. The
signature includes the full HEAD and symbolic ref, Git's `write-tree` object ID,
the index, and raw filesystem identity and content for tracked paths. Length
prefixing keeps the hash encoding unambiguous.

Before the first commit the identity is the unborn branch HEAD names, which
`_no_commit_branch` accepts only in a repository with no ref and no commit
object. The raw pass then also reads untracked, non-ignored paths, and the
event carries `no_commit`. No other unresolvable HEAD is verified.

Git routing and configuration variables are stripped. Files are read directly
with lstat identity, mode, link target, device, inode, and link count. Escaping
ancestors, untracked symlink targets, unreadable state, and tracked gitlinks fail
closed. A check tool must be a regular file inside the repository; a
symlinked or escaping tool is not executed. The second signature includes check
side effects, so a passing check that mutates the tree records as stale.

The raw pass complements `git write-tree`, whose object model may apply
clean filters: it attests the bytes and filesystem identity the host exposes.
This is tamper evidence, not isolation from a process that keeps rewriting the
repository.

## Session capture and restore

Objective and lesson selection is shared with the opt-in task brief through
structured selectors. The existing session renderer retains its original
injection budgets and committed-lesson restriction; brief output is not injected
automatically. See [task briefs](10_lessons_recall.md#current-task-briefs).

`.substrate/memory/tasks/current.json` is the structured session source of
truth. `docs/CURRENT_SESSION.md` is a derived human view, never restore input.
A new session records a Git baseline for completion checks; a resumed or
compacted one keeps its own. The state file is read with `O_NOFOLLOW`: a
symlinked `current.json` is no state, so restore cannot pull in an outside file.

Restore sanitizes untrusted text and enforces separate budgets, summing to the
unchanged 6000-char ceiling, for: structured handoff content; the
[newer-kit line](14_kit_update.md); the INTENT.md
Objectives (numbered items, lead sentence each — the operator's goals survive
compaction); the last five HISTORY summaries; the lead sentence of each recent
entry's **Knowledge:** field, tagged with its sha (the lesson, not the
narrative); and the newest rejected approaches. `_safe_history_line` strips
selected control characters, markup, and role-like prefixes and cuts at a word
boundary; it is not a terminal-control filter. A summary that names a shell
tool as a word of its own (`curl`, `bash`, `python3`, `node`, also by path or
with a version suffix), or contains `$(` or a backtick, is withheld whole. A
tool name joined to a word by an ASCII `-` or `_` (`setup-node`,
`actions/setup-python@v7`, `node_modules`) is not a command and is kept, so a
release summary that names an action still reaches the next session. A
leading `-` (`-curl`) and `@` (`user@bash -c id`) are not joiners, and a script name such as
`release_gate.sh` is still withheld: a mention cannot be told apart from
running it, and only `manage.sh` is exempt. Because entries are never edited,
`append_history` refuses a summary or Knowledge lead sentence this filter would
withhold, while it can still be rephrased. HTML comments are removed by a linear
scan and at most 256 KiB of any input is read, so hostile text cannot make the
filter slow. Task reports additionally use
the bus display sanitizer for terminal controls. The new
blocks drop a stripped line rather than spend budget on a marker. Every block
fits newest-first — a blind slice cut the newest entry, the one most needed.

## Append-only coordination logs

Each appended entry is also recorded in the memory chain, so a later edit is a
`RECORD MISMATCH`; outcome labels and lessons are in
[lessons, records, and recall](10_lessons_recall.md).

A HISTORY header names the commit it documents. With a dirty tree and no
`--commit-hash`, `append_history` refuses, because HEAD would be the parent of
the commit being described. A repository with no commit has no parent to record
by mistake: when HEAD is a branch that does not exist yet and the repository
holds no ref at all, the guard is skipped and the header carries the bootstrap
marker `WORKING`. An unresolvable HEAD beside existing refs is a deleted or
damaged branch, and it is refused like any other unknown Git state.

HISTORY and REJECTED share `_doc_common.locked_atomic_append`. It takes a bounded,
nonblocking exclusive lock on the parent directory, rereads under the lock,
writes a same-directory temporary file, and replaces the leaf before unlocking.
Directory locking survives target inode replacement; target-inode locking would
not. Replacement preserves the no-write-through-symlink-or-hard-link property
that direct append would lose, but the reread of existing content happens BEFORE
the replace, so the target leaf itself is guarded first: `refuse_linked_leaf`
rejects an unsafe leaf — symlink, extra links (`st_nlink > 1`), or non-regular
type (a FIFO would otherwise block the read forever) — before any read.

Guards that run before a blocking wait have not run. Containment is therefore
re-validated AFTER the directory lock is acquired, and every post-lock operation
is anchored to the locked directory fd (`dir_fd=` plus basenames) rather than
re-resolved by path: a parent swapped while an appender waits on the lock now
fails closed instead of redirecting the write, and the bytes land in the inode
that was locked or nowhere.

`safe_atomic_write` is the write-side counterpart, and how it reaches the parent
is the load-bearing part. It never resolves a multi-component path: `open_dir_chain`
opens the ROOT once and descends ONE COMPONENT AT A TIME with
`O_DIRECTORY|O_NOFOLLOW` and `dir_fd=`, then the temp file is created, written and
`os.replace`d entirely through that fd using basenames. A dev/ino re-validation after a whole-path open cannot work: by then the kernel
has followed a swapped ancestor, and the comparison approves the rerouted
directory against itself.

Anchoring to a fd has one limit, and it is checked rather than assumed: the fd
says nothing about whether that inode is still REACHABLE at the requested path. A
parent renamed after capture leaves the write landing in a detached directory
while the live target is untouched, so `dir_fd_still_live` re-descends AFTER the
operation and compares identities; a mismatch is a refusal, not a success. The
same applies to reads, which return None rather than detached bytes.

`safe_mkdir` completes the set. A raw `mkdir(parents=True)` followed by a guarded
write creates the directory through a symlinked ancestor and only then gets
refused — the mutation has already happened outside the repo. Building the mkdir
on the same descent means every component is created inside the tree or not at
all. Order is part of the guard: the FIRST operation that touches the filesystem
is the one that needs it.

Where a guarded stat is followed by an open, the opened fd is re-verified against
the inode the stat approved — statting a path and then opening it by name is
check-then-use however well the stat is guarded. The memory chain's own signature
hasher reads every tracked file through the guarded reader for exactly this
reason: an `lstat` reporting `S_ISREG` is passed by a hard link too, and a
signature computed over bytes the guard never approved is the one thing a chain
must not produce.

Readers carry the same guarantees as writers. `safe_read_text` is the read-side
counterpart — containment, `O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`, single link,
bounded read, lossy decode — and `memory_log`, `append_history`'s session-token
read, the session-handoff HISTORY/REJECTED tails, and the completion gate all
route through it. Size policy is per-caller because truncation is not uniformly
safe: the memory chain reads unbounded (a short read would verify as a clean
chain), tail consumers pass `tail_bytes`, and small bounded files treat
oversize as malformed. A refused read must stay distinguishable from an absent
one: an absent memory log is a legitimately empty chain, while a present but
linked or non-regular one BREAKs. Lossy decoding is not sanitization either —
the session token is charset-validated before it can enter a HISTORY header.
Interrupted lock calls retry, invalid timeout overrides fall back to the
default, and lock or I/O failure maps to each CLI's existing nonzero contract.

## Completion

The completion gate is opt-in. It compares the current repository state with the
session-start baseline and checks whether a verified self-audit event occurred
after the last project change: one written by `memory skill-run self-audit
--verify`, which runs the validator chain itself. `skill-run` is a reserved
event type, so `memory append` cannot write one, nor a
[receipt](11_receipts_projects.md) event. Changed files are read with `git status -z` (`git_changed`), so a rename or a
name with an accent is one whole path; a deleted file counts at the time of its
nearest folder that is left. It warns by default; it does not turn an
agent-authored note into proof or silently claim that unfinished work is done.
Its evidence read is guarded like every other reader, because evidence sourced
through a link is a gate bypass: a hard-linked `events.jsonl` pointing at an
outside log with a forged recent self-audit would silence the nudge. Unsafe
evidence counts as no evidence, so the gate nudges rather than going quiet.

The structured handoff snapshot is untracked, agent-writable state whose
writer is not authenticated, so restore validates and sanitizes every field at
READ time. Validation is two layers: TYPE/SHAPE — scalar fields must be
scalars, list fields lists of strings, and todo lines must match the exact
grammar the capture hook writes; a forged wrong-typed field is discarded, and
any shape the builder did not anticipate degrades to no-state rather than
crashing the SessionStart hook. LEXICAL — every surviving string passes the
same chain HISTORY and REJECTED lines use.

STATED LIMIT: these filters decide SHAPE, not INTENT. A hostile directive
phrased as a grammatically valid, innocuous-looking task label passes any
deterministic filter — semantic detection is not claimed and would violate the
determinism the gates depend on. That residual is contained by FRAMING, not
detection, and the framing must not re-arm the forgery: restored todos are
injected as UNVERIFIED labels to confirm against git/HISTORY, and the recovery
text tells the reader to re-derive next steps from that verified state rather
than to resume a todo. Pairing rendered todos with a "resume the in-progress
item first" directive is exactly what turned a forged label back into an
actionable instruction, so that pairing is removed. No gate ever consumes
todos. Write-side sanitization alone is insufficient because the file can be
forged; read-side validation and non-actionable framing are where the
guarantee lives.
