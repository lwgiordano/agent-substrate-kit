---
purpose: Agent context inventory, harness scanning, budgets, and doc drift.
last_human_reviewed: 2026-12-31
asserts:
  - scripts/_doc_common.py::def knowledge_prose_bytes
  - scripts/check_doc_drift.py::def _worktree_stale
  - scripts/check_doc_drift.py::owned_file_sha256
  - scripts/check_doc_drift.py::def _heaviest_section
  - scripts/context_report.py::_knowledge_prose_bytes(path, root)
covers:
  - agentsync.sh
  - manage.sh
  - scripts/_doc_common.py
  - scripts/_substrate_root.py
  - scripts/_substrate_surfaces.py
  - scripts/_text_safety.py
  - scripts/bus_claims.py
  - scripts/check_agent_harness.py
  - scripts/check_doc_drift.py
  - scripts/check_harness_patterns.py
  - scripts/check_harness_smoke.py
  - scripts/context_report.py
  - scripts/new_validator.py
  - scripts/session_handoff.py
  - scripts/todo_state_hook.py
---

# Agent context governance

[Back to the substrate map](00_substrate.md).

The substrate classifies agent-facing text by when and how a host loads it. Root
instructions and the skill index are always-loaded. Structured session state, the
INTENT.md objectives, sanitized HISTORY summaries with each entry's Knowledge lead
sentence, rejection summaries and a newer-kit line load at session start. Knowledge docs,
ADRs, postmortems, auditor references, skill bodies, and execution plans are
on-demand. Hook configuration is runtime data, not prompt text.

`context_report.py` measures these real sources without network access, tokens,
venv creation, or bytecode writes. Token counts use `round(bytes / 4)` for
relative comparison, not billing. The keystone hash covers the stable
`CLAUDE.md` plus `AGENTS.md` prefix; it is not a complete host-prompt hash.

## Canonical context inventory

`_substrate_surfaces.py` is the shared inventory for harness scanning, strict
CODEOWNERS checks, and CI audit triggers. Context files receive secret,
shell-danger, and prompt-injection scans. Executable code receives secret and
shell-danger scans without prompt-pattern false positives.

The inventory includes all non-template knowledge siblings and agent-execution
plans or specs under `docs/superpowers/**/*.md`. The Superpowers directory is
governed when present: a source or project that has it requires review coverage,
while a consumer that never creates it remains valid. It is deliberately not an
install-owned directory. Human-operator documentation does not become agent
instruction merely because it lives under `docs/`.

Governance and install ownership are separate classifications. Project-authored
knowledge siblings and Superpowers plans require scanning, CODEOWNERS coverage,
and CI audit triggers without entering provenance or upgrade drift. Only the
generated consumer knowledge entry point and installed knowledge template are
substrate-owned.

`KIT_TEST_FILES` classifies the kit's copied tests by exact filename so a fresh
install is not counted as new project-code sprawl. `KIT_SCRIPTS` names its
Python scripts. Tests compare both lists with the source tree, and the
`code_shape.py` fallback must match. A consumer's own tests remain project
code, and this does not change which heavy tests bootstrap strips.

The behavioral smoke runs the real scanner independently for root instructions,
HISTORY, the stable knowledge entry point, a randomized knowledge sibling, and a
randomized Superpowers plan. One blocked surface cannot hide an ignored one.

A tampered governed surface never shrinks or redirects the scan while returning
green: the harness BLOCKs a symlinked governed FILE, a symlinked governed
DIRECTORY or any ANCESTOR of one, and — since a skill root is a glob root in the
canonical inventory rather than a walked directory list — a direct symlink at a
skill root (`.agents/skills`, `.claude/skills`, `.github/skills`) too. The walk
covers `_SKILL_ROOTS` explicitly so a linked skill root cannot slip the
per-file scan by being neither followed nor flagged. A NON-REGULAR surface
(FIFO, socket, device) is blocked for the same reason: being neither a symlink
nor a regular file, it would otherwise drop silently out of the inventory and
lower the count while the run still reports ok.

The scan result is itself a trust signal. The scanner resolves its root through
a helper it cannot verify before it has scanned anything, so a poisoned helper
pointing at an empty tree once produced a clean `ok (0 files scanned)`. Finding
NO governed surface is therefore a BLOCK: a real install always has some, so an
empty inventory means the root is wrong or the inventory was redirected.
Asserting instead that the scanner's own file sits under the discovered root was
rejected — running the scanner from outside the tree it scans is a legitimate,
tested pattern, so that check would fail valid runs.

## Documentation drift

Knowledge front matter declares `purpose`, `covers`, review date, and optional
`asserts`. Coverage is many-to-many. Every discovered source module needs at
least one covering doc; root entrypoints may be covered explicitly even when
their suffix is outside module discovery.

Declarative assertions use `path::substring`. The gate reads bounded text and
checks that the named file still contains the claim. It never executes Markdown
content. Missing files, malformed assertions, and missing substrings are
findings.

Committed staleness compares code and document commit dates. Staged review is a
separate contract: every staged path already named in `covers` must bring its
covering doc into review, independent of file suffix. Both names of a rename and
deleted old names remain visible. A review date equal to the current day is not
a substitute for staging the doc with the change. Git name-status is read as
raw NUL-framed bytes, and an unreadable index is a blocking error rather than an
empty staged set. New-module coverage discovery stays language/suffix-based so
arbitrary project data does not require a knowledge doc.

An edit that is neither committed nor staged is outside both checks, and a
repository with no commit never enters them. Drift also reports, as an advisory
that does not fail the gate, each covered file with uncommitted changes and a
later save time than its doc. Only paths Git reports as changed or untracked
are compared, so a clean checkout reports nothing. An installed kit file that
still matches its hash in `.substrate/install.json` is not a change, since an
install writes files in no promised order. A pair the staged check already
reports is not repeated. If Git cannot be asked, the advisory says so. The
status call takes no optional locks and leaves `.git/index` as it found it.

## Budgets and progressive disclosure

Each non-template knowledge document has a default budget of 3,000 estimated
tokens of prose: the text after the front matter, measured by
`knowledge_prose_bytes` for drift and for `context-report --budget` alike.
`covers` and `asserts` are read by the gate and are not priced, so a guard line
never costs a doc its prose. Drift reports oversize docs as advisory, naming
the heaviest `##` section, unless `SUBSTRATE_ENFORCE_DOC_BUDGET=1` opts into
enforcement. `context-report --budget` enumerates every knowledge doc for
per-document rows; the separate largest-contributors display remains a compact
top ten.

Budgets guide document shape. They do not prove relevance or accuracy. The
source map uses one current-contract document per function, while release
chronology remains in CHANGES and HISTORY.

The opt-in `brief` command reads this context on demand with source provenance
and omission counts. It adds no always-loaded prompt or startup block; see
[current task briefs](10_lessons_recall.md#current-task-briefs).

Bus claims are leases: `scripts/bus_claims.py` derives ACTIVE/EXPIRED/RELEASED
deterministically from AGENT_BUS.md entries (default TTL 72h; HEARTBEAT and
CLAIM EXPANSION refresh; an expired lease is reclaimable by any agent, and ONLY
via an explicit RECLAIM — a foreign CLAIM/HEARTBEAT/RELEASE on a lapsed lease is
a reported no-op, not a silent takeover). Advisory only — coordination state is
never a gate input. A claim-shaped line that does not match the entry grammar is
listed with its line number and is not counted, and "no open claims" is then
qualified as "in the parsed grammar" — a consumer's off-grammar claims once read
as none open. `--digest [--n N]` prints the bus size, open claims, and the last
N entries capped at 300 characters, so agents need not read the whole file. It
notes when the newest RELEASE entry is not the checkout's VERSION: HISTORY is
the release record.
Bus text is agent-written, so every line the reader prints shows control, bidi,
tag, lone-surrogate and invisible characters as `?`.
`bootstrap.sh` seeds a consumer bus from `templates/AGENT_BUS.md.template` (never
over an existing one) and adds `AGENT_BUS.md merge=union` to `.gitattributes`.
The kit's own bus is not rotated: harness carve-outs pin line numbers in it.

The harness scan applies the same leaf rules to the surfaces it inventories. A
governed prompt file that is a symlink, a FIFO/socket/device, or a HARD LINK
sharing an inode with a file outside the repo is a BLOCK rather than an ordinary
regular file: `is_symlink()` is False and `is_file()` is True for a hard link, so
without an explicit `st_nlink > 1` check an outside alias stays writable while
the scan reports ok. A surface whose link count cannot be read fails closed.
After inventory, the scanner reopens each surface through the same guarded,
nonblocking reader; a file that was private and regular during globbing but is
swapped to a FIFO/special/link-like surface before content scan becomes a BLOCK
finding rather than a raw `read_text()` hang or redirect. The guarded reader
walks components under the pinned scan root, refuses linked or non-regular leaves
on both the initial read and the post-read reopen, and compares device/inode so
a parent replacement cannot silently serve stale bytes.

## Nested session worktrees

A host may place a session's linked worktree inside the checkout
(`.claude/worktrees/<name>`). Without a skip, every tree walker reads that
worktree's copy of the substrate as this repo's own. `nested_worktrees()`
in `_substrate_surfaces.py` returns a directory only when `git worktree list`
names it AND its `.git` file and the admin directory's `gitdir` point at each
other; when git cannot answer, it returns nothing, so the scan fails toward
scanning more. The git call drops inherited repository-routing and config
variables (`GIT_DIR`, `GIT_COMMON_DIR`, `GIT_CONFIG*`, ...), so a repository
nested in the tree cannot answer for the root. `check_agent_harness.py` does not take the helper's word: it
re-reads both link files through its own guarded reader before skipping. A
scan run INSIDE a worktree still scans that worktree, including under the
`GIT_DIR`/`GIT_INDEX_FILE` a git hook exports. Drift, leak scanning, CODEOWNERS
coverage, code shape, the install baseline, and upgrade coverage use the same
skip.

On Linux, Claude Code's sandbox lays `/dev/null` over settings paths a command
must not create. The agent check leaves out such a path when Git does not track
it, and prints how many. Any other device, or a tracked path, is a BLOCK.

`AGENT_BUS.md` is both an agent-read surface and the audit coordination channel,
so it is scanned with one legacy-compatibility carve-out: only exact
already-published line-number/content-hash pairs are blanked, only for the
prompt-injection pattern class, and only on the bus. New backdated entries,
duplicates, inserted continuations, escaped or malformed backticks, and unquoted
instruction-like text still scan as literal text. Quoted secrets or shell-danger
text also still block because their pattern classes read the original bytes.
Future audit findings should split or otherwise neutralize exact local repro
strings rather than relying on code-span hiding.

`agentsync.sh` is the transport: it appends a one-line entry to the bus and
pull/pushes the branch so two agent checkouts share work. As a governed root
execution surface it is content-scanned and review-gated like the other
entrypoints. Its bus append is defensive — it refuses a symlinked or
hard-linked `AGENT_BUS.md` (an external-write primitive), fails fast rather than
hanging on a FIFO, collapses newlines so a multiline message cannot forge extra
lease lines, and propagates commit/push failure so a message is never reported
"synced" when it did not land on the remote. Before it writes, it refuses a
message the [stale-text scans](09_deterministic_validators.md) would fail on.

`_doc_common` also carries the canonical `SUBSTRATE_PROFILE` parser. It lives there because the module is never stripped from any profile, so every Python reader can route through one implementation instead of keeping a private copy that drifts.
