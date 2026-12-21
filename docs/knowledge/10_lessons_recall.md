---
purpose: Lessons with evidence, the record the chain attests, outcome labels, and recall.
last_human_reviewed: 2026-12-21
covers:
  - scripts/check_lessons.py
  - scripts/confirm_lessons.py
  - scripts/recall.py
  - scripts/task_brief.py
  - scripts/_task_evidence.py
  - scripts/check_knowledge_narrative.py
  - scripts/memory_log.py
  - scripts/append_history.py
  - scripts/check_history_sha.py
  - scripts/session_handoff.py
asserts:
  - scripts/memory_log.py::record_units
  - scripts/memory_log.py::release_pass
  - scripts/_doc_common.py::history_outcome_problem
  - scripts/_doc_common.py::release_evidence_status
  - scripts/check_lessons.py::evidence_exists
  - scripts/confirm_lessons.py::run_evidence
  - scripts/task_brief.py::build
  - scripts/task_brief.py::_covering
  - scripts/_task_evidence.py::safe_prose
  - scripts/_task_evidence.py::git_facts
---

# Lessons, records, and recall

[Back to the substrate map](00_substrate.md). The chain these records live in
is described in [memory and sessions](03_memory_sessions.md); why its anchor
stops where it does is [ADR 0002](../decisions/0002-anchor-threat-model-boundary.md).

## Lessons carry evidence

`docs/lessons.jsonl` holds the rules past failures taught, one JSON object per
line: `id`, `rule` (one line, ≤200 characters), `triggers` (path globs),
`evidence {sha, test}`, `status` (`prose`, `test`, `gate`), `added`,
`last_confirmed`, `superseded_by`. `evidence.test` names a pytest node
(`tests/x.py::test_y`), an eval (`evals::t_name`), or a validator
(`gate::scripts/check_x.py`).

`check_lessons.py` fails when a `test` or `gate` lesson's evidence no longer
exists: a lesson whose proof was deleted is a belief nobody re-checks. It warns
on `prose` (nothing enforces the rule; promote it), in one line on evidenced
lessons whose `last_confirmed` is three or more releases behind, and on lessons
not yet recorded in the chain. `./manage.sh lessons confirm` runs that evidence
and writes VERSION into `last_confirmed` for each lesson that passed; one that
failed or was skipped keeps its version. It shows the evidence ran, not that
the rule is still right. The promotion path is prose → test → gate: a prose
rule recurred three times in one session until it became a test.

## Only lessons that clear every bar reach a session

At session start `session_handoff` injects lessons whose triggers match the
paths changed in the working tree and the last five commits, exact-path
triggers outranking globs, within their own budget. Lessons are read from
HEAD's COMMITTED `docs/lessons.jsonl`, so a line appended to the working tree
is never injected and a committed one went through git review. The memory
chain is not the binding here: `.substrate/memory/` is gitignored, so a fresh
clone has no chain and would otherwise never see a lesson. A lesson is shown
only if its status is `test` or `gate`, it is not superseded, and its evidence
exists; the text then passes the same sanitizer as every injected line, and an
instruction-shaped rule is dropped. The binding proves EXISTENCE, not
relevance: a misleading lesson pointing at an unrelated real test is caught by
review of the commit, not here.

## The chain attests the record

`memory_log.py record <file>` appends a `record` event holding the sha256 of
each not-yet-recorded entry of `docs/HISTORY.md`, `docs/REJECTED.md`, or
`docs/lessons.jsonl`. `append_history` and `append_rejected` call it after
every append, through `_doc_common.record_in_chain`, pinned to the repository
they wrote. `verify` then requires every recorded entry to be present, so
editing or deleting one is a `RECORD MISMATCH`. Entries are hashed one by one,
whitespace-normalized, because HISTORY and REJECTED are `merge=union` and a
whole-file hash would break on every merge; a merge that damages an entry
fails `check_history_sha.py` ([deterministic validators](09_deterministic_validators.md#a-merge-keeps-every-entry-whole)).
A lesson's unit is its
id and rule text: `status` and `last_confirmed` may move, while a reworded
rule is a mismatch. Change a rule by superseding it. An unrecorded insertion is
not detected by the chain; git history shows it.

`record`, `release-pass`, and `anchor-forced` are reserved event types: the
generic `append` command refuses them, because other gates trust them.

## Outcome labels

Every HISTORY entry written with `append_history` carries `**Outcome:**`:
`shipped-green`, `unverified` (the default), `wip`, `abandoned`,
`reverts:<sha>`, or `supersedes:<sha>`. A revert or supersede must name a sha an
earlier entry documents. `shipped-green` is the only label that claims success
and the only one that needs evidence: a `release-pass` event for that commit, in
a chain that verifies, recorded by a release gate that started on a clean
tracked tree.

The release gate records `release-pass` after every check, re-verifying first
that `.substrate/config` is unchanged, and before it writes the anchor, so the
anchor covers the evidence. `memory_log` re-derives HEAD and refuses if it
moved during the run. The event says the gates passed on that commit;
publication of the anchor is reported separately.

`append_history` requires verified local proof before writing `shipped-green`.
`check_history_sha.py` distinguishes verified proof, unavailable proof, and
invalid proof through `_doc_common.release_evidence_status`. A new or changed
success entry without proof is drift, and so is an entry with two labels.
It polices claims, not silence: an entry with no label claims
nothing and reads as `unverified` through `_doc_common.history_entry_outcome`,
the one reader of outcomes, and the gate reports it without failing. A line that
looks like a label but is not one (`**outcome:** shipped-green`, a list marker, a
Cyrillic `О`, checked on the confusable-folded line) is drift in any entry, since a
human would read a claim the gate reads as silence. An unlabelled entry
cannot be a failure: a branch forked before an upgrade appends old-tool entries
below labelled ones, entries are never edited, and nothing appended could clear
it. Leaving a label off gains nothing,
since only a label can claim success; `append_history` still writes one on every
entry, and refuses one the [stale-text scans](09_deterministic_validators.md)
would fail on. The order-bound rules (`reverts:`/`supersedes:` and `Correction-of-`
name only an entry their author already had) survive the same merge, because a
union merge keeps each side's own order; a test merges two branches to show it.
The chain is gitignored: a receiving clone may have no chain, or a healthy
unrelated chain without the producing clone's release-pass. An unchanged
committed entry then reports **NOT verifiable in this checkout**, never verified.
The comparison covers the whole entry and its multiplicity, ignoring only
separator newlines. Imported means already on the base branch: the pull
request's base in Actions (`GITHUB_BASE_REF`), else origin's default branch,
taken at its merge-base with HEAD and, during a merge, at the merge-base of
its tip with each resolved MERGE_HEAD parent, so merging the base into a
branch imports the base's newer entries and a side branch's are still new; a
clone with no origin falls back to what HEAD commits. In
CI, HEAD contains the pull request itself, so "committed" alone let a forged
entry pass. A base that shares no history with HEAD, or no base at all in
Actions, is an error (exit 2), never a fallback; `SUBSTRATE_HISTORY_BASE` names
a base branch that is not `main` or `master`. A committed entry whose header is
already on the base with different text is an edit and fails. Shared entries cannot authorize extra duplicates. Git failures refuse
the comparison. This is provenance for a reported historical claim, not proof
that the claim was true or reviewed. A new or edited success entry needs local
proof wherever a chain exists, even once committed. A checkout with no chain at
all (CI) cannot hold that proof, so a committed entry that is not on the base is
counted `new-unverified` and named, as a warning annotation in Actions, for a
reviewer to confirm the release gate ran; it is never counted as imported. Broken, linked, or unreadable chains and matching
dirty-start-only passes remain invalid. Reader output separates imported
unverified, locally verified, and invalid outcomes.

## Recall and the narrative lint

`./manage.sh recall "<question>" [--budget N]` ranks sections of the knowledge
docs, ADRs, postmortems, checklists, HISTORY entries, rejected approaches, and
lessons with SQLite FTS5 BM25 and prints the top matches with `file:line`,
trimmed to a token budget. The index is built in memory on every call and
discarded, so no stale or planted index can answer for the markdown. Query
terms are quoted before they reach FTS5. Without FTS5 a term-count fallback
runs and says so.

## Current task briefs

`./manage.sh brief "<task>" [--path PATH ...] [--budget N] [--json]`
assembles repository identity, ranked ADR/knowledge sections, applicable
committed lessons, objectives, parsed bus leases, and recent reported findings.
Without explicit paths it discloses scope inferred from raw working changes and
the last five commits. An empty scope is not a repository-wide review. Findings
are reported prose, never an inferred count of unresolved defects.

What the task matched goes first: an active claim, two passages (the best
match in a chapter whose `covers` in `docs/manifest.json` lists a scope path,
then the best anywhere), the lessons, and passages scoring at least half the
best. Objectives, expired claims and findings follow. The rest is counted by
kind in a `Not shown:` line with where to read it. A passage takes at most a
third of the room and is cut at a word (`cut from N bytes`). A section
prints as text on one line: `safe_prose` keeps the instruction, role,
credential and markup filters and leaves out the command-word filter, which
marks a backtick
([postmortem](../postmortems/2026-12-19-brief-printed-no-text.md)); bus lines
keep it. A lone `<name>` prints as `{name}`. `tests/test_brief_retrieval.py`
asks 35 questions at the default budget and scores printed text. No model is
run.

Each item carries a path and line or stable ID, same-read content hash, source
revision/state, selection reason, and collection time. Missing, unsafe,
undecodable, and unparsed sources produce diagnostics rather than silent gaps.
Existence of lesson evidence is still not proof of relevance. Legacy recall
does not collect Git provenance it will not display; session budgets are unchanged.

The default brief is 800 estimated tokens (UTF-8 bytes divided by four), with
an accepted range of 200–6000. Identity and omission notices take priority over
evidence items. JSON is separately capped at 64 KiB with omission counts.
Displayed strings use known-pattern sanitization, not universal secret
detection: a recognized credential shape discards the whole field before
truncation, not just the match. Retrieved prose is labelled data; the command
never executes it or runs the suggested checks. Invalid arguments or essential
repository lookup failure return 2; missing optional evidence remains an
explicit partial report.

Read-only Git observations use bounded index/tree inventories and guarded raw
regular-file bytes and permission bits, not status, filters, textconv, staging,
or object writes. Git dirtiness uses the owner-execute bit; raw fingerprints
also distinguish permission changes Git does not track.
Inherited Git routing and user/system configuration are isolated; fsmonitor,
lazy object fetches, and transports are disabled. Per-call timeout is 10 seconds.
`git` resolves from absolute PATH entries only, and importing the module drops
relative PATH entries for the process, so a `git` planted in the observed tree
never runs.
Unsupported, linked, unreadable, or oversized inputs report unknown, not clean;
converted worktree text may conservatively report dirty. Untracked files under
`.substrate/receipts/`, `.substrate/memory/` and `.substrate/usage/` are substrate
runtime state and stay out of the fingerprint even without a `.gitignore` line. This is an observation,
not protection against concurrent same-user rewriting (ADR 0002).

`check_knowledge_narrative.py` warns (it never blocks) when a knowledge doc
narrates release history instead of stating the current contract: past-tense
change verbs, version stamps, audit-round references, and dated change notes
("since" or a change verb next to a calendar date, or a phrase pointing back
at the day a rule changed). A change verb before a date counts only as a
passive or at the start of a line, and a day with no year only after "since".
A date inside a rule, such as a cut-off or an expiry, is contract language and
is not flagged.
Narrative belongs in HISTORY, and in postmortems and ADRs.
