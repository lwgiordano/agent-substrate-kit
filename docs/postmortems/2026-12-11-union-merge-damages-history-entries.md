---
date: 2026-12-11
severity: medium
caught_by: operator
related_commits:
  - d225d94 (the main merged into a branch when the damage was seen)
gates_added:
  - scripts/check_history_sha.py
  - tests/test_history_evidence_portability.py
  - tests/guards.json
---

# A union merge damages HISTORY entries

## What happened

Merging main at d225d94 into a branch that had appended two HISTORY entries
left the branch's last entry without its `**Outcome:**` line and its blank
separator, with main's new entry header directly after its Knowledge line.
Both entries had ended with `**Outcome:** shipped-green` and a blank line.
`check_history_sha.py` printed a warning that one entry carried no outcome
label and exited 0. The file was repaired by hand during that merge.

## Why it happened

`.gitattributes` merges `docs/HISTORY.md` with git's union driver, and the
code and docs assumed that driver keeps entries whole (the memory chain
comment in `memory_log.py`, the HISTORY header text in `append_history.py`,
the knowledge doc on records). It works line by line. It splits the
conflicting region at lines both sides share, writes one side's lines and then
the other's, and writes lines both sides end with once, after both. Every
entry `append_history` wrote ended with its outcome label, so any two branches
that each appended an entry with the same label could lose one copy.

## Why our tooling didn't catch it

The memory chain sees a changed recorded entry as `RECORD MISMATCH`, but the
chain is gitignored: CI and a fresh clone have none. The outcome check treats
an entry with no label as unverified and only warns, because a missing label
claims nothing. No gate compared the working file with the committed entries.
A test that merged two branches' identical entries noted that git "may
coalesce" them and rewrote the file by hand instead of asserting what git
produces.

## Preventative gate added

`check_history_sha.py` fails when the working file lacks an entry that the
base branch has or that a commit on the branch added, or still holds a damaged
copy of one, and `--repair` puts each entry back as committed. It covers
merges, merges in progress, rebases and plain edits. `append_history` writes
`**Outcome:**` before `**Knowledge:**`, so an entry ends with its own text and
two branches' entries merge whole unless four or more lines in a row are the
same, which the gate catches. Tests in
`tests/test_history_evidence_portability.py` merge real branches with the union
driver and assert git's output; five guards in `tests/guards.json` are proven.

## Carry-forward rule

Before relying on a git merge driver to combine records, merge two branches
that each append a record ending in the same line, in a test, and assert the
merged text record by record.
