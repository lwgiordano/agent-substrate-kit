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
  - tests/test_history_evidence_portability.py::test_an_entry_a_merge_wrote_twice_is_named_and_can_be_put_right
  - tests/test_history_evidence_portability.py::test_a_branch_is_not_held_to_text_the_base_has_since_changed
  - tests/test_history_evidence_portability.py::test_ci_finds_a_default_branch_that_is_not_called_main
  - tests/test_history_evidence_portability.py::test_a_branch_with_no_commit_yet_has_no_entry_to_lose
  - tests/test_history_evidence_portability.py::test_nothing_is_appended_to_a_file_a_merge_damaged
  - tests/test_history_evidence_portability.py::test_an_append_goes_ahead_where_the_comparison_cannot_be_made
  - tests/test_history_evidence_portability.py::test_a_branch_whose_commit_is_gone_is_an_error_not_a_new_branch
  - tests/test_history_evidence_portability.py::test_a_fork_can_name_the_upstream_branch_as_its_base
  - tests/test_history_evidence_portability.py::test_repair_keeps_the_copies_the_base_holds_where_they_stand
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

## What a review of the gate found (2026-12-18)

The gate was reviewed again before it merged, on main at v3.15.0, by running it
in scratch repositories. It failed healthy histories in four ways, and its
remedy could break the memory chain. Each is fixed and has a test.

- A union merge after a squash merge writes an entry twice. The gate required
  both copies because one commit held two, and a labelled duplicate fails the
  provenance check, so no state passed. An entry is now required once, the
  second copy is named, and `--repair` removes it.
- The gate read the base's entries at every commit the branch had forked from
  or merged, so an entry the base changed later was wanted in both texts. The
  base is now read at its newest commit, and base commits a merge brings in
  are the base's own record.
- A push run in CI stopped with exit 2 where the default branch is not called
  main or master. The event payload's default branch is now a candidate.
- An unborn HEAD in a repository that has refs was exit 2. It has no committed
  entry to lose.
- `append_history` appended to a damaged file and recorded the damaged copy;
  `--repair` then left the chain with a record nothing could match. It now
  refuses until the file is whole.

A second review, of those fixes, found no state without a way out and six
smaller faults, fixed before the merge: the refusal to append also fired where
the comparison could not be made, which failed two older tests under CI only;
a branch whose commit object is gone read as a new branch; a deeply nested
event payload ended in a traceback; a fork could not name upstream as its base;
a success claim on a branch with no commit stopped the check; and `--repair`
removed the base's own second copy of an entry and kept the one a merge wrote.

Left as documented limits: a merge made on the base branch itself is not
compared, a lost entry returns at the end of the file, and a file with CRLF line
endings is repaired with LF.

## Carry-forward rule

Before relying on a git merge driver to combine records, merge two branches
that each append a record ending in the same line, in a test, and assert the
merged text record by record.
