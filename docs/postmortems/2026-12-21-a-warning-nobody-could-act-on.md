---
date: 2026-12-21
severity: low
caught_by: audit
related_commits:
  - WORKING (`./manage.sh lessons confirm`, and the two warnings reworded)
gates_added:
  - tests/test_hook_scripts.py::test_lessons_confirm_moves_only_the_lessons_whose_evidence_passed
  - tests/test_hook_scripts.py::test_lessons_confirm_changes_one_value_and_no_other_byte
  - tests/test_hook_scripts.py::test_lessons_confirm_runs_only_a_test_an_eval_task_or_a_validator
  - tests/test_hook_scripts.py::test_check_lessons_names_the_command_for_stale_lessons_in_one_line
  - tests/test_hook_scripts.py::test_check_lessons_says_what_recording_a_lesson_does
---

# A warning nobody could act on

## What happened

`check_lessons.py` warns when a lesson's `last_confirmed` is three or more
releases behind VERSION. The warning said to re-run the lesson's evidence
and bump the field. No command did that. At v3.15.7 it printed for 61 of the
kit's 65 lessons, one line each, on every run of `./manage.sh check`.

A second warning in the same check said that SessionStart injects only
lessons recorded in the memory chain. It does not. Session start reads the
committed `docs/lessons.jsonl` and never asks the chain, by design: the chain
is local and a fresh clone has none. A test and the knowledge doc both said
so. The warning told the reader to run a command for an effect it does not
have.

This one validator printed 62 warnings in the full check. An outside audit
of v3.15.0 counted the first kind and said all the lessons raised it.

## Why it happened

The age warning was written with a manual step in mind. The kit had 33
lessons then. They were bumped together once, at v3.10.2, and not again: 51
lessons still carried that version, and the 14 added later carried the
version that added them.

The chain sentence and the code that contradicts it were committed together,
in v3.9.0. The test written with them still has `recorded` in its name. The
likely reading is that the binding moved from the chain to the committed file
while that change was being written, and the warning was not read again.

## Why our tooling didn't catch it

Warnings exit 0. Nothing counted them, and no test read what the second one
claimed. The staleness test's own docstring names the risk: a warning on
every lesson teaches people to ignore it.

## Preventative gate added

- `./manage.sh lessons confirm` runs each stale lesson's evidence: the test
  node, the eval task, or the validator. A lesson is moved to VERSION only
  when its evidence ran and passed. A failed, skipped or missing one keeps
  its version and is named with the reason.
- It rewrites one value per line and verifies the rest of the line is
  unchanged. A line it cannot change that way is left alone and named. So is
  a line that is no longer the lesson that was checked, because the file
  changed while the evidence ran.
- It runs only a test under `tests/`, the eval runner, or a validator under
  `scripts/` (`check_<name>.py`, or the guard prover), with no argument taken
  from the lessons file. A hook exits 0 on no input and would confirm
  anything, so a gate that is not a validator by name is refused.
- A test's verdict is read from pytest's closing summary alone. A line that a
  failing test printed is not a verdict.
- Each child runs in its own process group with no terminal to read, and the
  group is killed on a timeout. A run that its own evidence started, on the
  same repository, is refused.
- The age warning is one line that names the command. A prose lesson has no
  evidence to run and is left out of it.
- The chain warning says what recording does: `memory verify` can then notice
  a later edit to a lesson's wording. A test pins the sentence and shows an
  unrecorded lesson reaching a session.

After the first run at v3.15.8 the kit's own check prints no age warning.

A confirmation says the evidence ran and passed on this host at this version.
It does not say the rule is still the right rule, or that the test checks
that rule. Both stay a reader's call.

The first version of the command had four of these wrong, and an independent
review found them. A lesson that named the command as its own gate started it
again without end; the review counted 436 processes before the machine ran
out of memory. Lines were stamped by number after the evidence ran, a stray
byte on another line was rewritten, and a failing test that printed a
`PASSED` line confirmed a lesson whose test had been skipped.

## Carry-forward rule

A warning has to name the command that clears it, in one line, or it trains
its readers to skip warnings. Test what a warning claims against the code it
describes, the same as any other statement the kit makes.
