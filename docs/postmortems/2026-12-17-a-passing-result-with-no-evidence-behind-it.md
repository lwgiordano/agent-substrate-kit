---
date: 2026-12-17
severity: medium
caught_by: external-audit
related_commits:
  - 6638444 (v3.15.0: the strict settings writer sets `failIfUnavailable`)
  - WORKING (strict is read as it is written; a required case always has a result; the doctor checks each hook's binding)
gates_added:
  - tests/test_host_sandbox.py::test_the_guard_trusts_the_settings_claude_code_would_apply
  - tests/test_hook_scripts.py::test_a_required_case_runs_in_fast_mode_and_has_to_have_a_result
  - tests/test_hook_scripts.py::test_a_validator_that_is_not_there_blocks_nothing
  - tests/test_hook_scripts.py::test_sandbox_eval_requires_positive_control_and_exact_rc
  - tests/test_edit_presence.py::test_doctor_checks_each_hook_where_it_has_to_run
  - tests/test_history_evidence_portability.py::test_without_a_chain_a_new_claim_is_named_for_review_not_imported
  - tests/test_hook_scripts.py::test_the_digest_says_when_its_newest_release_entry_is_not_this_version
---

# A passing result with no evidence behind it

## What happened

An independent audit of v3.15.0 found five places where the kit reported
something as checked that it had not checked. None was shown to have let a
real failure through. Each was a report that said more than the run behind it.

1. **"Strict" meant less read than written.** The strict settings writer sets
   `allowUnsandboxedCommands: false` and `failIfUnavailable: true`. The doctor's
   reader and the shell guard's reader asked for the first only. With the
   second absent or false, Claude Code starts with no sandbox where the machine
   cannot run one, and both readers still said every command was contained.
2. **A required case did not run.** `evals --fast --require-sandbox-evals`
   returned `passed: true` and `sandbox_required: true` with no result for the
   one case that shows containment. Fast mode drops heavy cases, that case is
   heavy, and nothing asked what was required until after the filter.
3. **A missing validator scored as a block.** Python exits 2 for a script it
   cannot open. The scoring helper took any nonzero exit as a refusal.
4. **The containment case could not tell why a connection failed.** Any
   network error inside the sandbox counted as containment. On an offline host
   the same probe fails outside it too.
5. **The doctor found hooks by name.** It asked whether each hook script's
   name appeared anywhere in the settings' hooks. With the hook that runs after
   a write removed and the one that runs before it kept, the name was still
   there.

Two reports miscounted. The history checker's summary said 6 outcome-labelled
entries where the file held 32, because entries that left the loop early were
never counted. The bus's last RELEASE entry was two releases behind `main`,
and nothing in its digest said the bus is not the release record.

## Why it happened

The strict keys were added to the writer in one release and the readers were
not revisited. The test that keeps the two readers in step compared them with
each other, and both were wrong in the same way.

Fast mode was written as a filter on the task list. The requirement was
written later as a check on the results. A case removed by the first never
reached the second, and an empty set of skipped cases reads as "nothing was
skipped".

The doctor's hook check and the validator scoring both took the cheapest
signal that is present when things are right: a name in a file, a nonzero
exit. Neither signal is absent when things are wrong.

## Why our tooling didn't catch it

Each check had a test, and each test showed the check passing on a good state
and failing on one bad state. The bad state chosen was the obvious one: no
hook at all, a validator that refuses. The states the audit used sit between
the two: one hook of a pair, a validator that is not there, a mode that
removes the case.

The evals report their own totals. A run that never selected a case has no
row for it, so its absence does not show in the totals.

## Preventative gate added

- Both readers require all three strict keys, and the parity test has cases
  for the third: absent, false, the text "true", set only in the user's file,
  and overridden to false by the local file.
- The required cases are resolved before the fast filter and run in every
  mode. A required case with no result fails the run, by name.
- A validator that is not there is reported as missing and blocks nothing.
- The containment probe runs outside the sandbox first. Where it fails there
  too, the case is skipped with that reason, and a skip fails a run that
  requires containment.
- The doctor checks each hook as a binding: its event, the tools its matcher
  covers, and its script. A test removes each binding in turn, moves the guard
  to the wrong event, narrows a matcher, and replaces a command with one that
  only names the script.
- The history summary counts every labelled entry. The bus digest says when
  its newest RELEASE entry is not the version of the checkout.

## What a review of the fix found

The two sandbox readers agree on all 74,088 combinations of the three
settings files it built, and no eval case changed status. Four points were
fixed before release.

- The doctor read a matcher as a list of names. Claude Code reads it as a
  pattern, so `.*` or `(Edit|Write)` covered nothing and the doctor would have
  blocked a project's CI over a hook that runs. A matcher is now matched as a
  pattern against each tool.
- The new check still took `echo scripts/check_exfil_guard.py` for the guard:
  the script's name in a command is not the command running it. The script's
  path has to be the program the command runs, with the argument the hook
  takes, and a file that switches every hook off is not wired.
- The first fix for the containment case ran its probe to an outbound address
  outside the sandbox: a real connection from the host on every run, and a
  failure on an offline host. The control is now a listener on the machine
  itself. Nothing leaves the host, and it works offline.
- One bus line with thousands of digits where a version goes crashed the
  digest, which every agent reads at the start of a session.

## Carry-forward rule

A check passes on evidence, and the absence of a failure is not evidence.
Resolve what must be shown before anything is filtered out, and fail when it
was not shown. Test a check with the states between right and wrong: half of
a pair, the thing missing, the mode that skips it.
