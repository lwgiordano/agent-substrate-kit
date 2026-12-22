---
date: 2026-12-21
severity: low
caught_by: self-audit
related_commits:
  - 833cba2 (v3.15.8: the parse check, which left this class open and said so)
  - WORKING (the prover wants a failure explained; three removals rewritten; one reporter for the prover and for lessons confirm)
gates_added:
  - tests/test_hook_scripts.py::test_prove_wants_a_failure_that_is_not_an_assertion_explained
  - tests/test_hook_scripts.py::test_a_failure_is_explained_by_an_assertion_or_by_the_registry
  - tests/test_hook_scripts.py::test_the_reporter_writes_what_each_test_did_and_nothing_it_printed
  - tests/test_hook_scripts.py::test_a_report_that_cannot_be_read_is_no_report
  - tests/test_hook_scripts.py::test_prove_refuses_an_explanation_it_cannot_read
  - tests/test_hook_scripts.py::test_every_kit_guard_that_names_a_failure_names_one_it_can_have
  - tests/test_hook_scripts.py::test_lessons_confirm_a_test_cannot_report_on_a_test_in_another_file
  - tests/test_hook_scripts.py::test_lessons_confirm_a_run_that_leaves_no_report_confirms_nothing
---

# Three guards proven by a crash

## What happened

`./manage.sh prove` removes each registered guard in a copy and requires its
tests to fail. v3.15.8 made it refuse a removal that leaves a file unparseable,
and wrote down what that did not close: a removal can parse and still fail for
a reason of its own. A scan at the time found no such guard among those whose
output named a syntax error, an import error or an unbound name. 55 guards
failed on some other exception, and those were not read one by one.

Read one by one, with 17 more whose assertion showed a crash from the code
under test, three were wrong:

- `policy-script-echoed-into-a-shell`. The removal replaced one branch of a
  regular expression with one that cannot match. The branch held two capture
  groups, so every later read of group 5 or 6 raised `IndexError: no such
  group`, for any command at all.
- `sandbox-proof-unreadable-user-settings`. The removal appended an empty
  mapping for user settings that cannot be read and left the variable itself
  as `None`. The next line that read it raised `AttributeError`.
- `sandbox-auto-holds-on-unreadable-settings`. The same shape: the check for
  `None` was switched off and the `None` went on to the next line.

In each the test failed because the removal had broken the code. It said
nothing about whether the guard mattered.

All three guards are real. With the removal rewritten so the code runs as it
would without the guard, each test fails on its own assertion: the echoed
script passes the policy, and the sandbox is trusted, or switched on, over a
settings file nobody could read. So nothing unguarded shipped. What was wrong
is the proof, for the second time in two releases.

The other 69 were read and are what they should be. The exception is the
behaviour the guard prevents (a `RecursionError` that the guard catches, a
crash the guard turns into a refusal), or it is the test meeting the missing
thing (a `KeyError` on a key the removal took away, a `FileNotFoundError` on a
file the removed line would have written).

The new prover was then run over all 930 guards. It flagged 74: the 60 of
those 72 that do not fail on an assertion alone, and 14 more in which one
mapped test asserts and another raises. The 14 were read too. One removal
among them, `vault-a-project-is-asked-whether-it-uses-the-shared-key`, was
sloppy in the same way as the three: one of its two tests crashed on a `None`
and the other asserted, so the guard had been proven properly by half its
tests. Two entries were pinned by a test of the prover's own that called a
method on an answer that was not there.

## Why it happened

A `replace` is written by hand as the smallest edit that switches a guard
off: `if False:`, a pattern that cannot match, one line deleted. The author
then runs the prover, sees `proven`, and stops. The prover printed `proven`
for any failed test.

A removal is small and the code around it was written for the guard being
there. Deleting a branch of a pattern renumbers its groups. Switching off a
check for `None` sends the `None` on.

## Why our tooling didn't catch it

The prover knew that a test had failed and did not know why. It read pytest's
exit code and looked for the word "failed" in the output.

The v3.15.8 scan looked for three kinds of error by name. `IndexError` and
`AttributeError` were not among them, and could not be: both are also what a
missing guard legitimately looks like in other entries.

## Preventative gate added

- The prover now knows what each test raised. A small reporter runs pytest
  and writes, from pytest's own report objects, what every test did: how many
  cases passed, failed and were skipped, the type of each exception raised,
  and whether the failure shows a Python traceback from code the test ran.
- With a guard removed, every mapped test that fails must fail on an
  assertion, or raise a type its registry entry names in `raises`. A failure
  that shows a traceback from the code under test needs `"traceback": true`.
  Anything else is `UNEXPLAINED` and fails the run, with the instruction to
  read the failure and either name it or fix the `replace`.
- 86 guards were read for this, one by one. 71 of the 74 the prover flagged
  now say in their entry what their tests raise. The registry has 53 entries
  with `raises` and 19 with `traceback`, of 966. An entry that names a failure
  its tests no longer show is printed as a note.
- The three removals are rewritten, and their tests fail on an assertion. So
  is the fourth, and the prover's own test now asserts on a missing answer.
- `./manage.sh lessons confirm` takes its verdicts from the same reporter,
  one process per test file, and reads only the tests it asked for. Until now
  it read pytest's printed summary, and a test that printed a summary of its
  own at exit was read as passed. Nothing a test prints is read any more, and
  a test cannot report on a test in another file.

What this does not close. A declared type is matched by its name, so an
accident of the removal that raises the same type as the expected failure
still passes. And the code in a test file runs in the process that reports on
that file: a file written to reach into the reporter can change the verdict
of its own tests, which its author could also do by editing them.

## Carry-forward rule

A failed test is evidence only for the reason it failed. Record that reason
where the test is registered, and have the tool compare it, so that a crash
the mutation itself caused cannot stand in for the behaviour under test.
