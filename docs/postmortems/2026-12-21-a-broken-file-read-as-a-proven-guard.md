---
date: 2026-12-21
severity: low
caught_by: audit
related_commits:
  - WORKING (the parse check in the prover, and the one guard's replacement)
gates_added:
  - tests/test_hook_scripts.py::test_prove_refuses_a_removal_that_leaves_its_file_unparseable
  - tests/test_hook_scripts.py::test_prove_still_proves_a_removal_that_parses
  - tests/test_hook_scripts.py::test_prove_judges_a_file_only_when_it_parses_as_it_stands
  - tests/test_hook_scripts.py::test_prove_judges_an_edit_list_on_the_text_all_its_edits_leave
  - tests/test_hook_scripts.py::test_parse_check_reads_and_never_runs
  - tests/test_hook_scripts.py::test_no_kit_guard_removal_leaves_its_file_unparseable
---

# A broken file read as a proven guard

## What happened

`./manage.sh prove` removes each registered guard in a copy of the tree and
requires its tests to fail. It counted any failed test as proof.

One guard, `history-outcome-before-knowledge`, swapped two lines of
`scripts/append_history.py` to put the outcome label back after the
Knowledge field. The swap left a string literal directly after a closing
bracket, which is a syntax error. The guard's test runs the script as a
subprocess, the script could not be read, and the test failed. The prover
printed `proven` for that guard in every release from v3.15.1 to v3.15.7.

The guard itself was real. Rewritten so the file still parses, the same test
fails for the reason it was written: a union merge of two branches loses the
first entry's outcome label. So nothing unguarded shipped. What was wrong is
the proof: it would have printed the same line if the test checked nothing.

An outside audit of v3.15.0 named the gap in general terms ("mutation scoring
can accept a test failing for an unintended reason") without an instance. A
scan of all 886 removals found this one.

## Why it happened

The prover already refused one kind of broken removal. A module that tests
import fails at collection, pytest exits 2, and that is not counted. The
test for that case used a syntax error in an imported module, so the case
looked covered.

Most of the kit's tests do not import the script under test. They run it as
a subprocess, the way a hook or `manage.sh` does. A syntax error there is a
non-zero exit inside a test that then fails an assertion, with pytest exit 1
and a failed test: exactly the shape of a proof.

## Why our tooling didn't catch it

The registry check verified that each snippet occurs exactly once in its
file. It never read the text the removal leaves behind. The `replace` text
is written by hand, next to the guard, and nothing compiled it.

The prover's own tests removed guards from an imported module only.

## Preventative gate added

- Before any test runs, the prover builds each guard's removed text and
  parses it: Python is compiled in full (a `return` outside a function passes
  a syntax tree and fails a compile), a shell script goes through `bash -n`,
  JSON and YAML are loaded. A removal that does not parse is refused with the
  parser's message. Nothing in the text is run.
- A file is judged only when it parses before the edit. A template that holds
  placeholders is not JSON either way, and refusing it would refuse every
  guard on that template.
- A guard made of several edits to one file is judged on the text all of them
  leave, since half of a paired removal may not parse.
- A test runs the same check over the kit's own registry, so a new guard with
  a broken `replace` fails in the ordinary test run and not half an hour into
  the release gate.
- A host without bash, or without the YAML parser, does not judge that kind
  of file: it cannot tell a broken file from a missing tool.
- The one guard's `replace` now parses, and the guard is proven by its test.

What this does not close: a removal can parse and still fail for a reason of
its own, such as a name that is no longer bound when the code runs. A second
scan read the failure output of all 886 removals for a syntax error, an
import error or an unbound name. It found this guard and no other. 831 of the
886 fail on an assertion; the other 55 fail only on another exception, and
those were not read one by one. It is a measurement of this registry, not a
gate.

## Carry-forward rule

A test that fails with its guard removed is proof only if the edited file
still parses. Check what a mutation leaves behind before reading anything
into the tests that ran on it.
