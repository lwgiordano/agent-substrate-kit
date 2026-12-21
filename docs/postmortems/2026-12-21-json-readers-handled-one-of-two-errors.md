---
date: 2026-12-21
severity: low
caught_by: review
related_commits:
  - 8063ac7 (v3.15.5: the brief's coverage map and the lesson selector)
  - 39d9fdf (v3.15.6: the vault index, the sandbox settings, the lesson record, the lessons validator)
  - WORKING (the remaining five readers, and a search over every script)
gates_added:
  - tests/test_hook_scripts.py::test_every_json_read_handles_nesting_past_the_reader
  - tests/test_hook_scripts.py::test_the_search_for_json_reads_sees_a_bare_one
  - tests/test_hook_scripts.py::test_an_eval_task_that_raises_is_a_failed_task_not_a_traceback
  - tests/test_hook_scripts.py::test_coverage_floors_refuse_a_report_they_cannot_read
  - tests/test_hook_scripts.py::test_bandit_baseline_refuses_a_report_it_cannot_read
  - tests/test_hook_scripts.py::test_dep_cooldown_skips_an_answer_nested_past_the_reader
  - tests/test_hook_scripts.py::test_governance_check_says_it_could_not_read_the_answer
  - tests/test_hook_scripts.py::test_guard_registry_nested_past_the_reader_is_refused_in_words
  - tests/test_hook_scripts.py::test_harness_scanner_says_it_cannot_load_its_patterns
  - tests/test_hook_scripts.py::test_smoke_run_goes_on_after_a_check_that_exits_while_loading
---

# JSON readers handled one of the two errors their parser raises

## What happened

`json.loads` fails two ways. Text that is not JSON raises a value error.
Text nested deeper than the reader allows raises a recursion error: by
1,000 levels on Python 3.11 and by 10,000 on 3.12 and 3.13. A file of
200,000 open brackets is 200 KB and raises it on all three.

Most of the kit's readers handled the first and not the second. On that
input they ended with a traceback. Nothing was written and every one exited
non-zero, so no failed state passed as a success. The message was a Python
stack where one line was owed.

It was fixed three times, each time for the readers in front of the person
looking:

- v3.15.5: the brief's coverage map and the lesson selector, found by a
  security review of the brief.
- v3.15.6: the vault index, the sandbox settings reader, the lesson record
  units and the lessons validator.
- v3.15.7: the coverage-floor check, the bandit baseline check, the
  dependency-age check, the guard prover and the agent-context scanner. The
  coverage-floor check had no handler at all, so plain bad JSON raised too.

## Why it happened

A reader is written with the failure its author expects: the file is not
JSON. The recursion error is a different class, outside the value error's
family, and a test that writes `{ not json` never meets it.

Two readers were safe only through their callers. The governance check and
the eval tasks let the error out of the function that parsed, and code
further up caught every exception. That held, and nothing said so.

## Why our tooling didn't catch it

Each reader that had a test for bad input used one bad input. The kit had
already met this class once, in the usage report, and fixed that one reader
with a comment explaining why. A comment in one file does not reach the next
reader written.

The first two fixes swept by hand and stopped at the readers that mattered
most that day. The count of what was left was written down and left for
later, twice.

## Preventative gate added

- Every JSON read in `scripts/`, `extras/` and `installer/` either sits in a
  `try` that names the recursion error (or a class above it) in the same
  function, or is on a short list that says what handles it. A test parses
  every script and fails on a read that is neither. It also fails on a list
  entry that no longer matches a read.
- The list has four entries, all eval tasks. A test shows what they rely on:
  a task that raises is recorded as a failed task.
- A second test gives the search 19 small functions and checks it tells the
  handled reads from the bare ones, follows the reader under another name,
  and refuses the forms it cannot follow, so the search cannot pass by
  seeing nothing. It is a tripwire for a reader written the ordinary way,
  not a proof against one hidden on purpose.
- The smoke run imports the scanner in-process. A check that exits while
  loading is that check's failure, and the checks after it still run.
- Each of the five readers has a test with the nested input, and with plain
  bad JSON where that was also unhandled.

## Carry-forward rule

When the same fix is made a second time, stop fixing instances and write
the search that finds every one. A count of what is left, kept in prose, is
not a gate. Handle a parser's errors by the classes it can raise, not by the
one a hand-written bad input happens to trigger.
