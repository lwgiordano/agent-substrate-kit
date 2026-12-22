---
date: 2026-12-22
severity: medium
caught_by: self-audit
related_commits:
  - WORKING (gates that could not look now fail; changed files read whole; the prover drops stale bytecode)
gates_added:
  - tests/test_session_gates.py::test_a_strict_release_with_no_memory_log_is_refused
  - tests/test_session_gates.py::test_a_comparison_git_cannot_make_is_not_an_empty_one
  - tests/test_session_gates.py::test_a_mistyped_command_is_an_error_and_help_is_not
  - tests/test_session_gates.py::test_work_after_the_audit_is_seen_whatever_the_file_is_called
  - tests/test_session_gates.py::test_a_deletion_and_a_rename_after_the_audit_are_seen
  - tests/test_session_gates.py::test_changed_paths_are_whole_names
  - tests/test_session_gates.py::test_a_todo_file_of_another_shape_does_not_stop_the_handoff
  - tests/test_session_gates.py::test_a_removal_is_judged_on_its_own_code_and_not_on_a_cached_one
  - tests/test_session_gates.py::test_no_run_of_the_prover_starts_beside_bytecode_of_a_file_it_wrote
  - tests/test_vault.py::test_a_key_saved_while_another_was_being_asked_for_keeps_its_record
  - tests/test_vault.py::test_a_key_saved_without_its_record_is_not_reported_as_unchanged
---

# "Could not look" was read as "nothing found"

## What happened

An audit of the gates found the same shape in seven places. A check asks for
something, gets no answer, and goes on as if the answer had been "none".

- The strict release verifies the memory log and its anchor. With the log
  deleted there was nothing to verify, and the gate passed.
- The trusted-base workflow asks Git which frozen files a pull request
  changes. `|| true` stood behind the question, so a comparison Git could not
  make was an empty list, and the pull request passed as changing none.
- `./manage.sh chekc` printed the help and exited 0: a green CI step that had
  checked nothing.
- The finish gate compares each changed file's time with the last audit. A
  deleted file has no time and was left out. A file with an accent in its name
  is quoted by Git, the quoted name exists nowhere, and it was left out too.
- One to-do file in an unexpected shape ended the session capture before it
  wrote anything, and the next session was handed the previous one's state.
- The guard prover wrote a file, ran the tests, and wrote it back. Python
  takes a cached `.pyc` as current when the source's size and whole second
  match. A removal of the same length inside one second ran the original's
  code and was reported as `SURVIVED`, or ran the last guard's removal and was
  credited with its failure. The prover switched off writing bytecode for the
  tests it started, and the scripts those tests started wrote it anyway.
- The vault read its index before opening a window and wrote the whole index
  back after it. A key saved from another terminal in between lost its record.
  When the index could not be written, the command said "nothing was changed"
  with the key already in the file.

None of these is known to have hidden a real failure. Every guard in the
registry was proven again with the fixed prover.

## Why it happened

The empty answer and the missing answer have the same type. An empty string,
an empty list and exit code 0 are also what a shell pipeline, a `try/except`
and a `|| true` hand over when the question itself failed.

## Why our tooling didn't catch it

The tests asked each gate about a bad answer and a good one. They did not ask
about no answer: the log gone, the base branch not fetched, the file deleted.

## Preventative gate added

- Each check above now fails, or says so, when it could not look, and has a
  test that takes the answer away.
- Changed files are read in one place with `git status -z`, which quotes
  nothing and gives a rename as two whole names.
- The prover removes the cached bytecode of every file it writes, before each
  run and after it. A test in the registry holds each of the two.
- The vault loads the index again under each save and writes one entry.

What this does not close. The search for this shape was done by reading, gate
by gate. No tool finds the next one.

## Carry-forward rule

A check has three outcomes: clean, found, and could not look. Give the third
its own exit, and test it by taking away what the check reads.
