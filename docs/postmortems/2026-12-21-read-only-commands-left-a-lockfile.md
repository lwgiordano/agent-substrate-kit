---
date: 2026-12-21
severity: low
caught_by: self-audit
related_commits:
  - WORKING (nine commands moved to the runner that cannot reach uv)
gates_added:
  - tests/test_hook_scripts.py::test_only_a_command_that_runs_the_projects_tools_may_fall_back_to_uv
  - tests/test_hook_scripts.py::test_a_command_that_only_reads_leaves_a_project_without_a_venv_as_it_was
---

# Read-only commands left a lockfile in the project

## What happened

`manage.sh` has two ways to run a script. `run_py` uses the substrate venv,
and where there is none it falls back to `uv run` in a Python project that has
uv. `run_py_system` uses the substrate venv or the system `python3`, and never
uv.

`uv run` syncs the project before it runs anything. In a project with a
`pyproject.toml` and no lockfile it writes a `.venv` and a `uv.lock`.

So in a project where `./manage.sh setup` had not been run, `./manage.sh bus`
left an untracked `uv.lock` behind. It is a report of the agent bus and reads
one file. The tree was then dirty, and the upgrade tool, which refuses a
dirty tree, skipped the project.

It was found while testing an upgrade script in a throwaway home folder. A
project that had just been upgraded was skipped on the next run, and the only
thing that had touched it in between was one `manage.sh` command. Running
`./manage.sh bus` in a clean copy of the project left the same file.

Nine commands were on the wrong runner. Each needs only the standard
library: `bus`, `recall`, `memory`, `handoff`, `reject`, `manifest`,
`sync-pins`, `new-validator`, and the `lessons` report added in v3.15.8.

## Why it happened

The same problem was fixed once, in v3.3.13, for `doctor` and `go-live`. The
fix was a second runner and a comment that named those two commands.

Every command added afterwards was a choice between two runners with nothing
to say which. The commands written with the earlier fix in mind (`brief`,
`receipt`, `usage`, `vault`) took the right one. The others copied the line
above them.

## Why our tooling didn't catch it

The test from v3.3.13 checks `doctor` and `go-live` by name. A later test
checks `context-report`, another `code-shape`, another `usage`. Each pins the
command its author had just added. None reads the dispatch table.

The kit's own checkout has a substrate venv, and so does CI after setup, so
the fallback never ran in either.

## Preventative gate added

- A test reads every one-line command in `manage.sh` and in the installed
  template, and fails unless the commands on `run_py` are exactly a short list:
  `evals`, `audit`, `full-audit` and `prove`, each with the reason it runs the
  project's own tools. A new command on `run_py` fails until it is on the list.
- A second test installs a Python project with no substrate venv, puts a
  stand-in `uv` first on the path, and runs `bus`, `lessons`, `recall` and two
  `memory` commands. The stand-in must never be called and the project folder
  must hold what it held before. It then runs `prove --list`, which does reach
  for uv, so the first part cannot pass for want of the fallback.
- The nine commands use `run_py_system` in both files.

What this leaves as it was: a command that runs the project's tools
(`check`, `prove`, `evals`, the audits, `lessons confirm`) still falls back to
`uv run` where there is no substrate venv, and uv then syncs the project. That
is what the fallback is for.

## Carry-forward rule

When two runners differ in what they may write, decide which commands may use
the one that writes, list them, and fail on a command that is not listed. A
test that names the command its author just added says nothing about the
next one.
