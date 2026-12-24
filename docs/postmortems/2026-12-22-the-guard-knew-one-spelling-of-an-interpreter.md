---
date: 2026-12-22
severity: high
caught_by: self-audit
related_commits:
  - WORKING (interpreter flags read as a class; the guard wired to every tool that runs a command; the Copilot adapter judges in the payload's folder)
gates_added:
  - tests/test_guard_hosts.py::test_an_inline_script_that_names_the_file_is_refused
  - tests/test_guard_hosts.py::test_an_ordinary_interpreter_command_is_allowed
  - tests/test_guard_hosts.py::test_every_tool_that_runs_a_command_is_guarded
  - tests/test_guard_hosts.py::test_the_settings_send_the_guard_each_of_those_tools
  - tests/test_guard_hosts.py::test_copilot_and_claude_agree_on_a_command_the_folder_decides
  - tests/test_guard_hosts.py::test_copilot_judges_a_command_under_any_name_and_shape
  - tests/test_guard_hosts.py::test_copilot_denies_a_payload_that_ends_the_hook
  - tests/test_guard_hosts.py::test_a_payload_that_is_no_object_is_malformed_and_not_a_crash
  - tests/test_guard_hosts.py::test_a_payload_nested_past_the_reader_is_refused_and_not_malformed
---

# The guard knew one spelling of an interpreter, and one tool

## What happened

The shell guard refuses a script given on an interpreter's command line when
it names a dotenv file. Of 29 ways to write that, it refused 6. `python3 -c`
was stopped; `python3.12 -c`, `python3 -u -c`, `python3 -Bc`, `node --eval`,
`node -p`, `bun -e`, `deno eval` and `php -r` with the same script were not.

The guard was also wired to one tool. Claude Code has two more that run a
command, `Monitor` and `PowerShell`, and a command given to either was never
judged.

The Copilot adapter uses the same rules and passed them no folder. So every
rule that looks at the files on disk was off there: `cat .e*`, `grep -r KEY .`
and a `find` that hands each name to a reader were refused on Claude Code and
allowed on Copilot. It also judged only tools whose name was on a short list.

A payload that was JSON and not an object ended both hooks with a traceback.
An exit code of 1 is an error the host proceeds past, so in a project that
requires the sandbox that command would have run.

A payload nested past Python's JSON reader was taken for a malformed one, and
that is let through. A host that could read it would have run its command
unjudged. How deep the reader goes differs by version: 3,000 levels end it on
Python 3.11 and not on 3.13. The first test here used 3,000 on 3.13 and passed,
and CI, which runs 3.11, failed it.

## Why it happened

The interpreter rule was written from the spelling in the report that led to
it: the name, one space, the flag. The list of tools was written when there was
one. The adapter was written before the rules looked at the disk, and nothing
made it follow when they began to.

## Why our tooling didn't catch it

The evals hold one case per spelling somebody thought of. Nothing compared the
two hosts on the same command, and nothing asked the settings file which tools
the hook covers.

## Preventative gate added

- An interpreter is matched as a name, any version, any flags in front, and
  any flag that takes code. All 29 spellings are refused, and 12 ordinary
  interpreter commands pass, `python3 -m pytest -c setup.cfg` among them.
- The guard names the tools it covers in one place, and a test holds both
  settings files to that list. The doctor warns when a project's own settings
  guard Bash alone.
- A test puts the same commands to both hosts in the same folder and requires
  the same answer.
- The Copilot adapter judges any tool that carries a command, whatever it is
  called, and denies when it fails itself.
- Both hosts refuse a payload nested past the reader, tested at 1,200 levels,
  3,000 and 200,000.

What this does not close. The guard reads command text. A program that opens
the file itself, or an interpreter that puts the name together, still passes;
the OS sandbox is what holds there. Past 16,000 characters only secret-file
names, project deletes and environment dumps are looked for.

## Carry-forward rule

A rule taken from one report covers one spelling. Write down the grammar the
example belongs to (names, versions, flags, tools, hosts), generate cases from
it, and count how many of them the rule refuses.
