---
date: 2026-12-11
severity: high
caught_by: self-audit
related_commits:
  - 556bc98 (a read-denied path is refused by name; every spelling is an eval case)
  - db8da8e (a late verdict is a refusal; the dump, Read and sandbox lists reach their siblings)
  - 8d1c116 (the root Read rules are pinned beside the any-depth ones)
  - e9857be (v3.13.0 rewrote the file-read rules; these fixes were ported onto it)
gates_added:
  - tests/test_hook_scripts.py::test_guard_hook_refuses_when_the_policy_does_not_answer_in_time
  - tests/test_hook_scripts.py::test_copilot_adapter_denies_when_the_policy_does_not_answer_in_time
  - tests/test_hook_scripts.py::test_the_policy_decides_hostile_input_within_its_time_limit
  - tests/test_hook_scripts.py::test_rewritten_rules_decide_as_the_patterns_they_replace
  - tests/test_hook_scripts.py::test_the_deadline_fires_again_when_the_first_alarm_is_swallowed
  - tests/test_hook_scripts.py::test_guard_refuses_env_and_printenv_whatever_follows_the_flags
  - tests/test_hook_scripts.py::test_the_word_env_is_a_command_only_where_a_command_starts
  - tests/test_hook_scripts.py::test_every_reported_environment_spelling_is_its_own_eval_case
  - tests/test_host_sandbox.py::test_check_and_write_say_when_the_search_was_cut_short
  - tests/test_host_sandbox.py::test_the_shipped_read_rules_deny_a_dotenv_file_in_any_folder
  - tests/test_host_sandbox.py::test_the_sandbox_block_names_each_dotenv_file_the_project_holds
  - tests/test_hook_scripts.py::test_a_run_of_slashes_where_a_command_starts_is_decided_in_time
  - tests/test_hook_scripts.py::test_a_run_of_any_one_character_is_decided_in_time
  - tests/test_hook_scripts.py::test_guard_refuses_a_dump_behind_an_assignment
---

# 2026-12-11: a-slow-pattern-outlasts-the-hook

## What happened

The review of the named-path fix listed four things of the same kind that it
had not fixed. Fixing them turned up a fifth that was worse than any of them.

1. The environment rule listed three commands in front of a pipe, a redirect
   or the end of the line. `env -0 | tr '\0' '\n'`, `export -p`,
   `cat /proc/self/environ` and `node -e 'console.log(process.env)'` printed
   every variable and passed.
2. The `Read(...)` deny rules were fixed to the project root, so the Read tool
   could open `apps/web/.env`.
3. The sandbox's default read-deny list named `.env` alone, so a shell command
   could read `.env.local` with the sandbox on.
4. The sensitive-name pattern took 2.9 seconds on a 16,000-character path.
5. Measuring the fourth for its siblings: 16,000 characters of `python <<`
   repeated took the here-document rule minutes. The settings template gives
   the hook ten seconds. Claude Code's hooks reference says a `PreToolUse` hook
   that times out does not block the tool call. By that reading a command with
   that prefix in front of it runs unjudged, whatever follows. The policy's
   time was measured on `main`; the host's side is from its documentation and
   was not run.

## Why it happened

Each pattern was written to match a shape and reviewed for what it matched.
None was reviewed for what it cost when it did not match. `head[^\n]*tail` is
the shape of most of them: every `head` in the text scans to the end of its
line. With a lazy `.*?` across lines in the middle, as the here-document rule
had, the cost is the cube of the length.

The length cap of 16,000 characters was added as "the guard against
pathological input". It bounds a linear pattern and does nothing for one that
costs the square or the cube: 16,000 squared is already seconds.

The hook failed closed on a bad profile and, since the named-path fix, on an
exception. Nobody had asked what the host does with a hook that is still
running, because nothing in the kit's tests is slow.

The first three have the cause the earlier postmortem named: a list, where the
thing listed is open. Three dump commands, one folder depth, one file name.

## Why our tooling didn't catch it

No test timed the policy. The regex checklist asks about nested quantifiers,
the textbook exponential case, and these patterns have none. The evals sent
short commands. The hook's own timeout was read as a safety limit, and a limit
that opens the gate when it is reached is the opposite.

## Preventative gate added

The fixes:

- The policy runs under an alarm of its own (`command_policy.deadline`, five
  seconds). When it goes off, the hook exits 2 and the Copilot adapter denies.
  The alarm repeats, so the policy's own `except Exception` cannot swallow it.
- The here-document rule, the two interpreter rules, `git grep` and
  `find -exec` are decided in one pass. A test compares each with the pattern
  it replaced on 20,000 strings.
- The first environment rule is kept as it was. Beside it, where a command
  starts, the shell's builtins and `env` with its flags are refused, and
  anywhere `/proc/<pid>/environ`, `ps e` and the interpreters, past the length
  cap. Each is written to cost one pass.
- The Read deny rules name the two dotenv shapes in any folder.
- The sandbox's read-deny list gets each secret dotenv file the project holds,
  by path. The doctor, `go-live` and `--check` say when one is missing and when
  the search for them stopped at a limit.

Two independent reads of the first draft of these fixes found the same class
again inside it. The widened env rule refused `cd env && ls`, which `main`
allows, because it was no longer tied to where a command starts. The new `ps`
pattern cost the square of the length on `do ps` repeated. A wide pattern in
the read-deny list counted as naming every file. Each is fixed and has a test
with the reader's input as sent.

The gates:

- `test_the_policy_decides_hostile_input_within_its_time_limit` runs 16,000
  characters of each word a rule starts on under a one-second alarm.
- `guard_hook_refuses_when_policy_is_slow` is an eval: a staged policy that does
  not answer, and the hook must exit 2 first.
- Every reported dump spelling is an eval task. The six kinds the rules still
  miss are in `KNOWN_NOT_BLOCKED`, and so is a dotenv file created after the
  sandbox's list was written.
- Entries in `tests/guards.json` remove each new check in a copy of the tree
  and require its test to fail. With the fix before this one they number 95.

Not fixed: five older upload and archive patterns still cost the square of the
length. The cap bounds the worst (`http ` repeated) at about a second where it
was measured, and the alarm covers a slower machine by refusing. One of the
five lost a `\s*` that cost a second on 16,000 spaces and matched nothing new.
The alarm needs `SIGALRM`, so native Windows has none. `onFailure: "block"`, which Claude Code documents for a hook
whose failure should block, is not set: how a version from before the field
reads it was not tested here.

## What v3.13.0 changed

v3.13.0 was merged while this fix was open and rewrote the file-read rules.
Its sensitive-name pattern takes 0.03 seconds on the 16,000-character path,
so the fourth item is that release's fix and the one-pass version written
here was dropped. It had no time limit and its here-document rule still took
over 20 seconds on `python << ` repeated, the environment rule still listed
three commands, and the Read rules and the sandbox list were unchanged. The
other four fixes were ported onto it as they are described above.

## The same class a third time

An independent read of the ported rules found it again in a pattern this fix
had added. The folder step in front of `env` and `ps` was
`(?:[\w.+~-]*/+){0,12}`: a run of slashes splits among twelve steps in millions
of ways. `echo hi`, a line break and thirty slashes took 11.8 seconds, where
`main` takes 0.02. The policy's limit refused it, which is a refusal of a
38-character command, and no limit at all where there is no `SIGALRM`. The two
`/proc` patterns started at `/+proc` and cost the square of a slash run.

The timing test had repeated the word each rule starts on. It had not repeated
a separator. Both are tested now: every printable character, 16,000 times, at
each place a command can start, and the slash runs as the reader sent them.
The same read sent an assignment in front of the command (`A=1 env -0`), `su
-c "env"`, jq's `env` as a value, `::ENV` and `%::ENV`; each is refused and is
an eval case. `ps -ef # list the processes` was refused and runs.

## Carry-forward rule

A check that runs under someone else's time limit has two questions: what does
it cost on the worst input of the size it accepts, and what does the caller do
when the limit is reached. Measure the first with the word each pattern starts
on, repeated, and with each separator repeated. If the answer to the second is "carry on", the check needs a
limit of its own that refuses.

## Reproduction

On `main` at e91ccf1 (the command is safe: it only times the policy):

```bash
python3 -c "import sys, time; sys.path.insert(0,'scripts'); import command_policy as c; t=time.time(); c.looks_dangerous_command('a/'*8000, 'standard'); print(round(time.time()-t, 1))"
```

prints about 2.9 on the machine that measured. With `'python << '*1600` in
place of the path it did not return within five minutes. After the fix both
return in under a tenth of a second. On `main` at d225d94 (v3.13.0) the first
returns at once and the second takes over 20 seconds.
