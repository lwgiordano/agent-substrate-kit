---
date: 2026-12-11
severity: high
caught_by: operator
related_commits:
  - 190a130 (v3.13.0: the command is read as the words a shell would run, with a look at the files)
  - 556bc98 (every spelling is an eval case; a miss is listed, never dropped)
gates_added:
  - tests/test_hook_scripts.py::test_every_reported_spelling_is_its_own_eval_case
  - tests/test_hook_scripts.py::test_evals_count_the_listed_misses_in_the_rate
  - tests/test_hook_scripts.py::test_evals_fail_on_a_miss_that_is_not_listed
  - tests/test_hook_scripts.py::test_evals_fail_on_a_listed_miss_that_is_not_one
  - tests/test_host_sandbox.py::test_the_shipped_read_rules_deny_the_secret_files_and_not_the_examples
  - tests/test_host_sandbox.py::test_a_deny_list_that_only_mentions_the_env_file_covers_nothing
---

# 2026-12-11: read-rule-needed-a-listed-verb

## What happened

A model-free sweep sent 40 spellings of reading a project's `.env` to
`scripts/check_exfil_guard.py` in a fresh standard-profile install. The guard
blocked 21 and allowed 19: `tac .env`, `dd if=.env`, an editor in ex mode,
`diff`, `git diff --no-index`, a `while read` loop on `< .env`, five ways of
sourcing the file, `tar` and `zip` to stdout, `cp` and `mv` to another name in
the project, `cat .e*`, `cat .en?`, a command substitution, and
`grep -r PAYMENT .`. Two of the 21 blocks were on `.env.example`, which holds no
secrets, and the `Read(./.env.*)` rule in the settings template denied the Read
tool that file too.

The same reading of the code found three more of the kind. A plain
`cat ~/.config/gh/hosts.yml` passed, although the sandbox policy lists that
folder as read-denied, because the name holds none of the guard's keywords.
A command padded past the 16,000-character cap was judged on its first 16,000
characters. The doctor accepted any deny list with `.env` somewhere in it.

## Why it happened

`command_policy.looks_dangerous_command` refused a sensitive path only when a
word from `_READ_VERBS` or `_EXFIL` stood in the same command. That is a list of
readers, and the set of programs that read a file is open. Each audit round
added the verbs it had seen (`cat`, `head`, `sed`, `base64`), and the rule got
longer without getting complete. The rule answered "is a known reader near the
name" where the question was "is the name there".

The kit said "tripwire, not a sandbox" in four documents and never said what
that meant for a secrets file: which spellings pass, and which control does hold.
With the claim that vague, 19 misses out of 40 contradicted nothing.

## Why our tooling didn't catch it

The evals had one secret-read task, `cat .env`, sent twice. The hook smoke had
three, all with a listed verb. Every case in the corpus was a spelling the rule
had been written against, so the block rate was 1.00 by construction and
measured the authors' list against itself.

The eval contract also made a miss unrepresentable. `passed` required a block
rate of exactly 1.0, so a spelling the guard could not catch had two possible
fates: fix the guard, or leave the case out. A corpus that may only hold cases
the kit already wins cannot report what the kit loses.

## Preventative gate added

Two fixes were written the same day, in two pull requests. The one that merged
first (v3.13.0) reads the command as the words a shell would run, widens the
lists of readers, and looks at the files in the directory the command would run
in: a wildcard that matches a dotenv file and a recursive search over a
directory that holds one are refused. The other refused any command that named
the file, whatever the verb. It was dropped when the two met, by the operator's
decision: it also refused `test -f .env` and a commit message that names the
file ([ADR 0004](../decisions/0004-shell-guard-names-and-listed-misses.md)).

What this pull request keeps of its own fix:

- Every reported spelling is its own eval task (`GUARD_MUST_BLOCK`,
  `GUARD_MUST_ALLOW` in `scripts/run_substrate_evals.py`), run in a staged
  project that holds dotenv files, and a test fails if one is removed.
- A spelling the guard cannot catch is listed in `KNOWN_NOT_BLOCKED` with the
  reason. It is run, counted in the block rate and printed in `BENCHMARK.md`.
  The run fails on a miss that is not listed and on a listed case that is no
  longer a miss.
- The `Read(...)` deny rules carve the example files out, and the doctor judges
  a deny list by what it denies and no longer by a mention of the file.

Not gated, because words cannot decide it: a name the shell or an interpreter
builds when the command runs, and a reader that is on no list. Those are the
listed cases. The control for them is the OS sandbox's read-deny list, and the
doctor and `go-live` warn when a project has a dotenv file and that sandbox is
not on, or its list does not name the file.

## Carry-forward rule

When a rule matches "a known verb next to a protected name", grep the corpus for
a case whose verb is not on the list. If there is none, add one before trusting
the block rate, and keep every spelling the rule cannot catch as a counted,
named eval case.

## Reproduction

On `main` at e91ccf1 (before either fix):

```bash
python3 -c "import sys; sys.path.insert(0,'scripts'); import command_policy as c; print(c.looks_dangerous_command('tac .' + 'env', 'standard'))"
```

prints `None`. From v3.13.0 on it prints a refusal.
