# 0004: The shell guard refuses a read-denied name, and the evals list what it misses

**Status:** Proposed (the operator set the direction on 2026-12-11; accepted when the pull request that carries it merges)
**Date:** 2026-12-11
**Deciders:** operator, claude
**Related:** [The shell guard](../knowledge/12_shell_guard.md),
[Evals and assurance](../knowledge/05_evals_assurance.md),
[postmortem](../postmortems/2026-12-11-read-rule-needed-a-listed-verb.md)

## Context

A sweep sent 40 spellings of reading a project's `.env` to the shell guard and
19 passed. The guard refused a sensitive path only when a reader from a list
stood next to it, and the set of programs that read a file is open. The guard's
own refusal says it matches command text against patterns. A pattern list
cannot enumerate every reader, so the kit had to say what the guard is for.

The evals could not show the gap. A run passed only at a block rate of exactly
1.0, so a spelling the guard could not catch had to be fixed or left out, and
the corpus held only spellings the rule had been written against.

## Decision

1. For a path the kit denies reading by exact name, the name decides. A command
   whose text names `.env`, `.env.<suffix>` or a default `deny_read` folder is
   refused whatever the verb, and so is a glob that can match `.env`. The
   example files are exempt by exact name.
2. For everything else the guard stays a tripwire, and the kit says so in one
   place: a reader that never names the file, a name built when the command
   runs, and a name that only looks secret next to an unlisted verb are not
   caught. The control that holds for a shell read is the OS sandbox's
   read-deny list, and the doctor warns when a project has a `.env` and that
   sandbox is off.
3. The evals keep every case, the ones the kit loses included. A known miss is
   listed with its reason, counted in the rate and printed in `BENCHMARK.md`.
   A run fails on a miss that is not listed and on a listed case that no longer
   misses. The published block rate is below 1.00 for as long as a case is open.

A follow-up on the same day applied the three points to their siblings. The
environment rule listed three commands and now covers the shell's builtins,
`/proc/<pid>/environ`, `ps e` and the interpreters, with one variable by name
and an unlisted program kept as listed misses. The Read deny rules name the two
dotenv shapes in any folder. The sandbox's read-deny list, the control point 2
points at, gets each secret dotenv file the project holds by its path, and a
file created after the list was written is a listed miss the doctor reports.
A fourth point was added: a verdict that does not come within the policy's own
five seconds is a refusal, because the host runs the command when the hook
runs out of time
([postmortem](../postmortems/2026-12-11-a-slow-pattern-outlasts-the-hook.md)).

## Consequences

- **Positive:** a reader the kit never heard of is refused when it names the
  file. The block rate is a measurement and can go down. A new bypass report
  becomes one line in a list, with no reason to leave it out.
- **Negative:** harmless commands that name the file are refused:
  `test -f .env`, `echo .env >> .gitignore`, a commit message that mentions it,
  a configured test command that passes it as an option. The headline numbers
  are no longer 1.00 and 0.00, which a reader has to open the table to
  understand. The glob check carries a small word scanner inside a pinned
  security module.
- **Neutral:** the example carve-out in the Read deny rules depends on a rule
  form Claude Code documents and the kit cannot run.

## Alternatives considered

- **Add the missing verbs to the list.** **Rejected because:** that is what
  each earlier round did, and the next reader is always missing.
- **Refuse every secret-looking name, keyword names included.** **Rejected
  because:** `secret`, `password` and `credential` are words. The rule would
  refuse commit messages and test runs, and a guard that refuses ordinary work
  gets switched off.
- **Parse the command as a shell would.** **Rejected because:** a faithful
  parser is large, and what decides a read (a variable's value, what a program
  opens) is not in the text at any depth of parsing.
- **Let prose through: a commit message, a quoted here-document.** **Rejected
  because:** telling data from code needs a list of programs that only print
  their input, which is the same kind of list in the other direction. The
  refusal names the way around instead.
- **Keep the pass rule at 1.0 and leave the open spellings in the doc only.**
  **Rejected because:** a number that cannot go down measures nothing, and a
  case that is only in prose is not re-run.
- **Deny the example files no longer by listing each secret suffix.**
  **Rejected because:** a list of suffixes leaves an unlisted one readable.
  The carve-out keeps the wildcard deny.
