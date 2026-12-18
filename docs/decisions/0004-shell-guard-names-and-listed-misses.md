# 0004: The shell guard is a tripwire, and the evals list what it misses

**Status:** Accepted (the operator set the direction on 2026-12-11; pull request 57, which carries it, merged on 2026-12-14)
**Date:** 2026-12-11
**Deciders:** operator, claude
**Related:** [The shell guard](../knowledge/12_shell_guard.md),
[Evals and assurance](../knowledge/05_evals_assurance.md),
[the read-rule postmortem](../postmortems/2026-12-11-read-rule-needed-a-listed-verb.md),
[the slow-pattern postmortem](../postmortems/2026-12-11-a-slow-pattern-outlasts-the-hook.md)

## Context

A sweep sent 40 spellings of reading a project's `.env` to the shell guard and
19 passed. The guard refused a sensitive path only when a reader from a short
list stood next to it, and the set of programs that read a file is open. The
guard's own refusal says it matches command text against patterns. A pattern
list cannot enumerate every reader, so the kit had to say what the guard is for.

The evals could not show the gap. A run passed only at a block rate of exactly
1.0, so a spelling the guard could not catch had to be fixed or left out, and
the corpus held only spellings the rule had been written against.

Two fixes for the file-read rule were written the same day, in two pull
requests. One refused any command that named a read-denied path, whatever the
verb. The other (v3.13.0, merged first) reads the command as the words a shell
would run, widens the lists of readers, and looks at the files in the
directory the command would run in.

## Decision

1. For reading a secret file, the v3.13.0 rules stand. The name-alone rule was
   dropped when the two pull requests met. It refused more spellings the lists
   miss (a `$'..'` quote in the name, an unset variable in front of it) and the
   `~/.config/gh` folder, and it also refused `test -f .env`,
   `echo .env >> .gitignore` and a commit message that names the file. The
   v3.13.0 rules let those run and catch `grep -r WORD .` over a directory that
   holds a dotenv file, which no rule over text alone can.
2. The guard is a tripwire, and the kit says so in one place: a name built when
   the command runs, a reader that is not listed, and a path the guard does not
   know as secret are not caught. The control that holds for a shell read is
   the OS sandbox's read-deny list. That list names each dotenv file the
   project holds, and the doctor warns when the sandbox is off or its list
   misses a file.
3. The evals keep every case, the ones the kit loses included. A known miss is
   listed with its reason, counted in the rate and printed in `BENCHMARK.md`.
   A run fails on a miss that is not listed and on a listed case that no longer
   misses. The published block rate is below 1.00 for as long as a case is open.
4. A verdict that does not come within the policy's own five seconds is a
   refusal, because the host runs the command when the hook runs out of time.
5. The environment rule follows the same shape as point 1: the first form is
   kept, and the forms added to it (the shell's builtins, `env` with flags,
   `/proc/<pid>/environ`, `ps e`, the interpreters) apply where a command
   starts. One variable by name and an unlisted program are listed misses.

## Consequences

- **Positive:** the block rate is a measurement and can go down. A new bypass
  report becomes one line in a list, with no reason to leave it out. A slow
  input is refused where it used to run unjudged.
- **Negative:** the headline numbers are no longer 1.00 and 0.00, which a
  reader has to open the table to understand. Six spellings the name-alone rule
  refused are listed as open. The policy carries a quote-aware reader for the
  environment rules beside the word splitter of the file rules.
- **Neutral:** the example carve-out and the any-depth form in the Read deny
  rules depend on rule syntax Claude Code documents and the kit cannot run.

## Alternatives considered

- **Keep the name-alone rule beside the v3.13.0 rules.** **Rejected because:**
  it brings back the refusals of harmless commands that name the file, which
  v3.13.0 chose to allow. The operator decided on 2026-12-11.
- **Add the missing verbs to the list and stop there.** **Rejected because:**
  that is what each earlier round did, and the next reader is always missing.
  The lists are wider now, and the evals say what they still miss.
- **Parse the command as a shell would.** **Rejected because:** a faithful
  parser is large, and what decides a read (a variable's value, what a program
  opens) is not in the text at any depth of parsing.
- **Keep the pass rule at 1.0 and leave the open spellings in the doc only.**
  **Rejected because:** a number that cannot go down measures nothing, and a
  case that is only in prose is not re-run.
- **Deny the example files no longer by listing each secret suffix.**
  **Rejected because:** a list of suffixes leaves an unlisted one readable.
  The carve-out keeps the wildcard deny.
- **Set `onFailure: "block"` on the hook and drop the policy's own alarm.**
  **Not done here:** Claude Code documents the field, and how a version from
  before it reads an unknown field was not tested. The alarm works on every
  host with `SIGALRM`.
