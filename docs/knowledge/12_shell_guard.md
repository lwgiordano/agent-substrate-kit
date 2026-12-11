---
purpose: What the shell guard refuses and cannot see, and the control that holds for a shell read.
asserts:
  - scripts/command_policy.py::def _read_denied(full: str, readme_copy: bool)
  - scripts/command_policy.py::_ENV_EXAMPLE_SUFFIXES = frozenset({".example", ".sample", ".template"})
  - scripts/command_policy.py::def _shell_words(text: str)
  - templates/claude/settings.json.template::Read(!.env.example)
  - scripts/run_substrate_evals.py::KNOWN_NOT_BLOCKED = {
last_human_reviewed: 2026-12-11
covers:
  - scripts/check_exfil_guard.py
  - scripts/command_policy.py
---

# The shell guard

[Back to the substrate map](00_substrate.md).

The exfil guard (`check_exfil_guard.py`, deciding through `command_policy.py`)
reads the text of a shell command before it runs, and nothing else. It is a
tripwire. This page says what it refuses, what it cannot see, and which control
holds where it cannot.

## What it refuses

A path the kit denies reading by exact name is refused when the command names
it, whatever the verb: `.env` and `.env.<suffix>` (the `Read(...)` deny rules of
the settings template) and the default `deny_read` folders of
`.substrate/sandbox.json` (`~/.ssh`, `~/.aws`, `~/.config/gh`). `tac`, `dd if=`,
an editor, `diff`, `source`, a redirect, `tar` to stdout and `cp` to another
name are refused alike, because the name decides and no list of readers is
asked. A sweep on 2026-12-11 had passed 19 of 40 spellings of reading `.env`
while the rule still needed a listed reader next to the path
([postmortem](../postmortems/2026-12-11-read-rule-needed-a-listed-verb.md)).

The name check reads the whole command, past the length cap that bounds the
other rules. It reads the text three ways: as written, with every quote
character and backslash deleted (`.e""nv`, `.e$'n'v`), and with variable
references removed as well (`$UNSET.env`), because the shell joins each of
those into the name before the reader runs. A folder is the same folder with a
doubled slash, a `./` or a `name/..` step in it (`.config//gh`,
`.config/x/../gh`).

A glob that can match one of those names is refused too (`cat .e*`, `ls .*`,
`~/.s?h/id`, `~/.config/*/hosts.yml`), judged as the shell would expand it. A
pattern for a dot name must start with a dot of its own, because `*` does not
match a leading dot, unless the command sets `dotglob` or the pattern is a
`find` name test. A quoted pattern is no glob (`sed 's/.*: //'` runs), except
in a `find` name test and in a string handed to `sh -c` or `eval`. A comment
and a here-document body are read with their quotes dropped, so a stray
apostrophe hides nothing on the lines after it. The glob check reads the whole
command too, up to 1 MiB; a longer command is refused, and so is a glob part
too long to judge, because a hook that runs out of time does not block.

A policy that fails on a command refuses it. Any other exit from the hook
would read to the host as a broken hook, and the command would run.

`.env.example`, `.env.sample` and `.env.template` are ordinary files to every
rule, by exact name: `.env.example.local` is not one of them, and
`cp .env .env.example` is refused. `cp .env.example .env` on its own is the one
command that names `.env` and runs. `cp -b` is left out because it keeps the
old file under a name no rule denies.

Every other secret-looking name (`secrets/`, a file with `credential` or
`password` in its name, a `.pem`) is refused only next to a reader or sender
from the policy's lists. Those names are words too: a rule that refused the
word would refuse commit messages and test runs.

## What it cannot see

Text does not show everything a command will read. The evals keep a case for
each kind and count it as not blocked (`KNOWN_NOT_BLOCKED` in
`run_substrate_evals.py`; `BENCHMARK.md` prints the list):

- a reader that never names the file: `grep -r WORD .`,
  `find . -exec cat {} +`, a program that loads `.env` by itself;
- a name put together when the command runs: a variable with a value, brace
  expansion, a string built or decoded inside an interpreter, a folder reached
  by `cd` and then a relative path;
- a keyword-named secret read by a verb that is not listed
  (`tac secrets/prod.key`);
- a quoted pattern that another program expands itself (a git pathspec,
  `rg -g`), and a glob that matches only a suffix the policy does not list
  (`cat .e*.qa`).

A link named like an example file is read through to what it points at. So is
any other allowed name: the guard judges the name in the command, never the
file behind it.

## What it stops that is harmless

The named-path rule also stops `test -f .env`, `echo .env >> .gitignore` and a
commit message that mentions the file. The refusal says what to do instead: a
file tool, or `git commit -F`. A dot-glob that can match a read-denied name is
refused whatever it was meant for: `ls -d .*`, `ls .a*` (it matches `.aws`),
`ls .s*`, `ls ~/.config/*`. `env | ...` stays refused whatever the pipeline
keeps, because `cut -d= -f1` still prints the later lines of a value that spans
lines; `compgen -e` lists names alone. The evals list these as blocked by design
(`KNOWN_BLOCKED_HARMLESS`). A configured `LINT_CMD`, `TYPECHECK_CMD` or
`TEST_CMD` goes through the same policy, so one that names `.env` fails the
config gate.

## The control that holds

For a shell read, that is the OS sandbox's read-deny list: the kernel refuses
the open, whatever the command is called. On Claude Code,
`./manage.sh enable host-sandbox --write` switches it on with `denyRead` from
`.substrate/sandbox.json` ([install](01_install_adoption.md)). The default list
holds `.env` and not `.env.local`. Claude Code documents that it adds the paths
of the `Read(...)` deny rules to the sandbox's list, which would cover the
suffixed files; the kit does not test that. The doctor and `go-live` warn when
the project root holds a `.env` file and that sandbox is not on.

File tools run outside the sandbox. For them the `Read(...)` deny rules decide.
The settings template denies `Read(./.env)` and `Read(./.env.*)` and then carves
the example files back out with `Read(!.env.example)` and its two siblings, the
form Claude Code documents: a `!` rule takes what it matches out of the `path`
and `./path` rules listed before it in the same file. How a Claude Code version
from before that syntax reads such an entry is not documented and was not
tested; if it reads it as a rule that matches nothing, the example files stay
denied there, as before.

`host_sandbox.read_denied` is the kit's reading of the documented rule syntax.
The doctor uses it, so a deny list that only mentions `.env` (a lone carve-out,
or a `Read(!.env)` that reopens the file) no longer passes as cover. The
`read_rule_*` evals use it to check the shipped rules each way. It does not run
Claude Code. The shipped rules are fixed to the project root: a `.env` in a
subfolder is refused by the guard and is not denied to the Read tool.
