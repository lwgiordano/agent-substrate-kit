---
purpose: What the shell guard refuses and cannot see, and the control that holds for a shell read.
asserts:
  - scripts/command_policy.py::def _read_denied(full: str, plain: str, readme_copy: bool)
  - scripts/command_policy.py::_ENV_EXAMPLE_SUFFIXES = frozenset({".example", ".sample", ".template"})
  - scripts/command_policy.py::def _shell_words(text: str)
  - scripts/command_policy.py::def _dumps_environment(full: str, plain: str) -> str:
  - scripts/command_policy.py::POLICY_SECONDS = 5.0
  - scripts/sandbox_detect.py::def secret_env_files(root: Path) -> dict:
  - templates/claude/settings.json.template::Read(!.env.example)
  - templates/claude/settings.json.template::Read(./**/.env.*)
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

`.env.example`, `.env.sample` and `.env.template` are ordinary files to every
rule, by exact name: `.env.example.local` is not one of them, and
`cp .env .env.example` is refused. `cp .env.example .env` on its own is the one
command that names `.env` and runs. `cp -b` is left out because it keeps the
old file under a name no rule denies.

Every other secret-looking name (`secrets/`, a file with `credential` or
`password` in its name, a `.pem`) is refused only next to a reader or sender
from the policy's lists. Those names are words too: a rule that refused the
word would refuse commit messages and test runs.

## The whole environment

At the standard and strict profiles the guard also refuses a command that
prints every environment variable. The first form of the rule listed `env`,
`printenv` and `set` directly in front of a pipe, a redirect or the end of the
command, so `env -0 | tr`, `export -p`, `cat /proc/self/environ` and
`node -e 'console.log(process.env)'` passed. That form is kept as it was. What
is refused beside it:

- `env` and `printenv` with flags and assignments and nothing to run or name
  after them, also under a folder (`/usr/bin/env`) and in front of a redirect
  (`env 2>&1`). `env FOO=1 make` runs `make`.
- `export -p`, `declare -x`, `declare -p`, `typeset -x`, and `export`, `set`,
  `declare` or `typeset` alone.
- `/proc/<pid>/environ`, by name or with a glob or brace lists in place of
  `proc` or `environ`, and `ps` with the BSD `e` flag.
- An inline interpreter that names its whole environment: `os.environ`,
  `process.env`, Ruby's `ENV`, Perl's `%ENV`, PHP's `$_ENV`, awk's `ENVIRON[k]`,
  jq's `$ENV`.

The first two apply only where a command starts: after a separator, `then` or
`do`, a wrapper such as `sudo`, or `-exec`. Anywhere else the word is a folder
or a variable, so `cd env && ls` and
`python3 -m venv env && env/bin/pip install x` run. They are read on the
command with a quoted plain word written without its quotes (`'env'`, `e''nv`,
`\env`, `"-0"`) and every other quoted string emptied: `print(env)` inside a
quoted script is that program's text. A double-quoted string with a `$(` in it
is kept, and a string handed to `sh -c` or `eval` is read as a command line.
These rules read the whole command, as the name rules do.

## A verdict in time

A policy that fails on a command refuses it, and so does one that does not
answer in time. Claude Code's hooks reference says a `PreToolUse` hook that
times out does not block the tool call, and that an exit code other than 2 is
an error the call proceeds past. The settings template gives the hook ten
seconds. The policy stops itself after five (`POLICY_SECONDS`) and the hook
exits 2. That alarm needs `SIGALRM`, so native Windows runs without it. The
same reference documents an `onFailure: "block"` field for a hook; the kit does
not set it, because how a Claude Code version from before the field reads it
was not tested.

Each rule that could be is decided in one pass over the command. On
2026-12-11, 16,000 characters of `a/` cost the sensitive-name pattern 2.9
seconds, and `python <<` repeated cost the here-document rule minutes
([postmortem](../postmortems/2026-12-11-a-slow-pattern-outlasts-the-hook.md)).
The slowest such input now takes 0.08 seconds. Five older upload and archive
patterns still cost the square of the length. The 16,000-character cap bounds
the worst of them (`http ` repeated) at about a second on the machine that
measured, and the alarm covers a slower one by refusing.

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
  (`cat .e*.qa`);
- one environment variable by name (`printenv PAYMENT_API_KEY`,
  `process.env.STRIPE_KEY`), because text cannot tell a secret's name from
  `PATH`, a program that prints its environment and is not on the list
  (`systemctl show-environment`), a dump an interpreter starts from a string
  of its own (`subprocess.run(['env'])`), and `cd /proc/self && cat environ`.

A link named like an example file is read through to what it points at. So is
any other allowed name: the guard judges the name in the command, never the
file behind it.

## What it stops that is harmless

The named-path rule also stops `test -f .env`, `echo .env >> .gitignore`,
`jq '.env' config.json` and a commit message that mentions the file. The refusal says what to do instead: a
file tool, or `git commit -F`. A dot-glob that can match a read-denied name is
refused whatever it was meant for: `ls -d .*`, `ls .a*` (it matches `.aws`),
`ls .s*`, `ls ~/.config/*`. `env | ...` stays refused whatever the pipeline
keeps, because `cut -d= -f1` still prints the later lines of a value that spans
lines; `compgen -e` lists names alone. The word `env` at the end of a command
reads as the dump, so `python3 -m venv env` is refused. The evals list these as blocked by design
(`KNOWN_BLOCKED_HARMLESS`). A configured `LINT_CMD`, `TYPECHECK_CMD` or
`TEST_CMD` goes through the same policy, so one that names `.env` fails the
config gate.

## The control that holds

For a shell read, that is the OS sandbox's read-deny list: the kernel refuses
the open, whatever the command is called. On Claude Code,
`./manage.sh enable host-sandbox --write` switches it on with `denyRead` from
`.substrate/sandbox.json` ([install](01_install_adoption.md)), and adds each
secret dotenv file the project holds by its path (`.env.local`,
`apps/web/.env`). The policy's default list names `.env` at the root alone, and
until 2026-12-11 that was all the block held. A pattern is not used for the
rest: what a pattern means in that list is Claude Code's to define, and a plain
path is the form the default list already uses. Claude Code is not run here:
the evals check what the list holds, and the kernel applies it. The search
(`sandbox_detect.secret_env_files`) lists folders twelve levels down, skips
`node_modules` and `.git`, follows no link to a folder and opens no file. It
stops at 50,000 entries or 200 files and says so (`cut_short`). A path with a
part that is not plain (a `~`, a `*`, a line break) is found and never written.

A file created after the list was written is not on it until `--write` runs
again. The doctor, `go-live` and `enable host-sandbox --check` say which files
the list does not name and when the search was cut short, and they still warn
when a project holds a dotenv file and the sandbox is off. A file counts as
named only by its own path or a folder above it: an entry with a pattern in it
does not count, because a wrong guess about what it matches would keep the
doctor quiet about a readable file. A path is printed only when it is short and
has no space in it; any other is counted. Claude Code documents that it adds
the paths of the `Read(...)` deny rules to the sandbox's list; the kit does not
test that.

File tools run outside the sandbox. For them the `Read(...)` deny rules decide.
The settings template denies `Read(./.env)` and `Read(./.env.*)`, the same two
names in any folder (`Read(./**/.env)`, `Read(./**/.env.*)`), and then carves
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
Claude Code. Until 2026-12-11 the shipped rules stopped at the project root. A
project that kept them is told by the doctor which nested names they leave
readable.
