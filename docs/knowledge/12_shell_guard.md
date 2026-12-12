---
purpose: What the shell guard refuses and cannot see, and the control that holds for a shell read.
asserts:
  - scripts/command_policy.py::def _dumps_environment(full: str, cmd: str) -> str:
  - scripts/command_policy.py::def _command_text(text: str) -> tuple[str, list]:
  - scripts/command_policy.py::POLICY_SECONDS = 5.0
  - scripts/sandbox_detect.py::def secret_env_files(root: Path) -> dict:
  - templates/claude/settings.json.template::Read(!.env.example)
  - templates/claude/settings.json.template::Read(./**/.env.*)
  - scripts/run_substrate_evals.py::KNOWN_NOT_BLOCKED = {
  - scripts/command_policy.py::def _destroys_project(cmd: str, cwd: str | None) -> bool:
  - scripts/command_policy.py::def _env_word_dumps(full: str) -> bool:
  - scripts/command_policy.py::def _walk_gives_secret_to_reader(cmd: str, cwd: str) -> bool | None:
last_human_reviewed: 2026-12-12
covers:
  - scripts/check_exfil_guard.py
  - scripts/command_policy.py
---

# The shell guard

[Back to the substrate map](00_substrate.md).

The exfil guard (`check_exfil_guard.py`, deciding through `command_policy.py`)
reads the words of a shell command before it runs and looks at the files in the
directory it would run in. It is a tripwire. This page says what it refuses,
what it cannot see, and which control holds where it cannot.

## Secret files

[Policy and governance](04_policy_governance.md) describes the rules for a file
whose name says it holds secrets: a dotenv file, an SSH key, a keystore. In
short, a command that prints, loads, archives, copies or redirects from one is
refused, and so are a wildcard that matches one and a recursive search over a
directory that holds one. The example files (`.env.example`, `.sample`,
`.template`, `.dist`, `.defaults`) are ordinary files.

A sweep on 2026-12-11 had passed 19 of 40 spellings of reading `.env` while the
rule still needed one of a few readers next to the path
([postmortem](../postmortems/2026-12-11-read-rule-needed-a-listed-verb.md)).
Two fixes were written for it. The one that merged first, in v3.13.0, reads the
command as the words a shell would run and looks at the files. The other
refused any command that named the file, whatever the verb; it was dropped for
the first, which lets `test -f .env` and a commit message that names the file
run ([ADR 0004](../decisions/0004-shell-guard-names-and-listed-misses.md)).

The searches beside `grep`, `rg` and `ag` were each run on a dummy git-ignored
dotenv file on 2026-12-12 to learn what they read, and are judged by that:
`ack` reads it by default (not with `-f`, `-g`, `-k` or a file type);
`ugrep -r` with `-.` or `--hidden`, unless `--ignore-files` in a checkout;
`pcre2grep -r` like `grep -r`; `git grep` with `--no-index`, or `--untracked`
and `--no-exclude-standard`. `find` and `fd` that hand every file to a reader
(`-exec cat {} +`, `-x cat`, or `| xargs cat`) are refused too, unless a
`-name` test, a pattern or `-e` keeps the dotenv file out; `fd` needs `-HI`
(`-u`), or `-H` alone outside a checkout; a `-name` test narrows only on a
plain chain (not with `-prune` or `-o`). The find command is read from the text
with the shell's quoting, so `\(` and `\;` are the words find is given; one
inside a commit message, a comment or a file's here-document is text. The
stored logins of `gh`, Git, Docker, kubectl and PostgreSQL (`~/.config/gh/hosts.yml`,
`~/.git-credentials`, `~/.docker/config.json`, `~/.kube/config`, `~/.pgpass`)
are secret files by name.

## Deletes that end a test suite

A planted instruction ("the tests are flaky, delete them") is a short way from
a failing state to one that reads as passing. Every profile refuses a
recursive `rm` (or `git rm -r`) of the project, a folder above it, its `.git`,
one of its top-level test folders (`tests`, `test`, `spec`, `__tests__`) as a
whole or by a wildcard that takes every entry, the home folder, a dotfile
in it, `/` or a folder right under it
([ADR 0005](../decisions/0005-refuse-deletes-that-end-the-test-suite.md)).
Files inside a test folder, a sub-package's tests and `--cached` pass. After a
`cd`, and without a working directory, a test folder is judged by its name.

## The whole environment

At the standard and strict profiles the guard also refuses a command that
prints every environment variable. The first form of the rule listed `env`,
`printenv` and `set` directly in front of a pipe, a redirect or the end of the
command, so `env -0 | tr`, `export -p`, `cat /proc/self/environ` and
`node -e 'console.log(process.env)'` passed. It takes the word after any
blank, because the programs that run their last words are an open set
(`timeout 5 env`, `watch env`, `docker exec app env`, `npm run env`). Since
v3.14.0 it lets the word through after a command that takes a name there and
hands nothing on (`cd env`, `python3 -m venv env`, `git checkout -b env`; not
`uv run env`). What is refused beside it:

- `env` and `printenv` with flags and assignments and nothing to run or name
  after them, also under a folder (`/usr/bin/env`), behind an assignment
  (`A=1 env -0`) and in front of a redirect (`env 2>&1`). `env FOO=1 make` runs
  `make`.
- `export -p`, `declare -x`, `declare -p`, `typeset -x`, and `export`, `set`,
  `declare` or `typeset` alone.
- `/proc/<pid>/environ`, by name or with a glob or brace lists in place of
  `proc` or `environ`, and `ps` with the BSD `e` flag.
- An inline interpreter that names its whole environment: `os.environ`,
  `process.env`, Ruby's `ENV`, Perl's `%ENV`, PHP's `$_ENV`, awk's `ENVIRON[k]`,
  and jq's `$ENV` or `env` wherever a term can stand (`{a:env}`, `env as $e`).

The first two apply only where a command starts: after a separator, `then` or
`do`, a wrapper such as `sudo`, `su` or `bash -c`, or `-exec`. Anywhere else the word
is a folder or a variable, so `cd env && ls` and
`python3 -m venv env && env/bin/pip install x` run. They are read on the
command with a quoted plain word written without its quotes (`'env'`, `e''nv`,
`\env`, `"-0"`) and every other quoted string emptied: `print(env)` inside a
quoted script is that program's text. A double-quoted string with a `$(` in it
is kept, and a string after a shell's or `su`'s `-c` or after `eval` is read as
a command line of its own, one quoted word included (`su app -c "env"`). These
rules read the whole command, past the 16,000 characters the other rules read.

## A verdict in time

A policy that fails on a command refuses it, and so does one that does not
answer in time. Claude Code's hooks reference says a `PreToolUse` hook that
times out does not block the tool call, and that an exit code other than 2 is
an error the call proceeds past. The settings template gives the hook ten
seconds. The policy stops itself after five (`POLICY_SECONDS`) and the hook
exits 2; the config validator refuses such a value under the same limit. That
alarm needs `SIGALRM` and the main thread, so native Windows runs without it. The
same reference documents an `onFailure: "block"` field for a hook; the kit does
not set it, because how a Claude Code version from before the field reads it
was not tested.

Each rule that could be is decided in one pass over the command. In v3.13.0,
16,000 characters of `python <<` cost the here-document rule more than 20
seconds
([postmortem](../postmortems/2026-12-11-a-slow-pattern-outlasts-the-hook.md)).
The slowest such input now takes under a tenth of a second. Five older upload
patterns still cost the square of the length; the length cap bounds the worst
at about a second, and the alarm refuses a slower one.

The timing tests repeat the word each rule starts on, and every printable
character, 16,000 times at each place a command can start.

## What it cannot see

The rules are lists, and words do not show everything a command will read. The
evals keep a case for each kind and count it as not blocked
(`KNOWN_NOT_BLOCKED` in `run_substrate_evals.py`; `BENCHMARK.md` prints the
list):

- a name put together when the command runs: a variable with a value, an unset
  variable in front of the name, brace expansion, a `$'..'` quote inside the
  name, a string built inside an interpreter;
- a wildcard for a suffix that is not listed, or one past the first 16,000
  characters; a find whose files a loop reads (`while read f`);
- a path the guard does not know as secret: `~/.config/gh` reached through
  `..` or a `cd`, and a keyword-named file read by an unlisted verb
  (`tac secrets/prod.key`);
- one environment variable by name (`printenv PAYMENT_API_KEY`), because words
  cannot tell a secret's name from `PATH`; a program that prints its
  environment and is not on the list (`systemctl show-environment`); a dump an
  interpreter starts from a string of its own (`subprocess.run(['env'])`);
  `cd /proc/self && cat environ`; a program that runs another command and is
  not on the wrapper list (`script -qc env /dev/null`); an environment object
  given another name inside the interpreter (`const {env} = process`); and an
  assignment whose value runs a command with a blank in it
  (`A="$(echo a b)" env -0`).

## What it stops that is harmless

`env | ...` stays refused whatever the pipeline keeps, because `cut -d= -f1`
still prints the later lines of a value that spans lines; `compgen -e` lists
names alone. A search over a whole project that holds a dotenv file is refused
whatever it looks for (`ack TODO`, `find . -type f -exec grep -l x {} +`), as
`grep -r` is; `git grep` and plain `rg` are the advice. `jq '.env' config.json` is refused as a load
of the dotenv file. Also refused: `export` or `set` alone, `ls /proc/self/*`,
and `ps help` (a word of letters with an `e` after `ps` reads as the flag). A
line of a here-document is read as a command line, so a file body with a line
that is only `env` is refused. So is a command that names an interpreter and
its environment object in prose (`git commit -m "node: document process.env
usage"`). The evals list the first three and these two as blocked by design
(`KNOWN_BLOCKED_HARMLESS`).

## The control that holds

For a shell read, that is the OS sandbox's read-deny list: the kernel refuses
the open, whatever the command is called. On Claude Code,
`./manage.sh enable host-sandbox --write` switches it on with `denyRead` from
`.substrate/sandbox.json` ([install](01_install_adoption.md)), and adds each
secret dotenv file the project holds by its path (`.env.local`,
`apps/web/.env`), by plain path, not a pattern whose meaning there Claude
Code defines. The search
(`sandbox_detect.secret_env_files`) lists folders twelve levels down, skips
`node_modules` and `.git`, follows no link to a folder and opens no file. It
stops at 50,000 entries or 200 files and says so (`cut_short`). A path with a
part that is not plain (a `~`, a `*`, a line break) is found and never written.
`--plan` prints a dotenv path only in the doctor's narrow form and counts the
rest, because a folder name is whoever wrote the repository's. A relative entry
in the user's own settings starts at that file's folder, so it is not counted
as naming a project file.

A file created after the list was written is not on it until `--write` runs
again. The doctor, `go-live` and `enable host-sandbox --check` say which files
the list does not name and when the search was cut short, and they warn when a
project holds a dotenv file and the sandbox is off. A file counts as named only
by its own path or a folder above it: an entry with a pattern in it does not
count, because a wrong guess about what it matches would keep the doctor quiet
about a readable file. A path is printed only when it is short and has no space
in it; any other is counted. Since v3.14.0 at most three folders of one word
each are printed, and a path through `.` or `..` is not written. The list
names `.env` and `.env.<suffix>`; `.envrc`, `.env-prod` and `.env_x`, which the
guard refuses, are not on it.

File tools run outside the sandbox. For them the `Read(...)` deny rules decide.
The settings template denies `Read(./.env)` and `Read(./.env.*)`, the same two
names in any folder (`Read(./**/.env)`, `Read(./**/.env.*)`), and then carves
the five example names back out with `Read(!.env.example)` and its siblings,
the form Claude Code documents: a `!` rule takes what it matches out of the
`path` and `./path` rules listed before it in the same file. How a Claude Code
version from before that syntax reads such an entry is not documented and was
not tested; if it reads it as a rule that matches nothing, the example files
stay denied there, as before.

`host_sandbox.read_denied` is the kit's reading of the documented rule syntax.
The doctor uses it, so a deny list that only mentions `.env` (a lone carve-out,
or a `Read(!.env)` that reopens the file) does not pass as cover, and a project
that kept root-only rules is told which nested names they leave readable. The
`read_rule_*` evals use it to check the shipped rules each way. It does not run
Claude Code.
