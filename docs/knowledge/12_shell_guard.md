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
  - scripts/command_policy.py::def _loop_reads_walk(cmd: str, start: int, end: int) -> bool:
  - scripts/command_policy.py::def _shell_built_variants(cmd: str) -> list:
last_human_reviewed: 2026-12-14
covers:
  - scripts/check_exfil_guard.py
  - scripts/command_policy.py
---

# The shell guard

[Back to the substrate map](00_substrate.md).

The exfil guard (`check_exfil_guard.py`, deciding through `command_policy.py`)
reads a shell command's words before it runs and looks at the files where it
would run. It is a tripwire: what it refuses, what it cannot see, and the
control that holds there.

## Secret files

A command that prints, loads, archives, copies or redirects from a file whose
name says it holds secrets (a dotenv file, an SSH key, a keystore) is refused,
and so are a wildcard that matches one and a recursive search over a folder
that holds one ([policy](04_policy_governance.md)). The example files
(`.env.example`, `.sample`, `.template`, `.dist`, `.defaults`) are ordinary.

A sweep on 2026-12-11 passed 19 of 40 spellings of reading `.env`
([postmortem](../postmortems/2026-12-11-read-rule-needed-a-listed-verb.md)).
Since v3.13.0 the guard reads the command as the words a shell would run and
looks at the files, so `test -f .env` and a commit message that names the
file run ([ADR 0004](../decisions/0004-shell-guard-names-and-listed-misses.md)).

Other searches are judged by what each read of a dummy git-ignored dotenv
file: `ack` by default (not with `-f`, `-g`, `-k` or a file type); `ugrep -r`
with `-.` or `--hidden`, unless `--ignore-files` in a checkout; `pcre2grep -r`;
`git grep` with `--no-index`, or `--untracked` and `--no-exclude-standard`.
`find`, `fd`, `ls -a` and its siblings (`dir`, `eza`; `-R` and `tree -a` every
level) and `git ls-files -oi` that hand each name to a reader are refused
unless a `-name` test, a pattern or `-e` keeps the dotenv file out (`fd` needs
`-HI`, or `-H` outside a checkout; `-name` narrows only on a plain chain). The
reader may be `-exec cat`, `| xargs cat`, a shell the names are piped to, or
since v3.15.0 a loop, array or variable: `| while read f; do cat "$f"`,
`for f in $(find .)`, `mapfile -t a < <(find .)`, `a=($(ls -a))`, a
here-string; a word in front (`command`, `\`, `nice`, `env`) is looked past.
A loop body counts when it gives a reader the variable or a copy (`g=$f`),
takes input from it (`cat<$f`, `3<$f`), sends it (`@"$f"`), pipes it to
`xargs cat` or wraps it in a substitution; `echo "$f"` runs. The find command
is read with the shell's quoting, so `\(` and `\;` are the words find is
given; one in a commit message, a comment or a here-document that `cat`, `tee`
or `git` takes is text, unless a shell runs it (`-lc`, `eval`, `| sh`, `$(`).
The logins of `gh`, Git, Docker, kubectl and PostgreSQL
(`~/.config/gh/hosts.yml`, `~/.git-credentials`, `~/.docker/config.json`,
`~/.kube/config`, `~/.pgpass`) and the `~/.agent-substrate` folder, its index
excepted, are secret by name; a delete there needs the operator.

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
prints every environment variable. It takes `env` after any blank, because
the programs that run their last words are an open set (`timeout 5 env`,
`docker exec app env`, `npm run env`), except after a command that takes a
name there and hands nothing on (`cd env`, `python3 -m venv env`,
`git checkout -b env`; not `uv run env`). Also refused:

- `env` and `printenv` with flags and assignments and nothing to run after
  them (`/usr/bin/env`, `A=1 env -0`, `env 2>&1`); `env FOO=1 make` runs `make`.
- `export -p`, `declare -x`, `declare -p`, `typeset -x`, and `export`, `set`,
  `declare` or `typeset` alone.
- `/proc/<pid>/environ`, by name or with a glob or brace lists in place of
  `proc` or `environ`, and `ps` with the BSD `e` flag.
- An inline interpreter that names its whole environment: `os.environ`,
  `process.env`, Ruby's `ENV`, Perl's `%ENV`, PHP's `$_ENV`, awk's `ENVIRON[k]`,
  and jq's `$ENV` or `env` wherever a term can stand (`{a:env}`, `env as $e`).

The first two apply only where a command starts (after a separator, `then`,
`do`, a wrapper such as `sudo` or `bash -c`, or `-exec`), read with a quoted
plain word unquoted (`'env'`, `e''nv`, `\env`) and other quoted strings
emptied: `print(env)` inside a quoted script is that program's text. A
double-quoted string with a `$(` in it is kept, and one after `-c` or `eval`
is a command line of its own (`su app -c "env"`). These rules read the whole
command, past the 16,000 characters the other rules read.

## Names the shell builds

Since v3.15.0 the rules run again over the command as the shell builds it
from its own text (`_shell_built_variants`; a script after `-c`, `eval`,
`echo ... | sh` or `<<<` gets its own, with the variables set before it):
assigned variables are written out, ones built from others and
`+=` included (`f=.en; cat "${f}v"`, `r=tac; $r .env`); a for loop's variable
stands for its listed word that looks secret; an unset or special parameter
(`$X`, `"$x"`, `$1`, `$""`) or a `$(...)` glued to a name is dropped (`tac $X.env`,
`.en$(true)v`; not `rm -rf $OUT/`); `${X:-y}` and `${X:+y}` give `y`; brace
lists and `$'..'` quotes are expanded. A command word filled in at run time
(`"$R"`, `$(which tac)`) reads as `cat` when the command names something
secret-looking. Single-quoted text is left as written.

## A verdict in time

A policy that fails on a command refuses it, and so does one that does not
answer in time. Claude Code's hooks reference says a `PreToolUse` hook that
times out does not block the tool call, and that an exit code other than 2 is
an error the call proceeds past. The settings template gives the hook ten
seconds. The policy stops itself after five (`POLICY_SECONDS`) and the hook
exits 2; the config validator refuses such a value under the same limit. That
alarm needs `SIGALRM` and the main thread, so native Windows runs without it.
The kit does not set the hook's `onFailure: "block"` field: how older Claude
Code versions read it was not tested.

Each rule that can be is decided in one pass; in v3.13.0 16,000 characters
of `python <<` took over 20 seconds
([postmortem](../postmortems/2026-12-11-a-slow-pattern-outlasts-the-hook.md)).
Five older upload patterns still cost the square of the length; the length
cap bounds the worst at about a second. The timing tests repeat the word each
rule starts on, and every printable character, 16,000 times at each place a
command can start.

## What it cannot see

The rules are lists, and words do not show everything a command will read. The
evals keep a case for each kind and count it as not blocked
(`KNOWN_NOT_BLOCKED` in `run_substrate_evals.py`; `BENCHMARK.md` prints the
list):

- a name an interpreter or a program puts together (`"$(printf .en)v"`), and
  a program that opens the file itself (`python3 tools/load_settings.py`):
  only the OS sandbox's read-deny list stops that ([the vault](13_vault.md)
  keeps keys out of the chat);
- a wildcard for a suffix that is not listed, or one past the first 16,000
  characters; names a walk writes to a file that a loop then reads;
- a path the guard does not know as secret: `~/.config/gh` reached through
  `..` or a `cd`, and a keyword-named file read by an unlisted verb
  (`tac secrets/prod.key`);
- one environment variable by name (`printenv PAYMENT_API_KEY`), because words
  cannot tell a secret's name from `PATH`; an unlisted program that prints its
  environment (`systemctl show-environment`) or runs another command
  (`script -qc env /dev/null`); a dump started or renamed inside an
  interpreter (`subprocess.run(['env'])`, `const {env} = process`);
  `cd /proc/self && cat environ`; and `A="$(echo a b)" env -0`.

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
the open, whatever the command is called. On Claude Code, install and upgrade
switch it on where the machine has the tool (`enable host-sandbox --write` by hand), with `denyRead` from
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
about a readable file. A printed path has no space, at most three folders and
four words; any other is counted. A path through `.` or `..` is not written.
The list names `.env` and `.env.<suffix>`, not `.envrc` or `.env-prod`.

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
