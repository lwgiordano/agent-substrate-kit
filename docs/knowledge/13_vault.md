---
purpose: The vault, which saves keys from the person to a dotenv file without the agent seeing them.
asserts:
  - scripts/vault.py::def _save_entry
  - scripts/vault.py::def ask_value(name: str, facts: dict, dest, terminal: bool, removed=None, forced=None) -> str | None:
  - scripts/vault.py::def _records(text: str) -> list[tuple]:
  - scripts/vault.py::def _preflight(name: str, sentry: dict, root: Path, old_shared: str | None) -> tuple[list, list]:
  - scripts/vault.py::PARTIAL = 4
  - scripts/vault.py::def _uses(entry: dict | None, sentry: dict | None, folder: Path) -> bool:
  - scripts/vault.py::def value_file(root: Path, name: str | None) -> Path:
  - scripts/vault.py::def _refuse_run(cmd: list[str]) -> str | None:
  - scripts/vault.py::def shared_values() -> Path:
  - scripts/sandbox_detect.py::VAULT_STORE = "~/.agent-substrate/vault"
  - templates/claude/settings.json.template::Read(~/.agent-substrate/vault/**)
last_human_reviewed: 2026-12-22
covers:
  - scripts/vault.py
  - tests/test_vault_readers.py
---

# The vault

[Back to the substrate map](00_substrate.md).

A key typed into the chat is in the conversation for good. The vault
(`./manage.sh vault`, `scripts/vault.py`, the `/vault` skill) takes the value
from the person in a window the agent never reads and writes it to the
project's dotenv file. What the agent sees is the key's name, its length and,
for a value of 20 characters or more, eight hex characters of an HMAC-SHA-256
keyed with this machine's `~/.agent-substrate/vault/fingerprint-key`: the
same key gives the same fingerprint in every project here, and without the
machine's key a fingerprint cannot confirm a guess.

## Asking the person

`ask_value` asks where a person can type unseen, in this order:

1. this terminal, when a person runs the command in one (`--terminal`, or a
   terminal on stdin with no agent marker: `CLAUDECODE`, `CODEX_SANDBOX`);
2. a window: `osascript` with a hidden answer on macOS, a PowerShell form
   with a password box on Windows and under WSL, and `zenity` or `kdialog`
   on a Linux desktop (`DISPLAY` or `WAYLAND_DISPLAY` set). Each tool is
   taken from the system's own folders (`/usr/bin`, the Windows folder the
   system reports), never from `PATH`, and runs with only the display,
   locale and home variables and those folders as `PATH`, so nothing like
   `LD_PRELOAD` or `GTK_MODULES` loads into it.

With neither, the command exits 3 and prints the command the person can run
in their own terminal, with the file, the shared flag and the facts that were
asked for. In a Claude Code cloud session it says a key sent to
one website belongs in the environment's network secrets, which the proxy
adds to requests without the agent seeing them. An agent's shell is never
asked in its own terminal: nobody is at it, and the command would hang.

`ask_confirm` asks a yes the same way, with Cancel as the default, where no
value is typed: `use` and `forget`. Nothing on the command line answers it.

The window names the key and every file it goes to; a value bound for more
than eight places, or to a path over 160 characters, is refused rather than
shown in part. The terminal prints the same lines. Its text is built from the
key's name and the `--service` and `--env` facts with everything outside
letters, digits and `._:/@+()-` removed, and it reaches PowerShell inside a
single-quoted string and `osascript` as an argument, never as code.

The value is stripped of surrounding blanks; an empty one, one with a line
break or another control character, and one over 64 KB are refused.
Cancelling saves nothing.

## Where it is written

The project is the one the vault is installed in (the folder above
`scripts/` that holds `.substrate`), not the folder the command runs from: an
agent can make any folder with a `.git` look like a project and read what
lands there. `value_file` takes `.env` or `.env.<suffix>` inside it, the
suffix not an example name in any case (`.EXAMPLE` too), and nothing else,
because only such a name is covered by the shell guard, the `Read(...)` deny
rules and the sandbox's read-deny list. A file Git tracks is refused before
the person is asked; one nothing ignores is added to `.gitignore`. A link or
a folder in its place is refused. On POSIX every read and write goes through
`safe_read_bytes` and `safe_atomic_write`, which open each folder from the
project (or the store) down without following a link and refuse a second
hard link; the file is replaced whole with mode 0600, through a new file
named `.env.vault-...` so the guard and the read rules cover it too. Windows cannot load
them (no `fcntl`, no folder handles) and keeps the `lstat` checks and a
rename. `add` does not overwrite a key; `replace` does.

`replace` and `forget` act on the file the index records for the key, and for
a key with no record on the one file that sets it; two such files need
`--file`. `--file` on a `replace` moves the key: the new copy is read back,
the recorded one is removed, and the window says so beforehand. A copy in
another file is named in the output. `forget` deletes the copy on this
machine. The service that issued the key honours it until it is cancelled
there.

## The dotenv text

Three readers are held to: python-dotenv, Node's own (`--env-file`,
`util.parseEnv`) and the dotenv package for Node. They agree on less than
their documentation says. python-dotenv expands `${NAME}` inside single
quotes and halves a doubled backslash there; Node and the dotenv package keep
`\"` and `\\` as written inside double quotes; a lone quote on a line makes
python-dotenv drop the lines after it; Node takes the next line as the value
of `NAME= `. So:

- `_quote` writes a value bare when it is plain, else in single quotes, else
  in double quotes, else unquoted, each only where every reader takes it back
  unchanged. A value no form carries (one holding `${`, or mixing quotes,
  backslashes and `#`) is refused before anything is saved.
- `_records` reads a file as records. A quoted value may span lines, and the
  lines inside it are part of it, not assignments. The readers disagree on: a
  line that is neither `NAME=value`, a comment nor blank; a quote that is
  never closed; a backslash before a closing quote, or text after one; a value
  of white space only; a control character, or a carriage return that ends no
  line; a byte-order mark; white space other than a space or tab after the
  `=`; `export` followed by a tab or by a name with no value; and an indented
  comment holding `=`. With any of these the vault leaves the whole file as
  it is and says which line. `list` and `check` still answer, with a note,
  and take nothing from that file: read line by line, a line of a secret that
  spans lines would be printed as a key's name.
- A change keeps every other byte, line ends included. A file that is not
  UTF-8 is refused.
- `_unquote` gives a value only in a form every reader reads the same, so
  `run` never hands a command something the app would read differently. An
  unquoted value that starts or ends with white space only some readers
  strip (a no-break space, a byte-order mark) is such a form. A CRLF inside
  a quoted value is read as a line feed, as the readers hand it on.

`tests/test_vault_readers.py` runs the real readers on every value, every
text after `NAME=` and every line up to three or four symbols of the
characters they treat specially, plus longer random ones. In the kit's CI
python-dotenv and Node must be present; the dotenv package is used where
Node can load it and was run by hand for this release (18.0.10). The claim
is no wider than that comparison: a form outside it is untested. Loaders that expand variables on top
of these (dotenv-expand, Next.js, Docker Compose, a shell `source`) can still
change a value that holds a `$`.

## The index and the shared store

`.substrate/vault-index.json` records, per key, the facts the person gives:
service, test or live, the hosts it is sent to, what uses it, projects, an
expiry date and a note, plus its file, length, fingerprint and dates. Every
text field is one printable line of at most 200 characters, because agents
read it back. It never holds a value. On load each entry is cut down to the
fields the vault writes, of the types it writes them in, so a number planted
in a list cannot make a later command fail.

`--shared` also keeps the value in `~/.agent-substrate/vault/.env` (folder
0700, file 0600) and the facts in `~/.agent-substrate/vault-index.json`. The
home folder comes from the account database on POSIX, so `HOME=...` cannot
move the store, and a link at `~/.agent-substrate` or its `vault` folder is
refused. `use` copies a shared key into the project after the person allows
it. The projects a shared key went into are listed under `linked`, written
only by `add --shared` and `use`; `link --project` records a fact and never
adds to it.

A window can stay open for minutes while another vault command runs. So a save
writes its one entry into the index as it is by then (`_save_entry`), and a yes
about a record that changed in the meantime changes nothing. When the value is
saved and its record cannot be, the command exits 4 and says so.

A shared key has an `id`, made when it is first shared. A project is using it
when both sides say so: the shared index lists the project, and the project's
own index marks the key `shared` with that id (`_uses`). An entry written by
v3.15.0 to v3.15.2 has no id; that project is using the key when the list
names it, and is given the id the next time it is written. `forget` in a
project takes it off the list. `add --shared` under a name the store already holds is refused
with the `use` command, so two projects cannot each think they own it.

`replace` of a shared key checks each listed project before the person is
asked (`_preflight`), and again when it writes it. One that no longer marks
the key shared is taken off the list and left alone. One whose value is not
the previous shared value was changed by hand and is left alone. One that
cannot be read or written, whose file Git now tracks, or whose folder is not
there (moved, or on a drive that is not mounted) is not written and stays
listed. The window names the rest, because the index is a file the agent can
edit. Every project about to be written, or not reached, is recorded under
`behind` before the store takes the new value; each is taken off as its copy
is read back. If the store's own write fails the record is put back and
nothing has changed. After it, any project left behind or holding a
different value makes the command exit 4 (`PARTIAL`) and name it. `vault use
NAME` there brings it up to date, the next `replace` writes a project that
is still `behind` whatever it holds (the window says which), and `link NAME --shared --unlink-project PATH` takes a
project that is gone for good off the list. The shell guard refuses the whole
`~/.agent-substrate` folder but its index; `sandbox_detect.deny_read_for` adds
the store to the sandbox's `denyRead` (`VAULT_STORE`), and the settings
template denies `Read(~/.agent-substrate/vault/**)` and
`Edit(~/.agent-substrate/vault/**)`, so Claude's file tools can neither read
nor overwrite the values or the fingerprint key.

## Using a key

The app reads the dotenv file itself. `run NAME -- CMD` starts CMD with the
named keys from the project's own file (a shared key after `use`) and
replaces each value of 4 characters or more in what it prints with
`[vault:NAME]`, line by line: the value itself, JSON-escaped, URL-encoded and
base64 at each alignment. A value of fewer than 4 characters is not masked.
The mask is a convenience for a command the person trusts with the key, not
secrecy from that command. `_refuse_run` turns away a shell, a printer or
text rewriter (`env`, `cat`, `base64`, `sed`), a program that starts another
(`sudo`, `timeout`, `npx`), and an interpreter given code on its command line
or on stdin (`python -c`, `node -e`, `python3 -`). It is a tripwire: the
command it starts can still send the key anywhere, as an app reading the
file can. `where` and `check` print file names, line numbers and key names,
never a line's text.

## What it does not stop

The vault keeps values out of the conversation when it is used as meant. It
is not a boundary against an agent set on reading them, which can still:
write a program that opens the dotenv file, or prints a key `run` gave it in
a form the mask does not know (reversed, say); answer the vault's terminal
prompt through a pseudo-terminal it opens; show a window on a display it runs
and click it; or run its own copy of the vault, whose window then names a
folder of its choosing. The boundary is the OS sandbox, which install and
upgrade switch on where the machine has the tool: with it on, the
dotenv files and the store cannot be read inside it, and each vault command
needs the unsandboxed retry, which Claude Code asks the person about outside
the agent's reach.
