---
purpose: The vault, which saves keys from the person to a dotenv file without the agent seeing them.
asserts:
  - scripts/vault.py::def ask_value(name: str, facts: dict, dest, terminal: bool) -> str | None:
  - scripts/vault.py::def value_file(root: Path, name: str | None) -> Path:
  - scripts/vault.py::def _refuse_run(cmd: list[str]) -> str | None:
  - scripts/vault.py::def shared_values() -> Path:
  - scripts/sandbox_detect.py::VAULT_STORE = "~/.agent-substrate/vault"
  - templates/claude/settings.json.template::Read(~/.agent-substrate/vault/**)
last_human_reviewed: 2026-12-14
covers:
  - scripts/vault.py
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
in their own terminal. In a Claude Code cloud session it says a key sent to
one website belongs in the environment's network secrets, which the proxy
adds to requests without the agent seeing them. An agent's shell is never
asked in its own terminal: nobody is at it, and the command would hang.

`ask_confirm` asks a yes the same way, with Cancel as the default, where no
value is typed: `use` and `forget`. Nothing on the command line answers it.

The window names the key and every file it goes to; a value bound for more
than eight places is refused rather than listed in part. Its text is built from the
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

The value is written in a form python-dotenv, Node's `--env-file` and the
dotenv package read back as written: bare when plain, in single quotes
otherwise (no `${...}` expansion there), in double quotes with escapes only
when it holds a single quote. Lines are split at line feeds only, as those
readers split them.

## The index and the shared store

`.substrate/vault-index.json` records, per key, the facts the person gives:
service, test or live, the hosts it is sent to, what uses it, projects, an
expiry date and a note, plus its file, length, fingerprint and dates. Every
text field is one printable line of at most 200 characters, because agents
read it back. It never holds a value.

`--shared` also keeps the value in `~/.agent-substrate/vault/.env` (folder
0700, file 0600) and the facts in `~/.agent-substrate/vault-index.json`. The
home folder comes from the account database on POSIX, so `HOME=...` cannot
move the store, and a link at `~/.agent-substrate` or its `vault` folder is
refused. `use` copies a shared key into the project after the person allows
it. The projects a shared key went into are listed under `linked`, written
only by `add --shared` and `use`; `link --project` records a fact and never
adds to it. `replace` of a shared key writes the new value into each linked
project that still has the key, and its window names each one, because the
index is a file the agent can edit. The shell guard refuses the whole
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
base64 at each alignment. `_refuse_run` turns away a shell, a printer or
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
