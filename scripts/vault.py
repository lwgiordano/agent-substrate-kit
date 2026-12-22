#!/usr/bin/env python3
"""The vault: keys go from the person to a file without passing through the agent.

    vault.py add NAME [facts]        ask for the value in a window, save it to .env
    vault.py replace NAME [facts]    ask for a new value; a shared key changes in every project using it
    vault.py use NAME                put a shared key into this project's .env (the person allows it)
    vault.py link NAME [facts]       record what a key is for (no value asked)
    vault.py list [--shared] [--json]
    vault.py where NAME              the files that use the key, by name only
    vault.py check                   keys the code expects, saved, and recorded
    vault.py run NAME[,NAME] -- CMD  run CMD with those keys; their values are masked
    vault.py forget NAME [--shared]    delete a key, after the person allows it
                                     (the copy on this machine: the service that
                                     issued the key still honours it)

Facts: --service S, --env test|live|..., --host H, --used-by X, --project P,
--expires YYYY-MM-DD, --note TEXT (each list option can repeat). --file
.env.local saves to another dotenv file of the project. --shared also keeps
the key in a store in the home folder, so other projects can `use` it and one
`replace` updates them all. --terminal asks in this terminal instead of a
window (for a person running the command themselves). `replace` and `forget`
act on the file the key was saved to; --file there names another one.

Exit codes: 0 done, 1 refused or failed with nothing changed, 3 a person has
to run the command, 4 a shared key was changed in some places and not in
others (the output names each, and `vault use NAME` in a project brings it up
to date).

Where the value is asked for, in order: a window (macOS, Windows and WSL,
Linux with zenity or kdialog), else this terminal when a person runs the
command in one. An agent's shell has no terminal to type into: with no window
the command exits 3 and says what the person can run instead. The value is
never printed: the output names the key, its length and, for a key of 20
characters or more, a short one-way fingerprint that tells two keys apart.

What it does not do: a program that prints the key still shows it (`run`
masks the values in what the command prints, and refuses a shell or an
interpreter given code on its command line, since those can rewrite a value
past the mask). The OS sandbox's read-deny list is the hard boundary.

Stdlib only; runs on macOS, Linux and Windows.
"""
from __future__ import annotations

import argparse
import copy
import datetime as _dt
import getpass
import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:  # POSIX: reads and writes anchored to folder handles (fcntl, dir_fd)
    from _doc_common import safe_atomic_write, safe_read_bytes  # noqa: E402
    _GUARDED = True
except ImportError:  # Windows
    _GUARDED = False

NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
INDEX = Path(".substrate") / "vault-index.json"
DEFAULT_FILE = ".env"
EXAMPLE_SUFFIXES = ("example", "sample", "template", "dist", "defaults")
VALUE_FILE = re.compile(r"\.env(?:\.[A-Za-z0-9_-]{1,32})?")
MAX_VALUE = 64 * 1024
MAX_FILE = 1 << 20
TEXT_CAP = 200
LIST_CAP = 32
FINGERPRINT_MIN = 20
ASK_SECONDS = 600
NEEDS_PERSON = 3
PARTIAL = 4
_PRINTABLE = re.compile(r"[^\x20-\x7e -￿]")
_PROMPT_SAFE = re.compile(r"[^A-Za-z0-9 ._:/@+()-]")
_LINE = re.compile(r"^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=")
_UNQUOTED_OK = re.compile(r"[A-Za-z0-9_./:@+=,%^~-]*")
# What `run` will not start with keys in its environment: a shell, a printer,
# or an interpreter given code on its command line. Each can turn a value
# into text the mask does not know.
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "pwsh", "powershell", "cmd",
           "env", "printenv", "echo", "printf", "cat", "tee", "xargs", "eval", "busybox",
           # programs that rewrite what they are given
           "base64", "base32", "xxd", "od", "hexdump", "strings", "sed", "tr", "rev", "head", "tail",
           "less", "more", "nl", "sort", "uniq", "cut", "grep", "paste", "fold", "iconv",
           # programs that start another command: `run` starts the program itself
           "sudo", "doas", "timeout", "nohup", "nice", "stdbuf", "setsid", "watch", "script",
           "unbuffer", "chroot", "time", "exec", "command", "builtin", "npx", "pnpx", "bunx"}
# Interpreters that read their program from stdin when given `-` or no file.
_READS_STDIN = {"python", "python3", "node", "ruby", "perl", "php", "lua", "deno", "bun"}
_INLINE_CODE = {"python": {"-c"}, "python3": {"-c"}, "node": {"-e", "-p", "--eval", "--print"},
                "deno": {"eval"}, "bun": {"-e", "--eval", "-p", "--print"},
                "ruby": {"-e"}, "perl": {"-e", "-E"}, "php": {"-r"}, "lua": {"-e"},
                "osascript": {"-e"}, "awk": set(), "gawk": set(), "jq": set()}


# --- where things are ---------------------------------------------------------

def _install_root() -> Path | None:
    """The project this copy of the vault is installed in: the folder above
    `scripts/`, when it holds `.substrate`."""
    here = Path(__file__).resolve().parent.parent
    return here if (here / ".substrate").is_dir() else None


def _nearest_root(start: Path) -> Path:
    """The nearest folder at or above `start` that holds `.substrate` or `.git`."""
    here = start.resolve()
    for p in (here, *here.parents):
        if (p / ".substrate").is_dir() or (p / ".git").exists():
            return p
    return here


def project_root() -> Path:
    """The project the vault serves: the one it is installed in. The folder a
    command runs from does not choose it, because an agent can make any
    folder with a `.git` look like a project and then read what lands there.
    Only a copy run from outside an install falls back to the folder the
    command runs in."""
    return _install_root() or _nearest_root(Path.cwd())


def _home() -> Path:
    """The person's real home folder: from the account database where there
    is one, so a HOME set on the command line does not move the store."""
    try:
        import pwd  # noqa: PLC0415  (POSIX only)
        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except (ImportError, KeyError):
        return Path(os.path.expanduser("~"))


def shared_dir() -> Path:
    return _home() / ".agent-substrate"


def shared_values() -> Path:
    """The shared store's values. Named `.env` so every rule that protects a
    dotenv file by its name protects this one too."""
    return shared_dir() / "vault" / ".env"


def shared_index() -> Path:
    return shared_dir() / "vault-index.json"


# --- small helpers ------------------------------------------------------------

def _today() -> str:
    return _dt.date.today().isoformat()


def _clean(text: str, cap: int = TEXT_CAP) -> str:
    """Text an agent will read back from the index: printable, one line, capped."""
    return _PRINTABLE.sub(" ", str(text)).strip()[:cap]


def _salt() -> bytes:
    """This machine's fingerprint key, kept in the store's folder where the
    agent cannot read it. Without it a fingerprint cannot be used to check a
    guess at a key."""
    path = shared_dir() / "vault" / "fingerprint-key"
    text = _read(path).strip()
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        _private_dir(path.parent)
        text = secrets.token_hex(32)
        _write(path, text + "\n", private=True)
    return bytes.fromhex(text)


def _fingerprint(value: str) -> str | None:
    """Eight hex characters of a keyed one-way hash, for a key long enough
    that they say nothing about it. The same key gives the same fingerprint
    in every project on this machine."""
    if len(value) < FINGERPRINT_MIN:
        return None
    return hmac.new(_salt(), value.encode("utf-8"), hashlib.sha256).hexdigest()[:8]


def _say(msg: str) -> None:
    print(msg, flush=True)


def _fail(msg: str, code: int = 1) -> int:
    print(f"vault: {msg}", file=sys.stderr, flush=True)
    return code


class VaultError(Exception):
    pass


# --- files --------------------------------------------------------------------

def _plain_file(path: Path) -> bool:
    """True when the path is absent or a plain file that is not a link."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return True
    return stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)


def _refuse_linked_store() -> None:
    """The store's folders must be real folders in the home folder: a link
    there would put the values wherever the agent pointed it."""
    for p in (shared_dir(), shared_dir() / "vault"):
        if os.path.islink(p) or (os.path.lexists(p) and not os.path.isdir(p)):
            raise VaultError(f"{p} is a link or not a folder; nothing was changed")


def _root_for(path: Path) -> Path:
    """The folder a file's guarded read or write is contained in: the shared
    store's folder, or the project the file is in."""
    try:
        path.relative_to(shared_dir())
    except ValueError:
        return _nearest_root(path.parent)
    _refuse_linked_store()
    return shared_dir()


def _read(path: Path) -> str:
    """A value or index file's text, '' when absent. Refuses a link, a folder,
    a device, a second hard link and a file over 1 MB. On POSIX the read is
    the kit's guarded one: each folder from the project (or the store) down
    is opened without following a link, and the leaf is checked on its open
    handle."""
    if not _plain_file(path):
        raise VaultError(f"{path.name} is not a plain file (a link or a folder); nothing was changed")
    if not os.path.lexists(path):
        return ""
    if not _GUARDED:
        return _read_unguarded(path)
    raw = safe_read_bytes(path, _root_for(path), max_bytes=MAX_FILE)
    if raw is None:
        if not os.path.lexists(path):
            return ""
        raise VaultError(f"{path.name} could not be read safely (a link, a second hard link, "
                         "or over 1 MB); nothing was changed")
    return _text(path, raw)


def _text(path: Path, raw: bytes) -> str:
    """A file the vault rewrites whole must come back byte for byte where it
    is not changed: bytes that are not UTF-8 would be lost."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise VaultError(f"{path.name} is not UTF-8 text; nothing was changed") from None


def _tmp_prefix(private: bool) -> str:
    """The new file a private write goes through holds the whole file: its
    name starts as a dotenv name, so the shell guard and the read rules cover
    it while it exists."""
    return ".env.vault-" if private else ".vault-"


def _write(path: Path, text: str, private: bool) -> None:
    """Replace the file whole: a new file in the same folder, then a rename,
    so a reader never sees half of it. A private file is readable by its
    owner only (on Windows the home folder's own permissions apply)."""
    if not _plain_file(path):
        raise VaultError(f"{path.name} is not a plain file (a link or a folder); nothing was changed")
    if not _GUARDED:
        _write_unguarded(path, text, private)
        return
    mode = 0o600 if private else (None if os.path.lexists(path) else 0o644)
    try:
        safe_atomic_write(path, text, root=_root_for(path), tmp_prefix=_tmp_prefix(private),
                          make_parents=True, mode=mode)
    except OSError as e:
        raise VaultError(f"{path.name} could not be written safely ({e}); nothing was changed") from None


# Windows has no fcntl and no folder handles to anchor a path to, so the kit's
# guarded helpers do not load there. These two keep what they can: the leaf
# is refused when lstat shows a link or anything but a plain file, and the
# write goes to a new file in the same folder, then a rename.

def _read_unguarded(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return ""
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise VaultError(f"{path.name} is not a plain file; nothing was changed")
        data = fh.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise VaultError(f"{path.name} is over 1 MB; nothing was changed")
    return _text(path, data)


def _write_unguarded(path: Path, text: str, private: bool) -> None:
    parent = path.parent
    if parent.is_symlink():
        raise VaultError(f"{parent} is a link; nothing was changed")
    parent.mkdir(parents=True, exist_ok=True)
    mode = 0o600 if private else 0o644
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode) & (0o600 if private else 0o777) or mode
    except FileNotFoundError:
        pass
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=_tmp_prefix(private), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        if os.name != "nt":
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _private_dir(path: Path) -> None:
    """The store's folders, made readable by their owner only. A link in
    their place is refused before and after, so neither the mkdir nor the
    chmod follows one."""
    _refuse_linked_store()
    for p in (shared_dir(), path):
        p.mkdir(exist_ok=True)
        _refuse_linked_store()
        if os.name != "nt":
            os.chmod(p, 0o700)


# --- dotenv text --------------------------------------------------------------
#
# Three readers are held to: python-dotenv, Node's own (`--env-file`,
# `util.parseEnv`) and the dotenv package for Node. They agree on less than
# their documentation suggests: python-dotenv expands `${NAME}` inside single
# quotes and unescapes `\\` there; Node and the dotenv package keep `\"` and
# `\\` as written inside double quotes; a lone quote on a line makes
# python-dotenv swallow the lines after it. So the vault writes only the forms
# all three read back unchanged, reads only the forms all three read the same,
# and leaves a file alone when one of its lines is neither.
# tests/test_vault_readers.py runs the real readers against this.

_QUOTE_CHARS = "'\"`"
_EXPORT = re.compile(r"^[ \t]*export(?=[ \t])")
_EXPORT_OK = re.compile(
    r"^[ \t]*export +(?!export[ \t]*=)[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*[^ \t\r\n]")
# Characters no dotenv line should hold. The readers split lines at some of
# them and strip others, each its own way: a lone carriage return is a line
# break to python-dotenv and not to Node.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\x85\u2028\u2029]")


def _odd_edge(text: str) -> bool:
    """True when an unquoted value starts or ends with white space some reader
    strips: anything Python or JavaScript calls white space (a no-break space,
    U+3000, a byte-order mark), beyond the space and tab every reader strips."""
    return bool(text) and (text != text.strip() or text[0] == "\ufeff" or text[-1] == "\ufeff")
_AFTER_QUOTE = re.compile(r"[ \t]*(?:[ \t]#.*)?$")
_INLINE_COMMENT = re.compile(r"[ \t]#")


def _quote(value: str) -> str:
    """The text after `NAME=` that every reader takes back as `value`: bare
    when it is plain, else in single quotes, else in double quotes, else
    unquoted. Raises VaultError when no form does."""
    if "${" in value:
        raise VaultError("the value holds `${`, which some dotenv readers expand, so no program "
                         "would be sure to get it back unchanged; nothing was saved")
    if _CONTROL.search(value) or "\t" in value or "\n" in value:
        raise VaultError("the value holds a line break or a control character; a multi-line key "
                         "is not supported (save it as a file and put the file's path in the "
                         "vault); nothing was saved")
    if _UNQUOTED_OK.fullmatch(value):
        return value
    if "'" not in value and "\\\\" not in value and not value.endswith("\\"):
        return "'" + value + "'"
    if '"' not in value and "\\" not in value:
        return '"' + value + '"'
    if value[0] not in _QUOTE_CHARS and "#" not in value and not _odd_edge(value):
        return value
    raise VaultError("the value mixes quotes, backslashes or `#` in a way dotenv readers do not "
                     "read the same, so no program would be sure to get it back unchanged; "
                     "nothing was saved")


def _unquote(raw: str) -> str:
    """The value of the text after `NAME=` in one record. Raises VaultError
    for a form the readers do not all read the same."""
    raw = raw.strip(" \t\r\n")
    why = None
    if "${" in raw:
        why = "it holds `${`, which some readers expand"
    elif raw[:1] == "`":
        why = "it is in backticks, which python-dotenv does not take as quotes"
    elif raw[:1] in ("'", '"'):
        inner = raw[1:raw.find(raw[0], 1)]
        if raw[0] == "'" and "\\\\" in inner:
            why = "it holds a doubled backslash in single quotes"
        elif raw[0] == '"' and "\\" in inner:
            why = "it holds a backslash in double quotes"
        else:
            return inner.replace("\r\n", "\n")
    else:
        cut = _INLINE_COMMENT.search(raw)
        if cut:
            raw = raw[:cut.start()].rstrip(" \t")
        if _odd_edge(raw):
            why = "it starts or ends with white space only some readers strip"
        elif "#" not in raw:
            return raw
        else:
            why = "it holds a `#` with no space before it"
    raise VaultError(f"is written in a form dotenv readers do not read the same ({why}); "
                     "save it again with: ./manage.sh vault replace")


def _records(text: str) -> list[tuple]:
    """A dotenv text as records: (name or None, the physical lines with their
    line ends, the text after `=` or None). Joined, the lines are the text,
    byte for byte. A quoted value may span lines; the lines inside it are part
    of its record, not assignments. Raises VaultError, naming the line, when
    the readers would not agree on where a record ends."""
    parts = text.split("\n")
    lines = [x + "\n" for x in parts[:-1]] + ([parts[-1]] if parts[-1] else [])
    if text[:1] == "\ufeff":
        raise VaultError("line 1 starts with a byte-order mark, which only some readers skip")
    for at, line in enumerate(lines):
        body = line[:-2] if line.endswith("\r\n") else line.rstrip("\n")
        if _CONTROL.search(body):
            raise VaultError(f"line {at + 1} holds a control character or a carriage return "
                             "that is not part of a line end")
    out, i = [], 0
    while i < len(lines):
        line = lines[i]
        m = _LINE.match(line)
        if not m:
            if line.strip(" \t\r\n") and not line.lstrip(" \t").startswith("#"):
                raise VaultError(f"line {i + 1} is neither NAME=value, a comment nor blank")
            if line[:1] in " \t" and "=" in line and line.strip(" \t\r\n"):
                raise VaultError(f"line {i + 1} is an indented comment holding `=`, which Node "
                                 "reads as an assignment")
            out.append((None, [line], None))
            i += 1
            continue
        if _EXPORT.match(line) and not _EXPORT_OK.match(line):
            raise VaultError(f"line {i + 1} uses `export` in a form the readers do not agree on")
        rest = line[m.end():].lstrip(" \t")
        body = rest.rstrip("\r\n")
        if not body and line[m.end():].rstrip("\r\n"):
            raise VaultError(f"line {i + 1} gives {m.group(1)} a value of white space only")
        q = body[:1]
        if q.isspace() or q == "\ufeff":
            raise VaultError(f"line {i + 1} has white space after `=` that only some readers skip")
        if not q or q not in _QUOTE_CHARS:
            out.append((m.group(1), [line], body))
            i += 1
            continue
        start, joined = i, rest
        while True:
            close = joined.find(q, 1)
            if close != -1:
                break
            i += 1
            if i >= len(lines) or i - start > 4096:
                raise VaultError(f"line {start + 1} opens a quoted value that is never closed")
            joined += lines[i]
        if q == "`" and i > start:
            raise VaultError(f"line {start + 1} opens a backtick value that spans lines")
        if joined[close - 1] == "\\":
            raise VaultError(f"line {start + 1} has a backslash before the closing quote")
        tail = joined[close + 1:]
        if "\n" in tail.rstrip("\n") or not _AFTER_QUOTE.match(tail.rstrip("\r\n")):
            raise VaultError(f"line {i + 1} has text after the closing quote")
        out.append((m.group(1), lines[start:i + 1], joined[:close + 1]))
        i += 1
    return out


def names_in(text: str) -> list[str]:
    """The keys a dotenv text sets, in order, each once."""
    out = []
    for name, _, _ in _records(text):
        if name and name not in out:
            out.append(name)
    return out


def value_of(text: str, name: str) -> str | None:
    """The value a dotenv text gives a key: the last record that sets it, as
    every reader takes it. None when no record sets it."""
    found = None
    for n, _, raw in _records(text):
        if n == name:
            found = raw
    if found is None:
        return None
    try:
        return _unquote(found)
    except VaultError as e:
        raise VaultError(f"{name} {e} {name}") from None


def with_value(text: str, name: str, value: str | None) -> str:
    """The text with `name` set on one line where its first record stood
    (later records of it removed), or with every record of it removed (None).
    Every other byte is kept, line ends included."""
    records = _records(text)
    enc = None if value is None else _quote(value)
    eol = "\r\n" if "\r\n" in text else "\n"
    out, placed = [], False
    for n, lines, _ in records:
        if n != name:
            out.extend(lines)
            continue
        if enc is not None and not placed:
            last = lines[-1]
            end = "\r\n" if last.endswith("\r\n") else "\n" if last.endswith("\n") else ""
            out.append(f"{name}={enc}{end}")
            placed = True
    if enc is not None and not placed:
        if out and not out[-1].endswith("\n"):
            out[-1] += eol
        out.append(f"{name}={enc}{eol}")
    return "".join(out)


def _dotenv(path: Path) -> str:
    """A dotenv file's text, '' when absent, refused when one of its lines is
    in a form the readers disagree on: the vault could not then say what a
    program reads from it, nor change one key without touching another."""
    text = _read(path)
    try:
        _records(text)
    except VaultError as e:
        if path == shared_values():
            raise VaultError(f"the shared store ({path}): {e}. Dotenv readers do not agree on "
                             "how to read that, so the vault leaves the store as it is; the "
                             "person fixes that line") from None
        raise VaultError(
            f"{path.name}: {e}. Dotenv readers do not agree on how to read that, so the vault "
            "leaves the file as it is. Fix the line, or keep the vault's keys in another file "
            "(--file .env.local)") from None
    return text


# --- asking the person ----------------------------------------------------------

TITLE = "Agent Substrate vault"


MAX_PLACES = 8
PLACE_CAP = 160


def _places(paths: list) -> str:
    """The files a value goes to, every one, as the person reads them in the
    window: the agent can choose a folder, so the person is the one who
    checks it. A caller refuses more than MAX_PLACES."""
    shown = [_PROMPT_SAFE.sub("?", str(p)) for p in paths]
    if any(len(s) > PLACE_CAP for s in shown):
        # Cut short, a path could hide where it ends from the person checking it.
        raise VaultError(f"a path is over {PLACE_CAP} characters, too long to show the person in "
                         "full; nothing was changed")
    return ", ".join(shown)


def _prompt_text(name: str, facts: dict, dest, removed=None, forced=None) -> tuple[str, str]:
    what = " ".join(x for x in (facts.get("service", ""), facts.get("env", "")) if x)
    what = _PROMPT_SAFE.sub("", what)[:60]
    places = dest if isinstance(dest, list) else [dest]
    body = (f"Paste the value for {name}" + (f" ({what})" if what else "") + ".\n\n"
            f"It is saved to {_places(places)} and is not shown to the agent."
            + (f" The copy in {_places([removed])} is removed." if removed else "")
            + (f" In {_places(forced)} it replaces whatever value is there." if forced else ""))
    return TITLE, body


# What a window tool may inherit. Anything else (LD_PRELOAD, GTK_MODULES,
# GIO_EXTRA_MODULES, PYTHON*) could load the agent's code into the program the
# person types the key into.
_WINDOW_ENV = ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR",
               "DBUS_SESSION_BUS_ADDRESS", "LANG", "LC_ALL", "LC_CTYPE", "HOME", "USER", "LOGNAME",
               "SystemRoot", "SYSTEMROOT", "windir", "WINDIR", "TEMP", "TMP", "USERPROFILE",
               "APPDATA", "LOCALAPPDATA", "ComSpec", "COMSPEC", "WSLENV", "WSL_DISTRO_NAME",
               "WSL_INTEROP")


def _window_env() -> dict:
    env = {k: v for k, v in os.environ.items() if k in _WINDOW_ENV}
    env["PATH"] = os.pathsep.join(["/usr/bin", "/bin"] if os.name != "nt" else
                                  [os.path.join(_windows_dir(), "System32")])
    return env


def _run_asker(cmd: list, **kw) -> str | None:
    """The value a window returned, or None when the person cancelled."""
    try:
        done = subprocess.run(cmd, capture_output=True, timeout=ASK_SECONDS + 60,
                              env=_window_env(), **kw)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode != 0:
        return None
    out = done.stdout.decode("utf-8", errors="replace")
    return out[:-1] if out.endswith("\n") else out


def _is_wsl() -> bool:
    return sys.platform.startswith("linux") and "microsoft" in platform.release().lower()


def _windows_dir() -> str:
    """The Windows folder, from the system rather than %SystemRoot%."""
    try:
        import ctypes  # noqa: PLC0415
        buf = ctypes.create_unicode_buffer(260)
        if ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buf, 260):  # type: ignore[attr-defined]
            return buf.value
    except (ImportError, AttributeError, OSError):
        pass
    return "C:\\Windows"


def _system_tool(name: str) -> str | None:
    """A window tool from the system's own folders, never from PATH: an agent
    that put its own `zenity` or `osascript` first on PATH would choose what
    the window answers."""
    if name == "powershell":
        if sys.platform in ("win32", "cygwin"):
            places = [os.path.join(_windows_dir(), "System32", "WindowsPowerShell", "v1.0",
                                   "powershell.exe")]
        else:
            places = ["/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"]
    else:
        places = [f"/usr/bin/{name}", f"/bin/{name}"]
    return next((p for p in places if os.path.isfile(p)), None)


def window_kind() -> str | None:
    """Which window this machine can show: 'mac', 'windows', 'zenity',
    'kdialog', or None."""
    if sys.platform == "darwin" and _system_tool("osascript"):
        return "mac"
    if (sys.platform in ("win32", "cygwin") or _is_wsl()) and _system_tool("powershell"):
        return "windows"
    if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        if _system_tool("zenity"):
            return "zenity"
        if _system_tool("kdialog"):
            return "kdialog"
    return None


_MAC_SCRIPT = [
    "on run argv",
    'set r to display dialog (item 2 of argv) with title (item 1 of argv) default answer "" '
    'with hidden answer buttons {"Cancel", "Save"} default button "Save" cancel button "Cancel" '
    f"giving up after {ASK_SECONDS}",
    "if gave up of r then error number -128",
    "return text returned of r",
    "end run",
]

_WIN_SCRIPT = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
$f = New-Object Windows.Forms.Form
$f.Text = '__TITLE__'; $f.TopMost = $true; $f.StartPosition = 'CenterScreen'
$f.FormBorderStyle = 'FixedDialog'; $f.MaximizeBox = $false; $f.MinimizeBox = $false
$f.ClientSize = New-Object Drawing.Size(440, 150)
$l = New-Object Windows.Forms.Label; $l.Text = '__BODY__'; $l.SetBounds(12, 10, 416, 60)
$t = New-Object Windows.Forms.TextBox; $t.UseSystemPasswordChar = $true; $t.SetBounds(12, 76, 416, 24)
$ok = New-Object Windows.Forms.Button; $ok.Text = 'Save'; $ok.DialogResult = 'OK'; $ok.SetBounds(272, 110, 75, 28)
$no = New-Object Windows.Forms.Button; $no.Text = 'Cancel'; $no.DialogResult = 'Cancel'; $no.SetBounds(353, 110, 75, 28)
$f.Controls.AddRange(@($l, $t, $ok, $no)); $f.AcceptButton = $ok; $f.CancelButton = $no
$f.Add_Shown({ $f.Activate(); $t.Focus() })
if ($f.ShowDialog() -eq 'OK') { [Console]::Out.Write($t.Text); exit 0 } else { exit 1 }
"""


def _ask_window(kind: str, title: str, body: str) -> str | None:
    if kind == "mac":
        cmd = [_system_tool("osascript") or "/usr/bin/osascript"]
        for line in _MAC_SCRIPT:
            cmd += ["-e", line]
        return _run_asker(cmd + [title, body])
    if kind == "windows":
        script = _WIN_SCRIPT.replace("__TITLE__", _ps_quoted(title)).replace("__BODY__", _ps_quoted(body))
        return _run_asker(_powershell(script))
    if kind == "zenity":
        return _run_asker([_system_tool("zenity") or "/usr/bin/zenity", "--entry", "--hide-text", "--title", title, "--text", body,
                           f"--timeout={ASK_SECONDS}"])
    if kind == "kdialog":
        return _run_asker([_system_tool("kdialog") or "/usr/bin/kdialog", "--title", title, "--password", body])
    return None


_MAC_CONFIRM = [
    "on run argv",
    'set r to display dialog (item 2 of argv) with title (item 1 of argv) '
    'buttons {"Cancel", "Allow"} default button "Cancel" cancel button "Cancel" '
    f"giving up after {ASK_SECONDS}",
    "if gave up of r then error number -128",
    'return "yes"',
    "end run",
]

_WIN_CONFIRM = r"""
Add-Type -AssemblyName System.Windows.Forms
$r = [Windows.Forms.MessageBox]::Show('__BODY__', '__TITLE__', 'OKCancel', 'Question', 'Button2')
if ($r -eq 'OK') { exit 0 } else { exit 1 }
"""


def _ps_quoted(s: str) -> str:
    """Text for inside a single-quoted PowerShell string."""
    return s.replace("'", "''").replace("\n", "' + [char]10 + '")


def _powershell(script: str) -> list:
    import base64  # noqa: PLC0415
    exe = _system_tool("powershell") or "powershell.exe"
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return [exe, "-NoProfile", "-NonInteractive", "-STA", "-EncodedCommand", encoded]


def _confirm_window(kind: str, title: str, body: str) -> bool:
    """True when the person pressed Allow. Cancel is the default button."""
    if kind == "mac":
        cmd = [_system_tool("osascript") or "/usr/bin/osascript"]
        for line in _MAC_CONFIRM:
            cmd += ["-e", line]
        return _run_asker(cmd + [title, body]) is not None
    if kind == "windows":
        script = _WIN_CONFIRM.replace("__TITLE__", _ps_quoted(title)).replace("__BODY__", _ps_quoted(body))
        return _run_asker(_powershell(script)) is not None
    if kind == "zenity":
        return _run_asker([_system_tool("zenity") or "/usr/bin/zenity", "--question", "--default-cancel", "--title", title, "--text", body,
                           f"--timeout={ASK_SECONDS}"]) is not None
    if kind == "kdialog":
        return _run_asker([_system_tool("kdialog") or "/usr/bin/kdialog", "--title", title, "--yesno", body]) is not None
    return False


def _where_to_ask(terminal: bool) -> str:
    """'terminal', or the kind of window to show. Raises NeedsPerson when there
    is nowhere a person can answer."""
    # An agent's shell can have a terminal nobody types into: asking there hangs.
    in_agent = bool(os.environ.get("CLAUDECODE") or os.environ.get("CODEX_SANDBOX"))
    tty = sys.stdin.isatty()
    if terminal or (tty and not in_agent):
        if not tty:
            raise NeedsPerson("this shell has no terminal to type into")
        return "terminal"
    kind = window_kind()
    if kind:
        return kind
    raise NeedsPerson("this machine has no window to ask in")


def ask_confirm(body: str, terminal: bool) -> bool:
    """The person's yes, asked where ask_value would ask. Raises NeedsPerson
    when there is nowhere to ask."""
    where = _where_to_ask(terminal)
    if where != "terminal":
        return _confirm_window(where, TITLE, body)
    try:
        return input(f"{TITLE}: {' '.join(body.split())} [y/N] ").strip().lower() in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        return False


def _ask_terminal(title: str, body: str) -> str | None:
    """The whole question, as the window shows it: the places the value goes
    to are on its later lines, and the person checks them in either."""
    lines = [x.strip() for x in body.splitlines() if x.strip()]
    try:
        for extra in lines[1:]:
            print(f"{title}: {extra}", file=sys.stderr, flush=True)
        return getpass.getpass(f"{title}: {lines[0]} (typing is hidden) ")
    except (EOFError, KeyboardInterrupt):
        return None


class NeedsPerson(Exception):
    """No window and no terminal: the person has to run a command themselves."""


def ask_value(name: str, facts: dict, dest, terminal: bool, removed=None, forced=None) -> str | None:
    """The value, asked for where the person can type it unseen. None when
    they cancelled. Raises NeedsPerson when there is nowhere to ask."""
    title, body = _prompt_text(name, facts, dest, removed, forced)
    where = _where_to_ask(terminal)
    if where == "terminal":
        return _ask_terminal(title, body)
    return _ask_window(where, title, body)


def _checked_value(raw: str | None) -> str:
    if raw is None:
        raise VaultError("cancelled; nothing was saved")
    value = raw.strip()
    if not value:
        raise VaultError("the value was empty; nothing was saved")
    if len(value) > MAX_VALUE:
        raise VaultError("the value is over 64 KB; nothing was saved")
    _quote(value)                   # refused here, before anything is written
    return value


# --- the index ------------------------------------------------------------------

_FACT_LISTS = ("hosts", "used_by", "projects")
_FACT_TEXT = ("service", "env", "note", "expires")
_ENTRY_TEXT = (*_FACT_TEXT, "added", "replaced", "file", "fingerprint", "id", "shared_id")
_ENTRY_LISTS = (*_FACT_LISTS, "linked", "behind")


def _load_index(path: Path) -> dict:
    """The index, with each entry cut down to the fields the vault writes, of
    the types it writes them in. The index is a file an agent can edit: a
    number where a list of text belongs is dropped here, so no later command
    fails on it or prints it."""
    text = _read(path)
    if not text.strip():
        return {"version": 1, "keys": {}}
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):  # RecursionError: nested past what the reader allows
        raise VaultError(f"{path} is not valid JSON; fix or remove it") from None
    if not isinstance(data, dict) or not isinstance(data.get("keys"), dict):
        raise VaultError(f"{path} is not a vault index; fix or remove it")
    keys = {}
    for name, raw in data["keys"].items():
        if not (isinstance(name, str) and NAME.fullmatch(name) and isinstance(raw, dict)):
            continue
        entry: dict = {}
        for k in _ENTRY_TEXT:
            if isinstance(raw.get(k), str):
                entry[k] = raw[k]
        for k in _ENTRY_LISTS:
            if isinstance(raw.get(k), list):
                items = [x for x in raw[k] if isinstance(x, str)][:LIST_CAP]
                if items:
                    entry[k] = items
        if isinstance(raw.get("length"), int) and not isinstance(raw["length"], bool) and raw["length"] > 0:
            entry["length"] = raw["length"]
        if isinstance(raw.get("shared"), bool):
            entry["shared"] = raw["shared"]
        keys[name] = entry
    return {"version": 1, "keys": keys}


def _save_index(path: Path, data: dict) -> None:
    _write(path, json.dumps(data, indent=2, sort_keys=True) + "\n", private=False)


def _save_entry(path: Path, name: str, entry: dict | None) -> None:
    """Save one key's record into the index as it is NOW. A person has minutes to
    answer the window, and an index read before it was saved back whole after:
    a key another run had saved in between lost its record, and in the shared
    index that record is who still holds an old value (v3.15.10).

    There is no lock: two commands whose answers arrive within the same few
    milliseconds can still lose one of the two records. The values are not in it."""
    data = _load_index(path)
    if entry is None:
        data["keys"].pop(name, None)
    else:
        data["keys"][name] = entry
    _save_index(path, data)


def _refuse_if_changed(path: Path, name: str, was: dict | None) -> None:
    """What a person answered was checked against this key's record as it stood
    before the window opened. With another one there now, they agreed to
    something else."""
    if _load_index(path)["keys"].get(name) != was:
        raise VaultError(f"{name} was changed by another vault command while the window was open; "
                         "nothing was changed. Run this again")


def _apply_facts(entry: dict, facts: dict) -> dict:
    for k in _FACT_TEXT:
        if facts.get(k):
            entry[k] = _clean(facts[k])
    for k in _FACT_LISTS:
        have = [x for x in entry.get(k, []) if isinstance(x, str)]
        for x in facts.get(k) or []:
            x = _clean(x)
            if x and x not in have:
                have.append(x)
        for x in facts.get("un" + k) or []:
            have = [h for h in have if h != _clean(x)]
        if have:
            entry[k] = have[:LIST_CAP]
        else:
            entry.pop(k, None)
    return entry


def _facts(args) -> dict:
    out = {k: getattr(args, k, None) for k in _FACT_TEXT}
    for k in ("hosts", "used_by", "projects"):
        out[k] = getattr(args, k, None) or []
        out["un" + k] = getattr(args, "un" + k, None) or []
    if out.get("expires"):
        try:
            _dt.date.fromisoformat(out["expires"])
        except ValueError:
            raise VaultError("--expires takes a date as YYYY-MM-DD") from None
    return out


# --- the project ----------------------------------------------------------------

def value_file(root: Path, name: str | None) -> Path:
    """The project's dotenv file a value goes to: `.env`, or `.env.<suffix>`
    that is not an example file. Any other name would be a file the guard and
    the read-deny rules do not protect."""
    rel = name or DEFAULT_FILE
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts:
        raise VaultError("--file names a dotenv file inside the project, such as .env.local")
    if not VALUE_FILE.fullmatch(p.name) or p.name.split(".")[-1].lower() in EXAMPLE_SUFFIXES:
        raise VaultError("--file must be .env or .env.<suffix> (not an example file), so the "
                         "rules that keep the agent out of it cover it")
    path = root / p
    try:
        path.parent.resolve().relative_to(root.resolve())
    except ValueError:
        raise VaultError("--file leads outside the project") from None
    return path


def _git(root: Path, *args: str) -> subprocess.CompletedProcess | None:
    if not shutil.which("git"):
        return None
    try:
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _git_state(root: Path, path: Path) -> str:
    """'tracked', 'ignored', 'exposed' (Git would offer to commit it) or
    'no-git'."""
    rel = path.relative_to(root).as_posix()
    inside = _git(root, "rev-parse", "--is-inside-work-tree")
    if inside is None or inside.returncode != 0:
        return "no-git"
    tracked = _git(root, "ls-files", "--error-unmatch", "--", rel)
    if tracked is not None and tracked.returncode == 0:
        return "tracked"
    ignored = _git(root, "check-ignore", "-q", "--", rel)
    return "ignored" if ignored is not None and ignored.returncode == 0 else "exposed"


def _refuse_tracked(root: Path, path: Path) -> None:
    """Checked before the person is asked: a key saved to a file Git tracks
    would be in the history."""
    if _git_state(root, path) == "tracked":
        rel = path.relative_to(root).as_posix()
        raise VaultError(f"{rel} is committed to Git, so a key saved there would be in the history. "
                         f"Untrack it first (git rm --cached {rel}) or use --file .env.local")


def _keep_out_of_git(root: Path, path: Path) -> str | None:
    """Add a value file nothing ignores yet to .gitignore. The note to print,
    or None."""
    _refuse_tracked(root, path)
    if _git_state(root, path) != "exposed":
        return None
    rel = path.relative_to(root).as_posix()
    gi = root / ".gitignore"
    text = _read(gi)
    _write(gi, (text.rstrip("\n") + "\n" if text.strip() else "") + rel + "\n", private=False)
    return f"added {rel} to .gitignore"


def _report(name: str, value: str, where: str) -> str:
    fp = _fingerprint(value)
    return (f"saved {name} to {where}: {len(value)} characters"
            + (f", fingerprint {fp}" if fp else " (too short for a fingerprint)"))


def _save_in_project(root: Path, path: Path, name: str, value: str) -> list[str]:
    notes = []
    note = _keep_out_of_git(root, path)
    if note:
        notes.append(note)
    _write(path, with_value(_dotenv(path), name, value), private=True)
    if value_of(_dotenv(path), name) != value:
        raise VaultError(f"{name} could not be read back from {path.name} after it was saved")
    return notes


def _value_files(root: Path) -> list[Path]:
    """The project's own dotenv files at its top: `.env` and `.env.<suffix>`,
    example files left out."""
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return []
    return [root / n for n in names
            if VALUE_FILE.fullmatch(n) and n.split(".")[-1].lower() not in EXAMPLE_SUFFIXES]


def _holders(root: Path, name: str, skip: tuple = ()) -> list[Path]:
    """The project's dotenv files that set `name`. A file the vault cannot
    read the way every reader does is left out."""
    out = []
    for path in _value_files(root):
        if path in skip:
            continue
        try:
            if name in names_in(_dotenv(path)):
                out.append(path)
        except (OSError, VaultError):
            continue
    return out


def _rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _target_file(root: Path, args, entry: dict | None, name: str, existing: bool) -> Path:
    """Where a value goes: the file `--file` names; else the file the index
    records; else, for a key that exists, the one file that sets it; else
    `.env`. A replace by name alone used to pick `.env` whatever the index
    said, which left the old value where the program reads it."""
    if getattr(args, "file", None):
        return value_file(root, args.file)
    if entry and entry.get("file"):
        return value_file(root, entry["file"])
    if existing:
        holders = _holders(root, name)
        if len(holders) > 1:
            raise VaultError(f"{name} is set in {_places([_rel(root, h) for h in holders])}; "
                             "say which one with --file")
        if holders:
            return holders[0]
    return value_file(root, None)


# A shared key is one entry of the shared index, with an id made when the key
# is first shared. A project is using it when both sides say so: the shared
# index lists the project, and the project's own index marks the key shared
# with that id. A project that forgot the key, or saved its own under the
# same name, is no longer using it, whatever the list says.

def _uses(entry: dict | None, sentry: dict | None, folder: Path) -> bool:
    """True when the project in `folder` is using this shared key: its own
    index marks the key shared with the key's id. An entry written by v3.15.0
    to v3.15.2 has no id; that project is using the key when the shared index
    lists it."""
    if not entry or not sentry or not entry.get("shared"):
        return False
    if entry.get("shared_id"):
        return entry["shared_id"] == sentry.get("id")
    return any(_same_folder(p, folder) for p in sentry.get("linked", []))


def _same_folder(a: str, b: Path) -> bool:
    try:
        return Path(a).resolve() == b.resolve()
    except OSError:
        return False


def _link_project(entry: dict, root: Path) -> None:
    have = [p for p in entry.get("linked", []) if not _same_folder(p, root)]
    entry["linked"] = (have + [str(root)])[:LIST_CAP]


def _not_behind(entry: dict, folder) -> None:
    left = [p for p in entry.get("behind", []) if not _same_folder(p, Path(folder))]
    if left:
        entry["behind"] = left
    else:
        entry.pop("behind", None)


def _unlink_project(name: str, root: Path) -> None:
    """Take a project off a shared key's lists: it forgot the key."""
    sidx = _load_index(shared_index())
    sentry = sidx["keys"].get(name)
    if not sentry:
        return
    linked = [p for p in sentry.get("linked", []) if not _same_folder(p, root)]
    if linked:
        sentry["linked"] = linked
    else:
        sentry.pop("linked", None)
    _not_behind(sentry, root)
    _save_index(shared_index(), sidx)


def _preflight(name: str, sentry: dict, root: Path, old_shared: str | None) -> tuple[list, list]:
    """The other projects a replaced shared key will be written to, checked
    before the person is asked. Returns (targets, left): a target is
    (listed path, project, its dotenv file); a project left alone is (listed
    path, state, what to tell the person), its state one of
    gone, own (no longer using the key), differs, blocked."""
    behind = sentry.get("behind", [])
    targets, left = [], []
    for listed in sentry.get("linked", []):
        other = Path(listed)
        if _same_folder(listed, root):
            continue
        try:
            if not other.is_dir():
                # Moved, or on a drive that is not mounted: it may come back
                # holding the old value, so it stays listed and on record.
                left.append((listed, "gone",
                             "the folder is not there now; it stays listed as not yet updated. "
                             f"If the project is gone for good: ./manage.sh vault link {name} "
                             f"--shared --unlink-project {shlex.quote(listed)}"))
                continue
            oentry = _load_index(other / INDEX)["keys"].get(name)
            if not _uses(oentry, sentry, other):
                left.append((listed, "own", f"holds its own {name}; left alone and taken off the list"))
                continue
            opath = value_file(other, oentry.get("file"))
            otext = _dotenv(opath)
            if name not in names_in(otext):
                left.append((listed, "own", f"has no {name} in {opath.name} now; left alone and "
                             "taken off the list"))
                continue
            _refuse_tracked(other, opath)
            if listed not in behind and (old_shared is None or value_of(otext, name) != old_shared):
                left.append((listed, "differs", "holds a value that is not the shared one; left alone"))
                continue
            targets.append((listed, other, opath))
        except (OSError, VaultError) as e:
            left.append((listed, "blocked", f"not updated ({e})"))
    return targets, left


def _update_other_project(other: Path, opath: Path, name: str, value: str, fp, sentry: dict) -> str | None:
    """Write a replaced shared key into another project that uses it. None
    when the project and its index hold the new value, else what to tell the
    person."""
    wrote = False
    try:
        # Checked again here: the person may have taken minutes to answer, and
        # a project that forgot the key meanwhile, or took another, is not
        # given this one.
        oidx = _load_index(other / INDEX)
        if not _uses(oidx["keys"].get(name), sentry, other):
            return "not updated (it no longer uses the shared key)"
        otext = _dotenv(opath)
        if name not in names_in(otext):
            return f"not updated (it has no {name} in {opath.name} now)"
        _write(opath, with_value(otext, name, value), private=True)
        if value_of(_dotenv(opath), name) != value:
            return "not updated (the value could not be read back)"
        wrote = True
        entry = oidx["keys"].setdefault(name, {"added": _today()})
        entry.update(length=len(value), fingerprint=fp, replaced=_today(), shared=True,
                     shared_id=sentry["id"])
        if not fp:
            entry.pop("fingerprint", None)
        _save_index(other / INDEX, oidx)
        return None
    except (OSError, VaultError) as e:
        if wrote:
            return f"holds the new value, but its index could not be updated ({e}); it stays " \
                   "recorded as not yet updated"
        return f"not updated ({e})"


# --- commands -------------------------------------------------------------------

def cmd_add(args, replacing: bool) -> int:
    root = project_root()
    name = args.name
    verb = "replace" if replacing else "add"
    facts = _facts(args)
    index_path = root / INDEX
    entry = _load_index(index_path)["keys"].get(name)
    asked_about = copy.deepcopy(entry)
    path = _target_file(root, args, entry, name, replacing)
    in_file = name in names_in(_dotenv(path))      # a file no reader agrees on is refused here
    elsewhere = _holders(root, name, skip=(path,))
    # A move: the index records one file and --file names another. The old
    # copy is removed once the new one is read back, and the window says so.
    old = None
    if entry and entry.get("file"):
        recorded = value_file(root, entry["file"])
        if recorded != path and recorded in elsewhere:
            old = recorded
    shared_now = bool(entry and entry.get("shared"))
    shared = args.shared or shared_now
    sentry = shared_about = None
    targets, left = [], []
    if shared:
        sentry = _load_index(shared_index())["keys"].get(name)
        shared_about = copy.deepcopy(sentry)
        store_text = _dotenv(shared_values())
        try:
            old_shared = value_of(store_text, name)
        except VaultError:
            old_shared = None       # unreadable: no project can be shown to hold it
        in_store = name in names_in(store_text) or bool(sentry and sentry.get("length"))
        if in_store and not _uses(entry, sentry, root):
            if shared_now:
                return _fail(f"this project's {name} came from a shared key that has since been "
                             f"removed and saved again. To take the current one: ./manage.sh vault "
                             f"use {name}. To keep a key of this project's own: ./manage.sh vault "
                             f"forget {name}, then add it")
            return _fail(f"{name} is already in the shared store. To put that key into this "
                         f"project: ./manage.sh vault use {name}. To keep a key of this project's "
                         f"own, {verb} it without --shared")
        if replacing and sentry:
            # Written into every other project that is using it. The list is a
            # file the agent can edit, so each project is checked from its own
            # side, and the window names each place before anything is pasted.
            targets, left = _preflight(name, sentry, root, old_shared)
    if replacing and entry is None and not in_file and not elsewhere:
        return _fail(f"{name} is not in the vault; use add")
    if not replacing and (in_file or elsewhere or (entry is not None and entry.get("length"))):
        return _fail(f"{name} is already saved; use replace to change its value")
    _refuse_tracked(root, path)
    places = [path] + ([shared_values()] if shared else []) + [t[2] for t in targets]
    if len(places) > MAX_PLACES:
        return _fail(f"{name} would be written to {len(places)} places, more than a window can "
                     "list for the person to check; use it in fewer projects")
    try:
        # A project recorded as behind is written whatever it holds: the
        # person is told which, since the value there is not checked.
        forced = [t[2] for t in targets if t[0] in ((sentry or {}).get("behind") or [])]
        value = _checked_value(ask_value(name, facts, places, args.terminal, old, forced))
    except NeedsPerson as why:
        return _needs_person(args, verb, str(why))
    _refuse_if_changed(index_path, name, asked_about)
    if shared:
        _refuse_if_changed(shared_index(), name, shared_about)
    fp = _fingerprint(value)        # before anything is saved: it may fail
    if shared:
        # The store first, with everyone who is about to be written recorded
        # as behind: if this stops half way, the record says who holds the old
        # value, and `use` in that project brings it up to date.
        _private_dir(shared_values().parent)
        before = copy.deepcopy(sentry)
        sentry = sentry or {"added": _today()}
        sentry.setdefault("id", secrets.token_hex(8))
        _apply_facts(sentry, facts)
        dropped = [x[0] for x in left if x[1] == "own"]
        sentry["linked"] = [p for p in sentry.get("linked", []) if p not in dropped]
        _link_project(sentry, root)
        sentry["behind"] = ([str(root)] + [t[0] for t in targets]
                            + [x[0] for x in left if x[1] in ("blocked", "gone")])[:LIST_CAP]
        sentry.update(length=len(value), replaced=_today())
        if fp:
            sentry["fingerprint"] = fp
        else:
            sentry.pop("fingerprint", None)
        # The record first, then the value: once the store holds the new
        # value, whoever holds the old one is already on record.
        _save_entry(shared_index(), name, sentry)
        try:
            _write(shared_values(), with_value(_dotenv(shared_values()), name, value), private=True)
        except (OSError, VaultError):
            # Nothing holds the new value. The record goes back to what it
            # was, so nobody is listed as behind a value that was never saved.
            _save_entry(shared_index(), name, before)
            raise
    try:
        return _after_the_store(args, root, path, old, entry, sentry, targets, left,
                                value, fp, facts, shared)
    except (OSError, VaultError) as e:
        if not shared:
            raise
        return _fail(f"the shared store now holds the new {name}, and the change stopped before "
                     f"every project had it: {e}. The shared index records who is not yet "
                     f"updated (./manage.sh vault list --shared). Once the cause is fixed, the "
                     f"person runs in each: ./manage.sh vault use {name}", PARTIAL)


def _after_the_store(args, root: Path, path: Path, old, entry, sentry,
                     targets: list, left: list, value: str, fp, facts: dict, shared: bool) -> int:
    """The rest of an add or replace: this project's file and index, then each
    other project. For a shared key the store already holds the new value, so
    a failure in here is a partial outcome and the caller says so."""
    name = args.name
    index_path = root / INDEX
    notes: list[str] = []
    notes += _save_in_project(root, path, name, value)
    stale = None
    if old is not None:
        try:
            _write(old, with_value(_dotenv(old), name, None), private=True)
            notes.append(f"removed the copy in {_rel(root, old)}")
        except (OSError, VaultError) as e:
            stale = (f"{name} was saved to {_rel(root, path)}, and the old copy in "
                     f"{_rel(root, old)} could not be removed ({e}). Remove it with: "
                     f"./manage.sh vault forget {name} --file {_rel(root, old)}")
    entry = entry or {"added": _today()}
    _apply_facts(entry, facts)
    entry.update(length=len(value), file=_rel(root, path), shared=shared, replaced=_today())
    if fp:
        entry["fingerprint"] = fp
    else:
        entry.pop("fingerprint", None)
    if shared:
        entry["shared_id"] = sentry["id"]
    else:
        entry.pop("shared_id", None)
    try:
        _save_entry(index_path, name, entry)
    except (OSError, VaultError) as e:
        if shared:
            raise
        # The value IS saved. "Nothing was changed" is true of the index alone,
        # and a second `add` would then refuse the key as already there.
        cause = str(e).removesuffix("; nothing was changed")
        return _fail(f"{name} is saved in {_rel(root, path)}, but its record was not: {cause}. "
                     "Once that is fixed, the person records it by saving the same value again, "
                     f"in their own terminal:\n  {_retry_command(args, 'replace')}", PARTIAL)
    if shared:
        _not_behind(sentry, root)
        _save_entry(shared_index(), name, sentry)
        for listed, other, opath in targets:
            why = _update_other_project(other, opath, name, value, fp, sentry)
            if why is None:
                _not_behind(sentry, other)
                _save_entry(shared_index(), name, sentry)
                notes.append(f"{listed}: updated")
            else:
                notes.append(f"{listed}: {why}")
        notes += [f"{listed}: {text}" for listed, _, text in left]
    _say(_report(name, value, _rel(root, path) + (" and the shared store" if shared else "")))
    for n in notes:
        _say("  " + n)
    for other_file in _holders(root, name, skip=(path,)):
        if stale is None or other_file != old:
            _say(f"  {name} is also set in {_rel(root, other_file)}, which was not changed")
    partial = shared and bool(sentry.get("behind") or any(x[1] == "differs" for x in left))
    if stale:
        _fail(stale)
        if not partial:
            return 1
    if partial:
        return _fail(f"{name} is not the same everywhere now: a project above was not updated or "
                     f"was left alone. To bring one up to date, the person runs in it: "
                     f"./manage.sh vault use {name}", PARTIAL)
    return 0


def _retry_command(args, verb: str) -> str:
    """The command the person runs themselves, with what the agent asked for:
    the file, the shared flag and the facts were dropped from it before."""
    parts = ["./manage.sh", "vault", verb, args.name]
    if getattr(args, "file", None):
        parts += ["--file", _clean(args.file)]
    if getattr(args, "shared", False):
        parts.append("--shared")
    for flag, key in (("--service", "service"), ("--env", "env"), ("--expires", "expires"),
                      ("--note", "note")):
        if getattr(args, key, None):
            parts += [flag, _clean(getattr(args, key))]
    for flag, key in (("--host", "hosts"), ("--used-by", "used_by"), ("--project", "projects")):
        for item in getattr(args, key, None) or []:
            parts += [flag, _clean(item)]
    return " ".join(shlex.quote(x) for x in [*parts, "--terminal"])


def _needs_person(args, verb: str, why: str) -> int:
    if os.environ.get("CLAUDE_CODE_REMOTE") == "true":
        _say(f"vault: {why}. This is a cloud session: a key used with one website is best saved in "
             "the cloud environment's settings as a network secret (the agent can open that form); "
             f"record what it is for with: ./manage.sh vault link {args.name} --service ... --host ...")
    else:
        _say(f"vault: {why}. Ask the person to run this in their own terminal "
             f"(the typing is hidden):\n  {_retry_command(args, verb)}")
    return NEEDS_PERSON


def cmd_use(args) -> int:
    root = project_root()
    name = args.name
    value = value_of(_dotenv(shared_values()), name)
    if value is None:
        return _fail(f"{name} is not in the shared store; add it with: vault add {name} --shared")
    entry = _load_index(root / INDEX)["keys"].get(name)
    asked_about = copy.deepcopy(entry)
    path = _target_file(root, args, entry, name, True)
    _refuse_tracked(root, path)
    replaces = name in names_in(_dotenv(path))
    # No value is typed here, so the person's yes is what keeps an agent from
    # copying a shared key into a folder it can read.
    try:
        allowed = ask_confirm(f"Put the shared key {name} into {_places([path])}?"
                              + (f" It replaces the value {name} has there now." if replaces else "")
                              + "\n\nThe agent does not see its value.", args.terminal)
    except NeedsPerson as why:
        return _needs_person(args, "use", str(why))
    if not allowed:
        return _fail("cancelled; nothing was saved")
    _refuse_if_changed(root / INDEX, name, asked_about)
    # The value was read before the window opened. A replace that ended meanwhile
    # wrote every project it knew of, and this one would take the old key and be
    # recorded as up to date.
    if value_of(_dotenv(shared_values()), name) != value:
        raise VaultError(f"the shared {name} was changed by another vault command while the "
                         "window was open; nothing was changed. Run this again")
    fp = _fingerprint(value)
    sidx = _load_index(shared_index())      # before anything is written: it may fail
    notes = _save_in_project(root, path, name, value)
    sentry = sidx["keys"].setdefault(name, {"added": _today()})
    sentry.setdefault("id", secrets.token_hex(8))
    _link_project(sentry, root)
    _not_behind(sentry, root)
    _save_entry(shared_index(), name, sentry)
    entry = entry or {"added": _today()}
    _apply_facts(entry, {**{k: sentry.get(k) for k in _FACT_TEXT},
                         "hosts": sentry.get("hosts", []), "used_by": sentry.get("used_by", [])})
    entry.update(length=len(value), file=_rel(root, path), shared=True, shared_id=sentry["id"],
                 replaced=sentry.get("replaced", _today()))
    if fp:
        entry["fingerprint"] = fp
    else:
        entry.pop("fingerprint", None)
    _save_entry(root / INDEX, name, entry)
    _say(_report(name, value, _rel(root, path) + " from the shared store"))
    for n in notes:
        _say("  " + n)
    return 0


def cmd_link(args) -> int:
    root = project_root()
    facts = _facts(args)
    target = shared_index() if args.shared else root / INDEX
    index = _load_index(target)
    entry = index["keys"].setdefault(args.name, {"added": _today()})
    _apply_facts(entry, facts)
    if args.shared:
        # A project named to be unlinked also leaves the lists a replace reads:
        # the way to say a folder that is gone will not come back.
        for gone in facts.get("unprojects") or []:
            for key in ("linked", "behind"):
                left = [x for x in entry.get(key, []) if not _same_folder(x, Path(gone))]
                if left:
                    entry[key] = left
                else:
                    entry.pop(key, None)
    _save_index(target, index)
    _say(f"recorded facts for {args.name}" + (" in the shared index" if args.shared else ""))
    return 0


def _entries(root: Path, shared: bool) -> tuple[dict, list[str], list[str], set]:
    """(index entries, names saved in the value files, what could not be read
    the way every reader does, the files that left unread). A file the vault
    refuses is reported and nothing is taken from it: read line by line, a
    line of a secret that spans lines would be printed as a key's name."""
    problems: list[str] = []
    unread: set = set()

    def names(path: Path, rel: str) -> list[str]:
        try:
            return names_in(_dotenv(path))
        except VaultError as e:
            problems.append(str(e))
            unread.add(rel)
            return []

    if shared:
        return (_load_index(shared_index())["keys"], names(shared_values(), DEFAULT_FILE),
                problems, unread)
    index = _load_index(root / INDEX)["keys"]
    files = {e.get("file", DEFAULT_FILE) for e in index.values()} | {DEFAULT_FILE}
    saved: list[str] = []
    for rel in sorted(files):
        try:
            saved += names(value_file(root, rel), rel)
        except VaultError:
            continue
    return index, saved, problems, unread


def cmd_list(args) -> int:
    root = project_root()
    index, saved, problems, unread = _entries(root, args.shared)
    for problem in problems:
        print(f"vault: note: {problem}", file=sys.stderr, flush=True)
    names = sorted(set(index) | set(saved))
    rows = []
    for n in names:
        e = index.get(n, {}) if isinstance(index.get(n), dict) else {}
        row = {"name": n, "saved": n in saved, **{k: e[k] for k in sorted(e)}}
        if n not in saved and e.get("file", DEFAULT_FILE) in unread:
            row["unread"] = True        # its file could not be read: saved or not is not known
        rows.append(row)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        _say("the vault is empty" + (" (shared store)" if args.shared else ""))
        return 0
    for r in rows:
        facts = []
        for k in ("service", "env"):
            if r.get(k):
                facts.append(r[k])
        state = "saved" if r["saved"] else "CANNOT TELL" if r.get("unread") else "NOT SAVED"
        line = f"{r['name']}: {state}"
        if facts:
            line += " | " + ", ".join(facts)
        if r.get("length"):
            line += f" | {r['length']} chars" + (f", fp {r['fingerprint']}" if r.get("fingerprint") else "")
        for k, label in (("hosts", "sent to"), ("used_by", "used by"), ("projects", "projects")):
            if r.get(k):
                line += f" | {label} " + ", ".join(r[k])
        if r.get("expires"):
            line += f" | expires {r['expires']}"
        if r.get("shared") and not args.shared:
            line += " | shared"
        if r.get("behind"):
            line += " | not yet updated in " + ", ".join(r["behind"])
        if r.get("note"):
            line += f" | note: {r['note']}"
        _say(line)
    return 0


_ACCESS = re.compile(
    r"process\.env\.([A-Z_][A-Z0-9_]*)|process\.env\[['\"]([A-Z_][A-Z0-9_]*)"
    r"|getenv\(\s*['\"]([A-Z_][A-Z0-9_]*)|environ(?:\.get\(|\[)\s*['\"]([A-Z_][A-Z0-9_]*)"
    r"|ENV\[['\"]([A-Z_][A-Z0-9_]*)|import\.meta\.env\.([A-Z_][A-Z0-9_]*)"
    r"|Deno\.env\.get\(['\"]([A-Z_][A-Z0-9_]*)|env::var\(\"([A-Z_][A-Z0-9_]*)")


def _code_files(root: Path) -> list[Path]:
    """The project's files to search: Git's list (tracked and untracked, not
    ignored) or, outside Git, a walk that skips dependency folders. Dotenv
    files and the vault's own index are left out."""
    listed = _git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    if listed is not None and listed.returncode == 0:
        rels = [r for r in listed.stdout.decode("utf-8", "replace").split("\0") if r]
    else:
        rels = []
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if x not in (".git", "node_modules", ".venv", "venv", "__pycache__")]
            rels += [os.path.relpath(os.path.join(d, f), root) for f in files]
            if len(rels) > 20000:
                break
    out = []
    for r in rels[:20000]:
        p = Path(r)
        if p.name.startswith(".env") or p.as_posix() == INDEX.as_posix():
            continue
        out.append(root / p)
    return out


def _lines_naming(path: Path, word: re.Pattern) -> list[int]:
    try:
        if not _plain_file(path) or path.stat().st_size > MAX_FILE:
            return []
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [i for i, line in enumerate(text.splitlines(), 1) if word.search(line)]


def cmd_where(args) -> int:
    root = project_root()
    word = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(args.name) + r"(?![A-Za-z0-9_])")
    hits = 0
    for p in _code_files(root):
        for n in _lines_naming(p, word)[:20]:
            _say(f"{p.relative_to(root).as_posix()}:{n}")
            hits += 1
    if not hits:
        _say(f"no file names {args.name}")
    return 0


def cmd_check(args) -> int:
    root = project_root()
    index, saved, problems, unread = _entries(root, False)
    expected: set[str] = set()
    for suffix in EXAMPLE_SUFFIXES:
        example = root / f".env.{suffix}"
        try:
            expected |= set(names_in(_dotenv(example)) if _plain_file(example) else [])
        except VaultError as e:
            problems.append(str(e))
    for problem in problems:
        print(f"vault: note: {problem}", file=sys.stderr, flush=True)
    in_code: set[str] = set()
    for p in _code_files(root):
        if p.suffix.lower() not in (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rb", ".go",
                                    ".rs", ".php", ".java", ".kt", ".cs", ".swift", ".sh", ".svelte", ".vue"):
            continue
        try:
            if not _plain_file(p) or p.stat().st_size > MAX_FILE:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in _ACCESS.finditer(text):
            in_code.add(next(g for g in m.groups() if g))
    names = sorted(expected | set(saved) | set(index) | in_code)
    if not names:
        _say("no keys found: no example file, no saved key, nothing in the code reads one")
        return 0
    missing = []
    for n in names:
        marks = [("example" if n in expected else "-"), ("saved" if n in saved else "NOT SAVED"),
                 ("recorded" if n in index else "-"), ("read in code" if n in in_code else "-")]
        _say(f"{n}: " + " | ".join(marks))
        if (n in expected or n in in_code) and n not in saved:
            missing.append(n)
    if missing:
        _say("missing: " + ", ".join(missing) + "  (save each with: ./manage.sh vault add NAME)"
             + ("; a file above could not be read, so one of these may be in it" if unread else ""))
        return 1
    return 0


def _gives_code(arg: str, flags: set) -> bool:
    """True when one argument is one of the flags, alone or in a cluster of
    short options (`-c`, `-Ic`, `--eval=...`)."""
    for f in flags:
        if arg == f or (f.startswith("--") and arg.startswith(f + "=")):
            return True
        if len(f) == 2 and f[0] == "-" and re.fullmatch(r"-[A-Za-z]*" + re.escape(f[1]) + r".*", arg):
            return True
    return False


def _refuse_run(cmd: list[str]) -> str | None:
    """Why `run` will not start this command, or None. A tripwire like the
    shell guard: a program it does not list can still print or send a key."""
    if not cmd:
        return "give the command after --"
    word = re.sub(r"\.exe$", "", os.path.basename(cmd[0]).lower())
    base = re.sub(r"[0-9.]+$", "", word) or word
    if word in _SHELLS or base in _SHELLS:
        return f"run does not start {word}: a shell or a printer can turn a key into text the mask misses"
    for w in (word, base):
        if w in _INLINE_CODE:
            flags = _INLINE_CODE[w]
            if not flags:
                return f"run does not start {w}: its program is on the command line"
            if any(_gives_code(a, flags) for a in cmd[1:]):
                return f"run does not start {w} with code on its command line; put the code in a file"
            break
    if (word in _READS_STDIN or base in _READS_STDIN) and (
            "-" in cmd[1:] or not any(not a.startswith("-") for a in cmd[1:])):
        return f"run does not start {word} reading its program from stdin; put the code in a file"
    return None


def _printed_forms(value: str) -> set:
    """The bytes a value is likely to be printed as: itself, JSON-escaped,
    URL-encoded, and base64 at each of its three alignments (the characters
    that depend on bytes around it left off). Any other rewriting passes."""
    import base64  # noqa: PLC0415
    from urllib.parse import quote  # noqa: PLC0415
    raw = value.encode("utf-8")
    forms = {raw, json.dumps(value)[1:-1].encode("utf-8"), quote(value, safe="").encode("ascii")}
    for skip in range(3):
        enc = base64.b64encode(b"\0" * skip + raw).rstrip(b"=")
        head = (skip * 4 + 2) // 3 if skip else 0
        tail = {0: 0, 1: 1, 2: 1}[(skip + len(raw)) % 3] if (skip + len(raw)) % 3 else 0
        forms.add(enc[head:len(enc) - tail])
    return {f for f in forms if len(f) >= 4}


def cmd_run(args) -> int:
    root = project_root()
    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    why = _refuse_run(cmd)
    if why:
        return _fail(why, 2)
    names = [n for part in args.names.split(",") for n in [part.strip()] if n]
    bad = [n for n in names if not NAME.fullmatch(n)]
    if bad or not names:
        return _fail("give key names, separated by commas")
    index = _load_index(root / INDEX)["keys"]
    values = {}
    for n in names:
        rel = index.get(n, {}).get("file", DEFAULT_FILE) if isinstance(index.get(n), dict) else DEFAULT_FILE
        # The project's own file only: a shared key reaches a command after
        # the person put it into the project with `use`.
        v = value_of(_dotenv(value_file(root, rel)), n)
        if v is None:
            return _fail(f"{n} is not saved; add it with: ./manage.sh vault add {n}")
        values[n] = v
    env = {**os.environ, **values}
    masks = sorted(((form, f"[vault:{n}]".encode()) for n, v in values.items() if len(v) >= 4
                    for form in _printed_forms(v)), key=lambda x: -len(x[0]))
    try:
        proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as e:
        return _fail(f"could not start {cmd[0]}: {e.strerror}", 127)

    def pump(src, dst):
        for line in iter(src.readline, b""):
            for raw, tag in masks:
                line = line.replace(raw, tag)
            dst.buffer.write(line)
            dst.buffer.flush()

    threads = [threading.Thread(target=pump, args=(proc.stdout, sys.stdout), daemon=True),
               threading.Thread(target=pump, args=(proc.stderr, sys.stderr), daemon=True)]
    for t in threads:
        t.start()
    try:
        code = proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
        code = proc.wait()
    for t in threads:
        t.join(timeout=5)
    return code


def cmd_forget(args) -> int:
    """Deleting a value is the person's call: a window asks, with Cancel as
    the default. Nothing on the command line can answer for them. It deletes
    the copy on this machine: the service that issued the key still honours
    it until the key is cancelled there."""
    root = project_root()
    name = args.name
    was = _load_index(root / INDEX)["keys"].get(name)
    entry = copy.deepcopy(was) or {}
    if args.shared:
        # Read before the person is asked and before anything is deleted: an
        # index that cannot be read stops the command with the value in place.
        was = _load_index(shared_index())["keys"].get(name)
        if was is None and name not in names_in(_dotenv(shared_values())):
            return _fail(f"{name} is not in the shared store; nothing was deleted")
        where = "your shared store (projects that use it keep their copy)"
        path = None
    else:
        path = _target_file(root, args, entry, name, True)
        # The index entry goes with the copy it records; a copy in another
        # file, removed by --file, leaves the record of the first where it is.
        # Read before the person is asked: the index is a file an agent can
        # edit, and a `file` it cannot name stops the command here.
        recorded = value_file(root, entry["file"]) if entry.get("file") else path
        held = name in names_in(_dotenv(path))
        if not held and was is None:
            return _fail(f"{name} is not in the vault; nothing was deleted")
        where = _places([path])
    try:
        allowed = ask_confirm(f"Delete {name} from {where}?\n\nThis cannot be undone.", args.terminal)
    except NeedsPerson as why:
        return _needs_person(args, "forget", str(why))
    if not allowed:
        return _fail("cancelled; nothing was deleted")
    _refuse_if_changed(shared_index() if args.shared else root / INDEX, name, was)
    if args.shared:
        if shared_values().exists():
            _write(shared_values(), with_value(_dotenv(shared_values()), name, None), private=True)
        _save_entry(shared_index(), name, None)
        left = (was or {}).get("linked", [])
        _say(f"removed {name} from the shared store"
             + (f"; these projects keep their copy: {', '.join(left)}" if left else ""))
        return 0
    if held:
        _write(path, with_value(_dotenv(path), name, None), private=True)
        if name in names_in(_dotenv(path)):
            raise VaultError(f"{name} is still in {path.name} after the delete")
    done = (f"removed {name} from {_rel(root, path)}" if held
            else f"{name} had no value in {_rel(root, path)}; removed it")
    if recorded == path and was is not None:
        _save_entry(root / INDEX, name, None)
        done += " and the index" if held else " from the index"
        if entry.get("shared"):
            try:
                _unlink_project(name, root)     # a later replace elsewhere leaves this project alone
            except (OSError, VaultError) as e:
                done += f" (the shared key's list still names this project: {e})"
    _say(done)
    for other_file in _holders(root, name):
        _say(f"  {name} is still set in {_rel(root, other_file)}; to delete that copy too: "
             f"./manage.sh vault forget {name} --file {_rel(root, other_file)}")
    return 0


# --- the command line -------------------------------------------------------------

def _key(text: str) -> str:
    if not NAME.fullmatch(text):
        raise argparse.ArgumentTypeError("a key name is letters, digits and _, not starting with a digit")
    return text


def _add_facts(p: argparse.ArgumentParser, unlink: bool = False) -> None:
    p.add_argument("--service", help="the service the key belongs to (Stripe, OpenAI, ...)")
    p.add_argument("--env", help="test, live, staging, ...")
    p.add_argument("--host", dest="hosts", action="append", help="a website the key is sent to")
    p.add_argument("--used-by", dest="used_by", action="append", help="a feature or file that uses it")
    p.add_argument("--project", dest="projects", action="append", help="a project that uses it")
    p.add_argument("--expires", help="YYYY-MM-DD")
    p.add_argument("--note", help="anything else worth knowing (never the value)")
    if unlink:
        p.add_argument("--unlink-host", dest="unhosts", action="append")
        p.add_argument("--unlink-used-by", dest="unused_by", action="append")
        p.add_argument("--unlink-project", dest="unprojects", action="append")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="./manage.sh vault",
                                 description="Save keys without the agent seeing them.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for verb in ("add", "replace"):
        p = sub.add_parser(verb)
        p.add_argument("name", type=_key)
        _add_facts(p)
        p.add_argument("--file", help="the project's dotenv file (default: where the key is "
                                      "saved, else .env)")
        p.add_argument("--shared", action="store_true", help="also keep it in the home folder's store")
        p.add_argument("--terminal", action="store_true", help="ask in this terminal, not a window")
    p = sub.add_parser("use")
    p.add_argument("name", type=_key)
    p.add_argument("--file")
    p.add_argument("--terminal", action="store_true", help="ask in this terminal, not a window")
    p = sub.add_parser("link")
    p.add_argument("name", type=_key)
    _add_facts(p, unlink=True)
    p.add_argument("--shared", action="store_true", help="record the facts in the shared index")
    p = sub.add_parser("list")
    p.add_argument("--shared", action="store_true")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("where")
    p.add_argument("name", type=_key)
    sub.add_parser("check")
    p = sub.add_parser("run")
    p.add_argument("names")
    p.add_argument("command", nargs=argparse.REMAINDER)
    p = sub.add_parser("forget")
    p.add_argument("name", type=_key)
    p.add_argument("--shared", action="store_true")
    p.add_argument("--file", help="the dotenv file to delete it from (default: where it was saved)")
    p.add_argument("--terminal", action="store_true", help="ask in this terminal, not a window")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd in ("add", "replace"):
            return cmd_add(args, args.cmd == "replace")
        return {"use": cmd_use, "link": cmd_link, "list": cmd_list, "where": cmd_where,
                "check": cmd_check, "run": cmd_run, "forget": cmd_forget}[args.cmd](args)
    except VaultError as e:
        return _fail(str(e))
    except OSError as e:
        return _fail(f"{e.strerror or e}: {getattr(e, 'filename', '') or ''}".rstrip(": "))


if __name__ == "__main__":
    sys.exit(main())
