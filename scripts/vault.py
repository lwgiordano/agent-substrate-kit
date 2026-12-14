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

Facts: --service S, --env test|live|..., --host H, --used-by X, --project P,
--expires YYYY-MM-DD, --note TEXT (each list option can repeat). --file
.env.local saves to another dotenv file of the project. --shared also keeps
the key in a store in the home folder, so other projects can `use` it and one
`replace` updates them all. --terminal asks in this terminal instead of a
window (for a person running the command themselves).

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
import datetime as _dt
import getpass
import hashlib
import hmac
import json
import os
import platform
import re
import secrets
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
    return raw.decode("utf-8", errors="replace")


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
    return data.decode("utf-8", errors="replace")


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

def _quote(value: str) -> str:
    """A dotenv value that python-dotenv, Node's --env-file and the dotenv
    package all read back as written: bare when it is plain, in single
    quotes otherwise (no `${...}` expansion there), in double quotes with
    escapes only when it holds a single quote."""
    if _UNQUOTED_OK.fullmatch(value):
        return value
    if "'" not in value:
        return "'" + value + "'"
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _unquote(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] == "'":
        return raw[1:-1]
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        return re.sub(r"\\(.)", r"\1", raw[1:-1])
    return re.split(r"[ \t]+#", raw, maxsplit=1)[0].strip()


def _lines(text: str) -> list[str]:
    """A dotenv text's lines, split where dotenv readers split them: at a line
    feed only, with a carriage return before it dropped. `str.splitlines()`
    also splits at form feeds and Unicode separators, which would cut a line
    the readers see as one."""
    return [line[:-1] if line.endswith("\r") else line for line in text.split("\n")]


def names_in(text: str) -> list[str]:
    """The keys a dotenv text sets, in order, each once."""
    out = []
    for line in _lines(text):
        m = _LINE.match(line)
        if m and m.group(1) not in out:
            out.append(m.group(1))
    return out


def value_of(text: str, name: str) -> str | None:
    """The value a dotenv text gives a key: the last line that sets it, as
    dotenv readers take it."""
    found = None
    for line in _lines(text):
        m = _LINE.match(line)
        if m and m.group(1) == name:
            found = _unquote(line[m.end():])
    return found


def with_value(text: str, name: str, value: str | None) -> str:
    """The text with `name` set to `value` on one line (the first that set it,
    later ones dropped), or with every line that sets it removed (None)."""
    out, placed = [], False
    lines = _lines(text)
    if lines and lines[-1] == "":
        lines.pop()                 # the text's own last line feed
    for line in lines:
        m = _LINE.match(line)
        if m and m.group(1) == name:
            if value is not None and not placed:
                out.append(f"{name}={_quote(value)}")
                placed = True
            continue
        out.append(line)
    if value is not None and not placed:
        out.append(f"{name}={_quote(value)}")
    return "\n".join(out).rstrip("\n") + "\n" if out else ""


# --- asking the person ----------------------------------------------------------

TITLE = "Agent Substrate vault"


MAX_PLACES = 8


def _places(paths: list) -> str:
    """The files a value goes to, every one, as the person reads them in the
    window: the agent can choose a folder, so the person is the one who
    checks it. A caller refuses more than MAX_PLACES."""
    return ", ".join(_PROMPT_SAFE.sub("?", str(p))[:160] for p in paths)


def _prompt_text(name: str, facts: dict, dest) -> tuple[str, str]:
    what = " ".join(x for x in (facts.get("service", ""), facts.get("env", "")) if x)
    what = _PROMPT_SAFE.sub("", what)[:60]
    places = dest if isinstance(dest, list) else [dest]
    body = (f"Paste the value for {name}" + (f" ({what})" if what else "") + ".\n\n"
            f"It is saved to {_places(places)} and is not shown to the agent.")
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
    try:
        return getpass.getpass(f"{title}: {body.splitlines()[0]} (typing is hidden) ")
    except (EOFError, KeyboardInterrupt):
        return None


class NeedsPerson(Exception):
    """No window and no terminal: the person has to run a command themselves."""


def ask_value(name: str, facts: dict, dest, terminal: bool) -> str | None:
    """The value, asked for where the person can type it unseen. None when
    they cancelled. Raises NeedsPerson when there is nowhere to ask."""
    title, body = _prompt_text(name, facts, dest)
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
    if any(ord(c) < 0x20 or ord(c) == 0x7F or c in "\x85  " for c in value):
        raise VaultError("the value has a line break or a control character; a multi-line key is "
                         "not supported (save it as a file and put the file's path in the vault)")
    if len(value) > MAX_VALUE:
        raise VaultError("the value is over 64 KB; nothing was saved")
    return value


# --- the index ------------------------------------------------------------------

_FACT_LISTS = ("hosts", "used_by", "projects")
_FACT_TEXT = ("service", "env", "note", "expires")


def _load_index(path: Path) -> dict:
    text = _read(path)
    if not text.strip():
        return {"version": 1, "keys": {}}
    try:
        data = json.loads(text)
    except ValueError:
        raise VaultError(f"{path} is not valid JSON; fix or remove it") from None
    if not isinstance(data, dict) or not isinstance(data.get("keys"), dict):
        raise VaultError(f"{path} is not a vault index; fix or remove it")
    # The index is a file the agent can edit: an entry of the wrong shape is
    # dropped, and a `file` that is not text is ignored, rather than raising.
    keys = {k: v for k, v in data["keys"].items() if isinstance(k, str) and isinstance(v, dict)}
    for entry in keys.values():
        if not isinstance(entry.get("file", DEFAULT_FILE), str):
            entry.pop("file")
        for k in ("linked", *_FACT_LISTS):
            if not isinstance(entry.get(k, []), list):
                entry.pop(k)
    data["keys"] = keys
    return data


def _save_index(path: Path, data: dict) -> None:
    _write(path, json.dumps(data, indent=2, sort_keys=True) + "\n", private=False)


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
    _write(path, with_value(_read(path), name, value), private=True)
    return notes


def _linked_projects(name: str) -> list[Path]:
    """The projects a shared key was put into by `add --shared` or `use`,
    both of which the person answered. `link --project` records a fact and
    never adds to this list."""
    entry = _load_index(shared_index())["keys"].get(name, {})
    return [Path(p) for p in entry.get("linked", []) if isinstance(p, str)]


def _link_project(entry: dict, root: Path) -> None:
    have = [p for p in entry.get("linked", []) if isinstance(p, str)]
    if str(root) not in have:
        have.append(str(root))
    entry["linked"] = have[:LIST_CAP]


# --- commands -------------------------------------------------------------------

def cmd_add(args, replacing: bool) -> int:
    root = project_root()
    name = args.name
    facts = _facts(args)
    path = value_file(root, args.file)
    index_path = root / INDEX
    index = _load_index(index_path)
    entry = index["keys"].get(name)
    shared = args.shared or bool(entry and entry.get("shared"))
    in_file = name in names_in(_read(path))
    if replacing and entry is None and not in_file:
        return _fail(f"{name} is not in the vault; use add")
    if not replacing and (in_file or (entry is not None and entry.get("length"))):
        return _fail(f"{name} is already saved; use replace to change its value")
    _refuse_tracked(root, path)
    # A shared key replaced here is written into every other project the shared
    # index lists. That list is a file the agent can edit, so the window names
    # each place before the person pastes anything.
    others = ([p for p in _linked_projects(name) if p.resolve() != root.resolve()]
              if shared and replacing else [])
    places = [path] + ([shared_values()] if shared else []) + others
    if len(places) > MAX_PLACES:
        return _fail(f"{name} would be written to {len(places)} places, more than a window can "
                     "list for the person to check; use it in fewer projects")
    try:
        value = _checked_value(ask_value(name, facts, places, args.terminal))
    except NeedsPerson as why:
        return _needs_person(name, "replace" if replacing else "add", str(why), shared)
    fp = _fingerprint(value)        # before anything is saved: it may fail
    notes = _save_in_project(root, path, name, value)
    if shared:
        _private_dir(shared_values().parent)
        _write(shared_values(), with_value(_read(shared_values()), name, value), private=True)
        sidx = _load_index(shared_index())
        sentry = sidx["keys"].setdefault(name, {"added": _today()})
        _apply_facts(sentry, facts)
        _link_project(sentry, root)
        sentry.update(length=len(value), fingerprint=fp, replaced=_today())
        sidx["keys"][name] = sentry
        _save_index(shared_index(), sidx)
        for other in others:
            notes.append(_update_other_project(other, name, value))
    entry = entry or {"added": _today()}
    _apply_facts(entry, facts)
    entry.update(length=len(value), fingerprint=fp, file=path.relative_to(root).as_posix(),
                 shared=shared, replaced=_today())
    index["keys"][name] = entry
    _save_index(index_path, index)
    _say(_report(name, value, path.relative_to(root).as_posix() + (" and the shared store" if shared else "")))
    for n in notes:
        _say("  " + n)
    return 0


def _update_other_project(other: Path, name: str, value: str) -> str:
    """Write a replaced shared key into another project that uses it."""
    try:
        oidx = _load_index(other / INDEX)
        rel = oidx["keys"].get(name, {}).get("file", DEFAULT_FILE)
        path = value_file(other, rel)
        if not path.exists() or name not in names_in(_read(path)):
            return f"{other}: skipped (no {name} in {rel} there)"
        _write(path, with_value(_read(path), name, value), private=True)
        entry = oidx["keys"].setdefault(name, {"added": _today(), "shared": True})
        entry.update(length=len(value), fingerprint=_fingerprint(value), replaced=_today())
        _save_index(other / INDEX, oidx)
        return f"{other}: updated"
    except (OSError, VaultError) as e:
        return f"{other}: not updated ({e})"


def _needs_person(name: str, verb: str, why: str, shared: bool) -> int:
    if os.environ.get("CLAUDE_CODE_REMOTE") == "true":
        _say(f"vault: {why}. This is a cloud session: a key used with one website is best saved in "
             "the cloud environment's settings as a network secret (the agent can open that form); "
             f"record what it is for with: ./manage.sh vault link {name} --service ... --host ...")
    else:
        _say(f"vault: {why}. Ask the person to run this in their own terminal "
             f"(the typing is hidden):\n  ./manage.sh vault {verb} {name}{' --shared' if shared else ''} --terminal")
    return NEEDS_PERSON


def cmd_use(args) -> int:
    root = project_root()
    name = args.name
    value = value_of(_read(shared_values()), name)
    if value is None:
        return _fail(f"{name} is not in the shared store; add it with: vault add {name} --shared")
    path = value_file(root, args.file)
    _refuse_tracked(root, path)
    # No value is typed here, so the person's yes is what keeps an agent from
    # copying a shared key into a folder it can read.
    try:
        allowed = ask_confirm(f"Put the shared key {name} into {_places([path])}?\n\n"
                              "The agent does not see its value.", args.terminal)
    except NeedsPerson as why:
        return _needs_person(name, "use", str(why), False)
    if not allowed:
        return _fail("cancelled; nothing was saved")
    fp = _fingerprint(value)
    notes = _save_in_project(root, path, name, value)
    sidx = _load_index(shared_index())
    sentry = sidx["keys"].setdefault(name, {"added": _today()})
    _link_project(sentry, root)
    _save_index(shared_index(), sidx)
    index = _load_index(root / INDEX)
    entry = index["keys"].get(name) or {"added": _today()}
    _apply_facts(entry, {**{k: sentry.get(k) for k in _FACT_TEXT},
                         "hosts": sentry.get("hosts", []), "used_by": sentry.get("used_by", [])})
    entry.update(length=len(value), fingerprint=fp, file=path.relative_to(root).as_posix(),
                 shared=True, replaced=sentry.get("replaced", _today()))
    index["keys"][name] = entry
    _save_index(root / INDEX, index)
    _say(_report(name, value, path.relative_to(root).as_posix() + " from the shared store"))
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
    _save_index(target, index)
    _say(f"recorded facts for {args.name}" + (" in the shared index" if args.shared else ""))
    return 0


def _entries(root: Path, shared: bool) -> tuple[dict, list[str]]:
    if shared:
        return _load_index(shared_index())["keys"], names_in(_read(shared_values()))
    index = _load_index(root / INDEX)["keys"]
    files = {e.get("file", DEFAULT_FILE) for e in index.values() if isinstance(e, dict)} | {DEFAULT_FILE}
    saved: list[str] = []
    for rel in sorted(files):
        try:
            saved += names_in(_read(value_file(root, rel)))
        except VaultError:
            continue
    return index, saved


def cmd_list(args) -> int:
    root = project_root()
    index, saved = _entries(root, args.shared)
    names = sorted(set(index) | set(saved))
    rows = []
    for n in names:
        e = index.get(n, {}) if isinstance(index.get(n), dict) else {}
        rows.append({"name": n, "saved": n in saved, **{k: e[k] for k in sorted(e)}})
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
        line = f"{r['name']}: {'saved' if r['saved'] else 'NOT SAVED'}"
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
    index, saved = _entries(root, False)
    expected: set[str] = set()
    for suffix in EXAMPLE_SUFFIXES:
        expected |= set(names_in(_read(root / f".env.{suffix}")) if _plain_file(root / f".env.{suffix}") else [])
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
        _say("missing: " + ", ".join(missing) + "  (save each with: ./manage.sh vault add NAME)")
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
        v = value_of(_read(value_file(root, rel)), n)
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
    the default. Nothing on the command line can answer for them."""
    root = project_root()
    if args.shared:
        where = "your shared store (projects that use it keep their copy)"
    else:
        entry = _load_index(root / INDEX)["keys"].get(args.name) or {}
        where = _places([value_file(root, entry.get("file") if isinstance(entry, dict) else None)])
    try:
        allowed = ask_confirm(f"Delete {args.name} from {where}?\n\nThis cannot be undone.", args.terminal)
    except NeedsPerson as why:
        return _needs_person(args.name, "forget", str(why), args.shared)
    if not allowed:
        return _fail("cancelled; nothing was deleted")
    if args.shared:
        if shared_values().exists():
            _write(shared_values(), with_value(_read(shared_values()), args.name, None), private=True)
        sidx = _load_index(shared_index())
        entry = sidx["keys"].pop(args.name, None)
        _save_index(shared_index(), sidx)
        left = (entry or {}).get("linked", [])
        _say(f"removed {args.name} from the shared store"
             + (f"; these projects keep their copy: {', '.join(left)}" if left else ""))
        return 0
    index = _load_index(root / INDEX)
    entry = index["keys"].pop(args.name, None) or {}
    path = value_file(root, entry.get("file") if isinstance(entry, dict) else None)
    if path.exists():
        _write(path, with_value(_read(path), args.name, None), private=True)
    _save_index(root / INDEX, index)
    _say(f"removed {args.name} from {path.relative_to(root).as_posix()} and the index")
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
        p.add_argument("--file", help="the project's dotenv file (default .env)")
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
