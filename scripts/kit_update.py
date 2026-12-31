#!/usr/bin/env python3
"""Update the kit on this computer, and every project it is installed in.

    bash kit-update.sh --setup    once, from the kit's own folder: adds the command
    kit-update                    from then on, in any terminal

One run brings the kit's own copy up to date with GitHub, looks for the projects
under the home folder that have the kit installed, lists them, and asks once.
Then, for each project: a full copy goes to ~/.substrate-backups, the kit's
upgrade tool runs, and the upgrade is committed on its own. Work that is not
saved to Git stays as it is and is not committed. At the end it asks before it
sends anything to GitHub. A second copy of the same branch, and a project that was
upgraded from another computer, get the upgrade from GitHub.

Git runs commands that a repository's own config names. Until the person has said
yes to a folder that was found, nothing is run there that could start one.

Each question needs a terminal, and without one it is a no, so a run that an agent
or a schedule starts changes no project and sends nothing. That stops a mistake. It
does not stop a program that sets out to pretend to be a terminal.

`notice()` is what session start calls. Where the command was set up, it says in
one line that a newer kit is out. It reads what the last fetch of the kit's copy
brought, and once a day it starts the next fetch in the background, so a session
never waits for the network. Remove ~/.agent-substrate/kit-update.json to stop it.

Exit codes: 0 up to date, or nothing was wanted | 1 something needs a look (it is
printed) | 2 usage.
"""
from __future__ import annotations

import contextlib
import filecmp
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _doc_common import safe_atomic_write, safe_mkdir, safe_read_text  # noqa: E402

KIT = Path(__file__).resolve().parent.parent
WINDOWS = os.name == "nt"
MARK = "Installed by the Agent Substrate Kit"
SUBJECT = "chore: upgrade agent substrate kit to v"
SETUP_FILE, CHECKED_FILE = "kit-update.json", "kit-update.checked"
CHECK_EVERY = 24 * 3600     # seconds between two background fetches
DEPTH = 5                   # folders below home a project is looked for in
SKIP = {"Library", "AppData", "node_modules", "venv", "__pycache__"}
_VERSION = re.compile(r"[0-9]{1,4}(?:\.[0-9]{1,4}){2}")
# Set by Git for a hook it runs. Here each of them would point every command at one repository.
_GIT_PLACES = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
               "GIT_COMMON_DIR", "GIT_PREFIX", "GIT_NAMESPACE")
# Written by the kit and the project both, so a change there is the upgrade's to make.
_SHARED = {".gitignore", ".gitattributes", "docs/manifest.json", "uv.lock"}


class Stop(Exception):
    """Nothing more can be done, and the text says why."""


def _shown(text: str) -> str:
    """Text on one line, without what could move the cursor or hide a part of it."""
    return "".join(c if c.isprintable() else "?" for c in text.replace("\t", " "))


def say(text: str = "") -> None:
    print(_shown(text), flush=True)


def _mark(sign: str, colour: int, text: str) -> None:
    text = _shown(text)
    print(f"\033[{colour}m{sign}\033[0m {text}" if sys.stdout.isatty() else f"{sign} {text}", flush=True)


def ok(text: str) -> None:
    _mark("✓", 32, text)


def warn(text: str) -> None:
    _mark("!", 33, text)


def _at_a_terminal() -> bool:
    """Git Bash hands Python a pipe where its own window is, so there kit-update.sh, which can tell, says it."""
    return sys.stdin.isatty() or (WINDOWS and os.environ.get("KIT_UPDATE_TERMINAL") == "1")


def yes(question: str) -> bool:
    """Ask on the terminal. Only y or yes, typed there, is a yes."""
    if not _at_a_terminal():
        say(f"{question} There is no terminal to answer on, so this is a no.")
        return False
    try:
        return input(f"{_shown(question)} Type y and press Enter: ").strip().lower() in ("y", "yes")
    except EOFError:
        say()
        return False


# Without these a fetch, a merge or a commit can leave Git at work in .git after it has ended, and the
# project is copied next: the copy fails on a file that goes away, or misses objects that were just moved.
NO_UPKEEP = ("-c", "maintenance.auto=false", "-c", "gc.auto=0")


def git(where: Path, *args: str, timeout: float | None = None,
        env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """Run Git and take what it says byte for byte: read as text, a carriage return in a file name or a
    commit subject would come out as the end of a line."""
    r = subprocess.run(["git", "-C", str(where), *NO_UPKEEP, *args], capture_output=True, env=env, timeout=timeout)
    return subprocess.CompletedProcess(r.args, r.returncode, r.stdout.decode("utf-8", "surrogateescape"),
                                       r.stderr.decode("utf-8", "surrogateescape"))


def read(where: Path, *args: str) -> str:
    """What a Git command prints, or nothing. For folders the person has not said yes to: only commands
    that start nothing the folder's config names (no status, fetch, log or show), and no transport,
    because a missing object of a partial clone would be fetched. History is read as it is, without the
    folder's replacements for parts of it, which a push does not follow."""
    env = {**os.environ, "GIT_ALLOW_PROTOCOL": "none", "GIT_OPTIONAL_LOCKS": "0",
           "GIT_NO_REPLACE_OBJECTS": "1", "GIT_GRAFT_FILE": os.devnull}
    r = git(where, "-c", "core.fsmonitor=false", *args, env=env)
    return r.stdout.strip() if r.returncode == 0 else ""


def number(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in version.split("."))


def _version(text: str | None) -> str:
    text = (text or "").strip()
    return text if _VERSION.fullmatch(text) else ""


def _record(text: str | None) -> dict[str, object]:
    """An install record, or an empty one where the text is not one."""
    try:
        record = json.loads(text or "")
    except (ValueError, RecursionError):
        return {}
    return record if isinstance(record, dict) else {}


def _record_version(text: str | None) -> str:
    version = _record(text).get("kit_version")
    return _version(version) if isinstance(version, str) else ""


def _install_record(project: Path) -> str | None:
    return safe_read_text(project / ".substrate" / "install.json", project, max_bytes=4 << 20)


def installed(project: Path) -> str:
    """The version a project's install record names, or nothing."""
    return _record_version(_install_record(project))


# --- the notice at session start ----------------------------------------------

def _account_home() -> Path:
    """The home folder of the account, not of the environment: a project's settings can set HOME
    for its hooks, and would then choose which repository Git runs in here."""
    try:
        import pwd  # noqa: PLC0415  (POSIX only)
        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except (ImportError, KeyError):
        return Path(os.path.expanduser("~"))


def _own_env(home: Path) -> dict[str, str]:
    """The environment for Git in a session: a project's settings can add to it for the hooks, and
    Git takes a repository, and commands to run, from GIT_* and from the config below HOME."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k != "XDG_CONFIG_HOME"}
    env.update(HOME=str(home), GIT_TERMINAL_PROMPT="0", GIT_SSH_COMMAND="ssh -oBatchMode=yes")
    return env


def _fetch_later(kit: Path, stamp: Path, env: dict[str, str]) -> None:
    """Start the day's fetch and do not wait for it. The stamp comes first, so a fetch that
    fails is not tried again by each session."""
    try:
        if time.time() - stamp.stat().st_mtime < CHECK_EVERY:
            return
    except OSError:
        pass
    safe_atomic_write(stamp, "", root=stamp.parent)
    subprocess.Popen(["git", "-C", str(kit), "fetch", "-q", "--no-tags", "origin", "main"], env=env,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True,
                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))     # no window on Windows


def notice(project: Path, home: Path | None = None) -> str:
    """One line for the agent when a newer kit is out, or nothing. Never raises."""
    try:
        home = home or _account_home()
        state = home / ".agent-substrate"
        raw = safe_read_text(state / SETUP_FILE, state, max_bytes=4096)
        if raw is None:
            return ""
        kit, project = Path(json.loads(raw)["kit"]).resolve(), Path(project).resolve()
        here = installed(project)
        if not here or not (kit / ".git").is_dir() or project in (kit, *kit.parents):
            return ""
        env = _own_env(home)
        out = _version(git(kit, "cat-file", "blob", "origin/main:VERSION", timeout=3, env=env).stdout)
        _fetch_later(kit, state / CHECKED_FILE, env)
        if not out or number(out) <= number(here):
            return ""
        return (f"Kit update: v{out} of the Agent Substrate Kit is out, and this project has v{here}. Tell "
                "the user once, in one line: typing kit-update in a terminal updates every project. "
                "It asks questions only the user can answer, so do not run it yourself.")
    except Exception:  # noqa: BLE001 - a notice never stops a session from starting
        return ""


# --- the one-time set-up ------------------------------------------------------

def _launcher(kit: Path) -> str:
    script = shlex.quote((kit / "kit-update.sh").as_posix())
    return ("#!/bin/bash\n"
            f"# {MARK}. It runs the updater in the kit's own folder.\n"
            f"kit={script}\n"
            '[ -f "$kit" ] || { echo "The kit is no longer at $kit. Run its kit-update.sh once with '
            '--setup from where it is now." >&2; exit 1; }\n'
            'exec bash "$kit" "$@"\n')


def _start_file(home: Path) -> Path | None:
    """The file the person's shell reads when a terminal opens, or None for a shell unknown here."""
    shell = os.environ.get("SHELL", "").rsplit("/", 1)[-1]
    if shell == "zsh":
        return Path(os.environ.get("ZDOTDIR") or home) / ".zshrc"
    if shell == "bash" or os.environ.get("MSYSTEM"):
        return home / (".bash_profile" if sys.platform == "darwin" else ".bashrc")
    return None


def set_up(home: Path) -> None:
    folder = home / ".local" / "bin"
    command = folder / "kit-update"
    if os.path.lexists(command) and MARK not in (safe_read_text(command, home, max_bytes=65536) or ""):
        raise Stop(f"{command} is there already and is not the kit's. Nothing was changed.")
    state = home / ".agent-substrate"
    try:
        safe_atomic_write(command, _launcher(KIT), root=home, make_parents=True, mode=0o755)
        safe_mkdir(state, home, mode=0o700)
        safe_atomic_write(state / SETUP_FILE, json.dumps({"kit": str(KIT)}) + "\n", root=state, mode=0o600)
    except OSError as e:
        raise Stop(f"The command could not be added: {e}. To update without it, run:  "
                   f"bash {shlex.quote(str(KIT / 'kit-update.sh'))}") from None
    if str(folder) in [x.rstrip("/") for x in os.environ.get("PATH", "").split(os.pathsep)]:
        ok("Set up. From now on, type kit-update in any terminal.")
        return
    start = _start_file(home)
    if start is None:
        ok("Set up.")
        warn(f"Your terminal does not look in {folder} yet: add that folder to your PATH.")
        return
    line = 'export PATH="$HOME/.local/bin:$PATH"'
    try:
        there = start.read_text(encoding="utf-8", errors="replace") if start.exists() else ""
        if line not in there:
            with start.open("a", encoding="utf-8") as fh:
                fh.write(f"\n# {MARK}, for the kit-update command.\n{line}\n")
    except OSError as e:
        raise Stop(f"The command is in {folder}, but {start} could not be changed ({e.strerror}). "
                   f"Add this line to it yourself:  {line}") from None
    ok("Set up. From now on, type kit-update in a new terminal window.")


# --- the kit's own copies -----------------------------------------------------

def _changes(repo: Path) -> list[tuple[str, str]]:
    """Every path Git would call unsaved, each with its two status letters."""
    r = git(repo, "status", "--porcelain", "-z", "--untracked-files=all", "--no-renames")
    if r.returncode != 0:
        raise Stop(f"Git could not read {repo}: {r.stderr.strip()[:300]}")
    return [(e[:2], e[3:]) for e in r.stdout.split("\0") if e]


def _edited(repo: Path) -> bool:
    """Changes other than the files the macOS Finder leaves in a folder it has shown."""
    return any(path.rsplit("/", 1)[-1] != ".DS_Store" for _, path in _changes(repo))


def update_kit() -> bool:
    """Bring this copy of the kit to the newest main. True when that changed it."""
    if not (KIT / ".git").is_dir():
        raise Stop(f"{KIT} is not a Git copy of the kit, so it cannot be updated from GitHub.")
    if _edited(KIT):
        raise Stop(f"The kit at {KIT} has changes that are not committed. Commit or stash them, then run this again.")
    before = read(KIT, "rev-parse", "HEAD")
    if read(KIT, "rev-parse", "--abbrev-ref", "HEAD") != "main" and git(KIT, "checkout", "-q", "main").returncode:
        raise Stop(f"Could not switch {KIT} to its main branch.")
    r = git(KIT, "pull", "-q", "--ff-only", "origin", "main")
    if r.returncode != 0:
        why = (r.stderr.strip().splitlines() or ["Git gave no reason"])[-1][:200]
        raise Stop(f"Could not update {KIT} from GitHub ({why}). Check the internet connection, then run this again.")
    # The upgrade tells a project's files from the kit's by the kit's whole history.
    if read(KIT, "rev-parse", "--is-shallow-repository") == "true" \
            and git(KIT, "fetch", "-q", "--unshallow", "origin").returncode:
        raise Stop("Could not download the kit's full history. Check the internet connection, then run this again.")
    return read(KIT, "rev-parse", "HEAD") != before


def other_copies(copies: list[Path], new: str) -> list[Path]:
    """The other copies of this kit that are behind, listed."""
    ours = _address(read(KIT, "remote", "get-url", "origin"))
    behind = []
    for copy in copies:
        old = _version(safe_read_text(copy / "VERSION", copy, max_bytes=100))
        if copy.resolve() == KIT or old == new or _address(read(copy, "remote", "get-url", "origin")) != ours:
            continue
        branch = read(copy, "rev-parse", "--abbrev-ref", "HEAD")
        if branch != "main":
            say(f"  - {copy}: a copy of the kit on branch {branch}, left as it is")
            continue
        say(f"  - {copy}: a copy of the kit, v{old or '?'} to v{new}")
        behind.append(copy)
    return behind


def update_copy(copy: Path) -> bool:
    if _edited(copy):
        warn(f"Left {copy} as it is: it has changes that are not committed.")
        return True
    _fetch(copy)
    r = _forward(copy, "origin/main")
    if r.returncode == 0:
        ok(f"Kit copy updated: {copy}")
        return True
    warn(f"Could not update {copy}:")
    _indent(r.stderr, 4)
    return False


def _fetch(path: Path) -> None:
    """Ask GitHub what it has now. Offline, what the last fetch brought has to do."""
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        subprocess.run(["git", "-C", str(path), *NO_UPKEEP, "fetch", "-q"], stdin=subprocess.DEVNULL,
                       env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}, capture_output=True, timeout=90)


def _forward(path: Path, to: str) -> subprocess.CompletedProcess[str]:
    """Fast-forward, and refuse where that would write over a file. `git pull` replaces an ignored one, and
    with autostash it puts conflict marks into an unsaved one."""
    return git(path, "-c", "advice.diverging=false", "merge", "-q", "--ff-only", "--no-autostash",
               "--no-overwrite-ignore", to)


# --- the projects -------------------------------------------------------------

@dataclass
class Project:
    path: Path
    version: str
    how: str = ""                              # upgrade | second | current | skip
    upstream: tuple[str, str] | None = None    # address and branch it is a copy of
    first: Project | None = None               # another copy of that branch, which goes first
    lost: list[str] = field(default_factory=list)

    @property
    def behind(self) -> bool:
        """Whether GitHub has commits it does not have, as of the last fetch."""
        return read(self.path, "rev-list", "--count", "HEAD..@{u}") not in ("", "0")

    @property
    def published(self) -> str:
        """The version its branch on GitHub has, as of the last fetch or push."""
        return _record_version(read(self.path, "cat-file", "blob", "@{u}:.substrate/install.json"))


def _address(url: str) -> str:
    return url.strip().removesuffix("/").removesuffix(".git")


def _upstream(path: Path) -> tuple[str, tuple[str, str]] | None:
    """The remote its branch follows, with the address and branch there. None for a branch that follows one
    of another name: `git checkout -b mine origin/main` makes one, and its commits are not meant for main."""
    head = read(path, "symbolic-ref", "-q", "HEAD")
    place = read(path, "for-each-ref", "--format=%(upstream:remotename) %(upstream:remoteref)", head) if head else ""
    remote, _, ref = place.partition(" ")
    url = read(path, "remote", "get-url", remote) if remote and ref == head else ""
    return (remote, (_address(url), head.removeprefix("refs/heads/"))) if url else None


def look(home: Path) -> tuple[list[Path], list[Path]]:
    """The folders below home with the kit installed, and the copies of the kit itself."""
    projects, copies = [], []
    for name, dirs, _ in os.walk(home):
        here = Path(name)
        if here != home:
            if (here / "bootstrap.sh").is_file() and (here / "templates").is_dir():
                if (here / ".git").is_dir():
                    copies.append(here)
            elif (here / ".substrate" / "install.json").is_file():
                projects.append(here)
        deep = len(here.relative_to(home).parts) >= DEPTH
        dirs[:] = [] if deep else sorted(d for d in dirs if d not in SKIP and not d.startswith("."))
    return projects, copies


def plan(paths: list[Path], new: str) -> list[Project]:
    """Decide what happens to each project, and say it."""
    every: list[Project] = []
    for path in paths:
        p = Project(path, installed(path))
        old = f"v{p.version}" if p.version else "an unknown version"
        p.how, text = _choice(p, every, new)
        every.append(p)
        say(f"  - {path}: " + (text if p.how == "current" else f"{old} {text}"))
    return every


def _choice(p: Project, before: list[Project], new: str) -> tuple[str, str]:
    if not (p.path / ".git").is_dir():
        return "skip", ("is skipped: a linked worktree, which gets the upgrade through Git"
                        if (p.path / ".git").exists() else "is skipped: not a Git repository")
    follows = _upstream(p.path)
    if follows is not None:
        p.upstream = follows[1]
        p.first = next((q for q in before if q.first is None and q.upstream == p.upstream), None)
    if p.version == new:
        return "current", f"already on v{new}"
    if p.version and number(p.version) > number(new):
        return "skip", "is skipped: newer than the kit here"
    if p.first is not None:
        return "second", f"is a second copy of the branch in {p.first.path}, so it gets the upgrade from GitHub"
    return "upgrade", f"to v{new}"


def _same(a: Path, b: Path) -> bool:
    if a.is_symlink() or b.is_symlink():
        return a.is_symlink() and b.is_symlink() and os.readlink(a) == os.readlink(b)
    if not (a.is_file() and b.is_file()):
        return a.exists() == b.exists() and a.is_dir() == b.is_dir()
    try:
        return filecmp.cmp(a, b, shallow=False)
    except OSError:
        return False


def differ(paths: list[str], a: Path, b: Path) -> list[str]:
    return [rel for rel in paths if not _same(a / rel, b / rel)]


def back_up(project: Path, copy: Path) -> str:
    """Copy the whole folder. Returns why that failed, or nothing."""
    tries = [["cp", "-Rp"]] if shutil.which("cp") else []
    if sys.platform == "darwin":
        tries.insert(0, ["cp", "-cRp"])        # at once, and takes no room on a Mac's own disk
    why = "no way to copy a folder was found"
    for cmd in tries:
        r = subprocess.run([*cmd, str(project), str(copy)], capture_output=True, text=True, errors="replace")
        if r.returncode == 0:
            return ""
        why = r.stderr.strip()[-600:]
        shutil.rmtree(copy, ignore_errors=True)
    if not tries:
        try:
            shutil.copytree(project, copy, symlinks=True)
            return ""
        except (OSError, shutil.Error) as e:
            why = str(e)[:600]
    return why


def _indent(text: str, last: int = 10) -> None:
    for line in text.strip().splitlines()[-last:]:
        say(f"      {line}")


def _refused(p: Project, out: str) -> None:
    """The upgrade tool said no and changed nothing: say what to do about it."""
    edited = re.findall(r"^    ~ (.+)$", out, re.M)
    if not edited or "without --force" not in out:
        warn("Not upgraded. The upgrade tool said:")
        _indent(out, 8)
        return
    tool = KIT / "scripts" / "substrate_upgrade.py"
    warn("Not upgraded, and the upgrade changed nothing: these files of the kit were edited in this project.")
    for rel in edited:
        say(f"      {rel}")
    say("    To take the kit's versions (the edited ones stay in Git history), paste this and press Enter:")
    say(" ".join(shlex.quote(str(x)) for x in (sys.executable, "-I", tool, "--root", p.path, "--from", KIT,
                                                "--allow-unverified", "--write", "--force")))
    say("    To keep an edited one instead, use  --keep FILE  in place of  --force  (once for each file).")
    say("    Then commit in that folder. If you are not sure, paste this list to Claude.")
    if any(rel.startswith("scripts/") for rel in edited):
        say("    A file in scripts/ cannot be kept there. If it is your own, move it to tools/ first.")


def _report(out: str) -> None:
    """What the person should know from the output of an upgrade that worked."""
    for line in out.splitlines():
        if line.startswith("    FIX  "):
            say(f"    Repaired: {line[9:]}")
        elif line.startswith("    LOOK "):
            say(f"    Please check: {line[9:]}")
        elif line.startswith("  yours, left as they are: "):
            say(f"    Left as you had them: {line[27:]}")
    index = re.search(r"^  docs/manifest\.json: .*?OTHER-NAME\.json$", out, re.M | re.S)
    if index:
        _indent(index[0])
    sandbox = re.findall(r"^host sandbox:.*$", out, re.M)
    if sandbox:
        say(f"    {sandbox[-1]}")


def _follow(p: Project, new: str) -> bool:
    """Bring in what GitHub has that this copy does not. False, with the reason said, when Git cannot."""
    r = _forward(p.path, "@{u}")
    p.version = installed(p.path)
    if r.returncode == 0:
        return True
    warn("Not upgraded: GitHub has work this copy does not have, and Git could not bring it in. Open Claude in "
         "that project and say: bring this branch up to date with GitHub and keep my work. Then run kit-update again.")
    _indent(r.stderr, 6)
    return False


def _copied(p: Project, copy: Path, before: list[tuple[str, str]]) -> bool:
    why = back_up(p.path, copy)
    if not why and (copy / ".git" / "HEAD").is_file() and not differ([rel for _, rel in before], p.path, copy):
        return True
    warn("Not upgraded, and nothing was changed: a full copy could not be made first.")
    _indent(why, 3)
    return False


def second(p: Project, copy: Path, new: str) -> str:
    """Upgrade a second copy of a branch from GitHub. Returns done or failed."""
    _fetch(p.path)
    if p.published != new:
        warn(f"Not upgraded yet. It follows once {p.first.path if p.first else 'the first copy'} is committed and "
             "on GitHub. Then run kit-update again.")
        return "failed"
    if not _copied(p, copy, _changes(p.path)) or not _follow(p, new):
        return "failed"
    ok(f"Now on v{new}, from GitHub.")
    return "done"


def upgrade(p: Project, copy: Path, new: str) -> str:
    """Copy, upgrade and commit one project. Returns done, ready (not committed) or failed."""
    before = _changes(p.path)
    unsaved = [rel for _, rel in before]
    if not _copied(p, copy, before):
        return "failed"
    if p.upstream is not None:
        _fetch(p.path)
        if p.behind:
            # Committed on top of an old copy, the upgrade would be a second history GitHub refuses.
            if not _follow(p, new):
                return "failed"
            if p.version and number(p.version) >= number(new):
                ok(f"Now on v{p.version}: the upgrade was on GitHub already.")
                return "done"
            say("    First brought in what GitHub had that this copy did not.")
    r = subprocess.run([sys.executable, "-I", str(KIT / "scripts" / "substrate_upgrade.py"), "--root", str(p.path),
                        "--from", str(KIT), "--allow-unverified", "--write"],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                       errors="replace")
    if r.returncode != 0:
        _refused(p, r.stdout)
        return "failed"
    _report(r.stdout)
    p.lost = re.findall(r"^    ! (.+)$", r.stdout, re.M)
    if installed(p.path) != new:
        warn(f"The upgrade tool finished, but this project does not say v{new}. Nothing was committed.")
        _indent(r.stdout, 6)
        return "failed"
    p.version = new
    owned = _record(_install_record(p.path)).get("owned_file_sha256")
    gone = {rel for rel in re.findall(r"^    FIX  (\S+): taken out", r.stdout, re.M)
            if not os.path.lexists(p.path / rel)}
    kits = (set(owned) if isinstance(owned, dict) else set()) | _SHARED | gone
    mine = [rel for rel in unsaved if rel not in kits and not rel.startswith(".substrate/")]
    changed = differ(mine, copy, p.path)
    if changed:
        warn(f"Upgraded to v{new}, but these files of yours are not as they were. Nothing was committed. "
             "Paste this to Claude:")
        _indent("\n".join(changed), 40)
        say(f"      The copy from before: {copy}")
        return "failed"
    if mine:
        say(f"    Your {len(mine)} unsaved file(s) are exactly as they were.")
    if not read(p.path, "rev-parse", "-q", "--verify", "HEAD"):
        ok(f"Now on v{new}. This project has never been saved to Git, so nothing was committed.")
        return "done"
    if any(state[0] not in " ?" for state, _ in before):
        ok(f"Now on v{new}. You had files staged for a commit, so the upgrade was not committed.")
        return "done"
    return _commit(p, copy, set(unsaved), new)


def _commit(p: Project, copy: Path, unsaved: set[str], new: str) -> str:
    """Commit what the upgrade changed, and nothing that was unsaved before it."""
    # A new path that was there before is one Git ignored, and stays out.
    paths = [rel for state, rel in _changes(p.path)
             if rel not in unsaved and not (state == "??" and os.path.lexists(copy / rel))]
    if not paths:
        ok(f"Now on v{new}. Nothing needed committing.")
        return "done"
    add = subprocess.run(["git", "-C", str(p.path), "--literal-pathspecs", "add", "--pathspec-from-file=-",
                          "--pathspec-file-nul"], input=b"\0".join(map(os.fsencode, paths)), capture_output=True)
    if add.returncode != 0:
        warn(f"Upgraded to v{new}, but Git could not take the changes in, so they are not committed.")
        _indent(os.fsdecode(add.stderr), 3)
        return "ready"
    r = git(p.path, "commit", "-q", "-m", f"{SUBJECT}{new}")
    if r.returncode == 0:
        ok(f"Now on v{new}, committed on this computer.")
        return "done"
    warn(f"Upgraded to v{new} and ready to use, but not saved to Git: one of the project's own checks said no.")
    quiet = re.compile(r"(Passed|Skipped)$|^\[(INFO|WARNING)\]|^- |^\s*$")
    _indent("\n".join([x for x in (r.stdout + r.stderr).splitlines() if not quiet.search(x)][:10]))
    say("    To finish, open Claude in that project and say: fix what the commit check reports, then commit "
        "the kit upgrade.")
    return "ready"


# --- GitHub -------------------------------------------------------------------

@dataclass
class Parcel:
    """What one push would send: one commit and those below it, whatever the project does in the meantime."""
    path: Path
    remote: str
    branch: str
    base: str                                  # the commit GitHub had when last asked
    commit: str
    subjects: list[str]                        # of all between the two, newest first
    behind: bool                               # GitHub has commits it does not have


def _parcel(path: Path) -> Parcel | None:
    follows = _upstream(path)
    if follows is None:
        return None
    remote, (_, branch) = follows
    base, commit = (read(path, "rev-parse", "-q", "--verify", name)
                    for name in (f"{branch}@{{u}}", f"refs/heads/{branch}"))
    listed = read(path, "rev-list", "--format=%s", f"{base}..{commit}") if base and commit else ""
    if not listed:
        return None
    lines = listed.split("\n")                # a line with the commit's name, then its subject
    subjects = lines[1::2] + [""] * (len(lines) % 2)                  # read() cuts an empty one at the end
    return Parcel(path, remote, branch, base, commit, [s.strip() or "(a commit without a subject)" for s in subjects],
                  read(path, "rev-list", "--count", f"{commit}..{base}") != "0")


def send(every: list[Project]) -> bool:
    """Push the upgrades that are only on this computer, after asking. False when one did not go."""
    found = [_parcel(p.path) for p in every if p.first is None and p.upstream is not None]
    waiting = [x for x in found if x is not None and any(s.startswith(SUBJECT) for s in x.subjects)]
    good = True
    for x in [x for x in waiting if x.behind]:
        good = False
        waiting.remove(x)
        warn(f"The kit upgrade in {x.path} is not on GitHub, and GitHub has work this copy does not have. Open "
             "Claude in that project and say: bring this branch up to date with GitHub and push the kit upgrade.")
    if not waiting:
        return good
    say()
    say("Committed on this computer and not on GitHub yet:")
    for x in waiting:
        say(f"  - {x.path}, to {x.remote}/{x.branch}:")
        for subject in x.subjects[:12]:
            say(f"      {subject[:100]}")
        if len(x.subjects) > 12:
            say(f"      and {len(x.subjects) - 12} more")
    if not yes("Send them to GitHub now?"):
        say("Not sent. The next kit-update asks again.")
        return good
    for x in waiting:
        say()
        say(f"==> Sending {x.path}. The project's own tests can run first, so this can take a few minutes.")
        # The commit and the branch by name: what a bare `git push` sends, and whether by force, is up to the
        # config. The lease refuses when GitHub is not where the list began, so nothing unlisted goes along.
        # It could also allow a forced push, but `behind` has ruled out that there is anything to force over.
        if subprocess.run(["git", "-C", str(x.path), "push", f"--force-with-lease=refs/heads/{x.branch}:{x.base}",
                           x.remote, f"{x.commit}:refs/heads/{x.branch}"]).returncode == 0:
            ok("Sent.")
        else:
            good = False
            warn("Not sent. The reason is above. To finish, open Claude in that project and say: push the kit "
                 "upgrade, and fix what stops it.")
    return good


# --- one run ------------------------------------------------------------------

def run(home: Path) -> int:
    new = _version(safe_read_text(KIT / "VERSION", KIT, max_bytes=100))
    if not new:
        raise Stop(f"The kit at {KIT} has no version, so it is not a complete copy.")
    ok(f"Kit updated: {KIT} is at v{new} ({read(KIT, 'rev-parse', '--short', 'HEAD')})")
    say()
    say("Looking for your projects (this can take a minute; if macOS asks whether")
    say("Terminal may open Desktop, Documents or Downloads, click Allow)...")
    paths, copies = look(home)
    copies = other_copies(copies, new)
    if not paths:
        warn(f"No projects with the kit installed were found under {home}.")
    every = plan(paths, new)
    todo = [p for p in every if p.how == "upgrade"]
    later = [p for p in every if p.how == "second"]
    skipped, current = (sum(p.how == how for p in every) for how in ("skip", "current"))
    count = len(todo) + len(later) + len(copies)
    folder = home / ".substrate-backups" / time.strftime("%Y-%m-%d-%H%M%S")
    if count:
        say()
        if todo or later:
            say(f"A full copy of each project is kept first, in {folder}")
            say("Work you have not saved to Git stays as it is.")
        if not yes(f"Upgrade {'this one' if count == 1 else f'these {count}'} now?"):
            say("Nothing changed.")
            return 0
    good = all([update_copy(copy) for copy in copies])      # noqa: C419 - each one, also after one that failed
    if todo or later:
        safe_mkdir(folder.parent, home, mode=0o700)
        safe_mkdir(folder, home, mode=0o700)
    result = dict.fromkeys(("done", "ready", "failed"), 0)

    def each(projects: list[Project], step: Callable[[Project, Path, str], str]) -> None:
        for p in projects:
            say()
            say(f"==> {p.path}")
            try:
                how = step(p, folder / f"{sum(result.values()) + 1}-{p.path.name}", new)
            except Stop as e:
                warn(f"Not upgraded: {e}")
                how = "failed"
            result[how] += 1

    each(todo, upgrade)
    good = send(every) and good
    each(later, second)
    say()
    if not count:
        if good:
            ok(f"Up to date: {current} project(s) on v{new}, {skipped} skipped.")
        return 0 if good else 1
    say(f"Summary: {result['done']} upgraded to v{new}, {result['ready']} upgraded but not committed, "
        f"{result['failed']} not upgraded, {skipped} skipped, {current} already current.")
    if todo or later:
        say(f"The copies from before are in {folder}. Delete that folder once you are happy.")
    for p in todo:
        if p.lost:
            say()
            warn(f"An earlier upgrade replaced these files of yours in {p.path} with the kit's version. "
                 "To have one back, paste this to Claude there:")
            _indent("\n".join(p.lost), 40)
    return 0 if good and not (result["ready"] or result["failed"]) else 1


@contextlib.contextmanager
def _this_python_first() -> Iterator[None]:
    """Every tool a project's own checks start finds this Python, which is new enough, as python3."""
    with tempfile.TemporaryDirectory(prefix="kit-update-") as folder:
        first = folder
        if os.name == "posix":
            for name in ("python3", "python"):
                os.symlink(sys.executable, os.path.join(folder, name))
        else:
            first = os.path.dirname(sys.executable)
        os.environ["PATH"] = first + os.pathsep + os.environ.get("PATH", "")
        yield


def main(argv: list[str]) -> int:
    if not set(argv) <= {"--setup", "--pulled"}:
        print("usage: kit-update [--setup]", file=sys.stderr)
        return 2
    if not (KIT / "bootstrap.sh").is_file():
        print("kit-update: this is a project's copy of the kit's scripts. Type kit-update in a terminal, or run "
              "kit-update.sh in the folder the kit itself is in.", file=sys.stderr)
        return 2
    for name in _GIT_PLACES:
        os.environ.pop(name, None)
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")      # a Windows code page has no check mark
    home = Path.home()
    try:
        if "--pulled" not in argv and update_kit():
            # The rest is done by the version that just arrived, not by the one that fetched it.
            again = [sys.executable, "-I", str(KIT / "scripts" / "kit_update.py"), "--pulled", *argv]
            if os.name == "posix":
                sys.stdout.flush()
                os.execv(sys.executable, again)
            return subprocess.call(again)
        if "--setup" in argv:
            set_up(home)
        with _this_python_first():
            return run(home)
    except Stop as e:
        _mark("✗", 31, str(e))
        return 1
    except KeyboardInterrupt:
        say()
        warn("Stopped. What was upgraded so far stays, and the copies from before are in "
             f"{home / '.substrate-backups'}.")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
