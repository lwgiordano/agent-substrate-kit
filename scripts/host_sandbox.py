#!/usr/bin/env python3
"""Switch on Claude Code's own OS sandbox for this project, from the kit's policy file.

Claude Code can run every shell command inside an OS sandbox (Seatbelt on macOS,
bubblewrap on Linux and WSL2). It is off until a settings file says
`sandbox.enabled: true`. This tool builds that block from `.substrate/sandbox.json`,
the same policy file the kit's own sandbox tier reads, and merges it into
`.claude/settings.local.json`.

    host_sandbox.py [--plan]     show the block and what it changes (default)
    host_sandbox.py --write      merge it into .claude/settings.local.json, then
                                 read the result back: exit 1 when the block is
                                 in the file and the sandbox is still off, or
                                 not strict where strict was asked for
    host_sandbox.py --check      exit 0 on, 1 off (or open under a strict profile)
    host_sandbox.py --auto       what install and upgrade run: --write, unless the
                                 project opted out (SUBSTRATE_HOST_SANDBOX="off" in
                                 .substrate/config) or this machine lacks the tool;
                                 one line says which, and it never fails the caller

    --strict              also close the unsandboxed retry and refuse to run
                          without a sandbox (always on under the strict profile)
    --allow-write PATH    a path outside the project that commands may write
                          (repeatable), such as a tool cache

Why the local file. `.claude/settings.json` is the kit's file and an upgrade
replaces it whole, so a block written there would not last. The local file is
the project's own, Claude Code applies it over the shared one, and the sandbox
is a per-machine fact in any case: native Windows has none.

The merge only adds. It sets `enabled`, appends list entries that are missing,
and under strict sets the two strict keys. It never removes an entry or reopens
a retry the file already closed.

What the sandbox does not cover: file tools, connectors and hooks run outside
it, so the shell guard and the read-deny rules still matter.

Stdlib only.
"""
from __future__ import annotations

import argparse
import functools
import copy
import fnmatch
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sandbox_detect  # noqa: E402
from _doc_common import (  # noqa: E402
    repo_root,
    safe_atomic_write,
    safe_read_text,
    substrate_config_value,
    substrate_profile,
)

LOCAL = ".claude/settings.local.json"
SHARED = ".claude/settings.json"
MAX_BYTES = 8 << 20


def _sandbox_of(raw: str | None, present: bool) -> dict | None:
    """A settings file's `sandbox` object: {} when the file is absent or has none,
    None when the file is there but cannot be read the way Claude Code reads it."""
    if raw is None:
        return None if present else {}
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    sb = data.get("sandbox", {})
    return sb if isinstance(sb, dict) else None


def _user_settings(home: Path | None) -> Path:
    """Claude Code keeps user settings in CLAUDE_CONFIG_DIR when started with it."""
    if home is not None:
        return Path(home) / ".claude" / "settings.json"
    return Path(os.environ.get("CLAUDE_CONFIG_DIR") or (Path.home() / ".claude")) / "settings.json"


def effective(root: Path, home: Path | None = None) -> dict:
    """What the settings files say Claude Code will do, by its own precedence:
    project local over project shared over user. `check_exfil_guard` holds the
    same rule for its containment proof; a test keeps the two in step.

    This reads configuration. Managed settings and a `--settings` flag sit above
    all three files and cannot be seen from here."""
    root = Path(root)
    blocks = []
    for rel in (LOCAL, SHARED):
        p = root / rel
        sb = _sandbox_of(safe_read_text(p, root, max_bytes=MAX_BYTES), os.path.lexists(p))
        if sb is None:
            return {"enabled": False, "strict": False, "open": "", "deny_read": [],
                    "why": f"{rel} is present but is not a plain JSON settings file"}
        blocks.append(sb)
    # Outside the repository, so no containment root. Present but unreadable may
    # hide the `false` that wins, so that is "cannot tell" too.
    up = _user_settings(home)
    user = _sandbox_of(safe_read_text(up, None, max_bytes=MAX_BYTES), os.path.lexists(up))
    if user is None:
        return {"enabled": False, "strict": False, "open": "", "deny_read": [],
                "why": "the user's Claude settings file is present but is not a plain JSON file"}
    blocks.append(user)

    def first(key: str):
        return next((sb[key] for sb in blocks if key in sb), None)

    # A `false` in the user's own settings holds over a project's `true`.
    enabled = first("enabled") is True and user.get("enabled") is not False
    retry_closed = first("allowUnsandboxedCommands") is False
    # Excluded commands run outside the sandbox, and the lists add up across files.
    excluded = any(sb.get("excludedCommands") for sb in blocks)
    # Without it Claude Code starts with no sandbox at all where the machine
    # cannot run one. The strict writer sets it; a reader that did not ask for
    # it called settings strict that the writer would not have written.
    fail_closed = first("failIfUnavailable") is True
    strict = enabled and retry_closed and not excluded and fail_closed
    open_by = ("" if strict or not enabled else "retry" if not retry_closed
               else "excluded" if excluded else "unavailable")
    # The read-deny lists add up across the files too.
    deny_read = []
    for at, sb in enumerate(blocks):
        fs = sb.get("filesystem")
        entries = fs.get("denyRead") if isinstance(fs, dict) else None
        entries = [e for e in entries if isinstance(e, str)] if isinstance(entries, list) else []
        if at == len(blocks) - 1:
            # The user's own file. A relative path there starts at that file's
            # folder (weak_entries reads it the same way), so a bare file name
            # in it names nothing in this project. Written from the disk's root.
            entries = [e if e.startswith(("/", "~")) else
                       "/" + os.path.join(str(up.parent), e[2:] if e.startswith("./") else e)
                       for e in entries]
        deny_read += entries
    return {"enabled": enabled, "strict": strict, "why": "", "open": open_by,
            "deny_read": deny_read}


def _entry_names(entry: str, rel: str, places: tuple[str, ...]) -> bool:
    """Whether one read-deny entry names the project file `rel` beyond doubt:
    by its own path, or by a folder above it. `places` are the file's absolute
    paths, for an entry written from the root of the disk.

    An entry with a pattern in it does not count. What a pattern means in this
    list is Claude Code's to say, and a wrong guess here keeps the doctor quiet
    about a file a shell can read. Neither does an entry that starts with a
    single `/`, which can be read from the root of the disk or from the
    project. `//path` is from the root of the disk and `~/path` from the home
    folder. An entry that ends in `/` is a folder: it names what is in it,
    never a file of that name."""
    if any(ch in entry for ch in "*?[{"):
        return False
    folder_only = entry.endswith("/")
    e = entry[2:] if entry.startswith("./") else entry
    if e.startswith("//"):
        e, targets = e[1:], places
    elif e.startswith("~/"):
        e, targets = os.path.expanduser(e), places
    elif e.startswith(("/", "~")):
        return False
    else:
        targets = (rel,)
    e = e.rstrip("/")
    if not e:
        return False
    return any((t == e and not folder_only) or t.startswith(e + "/") for t in targets)


HIDDEN_PATH = "(a dotenv file, its path is not printed)"


def plan_view(merged: dict, root: Path) -> tuple[dict, int]:
    """The block as `--plan` prints it, and how many entries it does not show.
    A dotenv path found on disk is written to the settings file whatever its
    folders are called, and printed only in the narrow form the doctor uses
    (sandbox_detect.printable_env_path): whoever wrote the repository chose the
    folder names, and an agent reads this output."""
    fs = merged.get("filesystem")
    deny = fs.get("denyRead") if isinstance(fs, dict) else None
    if not isinstance(deny, list):
        return merged, 0
    found = set(sandbox_detect.secret_env_files(Path(root))["paths"])
    hidden = {e for e in deny if isinstance(e, str) and e in found
              and not sandbox_detect.printable_env_path(e)}
    if not hidden:
        return merged, 0
    shown = dict(merged)
    shown["filesystem"] = dict(fs, denyRead=[HIDDEN_PATH if e in hidden else e for e in deny])
    return shown, len(hidden)


CUT_SHORT_NOTE = ("the search for dotenv files stopped at its limit (50,000 entries, 200 files, "
                  "or twelve folders down), so a file past it is on no list")


def unnamed_env_files(root: Path, deny_read: list, found: dict | None = None) -> tuple[list[str], int]:
    """The project's secret dotenv files that no entry of a sandbox read-deny
    list names: the ones with a plain path, and a count of the ones whose path
    is not plain (never printed). With the sandbox on, a shell command can
    still read each of them. `found` is a `secret_env_files` result; without
    it the project is searched."""
    root = Path(root)
    if found is None:
        found = sandbox_detect.secret_env_files(root)
    entries = [e for e in deny_read if isinstance(e, str)]

    def unnamed(rel: str) -> bool:
        full = os.path.join(str(root), rel)
        places = (full, os.path.realpath(full))
        return not any(_entry_names(e, rel, places) for e in entries)

    return ([rel for rel in found["paths"] if unnamed(rel)],
            sum(1 for rel in found["odd_paths"] if unnamed(rel)))


# --- `Read(...)` deny rules, as Claude Code documents them ---

ENV_EXAMPLE_NAMES = sandbox_detect.ENV_EXAMPLE_NAMES


_MAX_RULE_STARS = 12


def _set_regex(inner: str) -> str:
    """The inside of a glob bracket expression as a Python character set.
    ValueError for one this reader does not understand (a POSIX class, or
    nothing between the brackets)."""
    negated = inner[:1] in ("!", "^")
    body = inner[1:] if negated else inner
    if not body or "[:" in body or "[." in body or "[=" in body:
        raise ValueError("bracket expression")
    out = []
    for k, ch in enumerate(body):
        # A `-` between two members is a range. Anywhere else, and next to
        # another `-`, it is itself: Python reads `--` in a set as an operator.
        is_range = (ch == "-" and 0 < k < len(body) - 1
                    and body[k - 1] != "-" and body[k + 1] != "-")
        out.append("-" if is_range else re.escape(ch))
    return "[" + ("^" if negated else "") + "".join(out) + "]"


@functools.lru_cache(maxsize=256)
def _rule_regex(pattern: str) -> re.Pattern | None:
    """One rule pattern as a regex over a project-relative path, by the
    gitignore rules: `*` and `?` stay inside one path part, `**` crosses
    folders, a pattern with no `/` in it matches at any depth, and one with a
    `/` (a leading `./` counts) is fixed to the project root. A trailing `/`
    is dropped here; the caller matches such a pattern against folders only.
    Case is compared as written.

    None for an empty pattern, which matches nothing. ValueError for one that
    cannot be judged here: a bracket expression Python cannot read, or more
    `*` than a real rule has (each one multiplies the matching work)."""
    body = (pattern[2:] if pattern.startswith("./") else pattern.lstrip("/")).rstrip("/")
    body = re.sub(r"(?:\*\*/)+", "**/", body)        # `**/**/` says no more than `**/`
    body = re.sub(r"\*{3,}", "**", body)
    if not body:
        return None
    if body.count("*") > _MAX_RULE_STARS:
        raise ValueError("too many wildcards")
    anchored = pattern.startswith(("./", "/")) or "/" in body
    out, i = [], 0
    while i < len(body):
        ch = body[i]
        if body.startswith("**/", i):
            out.append("(?:[^/]+/)*")
            i += 3
        elif body.startswith("**", i):
            out.append(".*")
            i += 2
        elif ch == "*":
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        elif ch == "[":
            # The first member may be `]` itself, after an optional `!` or `^`.
            first = i + 1 + (body[i + 1:i + 2] in ("!", "^"))
            close = body.find("]", first + 1)
            if close < 0:
                out.append(re.escape(ch))            # no closing bracket: a plain `[`
                i += 1
            else:
                out.append(_set_regex(body[i + 1:close]))
                i = close + 1
        else:
            out.append(re.escape(ch))
            i += 1
    try:
        # DOTALL: a `**` crosses a line break in a file name like anything else.
        return re.compile(("" if anchored else "(?:[^/]+/)*") + "".join(out), re.S)
    except re.error as e:        # such as the range `[z-a]`
        raise ValueError(str(e)) from e


def read_denied(deny: list, rel: str) -> bool:
    """Whether the `Read(...)` rules of one settings file's `permissions.deny`
    list deny reading the project-relative file `rel`, by the rules Claude Code
    documents: a rule that matches denies, and a later `Read(!pattern)` carves
    what it matches back out of the `path` and `./path` rules before it. A
    carve-out cannot reach a rule that starts with `/`, `//` or `~/`, and it
    cannot reopen a file inside a folder that a rule denies as a whole.

    This is the kit's reading of that documentation, kept in one place for the
    doctor and the evals. It does not run Claude Code. Limits: a rule that
    starts with `//` or `~/` names a place outside the project and is not
    judged; `?` and `[...]` follow gitignore, which the documentation does not
    spell out; case is compared as written; rules from other settings files
    are not merged in. A rule this reader cannot judge (a POSIX class, a dozen
    wildcards) counts against the answer: as a deny it denies nothing, as a
    carve-out it reopens the file."""
    rel = rel[2:] if rel.startswith("./") else rel
    parts = rel.split("/")
    folders = ["/".join(parts[:k]) for k in range(1, len(parts))]
    fixed = carvable = False
    for entry in deny:
        if not isinstance(entry, str) or not (entry.startswith("Read(") and entry.endswith(")")):
            continue
        pattern = entry[5:-1]
        carve = pattern.startswith("!")
        if carve:
            # Read relative to the project whatever prefix follows the `!`.
            pattern = pattern[1:]
            for prefix in ("//", "~/", "/"):
                if pattern.startswith(prefix):
                    pattern = "./" + pattern[len(prefix):]
                    break
        elif pattern.startswith(("//", "~/")):
            continue
        try:
            rx = _rule_regex(pattern)
        except ValueError:
            # A rule that cannot be judged is read the careful way round: a deny
            # as denying nothing, a carve-out as carving this file out.
            if carve:
                carvable = False
            continue
        if rx is None:
            continue
        in_folder = any(rx.fullmatch(f) for f in folders)
        # `name/` matches a folder, and so what is in it, never a file of that name.
        if not (in_folder or (rx.fullmatch(rel) and not pattern.endswith("/"))):
            continue
        if carve:
            carvable = False
        elif in_folder or pattern.endswith("/**") or pattern.startswith("/"):
            fixed = True
        else:
            carvable = True
    return fixed or carvable


def env_files_left_readable(deny: list) -> list[str]:
    """The secret `.env` names a deny list does not deny: none when it covers
    `.env` and a suffixed file. A list that only carves (`Read(!.env)`) or
    that carves the secret back out covers nothing, though it mentions it."""
    return [name for name in (".env", ".env.local", ".env.production",
                              "apps/web/.env", "apps/web/.env.local")
            if not read_denied(deny, name)]


# Claude Code hands each `Read(...)` deny rule to its sandbox as a hidden path, and leaves the
# `Read(!...)` exceptions out (seen on 2.1.358). A shell command then cannot open what the rules
# name, Git among them: `git status` calls such a tracked file changed, and no commit made in the
# sandbox passes. For the kit's own rules that was every `.env.example` (v3.15.13).
def _read_rules(root: Path, home: Path | None = None, user: bool = False) -> list[list[str]]:
    """The `Read(...)` deny rules of the project's settings files, one list for each file, and
    with `user` those of the user's own. A file that cannot be read as settings gives none."""
    out = []
    files = [(root / rel, root) for rel in (SHARED, LOCAL)]
    for path, within in files + ([(_user_settings(home), None)] if user else []):
        try:
            data = json.loads(safe_read_text(path, within, max_bytes=MAX_BYTES) or "null")
        except (ValueError, RecursionError):
            data = None
        rules = data.get("permissions") if isinstance(data, dict) else None
        deny = rules.get("deny") if isinstance(rules, dict) else None
        out.append([d for d in deny if isinstance(d, str) and d.startswith("Read(")]
                   if isinstance(deny, list) else [])
    return out


def _without_exceptions(rules: list[str]) -> list[str]:
    return [r for r in rules if not r.startswith("Read(!")]


def _git_files(root: Path) -> dict[str, str]:
    """The files Git tracks and the mode of each, up to the search's limit. None without an answer."""
    try:
        listed = subprocess.run(["git", "-C", str(root), "-c", "core.fsmonitor=false", "ls-files", "-s", "-z"],
                                capture_output=True, check=True, timeout=30, env={
                                    k: v for k, v in os.environ.items() if not k.startswith("GIT_")}).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    rows = (raw.partition(b"\t") for raw in listed.split(b"\0")[:sandbox_detect._ENV_MAX_ENTRIES] if raw)
    return {os.fsdecode(name): os.fsdecode(head[:6]) for head, _, name in rows}


def _own_file(root: Path, rel: str) -> bool:
    """Whether `rel` is a plain file where its path says: no link on the way, no second name."""
    try:
        here = os.lstat(root / rel)
        return (stat.S_ISREG(here.st_mode) and here.st_nlink == 1
                and os.path.realpath(root / rel) == os.path.join(os.path.realpath(root), rel))
    except (OSError, ValueError):
        return False


def _places_denied(entry: str, root: Path) -> list[str] | None:
    """Where an entry of a read-deny list leads, [] for a pattern that names no place, None when
    it cannot be told."""
    try:
        held = _denied_places(entry, root)
    except (OSError, ValueError, RuntimeError):
        return None
    return held or ([] if any(ch in entry for ch in "*?[]{}") else None)


def _denies(entry: str, held: list[str] | None, rel: str, place: str) -> bool:
    """Whether an entry of a read-deny list may name the project file `rel`, which is at `place`.
    A guess errs on the side of yes: it only keeps the kit from opening a file."""
    if held is None:
        return True
    if held and not any(_within(place, h) for h in held):
        return False
    last = entry.rstrip("/").rpartition("/")[2]
    return (not any(ch in entry for ch in "*?[]{}") or not last.strip("*")
            or any(fnmatch.fnmatch(part, last) for part in rel.split("/")))


# The most template paths written into one settings file.
_TEMPLATE_CAP = 50


def template_exceptions(root: Path, deny_read: list[str]) -> list[str]:
    """The `allowRead` entries that give shell commands back the dotenv templates the rules let
    through: hidden by the rules without their exceptions and not with them, in the project's
    settings files and the user's own, and named by no read-deny list.

    Each entry is one exact path: a template name in the root (there or not yet), and every
    template Git tracks further down. Only a plain file: a link of that name could lead to a
    secret beside it, and a pattern would open the name inside a folder that a rule hides. So a
    template added further down later counts from the next upgrade or `--write`."""
    root = Path(root)
    every = _read_rules(root, user=True)
    if not any(every) or max(map(len, every)) > _AUDIT_CAP:
        return []
    # A rule on a place outside the project is compared as a place, like the lists.
    listed = [*deny_read, *effective(root)["deny_read"],
              *(x[5:-1] for rules in every for x in _without_exceptions(rules) if x.startswith(("Read(//", "Read(~/")))]
    if len(listed) > 5 * _AUDIT_CAP:
        return []
    placed = [(entry, _places_denied(entry, root)) for entry in listed]
    top = os.path.realpath(root)
    quick = all(_quick(x) for rules in every for x in rules)
    tracked = sorted(rel for rel, mode in _git_files(root).items()
                     if mode.startswith("100") and rel.rpartition("/")[2] in ENV_EXAMPLE_NAMES
                     and quick and sandbox_detect._PLAIN_ENV_PATH.fullmatch(rel))[:_AUDIT_CAP]
    rels = [name for name in ENV_EXAMPLE_NAMES if not os.path.lexists(root / name)]
    rels += [rel for rel in dict.fromkeys([*ENV_EXAMPLE_NAMES, *tracked]) if _own_file(root, rel)]
    return ["./" + rel for rel in rels
            if not any(read_denied(rules, rel) for rules in every)
            and any(read_denied(_without_exceptions(rules), rel) for rules in every)
            and not any(_denies(entry, held, rel, os.path.join(top, rel)) for entry, held in placed)][:_TEMPLATE_CAP]


def _entry_regex(entry: str) -> re.Pattern | None:
    """An `allowRead` entry of a project's settings file as a pattern over project-relative
    paths, or None where it names a place outside the project or cannot be judged."""
    if entry.startswith(("/", "~")):
        return None
    try:
        return _rule_regex(entry if entry.startswith("./") else "./" + entry)
    except ValueError:
        return None


def _quick(rule: str) -> bool:
    """Whether a rule can be matched against any number of long names: each `*` multiplies the
    work. The kit's own rules have two at most beside a `**/`."""
    return rule.count("*") <= 4 and rule.replace("**/", "").count("*") <= 2


def tracked_files_hidden(root: Path) -> int:
    """How many files that Git tracks the project's own Read rules hide from sandboxed commands.
    With one, Claude has to ask to run a commit outside the sandbox. 0 when Git does not answer.

    Whoever wrote the repository chose the rules and the names. So a rule that is not `_quick` is
    left out, and so are rules past the audit's limit and files past the search's: the count can
    be too low, and it never takes long."""
    root = Path(root)
    rules = [r for rules in _read_rules(root) for r in _without_exceptions(rules)[:_AUDIT_CAP]
             if _quick(r)]
    if not rules:
        return 0
    opened = []
    for rel in (SHARED, LOCAL):
        sb = _sandbox_of(safe_read_text(root / rel, root, max_bytes=MAX_BYTES), True) or {}
        fs = sb.get("filesystem")
        entries = fs.get("allowRead") if isinstance(fs, dict) else None
        opened += [rx for e in (entries if isinstance(entries, list) else [])[:_AUDIT_CAP]
                   if isinstance(e, str) and _quick(e) and (rx := _entry_regex(e))]
    return sum(read_denied(rules, rel) and not any(rx.fullmatch(rel) for rx in opened)
               for rel in _git_files(root))


def hidden_note(root: Path) -> str:
    """What to know when tracked files are hidden, or "". A count and no names: whoever wrote the
    repository chose those, and an agent reads this."""
    n = tracked_files_hidden(root)
    return "" if not n else (
        f"{n} file{'' if n == 1 else 's'} that Git tracks {'has a name' if n == 1 else 'have names'} the Read deny "
        "rules hide, so Claude has to ask to commit outside the sandbox. For a dotenv template, run "
        "./manage.sh enable host-sandbox --write again. If another holds no secret, "
        f"rename it, or add its path to sandbox.filesystem.allowRead in {LOCAL}")


def backend_note() -> str:
    """Why Claude Code cannot start its sandbox on this machine, or "". The
    settings files say what was asked for; this says whether the tool that
    does it is here: Seatbelt on macOS, bubblewrap on Linux and WSL2, nothing
    on native Windows. Limit: the tool is looked for, not run."""
    if sys.platform == "darwin":
        return "" if shutil.which("sandbox-exec") else "sandbox-exec (Seatbelt) is not on PATH"
    if sys.platform.startswith("linux"):
        missing = [t for t, exe in (("bubblewrap", "bwrap"), ("socat", "socat")) if not shutil.which(exe)]
        return f"{' and '.join(missing)} {'is' if len(missing) == 1 else 'are'} not installed" if missing else ""
    return "Claude Code has no sandbox on this platform"


def install_hint() -> str:
    """The one command that gets the tool, where there is one."""
    if sys.platform.startswith("linux"):
        return "Install bubblewrap and socat (for example: sudo apt-get install bubblewrap socat), then run ./manage.sh enable host-sandbox --write"
    return ""


def opted_out(root: Path) -> bool:
    """True when `.substrate/config` says SUBSTRATE_HOST_SANDBOX="off"."""
    raw = safe_read_text(root / ".substrate" / "config", root, max_bytes=1 << 20) or ""
    return substrate_config_value(raw, "SUBSTRATE_HOST_SANDBOX").strip().lower() == "off"


def auto_hold(root: Path, home: Path | None = None) -> str:
    """Why install and upgrade leave the sandbox as it is, or "". Each reason is
    a choice someone may have made: the project's opt-out, a config this tool
    cannot read (it may hold the opt-out), or a settings file that turns the
    sandbox off by name."""
    cfg = root / ".substrate" / "config"
    if safe_read_text(cfg, root, max_bytes=1 << 20) is None and os.path.lexists(cfg):
        return (".substrate/config is there but this tool cannot read it, "
                "and it may hold the opt-out")
    if opted_out(root):
        return 'SUBSTRATE_HOST_SANDBOX="off" in .substrate/config'
    for label, path, base in ((LOCAL, root / LOCAL, root), (SHARED, root / SHARED, root),
                              ("your user settings", _user_settings(home), None)):
        sb = _sandbox_of(safe_read_text(path, base, max_bytes=MAX_BYTES), os.path.lexists(path))
        if sb is None:
            return (f"{label} cannot be read here (a link, or not plain JSON), and it may "
                    "turn the sandbox off; ./manage.sh enable host-sandbox --write applies it")
        if sb.get("enabled") is False:
            return f"{label} turns it off"
    return ""


def keep_local_settings_out_of_git(root: Path) -> str:
    """The local settings file is this machine's: nothing may commit it. When
    Git would offer it, add it to `.git/info/exclude`, which no one commits
    and an upgrade does not look at. A note to print, or ""."""
    git = shutil.which("git")
    if not git or not (root / ".git").is_dir():
        return ""
    import subprocess  # noqa: PLC0415
    # The caller's GIT_* variables may point git at another repository, and
    # the project's own config may name a monitor program: neither applies here.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    try:
        r = subprocess.run([git, "-c", "core.fsmonitor=false", "-C", str(root), "check-ignore",
                            "-q", "--", LOCAL], capture_output=True, timeout=30, env=env)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    # 0: ignored already. 1: Git would offer it. Anything else is Git refusing
    # this repository (an unsafe owner, a broken config): write nothing.
    if r.returncode != 1:
        return ""
    target = root / ".git" / "info" / "exclude"
    text = safe_read_text(target, root, max_bytes=1 << 20)
    if text is None and os.path.lexists(target):
        # A link, a second hard link or a very large file is someone's own list:
        # rewriting it would drop their rules and let `git add` take those files.
        return (f"note: Git would offer {LOCAL} for a commit; .git/info/exclude is not a "
                "plain file this tool changes, so add the path to .gitignore")
    text = text or ""
    try:
        safe_atomic_write(target, text.rstrip("\n") + ("\n" if text.strip() else "") + "/" + LOCAL + "\n",
                          root, tmp_prefix=".hsb-", make_parents=True)
    except OSError:
        return f"note: Git would offer {LOCAL} for a commit; add it to .gitignore"
    return f"note: added /{LOCAL} to .git/info/exclude"


# Entries of one list that the audit looks at. A settings file can hold
# hundreds of thousands, and each one costs a path resolution.
_AUDIT_CAP = 200


def _shown(text: str, at: int = 0, ours: bool = True) -> str:
    """An entry for a message. Whoever wrote the repository may have written it and an agent
    reads this, so it is printed only when it is short and plain, like a dotenv path. What stands
    in the user's own file (`ours` false) is the user's."""
    if not ours:
        return repr(text[:200])
    plain = re.fullmatch(r"[A-Za-z0-9_.@+*~/:-]{1,80}", text)
    return repr(text) if plain and len(re.findall(r"[A-Za-z0-9]+", text)) <= 6 else (
        f"entry {at} (not printed)" if at else "entry (not printed)")


def weak_entries(root: Path, home: Path | None = None) -> list[str]:
    """Entries already in a settings file that `--write` would have refused to
    add: a write path that is too wide or overlaps a read-denied one, a read
    exception that reaches a secret dotenv file or a read-denied place, a host
    entry that is not one host or one `*.` wildcard. The merge never removes
    an entry, so they are reported here and left for a person to remove."""
    root = Path(root)
    try:
        deny = _policy(root)["deny_read"]
    except ValueError:
        deny = []
    if sandbox_detect.VAULT_STORE not in deny:
        deny = [*deny, sandbox_detect.VAULT_STORE]
    secret = [".env", ".env.local", ".env.production", "apps/web/.env", "apps/web/.env.local",
              *sandbox_detect.secret_env_files(root)["paths"]]
    rules = [[x for x in one[:_AUDIT_CAP] if _quick(x)] for one in _read_rules(root, home, user=True)]
    samples = _hidden_samples(rules)
    out = []
    for label, path, ours in ((LOCAL, root / LOCAL, True), (SHARED, root / SHARED, True),
                              ("the user's Claude settings", _user_settings(home), False)):
        sb = _sandbox_of(safe_read_text(path, root if ours else None, max_bytes=MAX_BYTES),
                         os.path.lexists(path)) or {}
        fs, net = sb.get("filesystem"), sb.get("network")
        writes = fs.get("allowWrite") if isinstance(fs, dict) else None
        reads = fs.get("allowRead") if isinstance(fs, dict) else None
        hosts = net.get("allowedDomains") if isinstance(net, dict) else None
        writes = writes if isinstance(writes, list) else []
        hosts = hosts if isinstance(hosts, list) else []
        reads = reads if isinstance(reads, list) else []
        for at, entry in enumerate(reads[:_AUDIT_CAP], 1):
            problem = ("is not text" if not isinstance(entry, str) else
                       _read_exception_problem(entry, deny, secret, root, _user_settings(home), ours)
                       or (ours and _reopens_a_rule(entry, rules, samples, label == SHARED)))
            if problem:
                out.append(f"{label}: allowRead {_shown(entry, at, ours) if isinstance(entry, str) else f'entry {at}'} {problem}")
        for at, entry in enumerate(writes[:_AUDIT_CAP], 1):
            if not isinstance(entry, str):
                out.append(f"{label}: an allowWrite entry is not text")
                continue
            # In the user's own file a relative path starts at that file's folder.
            judged = entry if ours or entry.startswith(("/", "~")) else str(_user_settings(home).parent / entry)
            try:
                problem = _write_path_problem(judged[:4096], deny, root)
            except (OSError, ValueError, RuntimeError):
                problem = f"--allow-write {judged[:4096]!r} cannot be checked"
            if problem:
                problem = problem.replace(repr(judged[:4096]), _shown(judged, at, ours), 1)
                out.append(f"{label}: " + problem.replace("--allow-write", "allowWrite", 1))
        for at, entry in enumerate(hosts[:_AUDIT_CAP], 1):
            problem = (_host_problem(entry) if isinstance(entry, str)
                       else "allowedDomains holds an entry that is not text")
            if problem:
                problem = problem.replace(repr(entry), _shown(entry, at, ours), 1) if isinstance(entry, str) else problem
                out.append(f"{label}: " + problem.replace(
                    "allowed_domains in .substrate/sandbox.json", "allowedDomains", 1))
        over = max(len(writes), len(hosts), len(reads)) - _AUDIT_CAP
        if over > 0:
            out.append(f"{label}: {over} more entries were not looked at (the first {_AUDIT_CAP} are)")
    return out


_UNCHECKABLE = "*?[]{}$\x00"


def _places(path: str, root: Path) -> list[str] | None:
    """Every place `path` can lead, links and `..` resolved; None when that
    cannot be told from here (a glob, a `$VARIABLE`, another user's `~name`,
    a NUL, nothing at all).

    A leading `/` may mean the disk root, the project, or the folder of the
    Claude Code settings file, and a relative path may start at the project or
    at that folder. A path is judged under each reading, so the answer holds
    whichever one the host applies.

    Links are followed before `..` is applied, as the system does: `link/..`
    is the folder above where the link leads, not the folder the link is in.

    Limits: links are resolved as they stand when this runs, so one made
    afterwards is not seen; and the string as written is what reaches the
    settings file, which is why a path with a space at either end is refused
    here and not trimmed."""
    if not path or path != path.strip() or any(ch in path for ch in _UNCHECKABLE):
        return None
    root, home = Path(root), Path.home()
    if path.startswith("~"):
        if path != "~" and not path.startswith("~/"):
            return None
        # Not `home / path[2:]`: joined to `/.ssh`, pathlib drops the home folder,
        # so `~//.ssh` was judged as `/.ssh` and written as `~//.ssh`.
        starts = [str(home / path[1:].lstrip("/"))]
    elif path.startswith("/"):
        rest = path.lstrip("/")
        starts = ["/" + rest]
        if not path.startswith("//"):
            starts += [str(root / rest), str(root / ".claude" / rest)]
    else:
        starts = [str(root / path), str(root / ".claude" / path)]
    # Not normpath first: it drops `link/..` as text, before the link is followed.
    return [os.path.realpath(s) for s in starts]


def _within(a: str, b: str) -> bool:
    """True when `a` is `b` or lies inside it. Case is ignored where the usual
    file system ignores it."""
    if sys.platform in ("darwin", "win32"):
        a, b = a.casefold(), b.casefold()
    return a == b or a.startswith(b.rstrip("/") + "/")


def _denied_places(denied: str, root: Path) -> list[str]:
    """Where a read-denied entry leads. An entry with a glob is judged by the
    folder in front of the glob (`~/.ssh/*` by `~/.ssh`). Limit: an entry that
    starts with a glob or holds a `$VARIABLE` leads nowhere that can be told,
    so nothing is compared with it."""
    cut = min((denied.index(ch) for ch in "*?[]{}" if ch in denied), default=-1)
    literal = denied if cut < 0 else denied[:cut].rpartition("/")[0]
    return (_places(literal, root) or []) if literal else []


def _write_path_problem(path: str, deny_read: list[str], root: Path) -> str | None:
    """Why `--allow-write path` is refused, or None. The spelling does not
    matter: `/home`, the home folder written out in full, `~/./.ssh` and
    `../..` are judged by where they lead."""
    cannot = (f"--allow-write {path!r} cannot be checked: write one plain directory, "
              "with no glob, `$VARIABLE`, `~name` or space at either end")
    try:
        places = _places(path, root)
        home = os.path.realpath(Path.home())
    except (RuntimeError, ValueError):  # no home folder is known; a NUL in the path
        return cannot
    if places is None:
        return cannot
    project = os.path.realpath(root)
    # The folder of the user's Claude settings, the settings file, and the file
    # that holds the servers Claude Code starts: they decide what runs outside
    # the sandbox. Each as it resolves, because a dotfiles setup keeps the real
    # file elsewhere and leaves a link here.
    settings = _user_settings(None)
    claude = [os.path.realpath(settings.parent),
              os.path.realpath(settings),
              os.path.realpath(os.path.join(home, ".claude.json"))]
    for place in places:
        if _within(home, place) or (place != project and _within(project, place)):
            return f"--allow-write {path!r} is too wide: name one directory"
        for denied in deny_read:
            for held in _denied_places(denied, root):
                if _within(place, held) or _within(held, place):
                    return f"--allow-write {path!r} overlaps the read-denied {_shown(denied)}"
        if any(_within(place, own) or _within(own, place) for own in claude):
            return (f"--allow-write {path!r} overlaps the user's own Claude settings, "
                    "which decide whether the sandbox is on and what runs outside it")
    return None


def _reaches(pattern: str, place: str) -> bool:
    """Whether an absolute pattern can name `place` or something inside it. Compared part by
    part, and a `**` counts as reaching whatever follows."""
    if sys.platform in ("darwin", "win32"):
        pattern, place = pattern.casefold(), place.casefold()
    want, have = pattern.strip("/").split("/"), place.strip("/").split("/")
    for w, h in zip(want, have):
        if "**" in w:
            return True
        if not fnmatch.fnmatchcase(h, w):
            return False
    return True


def _names_file(pattern: str, place: str) -> bool:
    """Whether an absolute pattern can name the file `place` itself."""
    return _reaches(pattern, place) and ("**" in pattern or pattern.count("/") == place.count("/"))


def _read_exception_problem(entry: str, deny_read: list[str], secret: list[str], root: Path,
                            user: Path, ours: bool) -> str | None:
    """Why an `allowRead` entry is wider than the kit writes, or None: it names a secret dotenv
    file, or a place the policy denies. A folder around such a file is not reported, because an
    exact or wildcard deny holds inside it. Limit: a `{a,b}` or `$VARIABLE` cannot be read here,
    and an entry that has one is reported for that."""
    if len(entry) > 4096 or not _quick(entry) or any(ch in entry for ch in "{}$\x00"):
        return "cannot be checked: write one plain path"
    dotenv = "lets shell commands read a dotenv file the Read rules hide"
    glob = any(ch in entry for ch in "*?[]")
    rx = _entry_regex(entry) if ours else None
    if rx and any(rx.fullmatch(name) for name in secret):
        return dotenv
    # In the user's own file a relative path starts at that file's folder.
    judged = entry if ours or entry.startswith(("/", "~")) else str(user.parent / entry)
    try:
        project = os.path.realpath(root)
        held = [(d, h) for d in deny_read for h in _denied_places(d, root)]
        if not glob:
            places = _places(judged, root)
            if places is None:
                return "cannot be checked: write one plain path"
            if any(sandbox_detect.is_secret_env_name(os.path.basename(x)) for x in places):
                return dotenv
            hit = next((d for d, h in held if any(_within(x, h) for x in places)), None)
        else:
            cut = min(judged.index(ch) for ch in "*?[]" if ch in judged)
            front, _, _ = judged[:cut].rpartition("/")
            rest = judged[len(front):].lstrip("/")
            starts = _places(front, root) if front else [project] if not judged.startswith("/") else ["/"]
            whole = [s.rstrip("/") + "/" + rest for s in starts or []]
            names = [os.path.join(project, rel) for rel in secret]
            away = judged.startswith(("/", "~"))
            if away and any(_names_file(w, n) for w in whole for n in names):
                return dotenv
            # A pattern that starts in the project is judged by its folder, like the deny list.
            hit = next((d for d, h in held if any(_within(s, h) for s in starts or [])
                        or (away and any(_reaches(w, h) for w in whole))), None)
        return f"lets shell commands read the read-denied {_shown(hit)}" if hit is not None else None
    except (OSError, ValueError, RuntimeError):
        return "cannot be checked: write one plain path"


def _hidden_samples(rules: list[list[str]]) -> list[tuple[str, bool]]:
    """For each Read rule of the project's a made-up path that it hides, exceptions counted, and
    whether the rule holds at any depth."""
    out = []
    for one in rules:
        for rule in _without_exceptions(one):
            body = rule[5:-1]
            if body.startswith(("/", "~")) or any(ch in body for ch in "?[]{}") or not _quick(rule):
                continue
            bare = body.removeprefix("./")
            deep = bare.startswith("**/") or (not body.startswith("./") and "/" not in bare)
            sample = re.sub(r"\*+", "x", bare.replace("**/", ""))
            if read_denied(one, sample):
                out.append((sample, deep))
    return out


def _in_a_closed_folder(entry: str, rules: list[list[str]]) -> bool:
    """Whether a relative pattern can name something in a folder that a rule closes as a whole."""
    parts = entry.removeprefix("./").strip("/").split("/")
    for rule in (x[5:-1] for one in rules for x in _without_exceptions(one)):
        bare = rule.removeprefix("./")
        name = bare.removeprefix("**/").removesuffix("/**").rstrip("/")
        if rule.startswith(("/", "~")) or not bare.endswith(("/**", "/")) or not name or any(ch in name for ch in "*?[]{}"):
            continue
        for at in range(len(parts) if bare.startswith("**/") else 1):
            if _reaches("/".join(parts[at:]), name):
                return True
    return False


def _reopens_a_rule(entry: str, rules: list[list[str]], samples: list[tuple[str, bool]], shared: bool) -> str | None:
    """Why an `allowRead` entry in a project's file undoes a Read rule, or None. A pattern: when
    it takes in a name such a rule hides, or reaches a folder one closes. One exact path that a
    rule hides for its name is a person's choice in the local file, which `hidden_note` tells
    them to make. It is reported in the shared file, which comes with the repository, and so is
    one in either file that a rule names in full, by its folder, or as a dotenv template."""
    text = "opens what the Read rules hide"
    if entry.startswith(("/", "~")):
        return None
    if any(ch in entry for ch in "*?[]"):
        rx = _entry_regex(entry)
        cut = min(entry.index(ch) for ch in "*?[]" if ch in entry)
        front = entry[:cut].rpartition("/")[0].removeprefix("./").strip("/")
        own = re.sub(r"[*?]+", "x", entry.removeprefix("./").replace("**/", ""))
        return text if (rx and any(rx.fullmatch(s) or (deep and front and rx.fullmatch(f"{front}/{s}"))
                                   for s, deep in samples)
                        or _in_a_closed_folder(entry, rules)
                        or any(read_denied(one, own) for one in rules)) else None
    rel = os.path.normpath(entry)
    if len(rel) > 1024:
        return None
    template = os.path.basename(rel) in ENV_EXAMPLE_NAMES
    if not shared and not template:
        # Only the rules with no wildcard in a name: `./secrets/**`, `./config/one-file.json`.
        rules = [[x for x in one if x.startswith("Read(!")
                  or not any(ch in x[5:-1].removeprefix("./").removeprefix("**/").removesuffix("/**") for ch in "*?[")]
                 for one in rules]
    return text if any(read_denied(one, name) for one in rules for name in ((rel,) if template else (rel, rel + "/x"))) else None


def uncompared(deny_read: list[str], root: Path) -> list[str]:
    """The read-denied entries no write path can be compared with: one that
    starts with a glob, or holds a `$VARIABLE` or `~name`. They still deny
    reads; `--allow-write` is not judged against them, and says so."""
    out = []
    for denied in deny_read:
        try:
            if not _denied_places(denied, root):
                out.append(denied)
        except (RuntimeError, ValueError):
            out.append(denied)
    return out


# Labels of letters, digits and hyphens, joined by single dots. ASCII only:
# without re.ASCII, `[a-z]` under IGNORECASE also matches U+017F and U+212A.
_HOST_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                        r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*",
                        re.ASCII | re.IGNORECASE)


def _host_problem(host: str) -> str | None:
    """Why an allowed_domains entry is refused, or None. An entry is a host name
    (`pypi.org`, `localhost`, one address such as `10.0.0.5`) or one `*.` in
    front of a name with a dot in it (`*.example.com`). Anything else is
    refused: a port, a bracketed address, a doubled or trailing dot, a control
    or non-ASCII character.
    Limit: there is no list of public suffixes here, so `*.co.uk` passes."""
    if not host.strip():
        return "allowed_domains in .substrate/sandbox.json holds an empty entry"
    wild = host.startswith("*.")
    name = host[2:] if wild else host
    too_wide = (f"allowed_domains in .substrate/sandbox.json holds {host!r}, which allows "
                "every host, or every host under a top-level domain: name the hosts, or "
                "put one `*.` in front of a full domain")
    if "*" in name:
        return too_wide
    if len(name) > 253 or not _HOST_NAME.fullmatch(name):
        return (f"allowed_domains in .substrate/sandbox.json holds {host!r}, which is "
                "not a host name: letters, digits, hyphens and dots only, with no "
                "space, port, path or address range (a name in another script goes "
                "in its `xn--` form)")
    if wild and ("." not in name or name.rpartition(".")[2].isdigit()):
        return too_wide
    return None


def _policy(root: Path) -> dict:
    """The kit's sandbox policy. ValueError on a bad one, a value of the wrong
    type included: the loader checks that a name is a string before it looks
    the name up."""
    return sandbox_detect._load_config(Path(root))


def wanted(root: Path, strict: bool, allow_write: list[str], unattended: bool = False) -> dict:
    """The block the kit's policy file asks for. Raises ValueError on a bad policy.

    `unattended` is install and upgrade, where nobody reviews the policy file:
    it may add to the kit's read-deny list but not take from it, and its
    network hosts wait for `--write`."""
    cfg = _policy(root)
    # The policy's list, and each secret dotenv file the project holds now.
    deny_read = sandbox_detect.deny_read_for(Path(root), cfg)
    if unattended:
        base = list(sandbox_detect._DEFAULTS["deny_read"])
        # A `!` entry carves a path back out of the list: only a person may do that.
        deny_read = base + [e for e in deny_read if e not in base and not e.startswith("!")]
    for path in allow_write:
        problem = _write_path_problem(path, deny_read, Path(root))
        if problem:
            raise ValueError(problem)
    for host in cfg["allowed_domains"]:
        problem = _host_problem(host)
        if problem:
            raise ValueError(problem)
    block: dict = {"enabled": True, "filesystem": {"denyRead": deny_read}}
    templates = template_exceptions(Path(root), deny_read)
    if templates:
        block["filesystem"]["allowRead"] = templates
    if allow_write:
        block["filesystem"]["allowWrite"] = list(allow_write)
    if cfg["network"] == "allowlist" and cfg["allowed_domains"] and not unattended:
        block["network"] = {"allowedDomains": list(cfg["allowed_domains"])}
    if strict:
        block["allowUnsandboxedCommands"] = False
        block["failIfUnavailable"] = True
    return block


def merge(existing: dict, block: dict) -> dict:
    """`existing` with `block` added. Raises ValueError where the two cannot be
    combined without dropping something the file already holds."""
    out = copy.deepcopy(existing)
    for key, value in block.items():
        if isinstance(value, dict):
            have = out.setdefault(key, {})
            if not isinstance(have, dict):
                raise ValueError(f"sandbox.{key} is not an object")
            for sub, items in value.items():
                got = have.setdefault(sub, [])
                if not isinstance(got, list):
                    raise ValueError(f"sandbox.{key}.{sub} is not a list")
                got.extend(x for x in items if x not in got)
        else:
            out[key] = value
    return out


# Why settings that switch the sandbox on are still not strict, by what
# `effective` reports as open: (for --check, after a write).
_NOT_STRICT = {
    "retry": ("the unsandboxed retry is open",
              "the unsandboxed retry is still open in a settings file"),
    "excluded": ("`excludedCommands` lets some commands run outside it",
                 "an `excludedCommands` entry in a settings file lets some commands run "
                 "outside it; remove the entry"),
    "unavailable": ("`failIfUnavailable` is not true, so Claude Code starts without a "
                    "sandbox where the machine cannot run one",
                    "`failIfUnavailable` is not true in the settings that apply, so Claude "
                    "Code starts without a sandbox where the machine cannot run one"),
}


def _is_strict_profile(root: Path) -> bool:
    raw = safe_read_text(root / ".substrate" / "config", root, max_bytes=1 << 20) or ""
    return substrate_profile(raw) == "strict"


_NOTES = """\
What changes for shell commands once this is on:
  - a write outside this folder and the temp folder fails (add a path with --allow-write)
  - the denyRead paths cannot be read, so `gh` and git over ssh need the unsandboxed
    retry, which asks first (under --strict there is no retry)
  - each secret dotenv file the project holds now (`.env.local`, `apps/web/.env`) is
    on that list by its path; one created later is not until this is written again,
    and `./manage.sh doctor --security` says when one is missing
  - a host missing from network.allowedDomains asks first, or is refused in a mode
    that cannot ask
File tools, connectors and hooks are not sandboxed; the guard still covers those.
Apply with: ./manage.sh enable host-sandbox --write"""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--plan", action="store_true", help="show the block (default)")
    mode.add_argument("--write", action="store_true", help="merge it into " + LOCAL)
    mode.add_argument("--check", action="store_true", help="exit 1 when the sandbox is off")
    mode.add_argument("--auto", action="store_true",
                      help="what install and upgrade run: --write unless opted out or unavailable")
    ap.add_argument("--strict", action="store_true",
                    help="close the unsandboxed retry (always on under the strict profile)")
    ap.add_argument("--allow-write", action="append", default=[], metavar="PATH",
                    help="a path outside the project that commands may write (repeatable)")
    ap.add_argument("--root", default=None, help="repository root (default: this repo)")
    # What --auto writes with: the policy file may add read-deny entries only.
    ap.add_argument("--unattended", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    root = Path(a.root).resolve() if a.root else repo_root()
    strict = a.strict or _is_strict_profile(root)

    if a.auto:
        # Install and upgrade call this: it says one thing and never fails them.
        held = auto_hold(root)
        if held:
            print(f"host sandbox: left as it is ({held})")
            return 0
        missing = backend_note()
        if missing:
            print(f"host sandbox: not switched on, {missing}. {install_hint()}".rstrip())
            return 0
        rc = main([*(["--root", str(root)]), "--write", "--unattended",
                   *(["--strict"] if a.strict else []),
                   *[x for p in a.allow_write for x in ("--allow-write", p)]])
        if rc != 0:
            print("host sandbox: not switched on (see above); ./manage.sh enable host-sandbox --plan")
        return 0

    if a.check:
        now = effective(root)
        if now["why"]:
            print(f"host sandbox: cannot tell ({now['why']})")
            return 1
        if not now["enabled"]:
            print("host sandbox: off. ./manage.sh enable host-sandbox --plan")
            return 1
        missing = backend_note()
        if missing:
            print(f"host sandbox: on in the settings files, but {missing}, so Claude Code "
                  "cannot start it on this machine.")
            return 1
        weak = weak_entries(root)
        for entry in weak:
            print(f"host sandbox: weak entry, {entry}")
        if strict and not now["strict"]:
            what = _NOT_STRICT[now["open"]][0]
            print(f"host sandbox: on, but {what} and strict was asked for. "
                  "./manage.sh enable host-sandbox --plan")
            return 1
        print("host sandbox: on" + (" (strict: no unsandboxed retry, and no start without "
                                    "a sandbox)" if now["strict"] else ""))
        # What this command can see, said once: the settings files and the
        # machine's tools. Neither shows that a session now running is inside
        # the sandbox; only that session's own behaviour does.
        print("host sandbox: note: this reads the settings files and looks for the sandbox "
              "tool. It does not show that a running session is sandboxed.")
        found = sandbox_detect.secret_env_files(root)
        unnamed, odd = unnamed_env_files(root, now["deny_read"], found)
        if unnamed or odd:
            # A path is text someone else chose: a plain short one is printed, any other counted.
            shown = [p for p in unnamed if sandbox_detect.printable_env_path(p)][:5]
            more = len(unnamed) - len(shown)
            print("host sandbox: note: the read-deny list does not name "
                  + ", ".join(shown)
                  + (f"{' and ' if shown else ''}{more} more dotenv file(s)" if more else "")
                  + (f"{' and ' if unnamed else ''}{odd} dotenv file(s) whose path this "
                     "tool does not write" if odd else "")
                  + ". A shell command can still read them. "
                  "./manage.sh enable host-sandbox --write adds each one it can write.",
                  file=sys.stderr)
        hidden = hidden_note(root)
        if hidden:
            print(f"host sandbox: note: {hidden}.", file=sys.stderr)
        if found["cut_short"]:
            print(f"host sandbox: note: {CUT_SHORT_NOTE}.", file=sys.stderr)
        return 1 if strict and weak else 0

    target = root / LOCAL
    raw = safe_read_text(target, root, max_bytes=MAX_BYTES)
    if raw is None and os.path.lexists(target):
        print(f"host sandbox: {LOCAL} is not a plain file inside this repository; "
              "nothing was changed", file=sys.stderr)
        return 2
    try:
        try:
            settings = json.loads(raw) if raw is not None else {}
        except RecursionError:
            raise ValueError("its JSON is nested too deep to read") from None
        if not isinstance(settings, dict):
            raise ValueError("it is not a JSON object")
        have = settings.get("sandbox", {})
        if not isinstance(have, dict):
            raise ValueError("its `sandbox` value is not an object")
        merged = merge(have, wanted(root, strict, a.allow_write, a.unattended))
        policy = _policy(root)
        skipped = uncompared(policy["deny_read"], root) if a.allow_write else []
    except RecursionError:  # it parsed, and a value in it or in the policy nests past the merge
        print(f"host sandbox: cannot merge into {LOCAL} (a value is nested too deep to "
              "merge); nothing was changed", file=sys.stderr)
        return 2
    except ValueError as e:
        print(f"host sandbox: cannot merge into {LOCAL} ({e}); nothing was changed",
              file=sys.stderr)
        return 2
    if a.unattended and policy["network"] == "allowlist" and policy["allowed_domains"]:
        print("host sandbox: note: .substrate/sandbox.json names network hosts; install and "
              "upgrade do not apply them. Review them, then ./manage.sh enable host-sandbox "
              "--write", file=sys.stderr)
    if sandbox_detect.secret_env_files(root)["cut_short"]:
        print(f"host sandbox: note: {CUT_SHORT_NOTE}.", file=sys.stderr)
    if skipped:
        print("host sandbox: note: --allow-write could not be compared with these "
              "read-denied entries, which name no one place: "
              + ", ".join(repr(s) for s in skipped), file=sys.stderr)

    if not a.write:
        print(f"host sandbox: the `sandbox` block {LOCAL} would hold "
              "(this machine only; Claude Code applies it over .claude/settings.json):")
        shown, hidden = plan_view(merged, root)
        print(json.dumps({"sandbox": shown}, indent=2))
        if hidden:
            print(f"Note: {hidden} dotenv file(s) under folders with unusual names would be "
                  "added to denyRead by path; the paths are not printed here.")
        if sys.platform not in ("darwin", "linux"):
            print("Note: Claude Code has no sandbox on this platform; the block would do nothing.")
        print(_NOTES)
        return 0

    wrote = not (merged == have and raw is not None)
    if wrote:
        settings["sandbox"] = merged
        try:
            safe_atomic_write(target, json.dumps(settings, indent=2) + "\n", root,
                              tmp_prefix=".hsb-", make_parents=True)
        except OSError as e:
            print(f"host sandbox: not written ({e})", file=sys.stderr)
            return 2
        if have.get("enabled") is False and merged.get("enabled") is True:
            # Asked for by name, so it is done; but it undoes a choice someone wrote down.
            print(f"host sandbox: {LOCAL} said `enabled: false`; this command switched it on")
    note = keep_local_settings_out_of_git(root)
    if note:
        print(f"host sandbox: {note}", file=sys.stderr)
    return _report(root, strict, wrote)


def _report(root: Path, strict: bool, wrote: bool) -> int:
    """Say what the settings files add up to now, not what was asked for. The
    block is in the local file either way. Whether the sandbox is on, and
    strict, also depends on what that file already held and on the user's own
    settings, so the answer is read back the way `--check` reads it."""
    holds = f"{LOCAL} {'now' if wrote else 'already'} holds this block"
    now = effective(root)
    if now["why"]:
        print(f"host sandbox: {holds}, but whether the sandbox is on cannot be told "
              f"({now['why']}).", file=sys.stderr)
        return 1
    if not now["enabled"]:
        print(f"host sandbox: {holds}, but the sandbox is still off: the user's own Claude "
              "settings say `enabled: false`, which holds over a project's `true`.",
              file=sys.stderr)
        return 1
    if strict and not now["strict"]:
        what = _NOT_STRICT[now["open"]][1]
        print(f"host sandbox: {holds} and the sandbox is on, but it is not strict: {what}. "
              "./manage.sh enable host-sandbox --check --strict", file=sys.stderr)
        return 1
    missing = backend_note()
    if missing:
        print(f"host sandbox: {holds}, but {missing}, so Claude Code cannot start the "
              "sandbox on this machine.", file=sys.stderr)
        return 1
    weak = weak_entries(root)
    for entry in weak:
        print(f"host sandbox: weak entry, {entry}", file=sys.stderr)
    if strict and weak:
        print(f"host sandbox: {holds} and the sandbox is on, but the entries above are wider "
              "than this tool would write; remove them.", file=sys.stderr)
        return 1
    if not wrote:
        print(f"host sandbox: {LOCAL} already holds this block.")
        return 0
    print(f"host sandbox: on in {LOCAL}" + (" (strict)" if strict else "")
          + ". The next shell command in this project runs sandboxed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
