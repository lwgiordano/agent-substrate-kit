#!/usr/bin/env python3
"""Single source of truth for "is this shell command dangerous?".

This module OWNS the detection (the regexes and the decision logic). It is
used by BOTH:
  - the agent Bash exfil guard (check_exfil_guard.py — a thin stdin/exit
    adapter that calls into here)
  - the .substrate/config command-value validator (check_substrate_config.py)

so a command the agent's Bash hook would block (e.g. a local-file upload)
cannot pass config validation and then execute in CI via LINT_CMD/
TYPECHECK_CMD/TEST_CMD. Detection lives HERE, not in the hook adapter, so
editing the hook adapter cannot silently change config command validation
(the v3.2.15 finding: an overfit `_looks_dangerous` in the hook file
weakened both paths at once).

A TRIPWIRE, NOT A SANDBOX — pattern matching, not shell parsing. A
determined attacker can mutate command shape to evade. The integrity of the
critical regexes is hash-pinned in check_hook_smoke.py so a silent
weakening (overfit to a canary) is caught by the gate.

Stdlib only.
"""
from __future__ import annotations

import errno
import fnmatch
import functools
import os
import re
import shlex
import stat
from pathlib import Path

import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from _substrate_root import substrate_root as _sr
    _ROOT = _sr()
except Exception:
    _ROOT = Path.cwd()


class CommandPolicyUnavailable(RuntimeError):
    """The command policy could not load — callers must fail closed."""


_VALID_PROFILES = {"starter", "standard", "strict"}


# Sensitive file shapes. Kept broad on purpose: matching the path is
# necessary but not sufficient — it must co-occur with a read/transfer
# verb (see _READ_VERBS / _EXFIL) for a block. The example files a README
# tells people to copy (`.env.example`, `.sample`, `.template`, `.dist`,
# `.defaults`) hold no secrets and are not matched.
# The run in front of a keyword holds no `/`: a `/` is itself a place a name
# may start, so this matches the same commands as `[\w./-]*` did, and a long
# run of slashes is no longer walked once per slash (4 seconds on 16 KB).
_SENSITIVE = re.compile(
    r"(?i)(?:^|[\s=@'\"/])(?:\.env(?!\.(?:example|sample|template|dist|defaults)(?![\w.-]))(?:\.[\w.-]+)?|"
    r"[\w.-]*(?:secret|credential|password|passwd|private[_-]?key)[\w./-]*|"
    r"id_rsa(?!\.pub)|id_ed25519(?!\.pub)|\.pem|\.p12|\.pfx|\.keystore|"
    r"\.aws/credentials|\.ssh/id_(?!\w+\.pub)|\.netrc|\.npmrc|\.pypirc|"
    r"service[_-]?account.*\.json|gcloud.*credentials)"
)
_READ_VERBS = re.compile(
    r"(?i)\b(?:cat|bat|less|more|head|tail|nl|xxd|od|strings|"
    r"grep|egrep|fgrep|rgrep|zgrep|zegrep|zfgrep|bzgrep|xzgrep|rg|ag|ack|awk|sed|sort|uniq|cut|"
    r"base64|openssl|gpg|python3?\s+-c|node\s+-e|ruby\s+-e|perl\s+-e)\b"
)
# A file whose NAME alone says it holds secrets: the dotenv family (not the
# example files), direnv's .envrc, SSH private keys (not the .pub half),
# keystores, .netrc and .pypirc, the AWS credentials file, and the .ssh, .aws
# and .gnupg directories themselves. Narrower than _SENSITIVE (no keyword such
# as "password" in a path), so it can be paired with commands too common to
# pair with the broad shape: `git add`, `tar`, `cp`, `source`.
# One lookbehind and no nested repetition: the search is linear in the command.
# Limit: a certificate or key in a .pem file is not matched by its suffix.
_SECRET_FILE = re.compile(
    r"(?i)(?<![\w.-])(?:"
    r"\.env(?!\.(?:example|sample|template|dist|defaults)(?![\w.-]))(?:[._-][\w.-]*)?"
    r"|\.envrc|id_(?:rsa|ed25519|ecdsa|dsa)"
    r"|[\w.-]*\.(?:p12|pfx|keystore|jks)"
    r"|\.netrc|\.pypirc|\.aws/credentials"
    r"|\.(?:ssh|aws|gnupg)(?:/\*?)?(?![\w./-])"
    r")(?![\w.-])"
)
# Commands that print, load, archive or open the file they are given. They are
# looked for as a WORD OF THE COMMAND (see _simple_commands), never as text
# anywhere in it: "pr", "join", "column" and "source" are also ordinary words
# inside a quoted commit message, which is one word to the shell.
_SECRET_VERB_WORDS = frozenset({
    "tac", "dd", "diff", "sdiff", "cmp", "comm", "paste", "join", "rev", "fold", "fmt", "pr",
    "column", "expand", "hexdump", "hd", "zcat", "bzcat", "xzcat", "iconv", "pv", "batcat",
    "most", "jq", "yq", "perl", "ruby", "php", "lua",
    "shuf", "split", "csplit", "look", "unexpand", "tsort", "base32", "basenc",
    "zless", "zmore", "zstdcat", "lzcat", "xargs", "man",
    "source", ".", "tar", "zip", "unzip", "gzip", "gunzip", "bzip2", "xz", "7z",
    "vi", "vim", "nvim", "view", "nano", "emacs", "ed", "xclip", "xsel", "wl-copy", "pbcopy",
})
_GIT_SECRET_SUBCOMMANDS = frozenset({"diff", "show", "add", "blame", "cat-file", "stash", "log"})
# Words that may stand in front of the word a command runs.
_LEAD_WORDS = frozenset({"then", "do", "else", "elif", "if", "while", "until", "time", "command",
                         "builtin", "exec", "sudo", "nohup", "nice", "!"})
_COPY_WORDS = frozenset({"cp", "mv", "ln", "install", "rsync"})
_SHELL_WORDS = frozenset({"bash", "sh", "zsh", "dash", "ksh"})
_GREP_WORDS = frozenset({"grep", "egrep", "fgrep", "rgrep", "zgrep", "zegrep", "zfgrep"})
# Search tools that skip hidden files and what .gitignore lists, until told not to.
_HIDDEN_SEARCH_WORDS = frozenset({"rg", "ag"})
# The options of grep, rg and ag that take a value, short ones by letter and
# long ones by name, so that a value is not read as a file to search.
_SEARCH_SHORT_VALUES = {"grep": frozenset("efABCmdD"), "rg": frozenset("efgtTABCmdjMrE"),
                        "ag": frozenset("gGABCmpW")}
_SEARCH_LONG_VALUES = {
    "grep": frozenset({
        "--regexp", "--file", "--include", "--exclude", "--exclude-dir", "--exclude-from", "--label",
        "--max-count", "--context", "--after-context", "--before-context", "--directories",
        "--devices", "--binary-files", "--group-separator"}),
    "rg": frozenset({
        "--regexp", "--file", "--glob", "--iglob", "--type", "--type-not", "--type-add",
        "--type-clear", "--context", "--after-context", "--before-context", "--max-count",
        "--max-depth", "--maxdepth", "--threads", "--max-columns", "--replace", "--encoding",
        "--sort", "--sortr", "--color", "--colors", "--max-filesize", "--ignore-file", "--pre",
        "--pre-glob", "--engine", "--context-separator", "--field-context-separator",
        "--field-match-separator", "--path-separator", "--dfa-size-limit", "--regex-size-limit",
        "--hyperlink-format", "--hostname-bin", "--generate"}),
    "ag": frozenset({
        "--ignore", "--ignore-dir", "--depth", "--file-search-regex", "--filename-pattern",
        "--path-to-ignore", "--max-count", "--context", "--after", "--before", "--width",
        "--pager", "--workers"}),
}
# rg options that make it read what an ignore file lists.
_RG_IGNORE_OFF = frozenset({"--no-ignore", "--no-ignore-vcs", "--no-ignore-dot", "--no-ignore-global",
                            "--no-ignore-exclude", "--no-ignore-parent"})
# A redirection operator standing alone as a word: its target is the next word.
_REDIRECT_ALONE = re.compile(r"\d*(?:&?>>?|<<?<?)")
# Files and directories one command's recursive searches may look at.
_WALK_BUDGET = 20_000
# Words of one simple command that are tried as the word it runs. A command
# runs one word; later ones are tried because a wrapper (`sudo`, `timeout 30`,
# `xargs`) puts it there. Without a limit, a command that repeats one word
# costs the square of its length: 16 KB of `grep -r` took 19 seconds.
_TRIES = 16
# Where one simple command ends and the next begins. Grouping and command
# substitution start a new one: `(tac f)`, `{ tac f; }`, `$(tac f)`.
_COMMAND_BREAK = re.compile(r"\|\||&&|\$\(|[;|&\n(){}`]")
# An --exclude argument names a file to leave it out. Only a plain word counts
# as its value: `--exclude=$(<file)` is a read, not an exclusion. `-x` is not
# taken here at all: `bash -x FILE` runs the file and prints every line of it.
_EXCLUDE_ARG = re.compile(r"(?i)--exclude(?:-dir|-from)?(?:=|\s+)['\"]?[\w.*?\[\]/~-]+['\"]?(?=\s|$)")
# `< file`: the file's content is fed to a command. Not `<<` (heredoc), `<&` or `<(`.
_REDIRECT_IN = re.compile(r"(?<!<)<(?![<(&])\s*['\"]?([^\s'\"|;&<>()]+)")
# A word that is an output redirection, alone (`>`, `2>`) or with its target (`2>/dev/null`).
_REDIRECT_OUT = re.compile(r"\d*&?>")
_WORD_BREAK = re.compile(r"[\s'\"|;&<>()`$={}]+")
_WALK_SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", ".substrate"}
# Entries of one directory that a wildcard is matched against.
_LIST_CAP = 5000
# Tried by name when a directory holds more entries than are listed.
_COMMON_SECRET_NAMES = (".env", ".env.local", ".env.production", ".env.development",
                        ".env.staging", ".env.test", ".envrc", ".netrc", ".pypirc",
                        "id_rsa", "id_ed25519", "id_ecdsa", "credentials")
_EXFIL = re.compile(
    r"(?i)\b(?:curl|wget|nc|ncat|netcat|scp|sftp|rsync|ftp|"
    r"telnet|socat)\b"
)
_GREP_TOOL = re.compile(r"(?i)\b(?:[efrz]?grep|rg|ag|ack)\b")
_RECURSIVE_FLAG = re.compile(r"(?i)(?:^|\s)--?[a-z]*r[a-z]*(?:\s|$)|--recursive\b")
_SECRET_KEYWORD = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|bearer)"
)
_MOVE_TO_PUBLIC = re.compile(
    r"(?i)\b(?:cp|mv|install|tee)\b[^\n]*(?:/tmp/|/var/tmp/|/dev/shm/|"
    r"/public/|~/public|\.\./)"
)
# --- standard-tier additions ---
_ENV_DUMP = re.compile(
    r"(?i)(?:^|[;&|]|\s)(?:printenv\b\s*$|printenv\b\s*[|>]|"
    r"env\b\s*$|env\b\s*[|>]|set\b\s*[|>])"
)
_PY_ENVIRON = re.compile(r"(?i)os\.environ|import\s+os[^\n]*environ")
_GIT_GREP_SECRET = re.compile(
    r"(?i)\bgit\s+grep\b[^\n]*"
    r"(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|bearer)"
)
_ARCHIVE_EXFIL = re.compile(
    r"(?i)\b(?:tar|zip|7z|gzip)\b[^\n]*(?:/tmp/|/var/tmp/|/dev/shm/|/public/)"
)
_FIND_EXEC_SECRET = re.compile(
    r"(?i)\bfind\b[^\n]*(?:\.env|secret|credential|private[_-]?key|id_rsa)"
    r"[^\n]*-exec"
)
_HEREDOC_SECRET = re.compile(
    r"(?is)\b(?:python3?|node|ruby|perl)\b[^\n]*<<.*?"
    r"(?:\.env\b|secret|credential|private[_-]?key|id_rsa|\.pem|os\.environ|\.ssh/)"
)
_ARCHIVE_PIPE_NET = re.compile(
    r"(?i)\b(?:tar|zip|7z|gzip|cat|dd)\b[^\n|]*\|[^\n]*"
    r"\b(?:curl|wget|nc|ncat|socat)\b"
)
_RSYNC_URL_PUSH = re.compile(r"(?i)\brsync\b[^\n]*\srsync://[^\n]*")
_GH_GIST = re.compile(r"(?i)\bgh\s+gist\s+create\b[^\n]*\s[\w./~-]*\.[\w]")
_NET_UPLOAD_FILE = re.compile(
    r"(?i)\b(?:curl|wget)\b[^\n]*"
    r"(?:"
    r"(?:-F|--form(?:-string)?|-d|--data(?:-binary|-raw|-urlencode)?)\s*\S*[@<][\w./~-]"
    r"|(?:-T|--upload-file)\s+\S"
    r"|--(?:post|body)-file[=\s]\S"
    r"|--body-data\s*@"
    r")"
)
_HTTPIE_UPLOAD = re.compile(
    r"(?i)(?:^|\s|;|&&)\s*(?:http|https|httpie)\b[^\n]*"
    r"\s[\w.-]+(?::=)?@[\w./~-]+"
)
_SCP_RSYNC_TOOL = re.compile(r"(?i)\b(?:scp|rsync|sftp)\b")
_REMOTE_DEST = re.compile(r"^[\w.@-]+:")  # host:path, not a URL (no //)
_STDIN_NET = re.compile(
    r"(?i)\b(?:nc|ncat|netcat|socat|curl|wget|telnet|http|https|httpie|ftp|sftp)\b[^\n]*<\s*[\w./~-]"
)
_INTERP_NET = re.compile(
    r"(?is)\b(?:python3?|node|ruby|perl)\b.*?"
    r"(?:requests\.(?:post|put|patch)|urlopen|urllib|http\.client|"
    r"fetch\(|net/http|httparty|XMLHttpRequest|LWP::UserAgent|"
    r"socket\.|\.connect\(|\.send\(|\.request\(|require\(['\"]https?['\"])"
)
_INTERP_OPEN = re.compile(
    r"(?is)\b(?:python3?|node|ruby|perl)\b.*?"
    r"(?:open\(|\bopen\s+my\b|open\s+['\"<]|read_text|readFileSync|"
    r"File\.read|IO\.read|Path\(|<\s*['\"][\w./~-]+['\"])"
)

# ReDoS / pathological-input guard: cap the bytes we run regexes over.
_MAX_CMD_LEN = 16_000

# Critical regexes whose integrity is hash-pinned by check_hook_smoke.py.
# Weakening any of these (e.g. overfitting it to a canary) changes the SHA
# and BLOCKS the gate — silent weakening is impossible. Order-stable.
INTEGRITY_REGEXES = {
    "SENSITIVE": _SENSITIVE.pattern,
    "READ_VERBS": _READ_VERBS.pattern,
    "EXFIL": _EXFIL.pattern,
    "NET_UPLOAD_FILE": _NET_UPLOAD_FILE.pattern,
    "HTTPIE_UPLOAD": _HTTPIE_UPLOAD.pattern,
    "STDIN_NET": _STDIN_NET.pattern,
    "ARCHIVE_PIPE_NET": _ARCHIVE_PIPE_NET.pattern,
    "ENV_DUMP": _ENV_DUMP.pattern,
    "MOVE_TO_PUBLIC": _MOVE_TO_PUBLIC.pattern,
    "INTERP_NET": _INTERP_NET.pattern,
    "INTERP_OPEN": _INTERP_OPEN.pattern,
    "SECRET_FILE": _SECRET_FILE.pattern,
    "EXCLUDE_ARG": _EXCLUDE_ARG.pattern,
    "REDIRECT_IN": _REDIRECT_IN.pattern,
}


@functools.lru_cache(maxsize=4096)
def _is_secret_name(name: str) -> bool:
    return bool(_SECRET_FILE.search(" " + name + " "))


def _simple_commands(cmd: str, depth: int = 0) -> list:
    """The command as word lists, one per simple command, including the script
    of `sh -c '...'` or `eval '...'` and a substitution kept inside double
    quotes. Pattern matching, not shell parsing: a quoted separator splits
    early, which can only add commands to look at."""
    out = []
    for part in _COMMAND_BREAK.split(cmd):
        try:
            toks = shlex.split(part)
        except ValueError:
            # A separator inside quotes cut the part mid-string. Take the words
            # without the stray quote, so `sh -c 'tac f; x'` still shows `tac f`.
            toks = [t.strip("'\"") for t in part.split()]
        toks = [t for t in toks if t]
        if not toks:
            continue
        out.append(toks)
        if depth < 2:
            for i, t in enumerate(toks):
                if (" " in t or "\t" in t or "\n" in t) and (
                        (i and toks[i - 1] in ("-c", "eval")) or "$(" in t or "`" in t):
                    out.extend(_simple_commands(t, depth + 1))
    return out


def _secret_args(word: str, args: list, extra: frozenset) -> list:
    """The words after a command that name a secret file to act on. Left out:
    the value of --exclude (and of zip's -x), a git pathspec that excludes,
    and the target of a redirection (one that feeds the file in has its own
    rule and reason)."""
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a == "<":
            skip = True
        elif a.startswith("<"):
            continue
        elif a == "--exclude" or (a == "-x" and word == "zip") or a in (">", ">>", "2>", "&>", "2>>"):
            skip = True
        elif a.startswith(("--exclude", ":!", ":^", ":(exclude)")) or _REDIRECT_OUT.match(a):
            continue
        elif a in extra or _is_secret_name(a):
            out.append(a)
    return out


def _copies_secret_file(args: list, extra: frozenset) -> bool:
    """cp/mv/ln/install/rsync with a secret file as a SOURCE. The last word is
    the destination (`cp .env.example .env` creates the file and is allowed),
    unless a -t option names it (`-t dir`, `-at dir`, `-tdir`, `--target...`),
    when every other word is a source. Redirections are not operands."""
    words, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a in (">", ">>", "2>", "&>", "2>>"):
            skip = True
        elif not _REDIRECT_OUT.match(a):
            words.append(a)
    plain = [a for a in words if not a.startswith("-")]
    to_dir = any(a.startswith("--t") or (a.startswith("-") and not a.startswith("--") and "t" in a)
                 for a in words)
    return any(a in extra or _is_secret_name(a) for a in (plain if to_dir else plain[:-1]))


def _names_on_disk(scan: str, cwd: str) -> tuple:
    """(extra, found). `extra`: words of the command that name a secret file
    only once the directory is looked at: a wildcard that matches one there
    (`cat .e*`, `cat ~/.ssh/*`), and a word ending in `.key` that is a file
    there (`obj.key` in a line of code is not). `found`: the paths matched.

    Limits: only the last path component may hold the wildcard, a `cd` earlier
    in the command is not followed, 16 wildcard words are looked at, and a
    directory is listed up to 5,000 entries (a few common names are then
    tried directly). Nothing here raises: a name the system refuses (a NUL,
    a lone surrogate) is a word that matched nothing."""
    extra, found, globs = set(), [], 0
    for word in dict.fromkeys(_WORD_BREAK.split(scan)):
        if not word or len(word) > 256:
            continue
        try:
            wild = any(ch in word for ch in "*?[")
            if not wild:
                if word.endswith(".key") and os.path.isfile(os.path.join(cwd, os.path.expanduser(word))):
                    extra.add(word)
                    found.append(word)
                continue
            globs += 1
            if globs > 16:
                break
            base, pat = os.path.split(word)
            if not pat or any(ch in base for ch in "*?["):
                continue
            top, hit = os.path.join(cwd, os.path.expanduser(base)), None
            with os.scandir(top) as entries:
                for n, entry in enumerate(entries):
                    if n >= _LIST_CAP:
                        break
                    name = entry.name
                    if name.startswith(".") and not pat.startswith("."):
                        continue  # a shell wildcard does not match a leading dot
                    if fnmatch.fnmatchcase(name, pat) and (
                            _is_secret_name(os.path.join(base, name))
                            or (name.endswith(".key") and entry.is_file())):
                        hit = os.path.join(base, name)
                        break
            if hit is None:
                for name in _COMMON_SECRET_NAMES:
                    if ((pat.startswith(".") or not name.startswith("."))
                            and fnmatch.fnmatchcase(name, pat)
                            and _is_secret_name(os.path.join(base, name))
                            and os.path.lexists(os.path.join(top, name))):
                        hit = os.path.join(base, name)
                        break
            if hit:
                extra.add(word)
                found.append(hit)
        except (OSError, ValueError):
            continue
    return frozenset(extra), found


def _secret_file_under(top: str, excludes: list, includes: list, budget: list) -> bool | None:
    """True when a secret file lies under `top`, at most four levels down,
    that the search's include patterns reach and its exclude patterns do not
    cover; False when none does. `budget` is the number of files and
    directories the whole command may still look at, shared by every operand.
    None when it ran out first: what was not looked at is not known to be safe."""
    if budget[0] < 0:
        return None  # spent by an earlier search: not one more directory is listed
    depth0 = top.rstrip(os.sep).count(os.sep)
    for dirpath, dirnames, filenames in os.walk(top):
        budget[0] -= 1 + len(filenames)
        if budget[0] < 0:
            return None
        dirnames[:] = ([] if dirpath.count(os.sep) - depth0 >= 4
                       else [d for d in dirnames if d not in _WALK_SKIP])
        for name in filenames:
            if (_is_secret_name(name)
                    and (not includes or any(fnmatch.fnmatchcase(name, x) for x in includes))
                    and not any(fnmatch.fnmatchcase(name, x) for x in excludes)):
                return True
    return False


def _listing(path: str, seen: dict) -> tuple:
    """(entries, complete) for a directory: up to _LIST_CAP pairs of (name, is
    a directory), and whether that was all of them. Listed once per command.
    A directory that cannot be listed is empty, and an entry that cannot be
    told apart is not a directory."""
    if ("ls", path) not in seen:
        entries, complete = [], True
        try:
            with os.scandir(path) as found:
                for entry in found:
                    if len(entries) >= _LIST_CAP:
                        complete = False
                        break
                    try:
                        is_dir = entry.is_dir()
                    except OSError:
                        is_dir = False
                    entries.append((entry.name, is_dir))
        except (OSError, ValueError):
            entries, complete = [], True
        seen[("ls", path)] = (entries, complete)
    return seen[("ls", path)]


def _wildcard_paths(named: str, cwd: str, seen: dict) -> list:
    """What a wildcard operand matches, one path component at a time, as
    (real path, is a directory) pairs; the files it matches are told by one
    pair. `*/src` is the `src` of each directory there, not the directory the
    command runs in.

    The work is bounded for a whole command: 16 wildcard operands and 64
    directory listings, and 64 directories matched by one component. Past a
    bound, the directory in front of the first wildcard stands for every
    match: it holds them all."""
    parts = named.split("/")
    first = next(n for n, part in enumerate(parts) if any(ch in part for ch in "*?["))
    front = "/".join(parts[:first]) or ("/" if named.startswith("/") else ".")
    front = os.path.realpath(os.path.join(cwd, front))
    whole = [(front, True)] if os.path.isdir(front) else []
    seen["wildcards"] = seen.get("wildcards", 0) + 1
    if seen["wildcards"] > 16:
        return whole
    paths, rest = [front], [part for part in parts[first:] if part]
    for n, part in enumerate(rest):
        last, step, a_file = n == len(rest) - 1, [], False
        if not any(ch in part for ch in "*?["):
            step = [os.path.join(path, part) for path in paths]
        elif len(part) > 256:
            return whole
        else:
            for path in paths:
                seen["listings"] = seen.get("listings", 0) + 1
                if seen["listings"] > 64:
                    return whole
                entries, complete = _listing(path, seen)
                if not complete:
                    return whole
                for name, is_dir in entries:
                    if name.startswith(".") and not part.startswith("."):
                        continue  # a shell wildcard does not match a leading dot
                    if (is_dir or last) and fnmatch.fnmatchcase(name, part):
                        if is_dir:
                            step.append(os.path.join(path, name))
                        else:
                            a_file = True
        if len(step) > 64:
            return whole
        paths = step
    out = [(real, os.path.isdir(real)) for real in map(os.path.realpath, paths) if os.path.exists(real)]
    return out + [(front, False)] if a_file else out


def _operand_paths(op: str, cwd: str, seen: dict) -> list:
    """What an operand names that is there, as (real path, is a directory):
    the path itself, or what its wildcard matches. Nothing here raises."""
    if ("op", op) in seen:
        return seen[("op", op)]
    out = []
    try:
        named = os.path.expanduser(op)
        if any(ch in named for ch in "*?["):
            out = _wildcard_paths(named, cwd, seen)
        else:
            real = os.path.realpath(os.path.join(cwd, named))
            if os.path.exists(real):
                out.append((real, os.path.isdir(real)))
    except (OSError, ValueError):
        out = []
    seen[("op", op)] = out
    return out


def _operands_hold_secret(operands: list, excludes: list, includes: list, cwd: str,
                          budget: list, seen: dict, or_cwd: bool = False) -> bool | None:
    """True when a secret file lies under a directory the search reads; None
    when the files to look at ran past the budget before that could be told.

    The directories are the operands that are directories, with a wildcard
    matched against what is there. With no operand the search reads the
    working directory, and an operand the policy cannot expand (`$PWD`) is
    taken as it. `or_cwd` is for a tool with more options than the policy
    knows: when nothing an operand names exists, a value was read as the
    pattern and the pattern as a file, and the search reads the working
    directory. `seen` keeps what was resolved and walked for this command, so
    a repeated operand or search costs nothing."""
    tops, found = [], False
    for op in dict.fromkeys(operands or ["."]):
        if "$" in op or "`" in op:
            op = "."
        for real, is_dir in _operand_paths(op, cwd, seen):
            found = True
            if is_dir and real not in tops:
                tops.append(real)
    if not found and or_cwd:
        tops = [real for real, is_dir in _operand_paths(".", cwd, seen) if is_dir]
    # Patterns longer than any file name are not compiled: an exclusion that
    # long excludes nothing, an inclusion that long is taken to reach the file.
    excludes = [x for x in excludes if len(x) <= 256]
    includes = [x if len(x) <= 256 else "*" for x in includes]
    key = ("walk", tuple(tops), tuple(excludes), tuple(includes))
    if key not in seen:
        got = False
        try:
            for top in tops:
                under = _secret_file_under(top, excludes, includes, budget)
                if under:
                    got = True
                    break
                if under is None:
                    got = None
        except (OSError, ValueError):
            got = None
        # A search narrowed to names no usual secret file has (`--include=*.py`)
        # found none as far as it looked; the rest of a large tree is let pass.
        if got is None and includes and not any(
                fnmatch.fnmatchcase(name, x) for name in _COMMON_SECRET_NAMES for x in includes):
            got = False
        seen[key] = got
    return seen[key]


def _search_args(tool: str, args: list) -> tuple:
    """(flags, values, operands) of a grep, rg or ag command line, read the way
    the tool reads it: `-rnA 2` is -r, -n and -A with the value 2, `-m5` is -m
    with the value 5, `--name=value` and `--name value` are the same, and
    everything after `--` is an operand. A redirection is not an operand, nor
    is its target (`> out.txt`, `2>/dev/null`, `< list`)."""
    short, long_values = _SEARCH_SHORT_VALUES[tool], _SEARCH_LONG_VALUES[tool]
    flags, values, operands = [], [], []
    i, n, options = 0, len(args), True
    while i < n:
        t = args[i]
        i += 1
        if _REDIRECT_ALONE.fullmatch(t):
            i += 1
        elif _REDIRECT_OUT.match(t):
            continue
        elif not options or t == "-" or not t.startswith("-"):
            operands.append(t)
        elif t == "--":
            options = False
        elif t.startswith("--"):
            name, eq, val = t.partition("=")
            if eq:
                values.append((name, val))
            elif name in long_values:
                values.append((name, args[i] if i < n else ""))
                i += 1
            else:
                flags.append(name)
        else:
            for k in range(1, len(t)):
                if t[k] in short:
                    val = t[k + 1:]
                    if not val:
                        val = args[i] if i < n else ""
                        i += 1
                    values.append(("-" + t[k], val))
                    break
                flags.append("-" + t[k])
    return flags, values, operands


def _recursive_grep_reads_secret(args: list, cwd: str, budget: list, seen: dict,
                                 recurse: bool = False) -> bool | None:
    """True when this grep is recursive and would read a secret file; None
    when that could not be told (see _operands_hold_secret). grep -r reads
    every file under its directory operands, dotfiles included, and prints the
    lines that match; `git grep` and `rg` skip untracked or hidden files.
    `recurse` starts true for `rgrep`, which needs no -r."""
    flags, values, operands = _search_args("grep", args)
    if any(f in ("-r", "-R", "--recursive", "--dereference-recursive") for f in flags):
        recurse = True
    if any(name in ("-d", "--directories") and val == "recurse" for name, val in values):
        recurse = True
    if not recurse:
        return False
    if operands and not any(name in ("-e", "-f", "--regexp", "--file") for name, _ in values):
        operands = operands[1:]  # the first word is the pattern
    excludes = [val for name, val in values if name == "--exclude"]
    includes = [val for name, val in values if name == "--include"]
    return _operands_hold_secret(operands, excludes, includes, cwd, budget, seen)


def _in_git_checkout(cwd: str, seen: dict) -> bool:
    """True when `cwd` or a directory above it holds `.git`. rg obeys
    .gitignore only inside one."""
    if "git" not in seen:
        found = False
        try:
            here = os.path.realpath(cwd)
            for _ in range(64):
                if os.path.lexists(os.path.join(here, ".git")):
                    found = True
                    break
                up = os.path.dirname(here)
                if up == here:
                    break
                here = up
        except (OSError, ValueError):
            found = False
        seen["git"] = found
    return seen["git"]


def _hidden_search_reads_secret(word: str, args: list, cwd: str, budget: list,
                                seen: dict) -> bool | None:
    """True when this rg or ag would read a secret file under the directory it
    searches; None when that could not be told. Both skip hidden files and
    what .gitignore lists, until told otherwise:

    - hidden AND ignored files asked for: `rg -uu`, `rg --hidden --no-ignore`,
      `rg -u --hidden`, `ag -u`, `ag --hidden -U`;
    - an rg glob that names files to search (`-g '*'`, `-g '*env*'`): a file
      such a glob matches is searched though it is hidden or ignored;
    - `rg --hidden` outside a Git checkout, where no .gitignore is obeyed.

    Allowed: `--hidden` inside a checkout (a secret file belongs in
    .gitignore; one that is not listed there is read, and the policy does not
    read .gitignore to find out), `--files` (names, no content), rg narrowed
    to a file type, and a glob that cannot match the file.
    Limits: a glob is matched against the file's name alone (of a glob with a
    `/`, the part after the last one), and `{a,b}` in a glob is not expanded."""
    flags, values, operands = _search_args(word, args)
    if "--files" in flags:
        return False
    if word == "rg" and any(name in ("-t", "--type") for name, _ in values):
        return False
    excludes, includes, names_files = [], [], False
    if word == "rg":
        for name, val in values:
            if name in ("-g", "--glob", "--iglob"):
                if name == "--iglob":
                    val = val.lower()  # matches whatever the case; secret files have lower-case names
                if val.startswith("!"):
                    if "/" not in val:  # `!node_modules/**` says nothing about a file's name
                        excludes.append(val[1:])
                else:
                    includes.append(val.rsplit("/", 1)[-1] or "*")
                    names_files = names_files or "/" not in val
    unrestricted = flags.count("-u") + flags.count("--unrestricted")
    hidden = "--hidden" in flags or "-." in flags
    if word == "ag":
        ignore_off = any(f in ("-U", "--skip-vcs-ignores", "-a", "--all-types") for f in flags)
        reads_all = unrestricted >= 1 or (hidden and ignore_off)
    else:
        ignore_off = any(f in _RG_IGNORE_OFF for f in flags)
        reads_all = unrestricted >= 2 or (hidden and (ignore_off or unrestricted >= 1)) or names_files
        if hidden and not reads_all and not _in_git_checkout(cwd, seen):
            reads_all = True
    if not reads_all:
        return False
    if operands and not any(name in ("-e", "-f", "--regexp", "--file") for name, _ in values):
        operands = operands[1:]  # the first word is the pattern
    return _operands_hold_secret(operands, excludes, includes, cwd, budget, seen, or_cwd=True)


def _secret_file_use(commands: list, cmd: str, extra: frozenset) -> str | None:
    """The reason `cmd` is refused for what one of its commands does with a
    secret file, or None. Every word of every simple command is tried as the
    word that is run, so `sudo -u x tac f`, `timeout 30 tac f` and
    `if true; then tac f; fi` are seen like `tac f`. Up to 16 words of each
    kind are tried in one simple command (see _TRIES)."""
    loads = "load, archive, edit or staging of a secret file (.env / key file)"
    for toks in commands:
        tried = dict.fromkeys(("verb", "git", "shell", "copy"), 0)
        for i, tok in enumerate(toks):
            word, args = os.path.basename(tok).lower(), toks[i + 1:]
            if word == "." and not (toks[i - 1:i] in (["-c"], ["eval"])
                                    or all(t in _LEAD_WORDS or "=" in t for t in toks[:i])):
                continue  # `.` is the dot command only where a command starts; `find . -name f` is a path
            kind = ("verb" if word in _SECRET_VERB_WORDS else "git" if word == "git"
                    else "shell" if word in _SHELL_WORDS else "copy" if word in _COPY_WORDS else "")
            if not kind:
                continue
            tried[kind] += 1
            if tried[kind] > _TRIES:
                continue  # one kind's tries are spent; a later word of another kind is still tried
            if word in _SECRET_VERB_WORDS and _secret_args(word, args, extra):
                return loads
            if word == "git":
                sub = next((n for n, a in enumerate(args) if not a.startswith("-")), None)
                if (sub is not None and args[sub] in _GIT_SECRET_SUBCOMMANDS
                        and _secret_args(word, args[sub + 1:], extra)):
                    return loads
            if word in _SHELL_WORDS and "-c" not in args:
                script = next((a for a in args if not a.startswith("-")), "")
                if script in extra or _is_secret_name(script):
                    return loads
            if word in _COPY_WORDS and _copies_secret_file(args, extra):
                return "copy or rename of a secret file (.env / key file)"
    if any(t in extra or _is_secret_name(t) for t in _REDIRECT_IN.findall(cmd)):
        return "secret file redirected into a command"
    return None


def _search_over_secret_file(commands: list, cwd: str) -> str:
    """"grep" when a recursive grep would read a secret file under `cwd`,
    "hidden" when an rg or ag told to read hidden or ignored files would,
    "unknown" when there were more files to look at than the budget allows
    and none of what was looked at is one, else ""."""
    budget, seen, unknown = [_WALK_BUDGET], {}, False
    for toks in commands:
        tried = dict.fromkeys(("grep", "hidden"), 0)
        for i, tok in enumerate(toks):
            word = os.path.basename(tok).lower()
            kind = "grep" if word in _GREP_WORDS else "hidden" if word in _HIDDEN_SEARCH_WORDS else ""
            if not kind:
                continue
            tried[kind] += 1
            if tried[kind] > _TRIES:
                continue
            if kind == "hidden":
                got = _hidden_search_reads_secret(word, toks[i + 1:], cwd, budget, seen)
            elif i and toks[i - 1] == "git":
                continue  # `git grep` reads tracked files only
            else:
                got = _recursive_grep_reads_secret(toks[i + 1:], cwd, budget, seen, word == "rgrep")
            if got:
                return kind
            unknown = unknown or got is None
    return "unknown" if unknown else ""


def _is_scp_push(cmd: str) -> bool:
    if not _SCP_RSYNC_TOOL.search(cmd):
        return False
    try:
        toks = shlex.split(cmd)
    except Exception:
        toks = cmd.split()
    if len(toks) < 2:
        return False
    last = toks[-1].strip("'\"")
    return bool(_REMOTE_DEST.match(last)) and "//" not in last


def profile() -> str:
    # MUST resolve repo root, not cwd — else a hook launched from a
    # subdirectory can't find .substrate/config and silently downgrades
    # strict policy to standard (the v3.2.1 subdir-bypass bug).
    #
    # FAIL CLOSED on an INVALID profile value. The gate validators reject a
    # bad enum, but this runtime hook can fire while the tree is dirty or
    # before checks run — a typo'd SUBSTRATE_PROFILE="stirct" must NOT
    # silently downgrade strict to standard here. Raise so the hook blocks.
    cfg = _ROOT / ".substrate" / "config"
    configured = "standard"
    if cfg.exists():
        # v3.8.43 (round-26 P2): a raw read_text here HUNG every consumer of the
        # policy when .substrate/config was a FIFO — the exfil guard, the config
        # gate, the completion gate and the doctor all wedged instead of failing
        # closed. This file decides the runtime profile, so it gets the same
        # treatment as the required_* locks: O_NOFOLLOW (never follow a symlinked
        # config), O_NONBLOCK (a FIFO fails fast), S_ISREG + single link (no
        # shared outside inode), and a bounded read. Kept inline because this
        # module is AST-pinned. Any refusal raises rather than downgrading.
        try:
            _fd = os.open(str(cfg), os.O_RDONLY
                          | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        except OSError as e:
            raise CommandPolicyUnavailable(
                f"could not read .substrate/config ({e.__class__.__name__}) — failing closed")
        try:
            _st = os.fstat(_fd)
            if not stat.S_ISREG(_st.st_mode) or _st.st_nlink > 1:
                raise CommandPolicyUnavailable(
                    ".substrate/config is not a private regular file — failing closed")
            _CFG_MAX = 1 << 20
            _chunks = []
            _got = 0
            while _got < _CFG_MAX:
                _b = os.read(_fd, min(65536, _CFG_MAX - _got))
                if not _b:
                    break
                _chunks.append(_b)
                _got += len(_b)
        except OSError as e:
            raise CommandPolicyUnavailable(
                f"could not read .substrate/config ({e.__class__.__name__}) — failing closed")
        finally:
            os.close(_fd)
        try:
            # RAW text, not pre-split lines (v3.8.57, round-39). Splitting here
            # with str.splitlines() breaks on VT/FF/GS, so the canonical parser
            # received lines the shell loader never sees and the delegation
            # inherited the very disagreement it was meant to remove. Whoever
            # splits decides the semantics.
            raw_cfg = b"".join(_chunks).decode("utf-8")
        except UnicodeDecodeError as e:
            raise CommandPolicyUnavailable(
                f"could not read .substrate/config: {e}") from None
        # v3.8.57 (round-39): this was a THIRD parser of one policy file, with
        # the first-match bug round 38 removed from memory_log — and the sweep
        # that claimed to inventory every reader missed it, so a config
        # assigning standard then strict downgraded strict-only hook behaviour
        # at the RUNTIME boundary, before any gate runs. One canonical reader.
        try:
            from _doc_common import substrate_profile as _substrate_profile
        except Exception as e:  # pragma: no cover - _doc_common is never stripped
            raise CommandPolicyUnavailable(
                f"canonical profile parser unavailable: {e}") from None
        val = _substrate_profile(raw_cfg)
        if val:
            if val not in _VALID_PROFILES:
                raise CommandPolicyUnavailable(
                    f"invalid SUBSTRATE_PROFILE in .substrate/config: {val!r}")
            configured = val
    # PROFILE LOCK: never run BELOW the pinned minimum, even at the runtime hook
    # boundary (before the gate runs). A downgraded config can't disable strict.
    # v3.8.36 FAIL CLOSED (Codex round-19): the old read ignored the lock on ANY
    # error, so undecodable bytes in required_profile silently downgraded the
    # live hook policy to the config value. A lock that is PRESENT but is a
    # symlink, a non-regular file, unreadable, undecodable, or out-of-domain now
    # raises CommandPolicyUnavailable so the hook BLOCKS. Inline (not shared
    # _doc_common.read_lock): this module is AST-pinned and dependency-light —
    # the semantics are the same contract by construction, covered by tests.
    req = _ROOT / ".substrate" / "required_profile"
    order = {"starter": 0, "standard": 1, "strict": 2}
    # v3.8.37: O_NONBLOCK so a FIFO lock fails fast (not hangs), and a WHOLE
    # small-bounded read so a padded `b"strict"+spaces+b"starter"` cannot be
    # truncated into a lowering value (round-20 P1/P2) — same contract as
    # _doc_common.read_lock, kept inline because this module is AST-pinned.
    _LOCK_MAX = 64
    # v3.8.39/40 (round-22/23): O_NOFOLLOW guards the leaf; a symlinked
    # `.substrate` PARENT routes a lowering lock/config in before the leaf
    # check. STRICT containment (mirrors _doc_common.within_root): the parent
    # must resolve to its EXACT lexical location under _ROOT — a symlink that
    # ESCAPES the repo OR aliases in-repo (`.substrate -> docs`, agent-writable)
    # both diverge and fail closed. Kept inline because this module is AST-pinned.
    try:
        _root_real = os.path.realpath(str(_ROOT))
        _rel = os.path.relpath(str(req.parent), str(_ROOT))
        if _rel == os.pardir or _rel.startswith(os.pardir + os.sep) or os.path.isabs(_rel):
            raise CommandPolicyUnavailable(
                "required_profile parent is outside the repo — failing closed")
        _expected = os.path.normpath(os.path.join(_root_real, _rel))
        if os.path.realpath(str(req.parent)) != _expected:
            raise CommandPolicyUnavailable(
                "required_profile parent is a symlink-aliased directory — failing closed")
    except (OSError, ValueError):
        raise CommandPolicyUnavailable(
            "required_profile path unresolvable — failing closed")
    try:
        fd = os.open(str(req),
                     os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as e:
        if e.errno in (errno.ENOENT, errno.ENOTDIR):
            return configured  # genuinely absent — no lock was pinned
        raise CommandPolicyUnavailable(
            f"required_profile lock unreadable ({e.__class__.__name__}) — failing closed")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CommandPolicyUnavailable(
                "required_profile lock is not a regular file — failing closed")
        # v3.8.41 (round-24 P1): a HARD LINK is a regular file — O_NOFOLLOW and
        # S_ISREG both pass it — so a hard-linked required_profile lock lowers the
        # runtime profile from an outside inode. Mirror read_lock's st_nlink>1
        # rule; fstat on the open fd is TOCTOU-free. Kept inline (AST-pinned).
        if st.st_nlink > 1:
            raise CommandPolicyUnavailable(
                "required_profile lock is a hard link (shared inode) — failing closed")
        try:
            raw = os.read(fd, _LOCK_MAX + 1)
        except (OSError, BlockingIOError) as e:
            raise CommandPolicyUnavailable(
                f"required_profile lock unreadable ({e.__class__.__name__}) — failing closed")
    finally:
        os.close(fd)
    if len(raw) > _LOCK_MAX:
        raise CommandPolicyUnavailable(
            "required_profile lock exceeds 64 bytes — refusing a padded value")
    try:
        r = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise CommandPolicyUnavailable(
            "required_profile lock is not valid UTF-8 — failing closed") from None
    if r not in order:
        raise CommandPolicyUnavailable(
            f"required_profile lock holds invalid value {r[:40]!r} — failing closed")
    if order[r] > order.get(configured, 0):
        return r
    return configured


def looks_dangerous_command(cmd: str, profile_name: str | None = None,
                            cwd: str | None = None) -> str | None:
    """Reason string if `cmd` is dangerous (exfil/secret-read/destructive),
    else None. The detection — owned here, shared by the hook and config.

    `cwd` is the directory the command would run in. With it the policy can
    look at the files that are there: a wildcard that matches a secret file,
    a `.key` file, and (standard and strict) a recursive grep over a
    directory that holds one. Without it (the config validator has none)
    those checks are skipped."""
    if not cmd:
        return None
    prof = profile_name or profile()
    if len(cmd) > _MAX_CMD_LEN:
        if prof == "strict":
            return "command exceeds length cap (strict: denied)"
        # Only the first 16,000 characters are judged as commands. A secret
        # file named after them is not let pass on that account: padding in
        # front of `cat .env` used to be all it took.
        if _SECRET_FILE.search(cmd, _MAX_CMD_LEN - 64):
            return "secret file named past the length the guard reads (shorten the command)"
        cmd = cmd[:_MAX_CMD_LEN]
    # What is searched for sensitive names: the command without its --exclude
    # arguments, plus the secret files its wildcards match in `cwd`.
    scan = _EXCLUDE_ARG.sub(" ", cmd)
    # The words as the shell would see them, quotes removed: `c""at .en""v`
    # is `cat .env` there, and is nothing a pattern over the raw text can see.
    commands = _simple_commands(cmd)
    words = _EXCLUDE_ARG.sub(" ", " ".join(t for toks in commands for t in toks))
    extra = frozenset()
    if cwd:
        extra, found = _names_on_disk(scan + " " + words, cwd)
        if found:
            scan = scan + " " + " ".join(found)
    has_sensitive = (bool(extra) or bool(_SECRET_FILE.search(scan)) or bool(_SECRET_FILE.search(words))
                     or bool(_SENSITIVE.search(scan)))
    verbs = cmd + "\n" + words
    # --- base tier (all profiles) ---
    if (_GREP_TOOL.search(cmd) and _RECURSIVE_FLAG.search(cmd)
            and _SECRET_KEYWORD.search(cmd)):
        return "recursive grep for secret/token/key patterns"
    if _HEREDOC_SECRET.search(cmd):
        return "inline interpreter heredoc reading a sensitive file"
    if has_sensitive and _EXFIL.search(verbs):
        return "network/transfer command referencing a sensitive file"
    if has_sensitive and _READ_VERBS.search(verbs):
        return "read of a sensitive file (.env / credential / key)"
    if has_sensitive and _MOVE_TO_PUBLIC.search(verbs):
        return "copy/move of a sensitive file to a public/tmp/parent path"
    use = _secret_file_use(commands, cmd, extra)
    if use:
        return use
    if _ARCHIVE_PIPE_NET.search(cmd):
        return "archive/cat piped to a network upload (exfil)"
    if _NET_UPLOAD_FILE.search(cmd):
        return "network upload of a local file (curl/wget upload form)"
    if _HTTPIE_UPLOAD.search(cmd):
        return "httpie field upload of a local file"
    if _STDIN_NET.search(cmd):
        return "local file redirected into a network sender (nc/socat/curl <file)"
    if _is_scp_push(cmd):
        return "scp/rsync/sftp push of a local file to a remote host"
    if _RSYNC_URL_PUSH.search(cmd):
        return "rsync:// protocol push to a remote module"
    if _GH_GIST.search(cmd):
        return "gh gist create of a local file (publishes contents)"
    if _INTERP_NET.search(cmd) and _INTERP_OPEN.search(cmd):
        return "inline interpreter reading a file and making a network call"
    if prof == "starter":
        return None
    # --- standard + strict tiers ---
    over = _search_over_secret_file(commands, cwd) if cwd else ""
    if over == "grep":
        return ("recursive grep over a directory that holds a secret file "
                "(use git grep or rg, or add --exclude)")
    if over == "hidden":
        return ("rg/ag over hidden or ignored files in a directory that holds a secret file "
                "(drop -uu, --no-ignore or the glob)")
    if over == "unknown":
        return ("recursive search over more files than the guard looks at "
                "(use git grep or plain rg, or name a smaller directory)")
    if _ENV_DUMP.search(cmd):
        return "whole-environment dump (env/printenv/set), for the names alone use compgen -e"
    if _PY_ENVIRON.search(cmd):
        return "reading os.environ from an inline interpreter"
    if _GIT_GREP_SECRET.search(cmd):
        return "git grep for secret/token/key patterns"
    if _ARCHIVE_EXFIL.search(cmd):
        return "archiving files to a public/tmp path (exfil staging)"
    if _FIND_EXEC_SECRET.search(cmd):
        return "find -exec over secret-looking paths"
    if prof != "strict":
        return None
    # --- strict tier ---
    if _EXFIL.search(cmd) and re.search(r"(?i)(?:-d\s*@|--data\s*@|-T\s|--upload-file)", cmd):
        return "network upload of a local file (strict: denied)"
    if re.search(r"(?i)\bcurl\b[^\n]*\s(?:--config|-K)\b", cmd):
        return "curl --config can hide upload flags in a config file (strict: denied)"
    return None


# Back-compat aliases for callers/tests that referenced the old private names
# when the detection lived in check_exfil_guard.py.
_looks_dangerous = looks_dangerous_command
_profile = profile
