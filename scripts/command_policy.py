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

What it matches, in two kinds. A path the kit denies reading by exact name
(`.env`, `.env.<suffix>`, the default `deny_read` folders) is refused when the
command text NAMES it, whatever the verb. Every other secret-looking name
needs a reader or sender from a list next to it, and no such list is
complete. What it cannot see at all: a reader that never names the file
(`grep -r WORD .`), and a name the shell puts together when the command runs
(a variable, brace expansion, a decoded string). For a shell read, the control
that holds is the OS sandbox's read-deny list, not this module.

Stdlib only.
"""
from __future__ import annotations

import errno
import fnmatch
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
# verb (see _READ_VERBS / _EXFIL) for a block.
_SENSITIVE = re.compile(
    r"(?i)(?:^|[\s=@'\"/])(?:\.env(?:\.[\w.-]+)?|"
    r"[\w./-]*(?:secret|credential|password|passwd|private[_-]?key)[\w./-]*|"
    r"id_rsa|id_ed25519|\.pem|\.p12|\.pfx|\.keystore|"
    r"\.aws/credentials|\.ssh/id_|\.netrc|\.npmrc|\.pypirc|"
    r"service[_-]?account.*\.json|gcloud.*credentials)"
)
_READ_VERBS = re.compile(
    r"(?i)\b(?:cat|bat|less|more|head|tail|nl|xxd|od|strings|"
    r"grep|egrep|rg|ag|ack|awk|sed|sort|uniq|cut|"
    r"base64|openssl|gpg|python3?\s+-c|node\s+-e|ruby\s+-e|perl\s+-e)\b"
)
_EXFIL = re.compile(
    r"(?i)\b(?:curl|wget|nc|ncat|netcat|scp|sftp|rsync|ftp|"
    r"telnet|socat)\b"
)
_GREP_TOOL = re.compile(r"(?i)\b(?:grep|egrep|rg|ag|ack)\b")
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
_GH_GIST = re.compile(r"(?i)\bgh\s+gist\s+create\b[^\n]*\s[\w./~-]+\.[\w]")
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

# --- read-denied paths: refused when NAMED, whatever the verb ---
# The read rule above needs a reader from _READ_VERBS next to the path, and no
# verb list is complete: `tac`, `dd if=`, an editor, `diff`, `source`, a
# redirect, tar or zip to stdout and `cp` to another name in the project all
# read the file and none was on the list (19 of 40 spellings of reading `.env`
# passed, 2026-12-11). For the paths the kit denies reading by exact name, the
# name alone now decides: `.env` and `.env.<suffix>` (the Read deny rules in
# the Claude settings template) and the default `deny_read` folders of
# .substrate/sandbox.json. The keyword shapes in _SENSITIVE (a name holding
# "secret", "password", ...) stay verb-gated: text cannot tell such a path
# from a word in a commit message.
#
# `.env` with nothing after it, or `.env.` and a suffix. Not `process.env`
# (a letter before it), not `.envrc` or `.environ` (a letter after it).
_ENV_FILE = re.compile(r"(?i)(?<![\w.])\.env([\w.~-]*)")
# The example files hold no secrets by convention and are what a README says
# to copy. Exact names only: `.env.example.local` is not one of them.
_ENV_EXAMPLE_SUFFIXES = frozenset({".example", ".sample", ".template"})
_ENV_EXAMPLE_MASK = "example-file"
# The one command that names `.env` and is still let through: the README step,
# written out in full with nothing else on the line. `-b` and `--backup` are
# left out on purpose: they keep the old `.env` under a name no rule denies.
_ENV_FROM_EXAMPLE = re.compile(
    r"(?i)\s*cp(?:\s+-[nipv]+)*\s+(?:[\w.-]+/)*\.env\.(?:example|sample|template)"
    r"\s+(?:[\w.-]+/)*\.env\s*"
)
# The default deny_read folders (sandbox_detect._DEFAULTS), however the home
# folder in front of them is written: `~/.ssh`, `$HOME/.aws`, `/root/.config/gh`.
# `.config//gh` and `.config/./gh` are the same folder to the system.
_DENIED_FOLDER = re.compile(
    r"(?i)(?<![\w.-])\.(?:ssh|aws|config/(?:\.?/)*gh)(?![\w.-])")
# `$UNSET.env` is `.env` once the shell has put nothing in place of the
# variable, so the names are also looked for with variable references removed.
_VARIABLE_REF = re.compile(r"\$\{[^}\n]{0,200}\}|\$\w+")
# One `/name/..` step in a path (`.config/x/../gh` is `.config/gh`).
_DOT_DOT_STEP = re.compile(r"/[^/\s]+/\.\.(?=/)")
# A glob is judged against `.env` and the suffixes projects use. Limit: a
# suffix that is not listed here is reached only by a pattern that also matches
# one that is.
_ENV_GLOB_NAMES = (
    ".env", ".env.local", ".env.development", ".env.production", ".env.test",
    ".env.staging", ".env.dev", ".env.prod", ".env.development.local",
    ".env.production.local", ".env.test.local",
)
_WORD_BREAK = re.compile(r"[\s;|&()<>`]+")
_QUOTE_CHARS = {ord(ch): None for ch in "\"'\\"}
# `<<EOF`, `<<-EOF`, `<<'EOF'`, `<<"EOF"`, `<<\EOF`: the word that ends the body.
_HEREDOC_OPEN = re.compile(
    r"<<(-?)[ \t]*(?:'([^'\n]*)'|\"([^\"\n]*)\"|\\?([^\s;|&()<>'\"`]+))")
# Where `*` and `?` also match a leading dot: a shell option that says so, and
# the name tests of `find`, which never had the shell's rule.
_DOT_GLOB_OPTION = re.compile(r"(?i)\b(?:dotglob|globdots|GLOBIGNORE)\b")
_FIND_NAME_TESTS = frozenset(
    {"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename"})
# A quoted string that a second shell reads again: `sh -c "..."`, `eval ...`.
# A shell name, then within the same simple command a `-c` flag (`bash -lc`,
# `bash -O extglob -c`). The gap is bounded so a long line stays cheap.
_INNER_SHELL = re.compile(
    r"(?i)(?:^|[\s;|&(`/])(?:(?:(?:ba|z|da|k|a|fi|c|tc)?sh|su)\s[^\n;|&]{0,200}?(?<=\s)-\w*c\b"
    r"|eval\s)")
# A glob word longer than this is not judged by fnmatch, whose translation of
# a pattern is quadratic in unclosed `[` (7 s for 16,000 of them). No file name
# the rule protects is this long, so such a part is refused as it stands. A
# command with more glob parts than any real one has is refused the same way,
# and one too long for the word scanner is refused with a reason of its own.
_MAX_GLOB_WORD = 128
_MAX_GLOB_PARTS = 512
_MAX_GLOB_SCAN = 1 << 20
# `$'...'` and `$"..."` are quotes with a `$` in front. The `$` goes with them:
# `.e$'n'v` is `.env` to the shell.
_DOLLAR_QUOTE = re.compile(r"\$(?=['\"])")

# What the agent can do instead, for the reasons where the refusal alone does
# not say. Keyed by the reason string; the hook prints it after the reason.
ADVICE = {
    "command names a read-denied file (.env or a suffixed .env file)":
        "The name alone is refused, whatever the command does with it. "
        "`.env.example`, `.env.sample` and `.env.template` can be read, and "
        "`cp .env.example .env` on its own runs. To mention the file in a commit "
        "message or a document, write the text with a file tool and pass the file "
        "(`git commit -F <file>`).",
    "glob that can match a read-denied path (.env, .ssh, .aws, .config/gh)":
        "A pattern such as `.e*` or `.*` expands to the path. Name the files you mean.",
    "command names a read-denied folder (.ssh, .aws or .config/gh)":
        "The folder name alone is refused, whatever the command does with it.",
    "whole-environment dump (env/printenv/set)":
        "A pipeline after the dump is not judged: `cut -d= -f1` still prints the "
        "later lines of a value that spans lines. To list variable names without "
        "values use `compgen -e` (bash) or "
        "`awk 'BEGIN{for (k in ENVIRON) print k}'`.",
}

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
    "ENV_FILE": _ENV_FILE.pattern,
    "DENIED_FOLDER": _DENIED_FOLDER.pattern,
}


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


def _ends_word(text: str, i: int) -> bool:
    """True when the word that ends at `i` really ends there: one closing quote
    may follow, then the end, white space or an operator. Anything else (more
    name, a glob, a `$VARIABLE`, a second quote that joins another piece on)
    means the word goes on and the name read so far is not the whole name."""
    if text[i:i + 1] in ("'", '"'):
        i += 1
    nxt = text[i:i + 1]
    # ASCII white space only: to the shell a no-break space is part of the word.
    return nxt == "" or nxt in " \t\n\r\x0b\x0c;|&)<>`"


def _env_name(text: str, m: re.Match) -> str:
    """What one `.env` match names: "secret" for `.env` or `.env.<suffix>`,
    "example" for an example file written out whole, "" for anything else
    (a folder called `.env`, or `.env-old`, which no deny rule holds)."""
    rest = m.group(1)
    if text[m.end():m.end() + 1] == "/":
        return ""          # a folder of that name: `.env/bin/activate`
    if rest and rest[0] != ".":
        return ""
    if rest.lower() in _ENV_EXAMPLE_SUFFIXES and _ends_word(text, m.end()):
        return "example"
    return "secret"


def _mask_env_examples(text: str) -> str:
    """The text with each example file replaced by a plain word, so that every
    rule reads it as an ordinary file. `.env.example .env` keeps its `.env`."""
    return _ENV_FILE.sub(
        lambda m: _ENV_EXAMPLE_MASK if _env_name(text, m) == "example" else m.group(0),
        text)


def _names_env_file(text: str) -> bool:
    return any(_env_name(text, m) == "secret" for m in _ENV_FILE.finditer(text))


def _shell_words(text: str) -> list[tuple[str, str]]:
    """The command cut into words roughly the way a shell cuts it: quotes and
    backslashes taken out, a word ended by white space or an operator. With
    each word comes a string of the same length that marks its glob characters:
    `g` where the shell would expand one, `q` where it is quoted or escaped.
    A `$(...)` or a backtick inside double quotes is read as unquoted again,
    and `$'...'` is one quote in which a backslash escapes the next character.

    Not a parser, and where it cannot tell it reads the text as live: a
    comment and the body of a here-document are taken with their quote
    characters dropped and every glob character marked `g`, because a quote
    inside one must not swallow the commands on the lines after it, and a
    here-document may be a script for a second shell. A command that ends
    inside an open quote is read that way from start to end."""
    words: list[tuple[str, str]] = []
    cur: list[str] = []
    marks: list[str] = []
    resume: list[str] = []      # the substitutions opened inside double quotes
    pending: list[tuple[str, bool]] = []    # here-documents that start at the next line
    quote = ""
    i, n = 0, len(text)

    def end_word() -> None:
        if cur:
            words.append(("".join(cur), "".join(marks)))
            cur.clear()
            marks.clear()

    def take(ch: str, live: bool) -> None:
        cur.append(ch)
        marks.append(("g" if live else "q") if ch in "*?[" else ".")

    def loose(part: str) -> None:
        end_word()
        for w in _WORD_BREAK.split(_DOLLAR_QUOTE.sub("", part).translate(_QUOTE_CHARS)):
            if w:
                words.append((w, "".join("g" if ch in "*?[" else "." for ch in w)))

    while i < n:
        c = text[i]
        if not quote and c == "\n" and pending:
            # The bodies of the here-documents opened on the line that ends here.
            end_word()
            i += 1
            for word, dash in pending:
                start = i
                while i < n:
                    eol = text.find("\n", i)
                    eol = n if eol < 0 else eol
                    line = text[i:eol]
                    i = min(eol + 1, n)
                    if (line.lstrip("\t") if dash else line) == word:
                        break
                loose(text[start:i])
            pending.clear()
            continue
        if quote == "'":
            if c == "'":
                quote = ""
            else:
                take(c, False)
        elif quote == "$":           # inside `$'...'`, where a backslash escapes
            if c == "'":
                quote = ""
            elif c == "\\" and i + 1 < n:
                i += 1
                take(text[i], False)
            else:
                take(c, False)
        elif quote == '"':
            if c == '"':
                quote = ""
            elif c == "$" and text[i + 1:i + 2] == "(":
                resume.append(")")
                quote = ""
                end_word()
                i += 1
            elif c == "`":
                resume.append("`")
                quote = ""
                end_word()
            elif c == "\\" and text[i + 1:i + 2] in ('"', "\\", "$", "`", "\n"):
                i += 1
                if text[i] != "\n":
                    take(text[i], False)
            else:
                take(c, False)
        elif c == "\\":
            i += 1
            if i < n and text[i] != "\n":
                take(text[i], False)
        elif c in "'\"":
            quote = c
        elif c == "$" and text[i + 1:i + 2] == "'":
            quote = "$"              # `$'...'`: its own state, `\'` does not end it
            i += 1
        elif c == "$" and text[i + 1:i + 2] == '"':
            pass                     # `$"..."`: the `$` belongs to the quote
        elif c == "$" and text[i + 1:i + 2] == "(":
            pass                     # `$(...)`: the `$` goes with the substitution
        elif c == "#" and not cur:
            eol = text.find("\n", i)
            eol = n if eol < 0 else eol
            loose(text[i + 1:eol])   # a comment, to the end of its line
            i = eol
            continue
        elif text.startswith("<<<", i):
            end_word()               # a here-string: an operator, no body follows
            i += 3
            continue
        elif text.startswith("<<", i):
            end_word()
            m = _HEREDOC_OPEN.match(text, i)
            if m:
                pending.append((m.group(2) or m.group(3) or m.group(4), m.group(1) == "-"))
                i = m.end()
                continue
        elif c == "(" and resume:
            resume.append("(")       # a group inside the substitution, not its end
            end_word()
        elif c == ")" and resume and resume[-1] == "(":
            resume.pop()
            end_word()
        elif c in ")`" and resume and resume[-1] == c:
            resume.pop()             # the substitution ends: back inside the quotes
            end_word()
            quote = '"'
        elif c.isspace() or c in ";|&()<>`":
            end_word()
        else:
            take(c, True)
        i += 1
    end_word()
    if quote:
        words.clear()
        loose(text)
    return words


def _glob_part(part: str, marks: str, live: str) -> str:
    """One path part as an fnmatch pattern. A glob character that is not live
    (quoted or escaped) stands for itself: `[*]` in fnmatch terms."""
    pattern = "".join(ch if k in live or ch not in "*?[" else "[" + ch + "]"
                      for ch, k in zip(part, marks))
    return re.sub(r"\*+", "*", pattern).replace("[^", "[!")


def _glob_reaches_denied(words: list[tuple[str, str]], text: str) -> bool:
    """True when a glob in the command can match a read-denied name: `.env` or
    one of its listed suffixes as the last part of a path, or a read-denied
    folder (`.ssh`, `.aws`, `.config/gh`) as any part.

    A shell does not let `*` or `?` match a leading dot, so a pattern for a dot
    name must start with a dot of its own, unless the command switches that
    rule off or the pattern is a `find` name test. A quoted glob is no glob to
    the shell; `find` matches it all the same. A part too long to judge, and a
    command with more glob parts than any real one has, are refused unjudged."""
    any_dot = bool(_DOT_GLOB_OPTION.search(text))
    judged = 0
    prev = ""
    for word, marks in words:
        find_test = prev in _FIND_NAME_TESTS
        prev = word.lower()
        live = "gq" if find_test else "g"
        if not any(k in live for k in marks):
            continue
        parts, part_marks, start = [], [], 0
        for part in word.lower().split("/"):
            parts.append(part)
            part_marks.append(marks[start:start + len(part)])
            start += len(part) + 1

        def can_be(k: int, name: str) -> bool:
            """Whether part `k` is, or as a live glob can match, `name`."""
            if not 0 <= k < len(parts):
                return False
            part, pm = parts[k], part_marks[k]
            if not any(m in live for m in pm):
                return part == name
            if name[0] == "." and not (part[:1] == "." or any_dot or find_test):
                return False
            return fnmatch.fnmatchcase(name, _glob_part(part, pm, live))

        for k, (part, pm) in enumerate(zip(parts, part_marks)):
            if not part or not any(m in live for m in pm):
                continue    # a part with no live glob: the name rules read it
            judged += 1
            if len(part) > _MAX_GLOB_WORD or judged > _MAX_GLOB_PARTS:
                return True
            if k == len(parts) - 1 and any(can_be(k, name) for name in _ENV_GLOB_NAMES):
                return True
            if can_be(k, ".ssh") or can_be(k, ".aws"):
                return True
            if ((can_be(k, ".config") and can_be(k + 1, "gh"))
                    or (can_be(k, "gh") and can_be(k - 1, ".config"))):
                return True
    return False


def _collapse_dot_dot(text: str) -> str:
    """The text with each `name/..` step taken out, a few levels deep, so that
    `.config/x/../gh` reads as the folder it is. Where `x` is a link the system
    may land elsewhere; for a refusal the plain reading is the careful one."""
    for _ in range(8):
        shorter = _DOT_DOT_STEP.sub("", text)
        if shorter == text:
            break
        text = shorter
    return text


def _read_denied(full: str, readme_copy: bool) -> str:
    """"file", "folder" or "glob" when the command names a path the kit denies
    reading, or holds a glob that can reach one; "long" when it is too long for
    the glob check to read; "" otherwise.

    Every check reads the whole command, past the length cap that bounds the
    older rules: padding must not hide a name or a glob. The name checks run
    on the text as written, on the text with every quote character and
    backslash deleted (`.e""nv`, `.e\\nv` and `.e$'n'v`, read as the shell
    joins them), and on that text with variable references removed
    (`$UNSET.env`, where the shell leaves the name alone).

    The glob check cuts words. Where the command hands a quoted string to a
    second shell (`sh -c "..."`, `eval`), the words are cut once more from the
    unquoted words, as that shell will cut them."""
    plain = _DOLLAR_QUOTE.sub("", full.replace("\\\n", "")).translate(_QUOTE_CHARS)
    bare = _VARIABLE_REF.sub("", plain)
    if not readme_copy and (_names_env_file(full)
                            or _names_env_file(plain)
                            or _names_env_file(bare)):
        return "file"
    if any(_DENIED_FOLDER.search(t) for t in (full, plain, bare, _collapse_dot_dot(bare))):
        return "folder"
    if len(full) > _MAX_GLOB_SCAN:
        return "long"
    words = _shell_words(full)
    if _glob_reaches_denied(words, full):
        return "glob"
    if "$" in full:
        # `.e*$UNSET` is `.e*` once the shell has put nothing in place of the variable.
        stripped = _VARIABLE_REF.sub("", full)
        if _glob_reaches_denied(_shell_words(stripped), stripped):
            return "glob"
    if _INNER_SHELL.search(full):
        inner = " ".join(w for w, _ in words)
        if _glob_reaches_denied(_shell_words(inner), inner):
            return "glob"
    return ""


def looks_dangerous_command(cmd: str, profile_name: str | None = None) -> str | None:
    """Reason string if `cmd` is dangerous (exfil/secret-read/destructive),
    else None. The detection — owned here, shared by the hook and config."""
    if not cmd:
        return None
    prof = profile_name or profile()
    # The example files hold no secrets: every rule below reads them as an
    # ordinary file name.
    readme_copy = len(cmd) <= 512 and bool(_ENV_FROM_EXAMPLE.fullmatch(cmd))
    cmd = _mask_env_examples(cmd)
    named = _read_denied(cmd, readme_copy)
    if len(cmd) > _MAX_CMD_LEN:
        if prof == "strict":
            return "command exceeds length cap (strict: denied)"
        cmd = cmd[:_MAX_CMD_LEN]
    has_sensitive = bool(_SENSITIVE.search(cmd))
    # --- base tier (all profiles) ---
    if (_GREP_TOOL.search(cmd) and _RECURSIVE_FLAG.search(cmd)
            and _SECRET_KEYWORD.search(cmd)):
        return "recursive grep for secret/token/key patterns"
    if _HEREDOC_SECRET.search(cmd):
        return "inline interpreter heredoc reading a sensitive file"
    if has_sensitive and _EXFIL.search(cmd):
        return "network/transfer command referencing a sensitive file"
    if has_sensitive and _READ_VERBS.search(cmd):
        return "read of a sensitive file (.env / credential / key)"
    if has_sensitive and _MOVE_TO_PUBLIC.search(cmd):
        return "copy/move of a sensitive file to a public/tmp/parent path"
    # A read-denied path named with any verb, or none: the rules above caught
    # the readers they list, these catch the name itself.
    if named == "file":
        return "command names a read-denied file (.env or a suffixed .env file)"
    if named == "folder":
        return "command names a read-denied folder (.ssh, .aws or .config/gh)"
    if named == "glob":
        return "glob that can match a read-denied path (.env, .ssh, .aws, .config/gh)"
    if named == "long":
        return "command too long to check for a glob that reaches a read-denied path"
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
    if _ENV_DUMP.search(cmd):
        return "whole-environment dump (env/printenv/set)"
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
