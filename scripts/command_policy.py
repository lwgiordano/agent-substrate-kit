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

import contextlib
import bisect
import errno
import fnmatch
import functools
import os
import re
import shlex
import signal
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


class CommandPolicyTimeout(Exception):
    """The policy reached no verdict in time. The command has not been judged,
    so callers must refuse it."""


# A host gives a hook ten seconds and reads a hook that ran out of time as a
# hook that broke: the command runs. The policy stops itself well before that,
# and the caller refuses the command. Measured on 2026-12-11: 16,000 characters
# of `python <<` took the here-document rule minutes before it was made one
# pass, and 16,000 characters of `http ` still take about a second (an older
# pattern, bounded by the length cap).
POLICY_SECONDS = 5.0


@contextlib.contextmanager
def deadline(seconds: float | None = None):
    """Run the body under an alarm that raises CommandPolicyTimeout in it after
    `seconds`. The alarm repeats, so an `except Exception` inside the body that
    swallows the first one meets a second. Where no alarm can be set (no SIGALRM
    on Windows, or a thread that is not the main one) the body runs without."""
    seconds = POLICY_SECONDS if seconds is None else seconds
    if not hasattr(signal, "SIGALRM") or not hasattr(signal, "setitimer"):
        yield
        return

    def _late(_signum, _frame):
        raise CommandPolicyTimeout(f"no verdict within {seconds:g} seconds")

    try:
        previous = signal.signal(signal.SIGALRM, _late)
    except ValueError:
        yield
        return
    signal.setitimer(signal.ITIMER_REAL, seconds, 0.25)
    try:
        yield
    finally:
        while True:  # an alarm that lands in these two lines must not escape them
            try:
                signal.setitimer(signal.ITIMER_REAL, 0)
                signal.signal(signal.SIGALRM, previous)
                break
            except CommandPolicyTimeout:
                continue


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
def _flags(takes_word: str) -> str:
    """Flags between an interpreter and its inline script: `python3.12 -u -X utf8 -c`.
    At most six, so the search stays linear. A word of its own follows a long flag or
    one of the letters in `takes_word`, and nothing else: in `python3 -u app.py -c x`
    the -c is the script's, and in `python3 -m pytest -c x` the module's."""
    return (r"(?:\s+(?:--[\w=.:,/@-]+(?:\s+(?!-)[\w=.:,/@-]+)?"
            r"|-(?!-)[\w=.:,/@-]+"
            r"(?:(?<=(?-i:[" + takes_word + r"]))\s+(?!-)[\w=.:,/@-]+)?)){0,6}?")


_READ_VERBS = re.compile(
    r"(?i)\b(?:cat|bat|less|more|head|tail|nl|xxd|od|strings|"
    r"grep|egrep|fgrep|rgrep|zgrep|zegrep|zfgrep|bzgrep|xzgrep|ugrep|ug|pcre2?grep|rg|ag|ack|"
    r"awk|sed|sort|uniq|cut|"
    r"base64|openssl|gpg|"
    # Only `python -c`, `python3 -c` and `node -e` were read, so the everyday
    # `python3.12 -c` and `python3 -u -c` passed (v3.15.10).
    r"(?:python|pypy|ipython)[\d.]*" + _flags("WXQ") + r"\s+-[A-Za-z]*c|"
    r"(?:node|nodejs|bun)" + _flags("rC") + r"\s+(?:-[A-Za-z]*[ep]|--eval|--print)|deno\s+eval|"
    r"(?:ruby|perl|lua)[\d.]*" + _flags("CEFIrl") + r"\s+-[A-Za-z]*e|php[\d.]*" + _flags("cdz") + r"\s+-r)\b"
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
    r"|\.netrc|\.pypirc|\.aws/credentials|\.git-credentials|\.pgpass"
    r"|\.config/+gh/+hosts\.yml|\.docker/+config\.json|\.kube/+config"
    r"|\.agent-substrate(?!/+vault-index\.json(?![\w.-]))(?:/[\w.*?\[\]/-]*)?"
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
# More search tools, each run on a dummy git-ignored dotenv file (2026-12-12):
# ack reads it by default; ugrep -r reads it with -. or --hidden, and not with
# --ignore-files; pcre2grep -r reads it like grep -r; git grep reads it with
# --no-index, or with --untracked and --no-exclude-standard.
_OTHER_SEARCH_WORDS = {"ack": "ack", "ack-grep": "ack", "ugrep": "ugrep", "ug": "ugrep",
                       "pcregrep": "pcre2grep", "pcre2grep": "pcre2grep"}
_SEARCH_SHORT_VALUES.update({"ack": frozenset("ABCmgtT"), "ugrep": frozenset("efABCmdDgOtMNKJ"),
                             "pcre2grep": frozenset("efABCmdDN"), "git": frozenset("efABCm")})
_SEARCH_LONG_VALUES.update({
    "ack": frozenset({
        "--type", "--type-add", "--type-set", "--type-del", "--ignore-dir", "--noignore-dir",
        "--ignore-file", "--output", "--pager", "--max-count", "--context", "--after-context",
        "--before-context", "--files-from", "--range-start", "--range-end", "--match", "--ackrc",
        "--color-filename", "--color-match", "--color-lineno", "--color-colno"}),
    "ugrep": frozenset({
        "--regexp", "--file", "--after-context", "--before-context", "--context", "--max-count",
        "--directories", "--devices", "--glob", "--iglob", "--file-extension", "--file-type",
        "--file-magic", "--include", "--exclude", "--include-dir", "--exclude-dir",
        "--include-from", "--exclude-from", "--jobs", "--max-depth", "--format", "--label",
        "--group-separator", "--separator", "--sort", "--encoding", "--tabs", "--width",
        "--pager", "--view", "--config", "--save-config", "--filter", "--filter-magic-label",
        "--range", "--max-files", "--and", "--andnot", "--not", "--neg-regexp", "--binary-files",
        "--replace"}),
    "pcre2grep": frozenset({
        "--regexp", "--file", "--include", "--exclude", "--include-dir", "--exclude-dir",
        "--exclude-from", "--include-from", "--file-list", "--label", "--max-count", "--context",
        "--after-context", "--before-context", "--directories", "--devices", "--binary-files",
        "--buffer-size", "--max-buffer-size", "--locale", "--newline", "--output",
        "--om-separator", "--match-limit", "--depth-limit", "--heap-limit"}),
    "git": frozenset({
        "--regexp", "--file", "--max-count", "--context", "--after-context", "--before-context",
        "--max-depth", "--threads"}),
})
# ack's own file types (ack 3.7, `ack --help-types`): `--python` or `-t python`
# keeps the search to that type, which a dotenv file is not.
_ACK_TYPES = frozenset((
    "actionscript ada asm asp aspx batch bazel cc cfmx clojure cmake coffeescript cpp crystal "
    "csharp css dart delphi elisp elixir elm erlang fortran go groovy gsp haskell hh hpp html "
    "jade java js json jsp kotlin less lisp lua make markdown matlab objc objcpp ocaml perl "
    "perltest php plone pod powershell purescript python rake rr rst ruby rust sass scala "
    "scheme shell smalltalk smarty sql stylus svg swift tcl tex toml ts ttml vb verilog vhdl "
    "vim xml yaml").split())
# find and fd hand each file they find to a command (`-exec`, `-x`). These
# commands print, copy, search or run a file they are given.
_WALK_WORD = re.compile(
    r"(?<![\w./+~-])(?:[\w.+~-]*/+(?!/))*(find|fd|fdfind|ls|dir|vdir|eza|exa|tree)(?![\w.-])")
# Programs that list a folder like ls, and tree, which lists every level.
_LS_LIKE = frozenset({"ls", "dir", "vdir", "eza", "exa", "tree"})
# `git ls-files -o -i` lists the files Git ignores: a dotenv file among them.
_GIT_LS_IGNORED = re.compile(r"(?<![\w./-])git(?:[ \t]+-\S+)*[ \t]+ls-files\b([^\n|;&)]*)")
# `ls -a` and `ls -A` print a folder's dotfiles too: handed to a reader, they
# are a walk one level deep (`-R`: every level).
_LS_ALL = re.compile(r"-[A-Za-z0-9]*[aA][A-Za-z0-9]*|--all|--alm(?:o(?:s(?:t(?:-(?:a(?:l(?:l)?)?)?)?)?)?)?")
_LS_RECURSIVE = re.compile(r"-[A-Za-z0-9]*R[A-Za-z0-9]*|--recursive")
# ls options whose value is the next word (`-w 80`, `-I x`, `--hide x`).
_LS_VALUE_SHORT = frozenset("wIT")
_LS_VALUE_LONG = frozenset({"--width", "--ignore", "--hide", "--tabsize", "--block-size",
                            "--format", "--time-style", "--color", "--indicator-style",
                            "--quoting-style", "--sort", "--time"})
# Words a command may have in front of the program it runs: `command`, `\`,
# `nice -n 5`, `env`.
_RUNS_NEXT = (r"(?:\\|(?:command|builtin|exec|nice|nohup|env|time|stdbuf|timeout)"
              r"(?:[ \t]+-[\w=-]+)*(?:[ \t]+\d+)?[ \t]+){0,3}")
_XARGS_AFTER_PIPE = re.compile(
    r"(?<!\|)\|(?!\|)[ \t]*(?:[({][ \t]*)?" + _RUNS_NEXT + r"(?:[\w./-]*/)?(?:xargs|parallel)\b([^\n|;&]*)")
# A substitution that feeds a reader: `cat $(find . -type f)`.
_SUBSTITUTION_OPEN = re.compile(r"(?:\$\(|`)[ \t]*" + _RUNS_NEXT + r"$")
# xargs options that take the next word as their value (`-n 1`, `-I {}`).
_XARGS_VALUE_OPTS = frozenset({"-n", "-L", "-l", "-P", "-s", "-d", "-E", "-e", "-I", "-i", "-a",
                               "--max-args", "--max-lines", "--max-procs", "--max-chars",
                               "--delimiter", "--eof", "--replace", "--arg-file"})
_FIND_ACTIONS = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
_FD_EXEC = frozenset({"-x", "--exec", "-X", "--exec-batch"})
_FIND_VALUE_TESTS = frozenset({
    "-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex",
    "-lname", "-ilname", "-type", "-xtype", "-maxdepth", "-mindepth", "-size", "-perm", "-user",
    "-group", "-uid", "-gid", "-newer", "-anewer", "-cnewer", "-mtime", "-atime", "-ctime",
    "-mmin", "-amin", "-cmin", "-inum", "-links", "-samefile", "-fstype", "-used", "-context",
    "-printf", "-fprintf", "-fprint", "-fprint0", "-fls", "-regextype", "-files0-from"})
_FD_VALUES = frozenset({
    "-e", "--extension", "-t", "--type", "-d", "--max-depth", "--min-depth", "--exact-depth",
    "-E", "--exclude", "-c", "--color", "-j", "--threads", "-S", "--size", "-o", "--owner",
    "--changed-within", "--changed-before", "--change-newer-than", "--change-older-than",
    "--newer", "--older", "--base-directory", "--path-separator", "--search-path",
    "--max-results", "--ignore-file", "--batch-size", "--format"})
_FILE_READERS = frozenset({
    "cat", "bat", "less", "more", "head", "tail", "nl", "xxd", "od", "strings", "awk", "gawk",
    "sed", "sort", "uniq", "cut", "base64", "openssl", "gpg", "grep", "egrep", "fgrep", "zgrep",
    "rg", "ag", "ack", "ugrep", "python", "python3", "node"}
    | _SECRET_VERB_WORDS | _SHELL_WORDS | _COPY_WORDS)
# What a recursive delete must not reach: the folder Git keeps the history in,
# the project's test folders, the project itself, the home folder, `/`.
_TEST_DIRS = ("tests", "test", "spec", "__tests__")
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
# The whole environment, printed by the shell's own commands. _ENV_DUMP is the
# first form of the rule and is kept as it was: the word `env` or `printenv`
# anywhere, directly in front of a pipe, a redirect or the end. `env -0`,
# `env; true`, `env 2>&1`, `export -p`, `declare -x` and a bare `set` all
# passed it.
#
# The forms added for those are matched only where a command starts (after a
# separator, `then`/`do`/`else`, a wrapper such as `sudo` or `bash -c`, or
# `-exec`), with the command's own case, and on the text with quoted strings
# masked (_command_text). Anywhere else the word is a folder or a variable:
# `cd env && ls`, `python3 -m venv env && env/bin/pip install x`, `print(env)`
# inside a quoted script and `ENV A=b` in a Dockerfile body are not commands.
#   env / printenv  with flags and assignments and nothing to run or name after
#                   them (`env FOO=1 make` runs make; `printenv HOME` is one
#                   variable), under any folder (`/usr/bin/env`)
#   export -p, declare -x, declare -p, typeset -x, typeset -p   with no name
#   export, set, declare, typeset     alone
#
# These rules read the whole command and not its first 16,000 characters, so
# each piece is written to cost one pass. _ENV_COMMAND stops after the flags
# and never fails once it has found `env` or `printenv`, so a word it took as
# an argument (`env -u env -u env ...`) is not tried again as a new start; what
# follows the flags is checked apart, by _CMD_END.
_ENV_DUMP = re.compile(
    r"(?i)(?:^|[;&|]|\s)(?:printenv\b\s*$|printenv\b\s*[|>;&)]|"
    r"env\b\s*$|env\b\s*[|>;&)]|set\b\s*[|>])"
)
# The form above takes the word after any blank, because a program that runs
# its last words as a command is an open set (`timeout 5 env`, `watch env`,
# `docker exec app env`, `npm run env`). It is let through only after a command
# that takes a name there and runs nothing (`cd env`, `mkdir env`,
# `git checkout -b env`, `python3 -m venv env`), and then only when no word
# between them hands a command on (`uv run env`, `conda run env`).
_ENV_NAME_TAKERS = frozenset({
    "cd", "pushd", "ls", "dir", "mkdir", "rmdir", "rm", "touch", "mv", "cp", "ln", "chmod",
    "chown", "chgrp", "stat", "file", "du", "tree", "which", "type", "whereis", "man", "whatis",
    "apropos", "info", "echo", "printf", "git", "python", "python3", "pip", "pip3", "uv",
    "virtualenv", "conda", "mamba", "micromamba", "poetry", "pipenv", "pyenv", "rye", "cat",
    "less", "head", "tail", "wc", "grep", "rg", "code", "vim", "vi", "nano", "test",
    "basename", "dirname", "realpath", "readlink", "ack", "ag", "ugrep", "find", "fd", "fdfind",
    "locate"})
_ENV_HANDS_ON = frozenset({"run", "exec", "x", "-c", "eval", "sh", "bash", "zsh", "dash", "pty",
                           "-exec", "-execdir", "-ok", "-okdir", "-x", "-X", "--exec",
                           "foreach", "filter-branch", "--tree-filter", "--env-filter",
                           "--msg-filter", "--index-filter", "--commit-filter"})
# These print the word, or a file of that name, into the pipe after them.
_ENV_PRINTERS = frozenset({"echo", "printf", "cat"})
_ENV_SEGMENT_BREAK = re.compile(r"[;&|\n(){}`]")
_WRAPPERS = (r"sudo|doas|su|nohup|nice|time|command|builtin|exec|xargs|parallel|stdbuf|setsid"
             r"|env|eval|(?:ba|z|da|k|a)?sh")
# What a wrapper takes in front of the command: options, each with at most one
# value (`sudo -u bob`, `nice -n 1`, `bash -c`), and assignments (`env A=1`).
# None of it may be something a command can start at: not a separator
# character, not `-exec`, not `then`/`do`/`else`, not a word that is a command
# here. Otherwise one stretch of text is read from many starts, and
# `env -u env` or `do sudo -a` repeated cost more than a second on 16,000
# characters.
_WRAPPER_OPTION = r"-(?!exec(?:dir)?[ \t])[^\s;|&(){}`<>]+"
_OPTION_VALUE = (r"(?:[ \t]+(?![-(])(?!(?:" + _WRAPPERS +
                 r"|printenv|ps|export|set|declare|typeset|then|do|else)\b)[\w.:/@%+,]+)?")
# The shell also takes assignments in front of any command (`A=1 env -0`).
_ASSIGNMENT = r"[A-Za-z_]\w*=[^\s;|&(){}`<>]*"
_CMD_START = (r"(?:^|[;&|({`)\n]|<<<|\b(?:then|do|else)[ \t]|-exec(?:dir)?[ \t])[ \t]*"
              r"(?:" + _ASSIGNMENT + r"[ \t]+)*"
              r"(?:(?:" + _WRAPPERS + r")"
              r"(?:[ \t]+(?:" + _WRAPPER_OPTION + _OPTION_VALUE +
              r"|" + _ASSIGNMENT + r"))*"
              r"[ \t]+)*")
# What ends a command with nothing more to run: the end, a comment, a redirect
# (`2>&1`, `</dev/null`, `{fd}>x`), `\;` after `-exec`, or a separator.
_CMD_END_SRC = r"\s*(?:$|#|(?:\d*|\{\w+\})[<>]|\\;|:::|[|;&)}`\n\r])"
_CMD_END = re.compile(_CMD_END_SRC)
# Folders in front of a command's name. Each step takes a whole run of
# slashes (`(?!/)`), so a path splits into steps one way only. Without that,
# thirty bare slashes where a command starts were split in millions of ways
# and the rule ran for ten seconds.
_ANY_DIR = r"(?:[\w.+~-]*/+(?!/))*"
# A value after `NAME=`: plain characters, a quoted string, an escaped character.
_VALUE = r"(?:[^\s;|&'\"\\]|'[^']*'|\"[^\"]*\"|\\.)*"
_ENV_COMMAND = re.compile(
    _CMD_START + _ANY_DIR + r"(?:"
    r"printenv(?:[ \t]+-[\w-]+)*"
    r"|env(?:[ \t]+(?:--null|--ignore-environment|--debug|--split-string"
    r"|--unset(?:=|[ \t]+)\w+|--chdir(?:=|[ \t]+)[^\s;|&]+|--(?![\w-])"
    r"|-u[ \t]*(?:\w+|''|\"\")|-C[ \t]*[^\s;|&]+|-S|-[0iv]*(?![\w-])"
    r"|[A-Za-z_]\w*=" + _VALUE + r"|''|\"\"))*"
    r")"
)
_BUILTIN_DUMP = re.compile(
    _CMD_START + r"(?:"
    r"export[ \t]+-p\b"
    r"|(?:declare|typeset)(?=(?:[ \t]+-[A-Za-z]+)*[ \t]+-[A-Za-z]*[px])"
    r"(?:[ \t]+-[A-Za-z]+)+" + _CMD_END_SRC +
    r"|(?:export|set|declare|typeset)" + _CMD_END_SRC +
    r")"
)
# `'env'`, `e""nv`, `\env`, `$'env'`, `"-0"`: one plain word in quotes, or an
# escaped letter, is the word itself to the shell (_command_text). _QUOTED_WORD
# is the reading without that care, for a command whose quotes do not pair up.
_QUOTED_WORD = re.compile(r"\$?(['\"])([\w=./:@%+,-]*)\1|\\(\w)")
_BARE_SPECIAL = re.compile(r"[\\'\"]")
_BARE_WORD = re.compile(r"[\w=./:@%+,-]*")
# A quoted string is a script for a second shell when it stands after a
# shell's `-c` (`bash -lc '...'`, `su x -c '...'`) or after `eval`. Another
# program's `-c` (`python3 -c '...'`) hands its string to that program.
_HANDED_OVER = re.compile(
    r"(?:^|[\s;|&(`/])(?:(?:ba|z|da|k|a|fi|c|tc)?sh|su)\s(?:[^\n;|&]{0,200}?\s)?-\w*c(?:\s+--)?\s*$"
    r"|(?:^|[\s;|&(`])eval\s+$")
_QUOTE_CHARS = {ord(ch): None for ch in "\"'\\"}
# The same values under other names. A process's environment is a file
# (`/proc/self/environ`, `/proc/<pid>/task/<tid>/environ`), and `ps` prints it
# with the BSD `e` flag in a dashless argument (`ps e`, `ps auxe`, `ps ax e`,
# `ps -ww e`; `ps -e` is another option and prints none).
# Both /proc patterns start at `/proc`, not at `/+proc`: the same texts match,
# and a long run of slashes is not read again from each of its slashes.
_PROC_ENVIRON = re.compile(r"(?i)/proc/+(?:[^/\s]+/+){1,8}environ\b")
_BRACE_GROUP = re.compile(r"\{([^{}]*)\}")
_BRACE_LETTERS = re.compile(r"([A-Za-z])\.\.([A-Za-z])")
# One bracket expression of a glob, classes inside it included (`[^[:digit:]]`).
_BRACKET = re.compile(r"\[[!^]?\]?(?:\[[:.=][^\]]*[:.=]\]|[^\]])*\]")
# An extended glob in the place of the file's name (`@(environ)`, `+(e)nviron`),
# which a shell expands with `extglob` on: refused wherever it stands under `/proc`.
_PROC_EXTGLOB = re.compile(r"(?i)/proc/+(?:[^/\s]+/+){1,3}[^/\s()]*[@?+!*]\(")
# A word with a `/` in it, found from its first character (a search that could
# start anywhere in a long word would read the word once per character).
_PATH_WORD = re.compile(r"(?<![^\s;|&()<>`])[^\s;|&()<>`]*/[^\s;|&()<>`]*")
_PROC_HINT = re.compile(r"(?i)[*?\[{]|proc|environ")
_MAX_PROC_WORDS = 512
_PS_HEAD = re.compile(_CMD_START + _ANY_DIR + r"ps(?=[ \t])")
_PS_STOP = re.compile(r"[|;&()\n`<>]|(?<=[ \t])#")
# The `ps` options that take a value as their next word.
_PS_VALUE_OPTIONS = frozenset("oOCpqsuUgGtk")
_PS_LONG_VALUE_OPTIONS = frozenset({
    "--sort", "--format", "--pid", "--ppid", "--user", "--User", "--group", "--Group",
    "--tty", "--sid", "--cols", "--columns", "--width", "--rows", "--lines", "--quick-pid"})
_PY_ENVIRON = re.compile(
    r"(?i)os\.environ|posix\.environ|__import__\(\s*['\"]os['\"]\s*\)\.environ")
_PY_IMPORT_OS = re.compile(r"(?i)import\s+os|from\s+os\s+import")
_PY_ENVIRON_WORD = re.compile(r"(?i)environ")
# An inline interpreter that names its whole environment. One named variable
# (`process.env.NODE_ENV`, `const {CI} = process.env`, `ENV['HOME']`,
# `ENVIRON["HOME"]`) is not a dump, and awk's `for (k in ENVIRON) print k`
# prints names only. Each body is looked for after its interpreter's word, so
# `grep -rn "process.env" src/` is a search. The first entry is Python's:
# `.environ` as an attribute after `python` (`sys.modules['os'].environ`, or
# `o.environ` with `import os as o` on an earlier line). The bare word is left
# alone: `django-environ` is a package and `import environ` its module.
_ANY_INTERPRETER = re.compile(
    r"(?i)\b(?:python|pypy|ipython|node|bun|deno|tsx|ts-node|ruby|irb|rails|perl|php|"
    r"[gmn]?awk|pwsh|powershell|jshell|java|groovy|kotlin|scala|jq)")
_ENVIRON_OF = (
    (re.compile(r"(?i)\b(?:python[\d.]*|pypy3?|ipython3?)\b"),
     re.compile(r"\.environb?\b")),
    (re.compile(r"(?i)\b(?:node|nodejs|bun|deno|tsx|ts-node)\b"),
     re.compile(r"(?<!\}=)(?<!\} = )(?<!\}= )(?<!\} =)process(?:['\"]\))?\.env(?![\w.\[?])"
                r"|process\[\s*['\"]env['\"]\s*\](?!\s*[\[.?])"
                r"|Bun\.env(?![\w.\[?])|Deno\.env\.toObject\(")),
    (re.compile(r"(?i)\b(?:ruby|irb|rails)\b"),
     re.compile(r"(?:(?<![\w$.:])|(?<![\w:])::)ENV"
                r"(?![\w\[=]|\.fetch\b|\.key\?|\.has_key\?|\.include\?|[ \t]+[A-Za-z_]\w*=)")),
    (re.compile(r"(?i)\bperl\b"), re.compile(r"%(?:main)?(?:::)?ENV\b")),
    (re.compile(r"(?i)\bphp\b"),
     re.compile(r"\$_(?:ENV|SERVER)\b(?!\s*\[)|\bgetenv\(\s*\)")),
    (re.compile(r"(?i)\b[gmn]?awk\b"), re.compile(r"ENVIRON\[\s*[A-Za-z_]\w*\s*\]")),
    (re.compile(r"(?i)\b(?:pwsh|powershell)\b"),
     re.compile(r"(?i)\b(?:gci|dir|ls|get-childitem)\s+env:(?!\w)|GetEnvironmentVariables\(")),
    (re.compile(r"(?i)\b(?:jshell|java|groovy|kotlin|kotlinc|scala)\b"),
     re.compile(r"System\.getenv\(\s*\)")),
)
# jq has two names for it: `$ENV`, and the filter `env` wherever a term can
# stand (`jq -n env`, `'env | keys'`, `'[env]'`, `'{a:env}'`, `'env as $e|$e'`).
# Both are looked for in the shell's words (_jq_env_filter) with the filter's
# strings emptied, unless a string runs a filter inside `\(...)`: `"env"` as a
# string, `{env: 1}`, `.env`, `env.HOME`, and the name and value after `--arg`
# are ordinary JSON work.
_JQ_WORD = re.compile(r"(?i)\bjq\b")
_JQ_ENV_FILTER = re.compile(
    r"(?<![\w.$@\"/-])env\b(?!\s*[.\[:(=])|\$ENV\b(?!\s*[.\[])")
_JQ_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')
_JQ_NAMED_ARG = frozenset({"--arg", "--argjson", "--slurpfile", "--rawfile"})
# `git grep`, `find -exec`, the here-document and the two interpreter rules are
# decided in one pass by the helpers further down, from the pieces defined
# here. Searched as one regex each, a line with many `git grep` or `find` words
# cost the square of its length, and `python <<` repeated across 16,000
# characters cost the cube: minutes, where the hook has ten seconds.
_GIT_GREP_WORD = re.compile(r"(?i)\bgit\s+grep\b")
_GIT_GREP_KEYWORD = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|bearer)")
_ARCHIVE_EXFIL = re.compile(
    r"(?i)\b(?:tar|zip|7z|gzip)\b[^\n]*(?:/tmp/|/var/tmp/|/dev/shm/|/public/)"
)
_FIND_WORD = re.compile(r"(?i)\bfind\b")
_FIND_SECRET_WORD = re.compile(r"(?i)(?:\.env|secret|credential|private[_-]?key|id_rsa)")
_EXEC_FLAG = re.compile(r"(?i)-exec")
_INTERP_WORD_SRC = r"\b(?:python3?|node|ruby|perl)\b"
_INTERP_WORD = re.compile(r"(?i)" + _INTERP_WORD_SRC)
_HEREDOC_KEYWORD = re.compile(
    r"(?i)(?:\.env\b|secret|credential|private[_-]?key|id_rsa|\.pem|os\.environ|\.ssh/)")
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
# The start was `(?:^|\s|;|&&)\s*`. The `\s*` added nothing: a word with white
# space in front of it has a white-space character directly in front of it,
# which is a start already. It cost the square of every run of white space
# (a second for 16,000 spaces).
_HTTPIE_UPLOAD = re.compile(
    r"(?i)(?:^|\s|;|&&)(?:http|https|httpie)\b[^\n]*"
    r"\s[\w.-]+(?::=)?@[\w./~-]+"
)
_SCP_RSYNC_TOOL = re.compile(r"(?i)\b(?:scp|rsync|sftp)\b")
_REMOTE_DEST = re.compile(r"^[\w.@-]+:")  # host:path, not a URL (no //)
_STDIN_NET = re.compile(
    r"(?i)\b(?:nc|ncat|netcat|socat|curl|wget|telnet|http|https|httpie|ftp|sftp)\b[^\n]*<\s*[\w./~-]"
)
# The two pinned patterns are the same strings as before, put together from
# their halves, and they are decided from the halves: the first interpreter
# word, then each body after it. Searched whole, every interpreter word in a
# long command scanned to its end.
_INTERP_NET_BODY_SRC = (
    r"(?:requests\.(?:post|put|patch)|urlopen|urllib|http\.client|"
    r"fetch\(|net/http|httparty|XMLHttpRequest|LWP::UserAgent|"
    r"socket\.|\.connect\(|\.send\(|\.request\(|require\(['\"]https?['\"])"
)
_INTERP_OPEN_BODY_SRC = (
    r"(?:open\(|\bopen\s+my\b|open\s+['\"<]|read_text|readFileSync|"
    r"File\.read|IO\.read|Path\(|<\s*['\"][\w./~-]+['\"])"
)
_INTERP_NET = re.compile(r"(?is)" + _INTERP_WORD_SRC + r".*?" + _INTERP_NET_BODY_SRC)
_INTERP_OPEN = re.compile(r"(?is)" + _INTERP_WORD_SRC + r".*?" + _INTERP_OPEN_BODY_SRC)
_INTERP_NET_BODY = re.compile(r"(?is)" + _INTERP_NET_BODY_SRC)
_INTERP_OPEN_BODY = re.compile(r"(?is)" + _INTERP_OPEN_BODY_SRC)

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
    "ENV_COMMAND": _ENV_COMMAND.pattern,
    "BUILTIN_DUMP": _BUILTIN_DUMP.pattern,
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


def _name_matches(name: str, pattern) -> bool:
    """A file name against an include pattern: a shell wildcard, or a compiled
    regular expression for the tools that take one (fd, pcre2grep)."""
    if isinstance(pattern, re.Pattern):
        return pattern.search(name) is not None
    return fnmatch.fnmatchcase(name, pattern)


def _regex_include(pattern: str):
    """A tool's regular expression as an include pattern, or "*" (every name)
    when it is too long to compile safely here or not one Python reads."""
    if len(pattern) > 256 or re.search(r"\)[*+?{]", pattern):
        return "*"
    try:
        return re.compile(pattern)
    except (re.error, RecursionError, OverflowError):
        return "*"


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
                    and (not includes or any(_name_matches(name, x) for x in includes))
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
    includes = [x if not isinstance(x, str) or len(x) <= 256 else "*" for x in includes]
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
                _name_matches(name, x) for name in _COMMON_SECRET_NAMES for x in includes):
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


def _other_search_reads_secret(word: str, args: list, cwd: str, budget: list,
                               seen: dict) -> bool | None:
    """True when this ack, ugrep or pcre2grep would read a secret file under
    the directory it searches; None when that could not be told.

    ack searches every file under its directories, hidden ones and what
    .gitignore lists included, unless it lists names only (-f, -g) or keeps
    to file types (-k, -t TYPE, --type=TYPE, --python). ugrep and pcre2grep
    search a directory only with -r, -R or -d recurse; ugrep then skips
    hidden files unless given -. or --hidden, and with --ignore-files obeys
    .gitignore inside a checkout. pcre2grep with no file reads its input."""
    tool = _OTHER_SEARCH_WORDS[word]
    flags, values, operands = _search_args(tool, args)
    if any(f in ("--version", "--help", "-h", "-V", "--man", "--help-types", "--help-colors")
           for f in flags):
        return False
    names = {name for name, _ in values}
    if operands and not names & {"-e", "-f", "--regexp", "--file", "--match"}:
        operands = operands[1:]  # the first word is the pattern
    excludes, includes = [], []
    if tool == "ack":
        if any(f in ("-f", "-k", "--known-types") for f in flags) or "-g" in names:
            return False
        if any(name in ("-t", "--type") and not val.startswith("no") for name, val in values):
            return False
        if any(f.startswith("--") and f[2:] in _ACK_TYPES for f in flags):
            return False
        for name, val in values:
            if name == "--ignore-file" and val.startswith(("is:", "ext:")):
                kind, _, what = val.partition(":")
                excludes.append(what if kind == "is" else "*." + what)
        return _operands_hold_secret(operands, excludes, includes, cwd, budget, seen)
    recurse = (any(f in ("-r", "-R", "--recursive", "--dereference-recursive") for f in flags)
               or any(name in ("-d", "--directories") and val == "recurse" for name, val in values))
    if not recurse:
        return False
    if tool == "pcre2grep":
        if not operands:
            return False
        includes = [_regex_include(val) for name, val in values if name == "--include"]
        return _operands_hold_secret(operands, [], includes, cwd, budget, seen)
    if "--hidden" not in flags and "-." not in flags:
        return False
    if "--ignore-files" in flags and _in_git_checkout(cwd, seen):
        return False
    if names & {"-t", "--file-type", "-M", "--file-magic"}:
        return False
    exts = [e.strip(".").lower() for name, val in values
            if name in ("-O", "--file-extension") for e in val.split(",")]
    if exts and not set(exts) & {"env", "envrc", "local", "production", "development", "staging",
                                 "test", "key", "pem", "p12", "pfx", "jks", "keystore"}:
        return False
    for name, val in values:
        if name in ("-g", "--glob", "--iglob"):
            if val.startswith("!"):
                if "/" not in val:
                    excludes.append(val[1:])
            else:
                includes.append(val.rsplit("/", 1)[-1] or "*")
        elif name == "--include":
            includes.append(val)
        elif name == "--exclude":
            excludes.append(val)
    return _operands_hold_secret(operands, excludes, includes, cwd, budget, seen)


def _git_grep_reads_secret(args: list, cwd: str, budget: list, seen: dict) -> bool | None:
    """True when this `git grep` reads the files Git does not track and
    .gitignore lists (--no-index, or --untracked with --no-exclude-standard)
    and one of its paths holds a secret file. Without those it reads tracked
    files only, and --exclude-standard keeps what .gitignore lists out."""
    flags, values, operands = _search_args("git", args)
    if "--exclude-standard" in flags:
        return False
    if "--no-index" not in flags and not ("--untracked" in flags and "--no-exclude-standard" in flags):
        return False
    if operands and not any(name in ("-e", "-f", "--regexp", "--file") for name, _ in values):
        operands = operands[1:]  # the first word is the pattern
    return _operands_hold_secret(operands, [], [], cwd, budget, seen)


def _find_reads_secret(args: list, cwd: str, budget: list, seen: dict) -> bool | None:
    """True when this find hands the files under its starting points to a
    command that reads them (`-exec cat {} +`) and one is a secret file that
    its -name tests do not keep out. Other tests (-path, -regex, -type) are
    not read as keeping a file out."""
    i, starts = 0, []
    while i < len(args) and args[i] in ("-H", "-L", "-P"):
        i += 1
    while i < len(args) and not args[i].startswith(("-", "(", "!", ")", ",")):
        starts.append(args[i])
        i += 1
    includes, excludes, reads, negate = [], [], False, False
    while i < len(args):
        t = args[i]
        if t in ("!", "-not"):
            negate = True
            i += 1
            continue
        if t in _FIND_ACTIONS:
            cmd = args[i + 1] if i + 1 < len(args) else ""
            reads = reads or os.path.basename(cmd).lower() in _FILE_READERS
            i += 2
        elif t in ("-name", "-iname") and i + 1 < len(args):
            pat = args[i + 1] if t == "-name" else args[i + 1].lower()
            (excludes if negate else includes).append(pat)
            i += 2
        elif t in _FIND_VALUE_TESTS:
            i += 2
        else:
            i += 1
        negate = False
    if not reads:
        return False
    # `-name .git -prune -o -type f -exec cat {} +` reads every other file: a
    # -name test narrows only on a plain chain, or where `-o` joins two of them.
    for k, t in enumerate(args):
        if t in ("-prune", ",") or (t in ("-o", "-or") and not (
                k >= 2 and args[k - 2] in ("-name", "-iname")
                and args[k + 1:k + 2] in (["-name"], ["-iname"]))):
            includes, excludes = [], []
            break
    return _operands_hold_secret(starts or ["."], excludes, includes, cwd, budget, seen)


def _fd_reads_secret(args: list, cwd: str, budget: list, seen: dict) -> bool | None:
    """True when this fd hands the files it finds to a command that reads them
    (`-x cat`, `-X cat`), finds hidden and ignored files (-HI, -u; outside a
    checkout -H is enough), and is not kept to an extension (-e) or to a name
    pattern that no usual secret file has."""
    at = runs = None
    for k, a in enumerate(args):
        if a in _FD_EXEC:
            at, runs = k, args[k + 1] if k + 1 < len(args) else ""
        elif a.startswith(("--exec=", "--exec-batch=")):
            at, runs = k, a.split("=", 1)[1]
        elif a.startswith("-") and not a.startswith("--"):
            for j, ch in enumerate(a[1:], 1):
                if ch in "etdEcjSo":
                    break  # an option whose value is the rest of the cluster
                if ch in "xX":
                    at = k
                    runs = a[j + 1:] or (args[k + 1] if k + 1 < len(args) else "")
                    args = args[:k] + ([a[:j]] if j > 1 else []) + args[k:]
                    at += 1 if j > 1 else 0
                    break
        if at is not None:
            break
    if at is None or os.path.basename(runs or "").lower() not in _FILE_READERS:
        return False
    hidden = ignore_off = unrestricted = 0
    glob = False
    positional, excludes, i = [], [], 0
    head = args[:at]
    while i < len(head):
        t = head[i]
        name = t.partition("=")[0]
        if t == "--":
            positional += head[i + 1:]
            break
        if name in _FD_VALUES:
            val = t.partition("=")[2] if "=" in t else (head[i + 1] if i + 1 < len(head) else "")
            if name in ("-e", "--extension"):
                return False
            if name in ("-E", "--exclude"):
                excludes.append(val.rsplit("/", 1)[-1])
            i += 1 if "=" in t else 2
            continue
        if t.startswith("--"):
            hidden += t == "--hidden"
            ignore_off += t in ("--no-ignore", "--no-ignore-vcs")
            unrestricted += t == "--unrestricted"
            glob = glob or t == "--glob"
        elif t.startswith("-") and t != "-":
            hidden += t.count("H")
            ignore_off += t.count("I")
            unrestricted += t.count("u")
            glob = glob or "g" in t
        else:
            positional.append(t)
        i += 1
    if not (unrestricted or (hidden and (ignore_off or not _in_git_checkout(cwd, seen)))):
        return False
    includes = []
    if positional:
        includes.append(positional[0] if glob else _regex_include(positional[0]))
    return _operands_hold_secret(positional[1:], excludes, includes, cwd, budget, seen)


def _xargs_reader_after(cmd: str, start: int = 0) -> bool:
    """True when the pipeline that goes on from `start` runs `xargs` or
    `parallel` with a reader (`find . -type f | xargs cat`). A later command
    after `;` or `&&` is not fed by it."""
    stop = start
    while stop < len(cmd) and stop - start < _MAX_CMD_LEN:
        stop = _command_end(cmd, stop)
        if cmd[stop:stop + 1] != "|" or cmd[stop:stop + 2] == "||":
            break
        stop += 1
    for m in _XARGS_AFTER_PIPE.finditer(cmd, start, stop):
        words, skip = m.group(1).split()[:32], False
        for word in words:
            if skip:
                skip = False
                continue
            if word.startswith("-"):
                skip = word in _XARGS_VALUE_OPTS
                continue
            return os.path.basename(word.strip("'\"`()")).lower() in _FILE_READERS
    return False


def _command_end(cmd: str, start: int) -> int:
    """Where the command that runs on from `start` ends: an unquoted,
    unescaped `|`, `&`, `;` or line break. An escaped or quoted semicolon
    ends an -exec, not the command."""
    quote, i, n = "", start, len(cmd)
    while i < n:
        c = cmd[i]
        if quote:
            if c == quote:
                quote = ""
            elif c == "\\" and quote == '"':
                i += 1
        elif c in "'\"":
            quote = c
        elif c == "\\":
            i += 1
        elif c in "|&;\n)`":
            return i
        i += 1
    return n


_HEREDOC_START = re.compile(r"<<(-?)[ \t]*(['\"]?)([\w.-]+)\2")
# A here-document is a file's text only when one of these reads it and nothing
# after it on its line pipes it on; any other reader may run it.
_HEREDOC_DATA_READERS = frozenset({"cat", "tee", "git", "patch", "wc", "sort", "head", "tail",
                                   "grep", "diff", "jq", "yq", "base64", "less", "more", "gh"})
# A quoted string after these is a command: `bash -lc '...'`, `eval`, `watch`,
# `parallel`, a here-string.
_RUNS_QUOTED = re.compile(r"(?:^|\s)(?:-[A-Za-z]*c|eval|watch|parallel|<<<)\s*$")
# A command that pipes into a shell or a runner: its quoted strings may be run.
_PIPES_TO_RUNNER = re.compile(
    r"\|\s*(?:[\w./-]*/)?(?:sh|bash|zsh|dash|ksh|xargs|parallel|watch|source)\b")


def _text_ranges(cmd: str) -> list:
    """(start, end) of each part of the command that is text, not code: a
    quoted string, unless a shell runs it (`-c`, `-lc`, `eval`, `watch`, a
    here-string, a pipe into a shell or xargs) or it holds a `$(` or a
    backquote; a comment; and the body of a here-document that `cat`, `tee`,
    `git` or another reader of data takes, with no pipe after it and no `$(`
    left to run. A rule that finds a command word inside one of them
    has found a word in a commit message or a file, not a command."""
    out, i, n, pending, heredocs = [], 0, len(cmd), [], 0
    quotes_are_text = not _PIPES_TO_RUNNER.search(cmd)
    while i < n:
        c = cmd[i]
        if c == "\\":
            i += 2
            continue
        if c == "<" and cmd.startswith("<<", i) and not cmd.startswith("<<<", i):
            m = _HEREDOC_START.match(cmd, i)
            if m and cmd.rfind("((", 0, i) > cmd.rfind("))", 0, i):
                m = None  # a shift inside `$((...))`, not a here-document
            if m and heredocs < 64:
                heredocs += 1
                seg = max(cmd.rfind(x, 0, i) for x in ";&|\n(") + 1
                lead = cmd[seg:i].split()[:1]
                word = os.path.basename(lead[0]).lower() if lead else ""
                line_end = cmd.find("\n", m.end())
                rest = cmd[m.end():n if line_end < 0 else line_end]
                pending.append((m.group(3), bool(m.group(1)), bool(m.group(2)),
                                word in _HEREDOC_DATA_READERS and "|" not in rest))
                i = m.end()
                continue
        if c == "\n" and pending:
            at = i + 1
            for delim, tabs, quoted, is_text in pending:
                end = at
                while end < n:
                    stop = cmd.find("\n", end)
                    stop = n if stop < 0 else stop
                    if (cmd[end:stop].lstrip("\t") if tabs else cmd[end:stop]) == delim:
                        break
                    end = stop + 1
                body = cmd[at:min(end, n)]
                # An unquoted delimiter leaves `$(...)` in the body to run.
                if is_text and (quoted or ("$(" not in body and "`" not in body)):
                    out.append((at, min(end, n)))
                at = min(n, (cmd.find("\n", end) + 1) or n)
            pending, i = [], at
            continue
        if c in "'\"":
            escapes = c == '"' or (i and cmd[i - 1] == "$")  # `$'a\'b'` honours backslashes
            j = i + 1
            while j < n and cmd[j] != c:
                j += 2 if escapes and cmd[j] == "\\" else 1
            body = cmd[i + 1:j]
            code = (not quotes_are_text or _RUNS_QUOTED.search(cmd, max(0, i - 64), i)
                    or (c == '"' and ("$(" in body or "`" in body)))
            if not code:
                out.append((i, j + 1))
            i = j + 1
            continue
        if c == "#" and (i == 0 or cmd[i - 1] in " \t\n;&|("):
            j = cmd.find("\n", i)
            j = n if j < 0 else j
            out.append((i, j))
            i = j
            continue
        i += 1
    return out


def _in_text(ranges: list, pos: int) -> bool:
    k = bisect.bisect_right(ranges, (pos, float("inf"))) - 1
    return k >= 0 and ranges[k][0] <= pos < ranges[k][1]


def _ls_operands(args: list) -> list:
    """The folders an ls is given: its words that are neither options nor an
    option's value (`ls -a -w 80` lists `.`, not `80`)."""
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a == "--":
            continue
        elif a.startswith("--"):
            skip = "=" not in a and a in _LS_VALUE_LONG
        elif a.startswith("-") and len(a) > 1:
            skip = a[-1] in _LS_VALUE_SHORT
        else:
            out.append(a)
    return out


def _fed_to_a_reader(cmd: str, start: int) -> bool:
    """True when the walk at `start` is inside a substitution a reader takes:
    `cat $(find .)`, `(cat $(command ls -a))`, `sudo -E cat $(find .)`."""
    if not _SUBSTITUTION_OPEN.search(cmd, max(0, start - 64), start):
        return False
    seg = max(cmd.rfind(c, 0, start) for c in ";&|\n") + 1
    before = cmd[seg:start].replace("$(", " ").replace("`", " ").split()
    return any(os.path.basename(w.lstrip("({")).lower() in _FILE_READERS for w in before[:8])


def _walk_commands(cmd: str) -> list:
    """(word, arguments) for each find or fd in the command, read from the
    text with the shell's quoting: an escaped parenthesis, `{}` and an
    escaped semicolon are kept as the words find is given, which splitting
    the command at its separators loses."""
    out, ranges = [], None
    for m in _WALK_WORD.finditer(cmd):
        if len(out) >= _TRIES:
            break
        if ranges is None:
            ranges = _text_ranges(cmd)
        if _in_text(ranges, m.start(1)):
            continue
        end = _command_end(cmd, m.end())
        text = cmd[m.end():end]
        try:
            args = shlex.split(text)
        except ValueError:
            args = text.replace("'", " ").replace('"', " ").split()
        word = m.group(1).lower()
        if word in _LS_LIKE:
            opts = [a for a in args if a.startswith("-")]
            if not any(_LS_ALL.fullmatch(a) for a in opts):
                continue
            starts = _ls_operands(args) or ["."]
            deep = word == "tree" or any(_LS_RECURSIVE.fullmatch(a) for a in opts)
            word, args = "find", starts + ([] if deep else ["-maxdepth", "1"])
        out.append((word, args, end, _fed_to_a_reader(cmd, m.start()), m.start()))
    for m in list(_GIT_LS_IGNORED.finditer(cmd))[:_TRIES - len(out)]:
        words = m.group(1).split()
        if (any(w in ("-i", "--ignored") or re.fullmatch(r"-[A-Za-z]*i[A-Za-z]*", w) for w in words)
                and any(w in ("-o", "--others") or re.fullmatch(r"-[A-Za-z]*o[A-Za-z]*", w)
                        for w in words)):
            end = _command_end(cmd, m.end())
            out.append(("find", ["."], end, _fed_to_a_reader(cmd, m.start()), m.start()))
    return out


# A loop that hands each name a walk prints to a reader in its body:
# `find . | while read f; do cat "$f"; done`, `for f in $(find .); do cat $f; done`.
_LOOP_KEYWORD = re.compile(r"(?<![\w.$/-])(do|done)(?![\w.-])")
_WHILE_READ = re.compile(r"[ \t]*(?:[({][ \t]*)?(?:[A-Za-z_]\w*=\S*[ \t]+)*while[ \t]+(?:[A-Za-z_]\w*=\S*[ \t]+)*"
                         r"read\b([^;\n]*)")
_WHILE_READ_ANY = re.compile(r"(?<![\w.-])while[ \t]+(?:[A-Za-z_]\w*=\S*[ \t]+)*read\b([^;\n]*)")
_FOR_IN = re.compile(r"(?<![\w.-])for[ \t]+([A-Za-z_]\w*)[ \t]+in(?:[ \t][^;\n]*)?[ \t]*$")
# Words a substitution may run in front of the walk: `command`, `nice -n 5`.
_WALK_LEAD = r"(?:[\w./=-]+[ \t]+){0,4}\\?"
_SUBSTITUTION_TAIL = re.compile(r"(\$\(|`)[ \t]*" + _WALK_LEAD + r"$")
_DONE_FED_BY = re.compile(r"(?<![\w.-])(done)[ \t]*(?:<[ \t]*<\(|<<<[ \t]*[\"']?\$\()[ \t]*"
                          + _WALK_LEAD + r"$")
_ARRAY_FED_BY = re.compile(r"(?<![\w.-])(?:mapfile|readarray)\b([^;\n<|&]*)<[ \t]*<\([ \t]*"
                           + _WALK_LEAD + r"$")
_ARRAY_ASSIGNED = re.compile(r"(?<![\w.$-])([A-Za-z_]\w*)=\([ \t]*$")
# read options that take the next word as their value; -a names an array.
_READ_VALUE_OPTS = frozenset("dupntNia")
_LOOPS_LOOKED_AT = 16
_BRACED_NAME = re.compile(r"\$\{([A-Za-z_]\w*)")
# `g=$f`, `g="${f}"`: the start of a copy, checked against the names after it.
_COPIED_FROM = re.compile(r"(?<![\w$])([A-Za-z_]\w*)=[\"']?(?=\$)")
# `< $f`, `<"$f"`, `$(<$f)`: input taken from the file a variable names (not
# `<<` or `<<<`, which feed text).
_REDIRECTED_FROM = re.compile(r"(?<!<)<(?![<(&])[ \t]*[\"']?(?=\$)")
# `curl -d @"$f"`, `-F file=@$f`: the file a variable names, sent.
_UPLOADED_FROM = re.compile(r"(?<![\w@])@[\"']?(?=\$)")
# A pipeline stage that is a shell reading its script from the pipe.
_SHELL_STAGE = re.compile(r"[ \t]*(?:[({][ \t]*)?(?:[\w./-]*/)?(?:sh|bash|zsh|dash|ksh)"
                          r"(?:[ \t]+-[A-Za-z]+)*[ \t]*(?=$|[|;&)\n])")
_ANY_SUBSTITUTION = re.compile(r"\$\([^()]*\)|`[^`]*`")


def _read_names(text: str) -> list:
    """The variables `read` sets from the words after it (`-r -d '' f` sets f).
    REPLY when it names none."""
    try:
        words = shlex.split(text)
    except ValueError:
        words = text.split()
    names, take, names_from_array = [], False, False
    for w in words[:32]:
        if w in ("||", "&&", "|", ";", "do"):
            break
        if take:
            take = False
            if names_from_array and re.fullmatch(r"[A-Za-z_]\w*", w):
                names.append(w)
            continue
        if w.startswith("-") and len(w) > 1:
            names_from_array = w.endswith("a")
            take = w[-1] in _READ_VALUE_OPTS
            continue
        names_from_array = False
        if re.fullmatch(r"[A-Za-z_]\w*", w):
            names.append(w)
    return names or ["REPLY"]


def _loop_body(cmd: str, start: int) -> tuple | None:
    """(start, end) of the body of the first `do ... done` from `start`, nested
    loops included, or None when the text has no closed one."""
    depth, body = 0, 0
    for m in _LOOP_KEYWORD.finditer(cmd, start):
        if m.group(1) == "do":
            if depth == 0:
                body = m.end()
            depth += 1
        elif depth:
            depth -= 1
            if depth == 0:
                return body, m.start()
    return None


def _names_ref(names: list) -> re.Pattern:
    return re.compile(r"\$\{?(?:" + "|".join(re.escape(n) for n in names) + r")(?!\w)")


def _body_reads(body: str, names: list) -> bool:
    """True when a loop's body reads the files its variables name: a reader
    given one (`cat "$f"`, `grep KEY "${f}"`), input redirected from one
    (`cat<$f`, `$(<$f)`, `done < $f`), or one piped into `xargs cat`. A
    variable copied from one (`g=$f`, a for loop over one) counts as one, and
    so does a substitution that mentions one (`"$(realpath $f)"`).
    `echo "$f"` prints the name only."""
    ref = _names_ref(names)
    if not ref.search(body):
        return False
    names = list(names)
    for _ in range(4):
        more = [m.group(1) for m in list(_FOR_LIST.finditer(body))[:_LOOPS_LOOKED_AT]
                if ref.search(m.group(2)) and m.group(1) not in names]
        more += [m.group(1) for m in list(_COPIED_FROM.finditer(body))[:_LOOPS_LOOKED_AT]
                 if ref.match(body, m.end()) and m.group(1) not in names]
        if not more:
            break
        names += more
        ref = _names_ref(names)
    for marks in (_REDIRECTED_FROM, _UPLOADED_FROM):
        if any(ref.match(body, m.end()) for m in list(marks.finditer(body))[:_LOOPS_LOOKED_AT]):
            return True
    if any(_xargs_reader_after(body, m.start()) for m in list(ref.finditer(body))[:_LOOPS_LOOKED_AT]):
        return True
    first = "$" + names[0]
    body = _ANY_SUBSTITUTION.sub(lambda m: first if ref.search(m.group(0)) else m.group(0), body)
    # `${a[@]}` would be cut at its brace by the command splitter
    for toks in _simple_commands(_BRACED_NAME.sub(r"$\1", body)):
        for i, t in enumerate(toks[:_TRIES]):
            if (os.path.basename(t.lstrip("({")).lower() in _FILE_READERS
                    and any(ref.search(u) for u in toks[i + 1:])):
                return True
    return False


def _substitution_close(cmd: str, end: int, backquote: bool) -> int | None:
    """Where the substitution that holds a walk closes, looking on from the
    walk's end: the matching `)` of `$(`, or the next backquote."""
    if backquote:
        at = cmd.find("`", end)
        return None if at < 0 else at + 1
    depth, quote, i = 1, "", end
    while i < len(cmd):
        c = cmd[i]
        if quote:
            if c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
        elif c == "\\":
            i += 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _loop_reads_walk(cmd: str, start: int, end: int) -> bool:
    """True when the names a walk prints reach a reader through a loop: a
    `while read` it is piped into, a `while read` fed by `done < <(walk)`, or
    a `for` over `$(walk)`."""
    # piped into a while loop, maybe through other commands first
    stop, steps = end, 0
    while stop < len(cmd) and steps < _LOOPS_LOOKED_AT:
        if cmd[stop:stop + 1] != "|" or cmd[stop:stop + 2] == "||":
            break
        if _SHELL_STAGE.match(cmd, stop + 1):
            return True             # the names become a script: `| sed 's/^/cat /' | sh`
        m = _WHILE_READ.match(cmd, stop + 1)
        if m:
            body = _loop_body(cmd, m.end())
            return bool(body) and _body_reads(cmd[body[0]:body[1]], _read_names(m.group(1)))
        stop, steps = _command_end(cmd, stop + 1), steps + 1
    base = max(0, start - 512)
    head = cmd[base:start]
    # `mapfile -t a < <(walk)`: the array, wherever the rest of the command reads it
    arr = _ARRAY_FED_BY.search(head)
    if arr:
        names = [w for w in arr.group(1).split() if re.fullmatch(r"[A-Za-z_]\w*", w)]
        close = _substitution_close(cmd, end, False)
        return close is not None and _body_reads(cmd[close:], names[-1:] or ["MAPFILE"])
    # `done < <(walk)`: the while loop whose body closes at that `done`
    fed = _DONE_FED_BY.search(head)
    if fed:
        done_at = base + fed.start(1)
        loops = list(_WHILE_READ_ANY.finditer(cmd, 0, done_at))[-_LOOPS_LOOKED_AT:]
        for m in reversed(loops):
            body = _loop_body(cmd, m.end())
            if body and body[1] == done_at:
                return _body_reads(cmd[body[0]:body[1]], _read_names(m.group(1)))
        return False
    sub = _SUBSTITUTION_TAIL.search(head)
    if sub is None:
        return False
    before = head[:sub.start()].rstrip()
    # a=($(walk)): the array, wherever the rest of the command reads it
    arr = _ARRAY_ASSIGNED.search(before)
    if arr:
        close = _substitution_close(cmd, end, sub.group(1) == "`")
        return close is not None and _body_reads(cmd[close:], [arr.group(1)])
    # for NAME in $(walk) / `walk`; do ...; done
    m = _FOR_IN.search(before)
    if m is None:
        return False
    close = _substitution_close(cmd, end, sub.group(1) == "`")
    body = _loop_body(cmd, close) if close is not None else None
    return bool(body) and _body_reads(cmd[body[0]:body[1]], [m.group(1)])


def _walk_gives_secret_to_reader(cmd: str, cwd: str) -> bool | None:
    """True when a find or fd in the command hands a secret file to a command
    that reads it: by its own -exec or -x, by a later `| xargs cat`, or by a
    loop whose body reads each name. None when there were more files to look
    at than the budget allows."""
    budget, seen, unknown = [_WALK_BUDGET], {}, False
    for word, args, end, fed, start in _walk_commands(cmd):
        piped = fed or _xargs_reader_after(cmd, end) or _loop_reads_walk(cmd, start, end)
        if piped and not any(a in _FIND_ACTIONS or a in _FD_EXEC for a in args):
            args = args + (["-exec", "cat"] if word == "find" else ["-x", "cat"])
        got = (_find_reads_secret if word == "find" else _fd_reads_secret)(args, cwd, budget, seen)
        if got:
            return True
        unknown = unknown or got is None
    return None if unknown else False


def _repo_root(cwd: str, seen: dict) -> str | None:
    """The folder that holds `.git`, at or above `cwd`, or None."""
    if "root" not in seen:
        root = None
        try:
            here = os.path.realpath(cwd)
            for _ in range(64):
                if os.path.lexists(os.path.join(here, ".git")):
                    root = here
                    break
                up = os.path.dirname(here)
                if up == here:
                    break
                here = up
        except (OSError, ValueError):
            root = None
        seen["root"] = root
    return seen["root"]


def _protected_by_name(op: str, tests_by_name: bool) -> bool:
    """A delete target that is protected by its spelling alone: `/`, the home
    folder, a `.git` folder, and (when the folder the command runs in is not
    known) a test folder named from there."""
    plain = op.rstrip("/") or "/"
    if plain in ("/", "/*", "~", "~/*", "$HOME", "${HOME}", "$HOME/*", "${HOME}/*", "~/.*",
                 "$HOME/.*"):
        return True
    norm = os.path.normpath(plain)
    return ".git" in norm.split(os.sep) or (tests_by_name and norm in _TEST_DIRS)


def _right_under_root(path: str) -> bool:
    """A folder right under `/` (/etc, /home, /usr), as typed or as it resolves.
    macOS keeps /etc, /var and /tmp as links into /private, so the resolved path
    alone has one part too many there, and a recursive delete of /etc passed."""
    parts = [p for p in path.split(os.sep) if p]
    return len(parts) == 1 or (len(parts) == 2 and parts[0] == "private")


def _deletes_protected(args: list, cwd: str | None, seen: dict) -> bool:
    """True when `rm` (or `git rm`) with these arguments deletes, recursively,
    the project, its `.git`, one of its top-level test folders as a whole, or
    the home folder or `/`. Inside a test folder, files are deleted one by one
    as before; a wildcard that takes every entry of a test folder counts as
    the folder."""
    recursive, cached, operands, options = False, False, [], True
    for a in args:
        if options and a == "--":
            options = False
        elif options and a.startswith("--"):
            recursive = recursive or a == "--recursive"
            cached = cached or a == "--cached"
        elif options and a.startswith("-") and a != "-":
            recursive = recursive or "r" in a or "R" in a
        elif not _REDIRECT_OUT.match(a):
            operands.append(a)
    if not recursive or cached:
        return False
    root = _repo_root(cwd, seen) if cwd else None
    home = os.path.realpath(os.path.expanduser("~"))
    protected = {"/", home}
    if root:
        protected |= {root, os.path.join(root, ".git")}
        protected |= {os.path.join(root, d) for d in _TEST_DIRS
                      if os.path.isdir(os.path.join(root, d))}
    wildcards = 0
    for op in operands:
        if not op:
            continue  # an empty word names nothing
        if _protected_by_name(op, not cwd):
            return True
        if not cwd:
            continue
        named = op
        for var, to in (("${PWD}", "."), ("$PWD", "."), ("${HOME}", "~"), ("$HOME", "~")):
            if named == var or named.startswith(var + "/"):
                named = to + named[len(var):]
                break
        if "$" in named or "`" in named:
            continue
        try:
            if any(c in named for c in "*?["):
                wildcards += 1
                if wildcards <= 16 and _wildcard_deletes_protected(named, cwd, protected, home, seen):
                    return True
                continue
            typed = os.path.normpath(os.path.join(cwd, os.path.expanduser(named)))
            real = os.path.realpath(typed)
        except (OSError, ValueError):
            continue
        if real in protected or (root and (root + os.sep).startswith(real.rstrip(os.sep) + os.sep)):
            return True
        if real == home or home.startswith(real.rstrip(os.sep) + os.sep):
            return True
        if _right_under_root(typed) or _right_under_root(real):
            return True
    return False


def _wildcard_deletes_protected(named: str, cwd: str, protected: set, home: str,
                                seen: dict) -> bool:
    """A wildcard in the last part of a delete's path: True when it matches a
    protected folder, every entry of a test folder, or a dotfile in the home
    folder. A wildcard further up the path is not followed."""
    front, _, pat = named.rstrip("/").rpartition("/")
    if any(c in front for c in "*?[") or len(pat) > 256:
        return False
    absolute = named.startswith("/")
    if absolute and not front:
        front = "/"  # `/e*`: the folder is the root, not the one the command runs in
    typed = os.path.normpath(os.path.join(cwd, os.path.expanduser(front or ".")))
    folder = os.path.realpath(typed)
    at_root = "/" in (typed, folder)
    if pat.strip("*?") in ("", "."):
        # Every entry of `/`, however it is reached, or of a system folder named
        # by its own path: /etc/*, /private/*. A project that sits right under
        # the root (/app in a container) is reached by a relative name and
        # judged below, and the scratch folder is emptied as a matter of course.
        system = absolute and (_right_under_root(typed) or _right_under_root(folder)) \
            and typed not in ("/tmp", "/private/tmp")
        if at_root or system:
            return True
    entries, complete = _listing(folder, seen)
    visible = [(n, d) for n, d in entries if not n.startswith(".") or pat.startswith(".")]
    hits = [(n, d) for n, d in visible if fnmatch.fnmatchcase(n, pat)]
    if at_root and any(d for _, d in hits):
        return True  # `/e*`: a wildcard under the root that takes a top-level folder
    if any(d and os.path.join(folder, n) in protected for n, d in hits):
        return True
    if folder == home and any(n.startswith(".") for n, _ in hits):
        return True
    return (folder in protected - {"/", home} and complete and bool(visible)
            and len(hits) == len(visible))


# What printf or echo -e turns into a line break or a tab at a word's end.
_TRAILING_ESCAPES = re.compile(r"(?:\\[ntr])+$")
# A brace group the shell expands: two alternatives or a sequence, not `{}`.
_BRACE_LIST = re.compile(r"\{[^{}]*(?:,|\.\.)[^{}]*\}")
_RM_WORD = re.compile(r"(?<![\w./+~-])(?:[\w.+~-]*/+(?!/))*rm(?![\w.-])")
# The folder the vault keeps its shared store in: deleting there loses keys.
_STORE_FOLDER = re.compile(r"\.agent-substrate(?![\w-])")
_CD_WORD = re.compile(r"(?<![\w./+~-])(?:cd|pushd|popd)(?![\w.-])")


def _delete_commands(cmd: str) -> list:
    """(arguments, folder known) for each `rm` in the command, read from the
    text with the shell's quoting. `${HOME}`, `${PWD}`, `$(pwd)` and `pwd` in
    backquotes are read as the folders they name, a brace list is expanded,
    and an `rm` in a commit message or a comment is not a command. After a
    `cd` the folder the `rm` runs in is not known."""
    text = (cmd.replace("${HOME}", "$HOME").replace("${PWD}", "$PWD")
            .replace("$(pwd)", "$PWD").replace("`pwd`", "$PWD"))
    out, ranges, moved_at = [], None, None
    for m in _RM_WORD.finditer(text):
        if len(out) >= _TRIES:
            break
        if ranges is None:
            ranges = _text_ranges(text)
            moved_at = next((c.start() for c in _CD_WORD.finditer(text)
                             if not _in_text(ranges, c.start())), None)
        if _in_text(ranges, m.start()):
            continue
        part = text[m.end():_command_end(text, m.end())]
        try:
            args = shlex.split(part)
        except ValueError:
            args = part.replace("'", " ").replace('"', " ").split()
        words = []
        for a in args[:256]:
            a = _TRAILING_ESCAPES.sub("", a)  # `printf 'rm -rf tests\n' | sh`
            words.extend((_brace_expansions(a) or [a]) if _BRACE_LIST.search(a) else [a])
        out.append((words, moved_at is None or moved_at > m.start()))
    return out


def _destroys_project(cmd: str, cwd: str | None) -> bool:
    seen = {}
    for args, here in _delete_commands(cmd):
        if _deletes_protected(args, cwd if here else None, seen):
            return True
    return False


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


def _after_git(toks: list, i: int) -> bool:
    """True when the word at `i` is git's subcommand: `git grep`, and also
    `git -C dir grep`, `git -c k=v grep`, `git --no-pager grep`."""
    j = i - 1
    while j >= 0:
        if toks[j] == "git" or os.path.basename(toks[j]) == "git":
            return True
        if not (toks[j].startswith("-") or (j and toks[j - 1] in (
                "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"))):
            return False
        j -= 1
    return False


def _search_over_secret_file(commands: list, cwd: str) -> str:
    """"grep" when a recursive grep would read a secret file under `cwd`,
    "hidden" when an rg or ag told to read hidden or ignored files would,
    "other" for ack, ugrep, pcre2grep and git grep reading untracked files,
    "unknown" when there were more files to look at than the budget allows
    and none of what was looked at is one, else ""."""
    budget, seen, unknown = [_WALK_BUDGET], {}, False
    for toks in commands:
        tried = dict.fromkeys(("grep", "hidden", "other"), 0)
        for i, tok in enumerate(toks):
            word = os.path.basename(tok).lower()
            kind = ("grep" if word in _GREP_WORDS else "hidden" if word in _HIDDEN_SEARCH_WORDS
                    else "other" if word in _OTHER_SEARCH_WORDS else "")
            if not kind:
                continue
            tried[kind] += 1
            if tried[kind] > _TRIES:
                continue
            if kind == "hidden":
                got = _hidden_search_reads_secret(word, toks[i + 1:], cwd, budget, seen)
            elif kind == "other":
                got = _other_search_reads_secret(word, toks[i + 1:], cwd, budget, seen)
            elif _after_git(toks, i):
                # `git grep` reads tracked files only, unless told otherwise
                got = _git_grep_reads_secret(toks[i + 1:], cwd, budget, seen)
                kind = "other"
            else:
                got = _recursive_grep_reads_secret(toks[i + 1:], cwd, budget, seen, word == "rgrep")
            if got:
                return kind
            unknown = unknown or got is None
    return "unknown" if unknown else ""


def _then_on_line(text: str, head: re.Pattern, tail: re.Pattern) -> re.Match | None:
    """The first `tail` that follows a `head` on the same line, or None: what
    the pattern `head[^\\n]*tail` finds, in one pass over the text. A later
    head on a line whose first head found no tail has less of the line to
    search, so it is skipped. `tail` must not match across a line break."""
    done = -1
    for m in head.finditer(text):
        if m.end() <= done:
            continue
        end = text.find("\n", m.end())
        end = len(text) if end < 0 else end
        found = tail.search(text, m.end(), end)
        if found:
            return found
        done = end
    return None


def _find_exec_secret(text: str) -> bool:
    """`find`, then a secret-looking name, then `-exec`, all on one line."""
    done = -1
    for m in _FIND_WORD.finditer(text):
        if m.end() <= done:
            continue
        end = text.find("\n", m.end())
        end = len(text) if end < 0 else end
        name = _FIND_SECRET_WORD.search(text, m.end(), end)
        if name and _EXEC_FLAG.search(text, name.end(), end):
            return True
        done = end
    return False


def _heredoc_secret(text: str) -> bool:
    """An interpreter word, `<<` later on its line, and a secret-looking word
    anywhere after that `<<`. The first such `<<` in the text is the only one
    to try: a word that follows a later one follows it too. A line ending in
    a backslash goes on on the next line, as it does for the shell."""
    text = text.replace("\\\r\n", "").replace("\\\n", "")
    done = -1
    for m in _INTERP_WORD.finditer(text):
        if m.end() <= done:
            continue
        end = text.find("\n", m.end())
        end = len(text) if end < 0 else end
        at = text.find("<<", m.end(), end)
        if at >= 0:
            return bool(_HEREDOC_KEYWORD.search(text, at + 2))
        done = end
    return False


def _interp_reads_and_sends(text: str) -> bool:
    """An inline interpreter that opens a file and makes a network call: both
    bodies somewhere after the first interpreter word."""
    word = _INTERP_WORD.search(text)
    return bool(word and _INTERP_NET_BODY.search(text, word.end())
                and _INTERP_OPEN_BODY.search(text, word.end()))


def _command_text(text: str) -> tuple[str, list]:
    """The command as the environment rules read it, and the quoted strings in
    it that are scripts for a second shell (they stand after `-c` or `eval`).

    A quoted plain word is written without its quotes (`'env'`, `e""nv`,
    `$'env'`, `"-0"`) and an escaped letter without its backslash (`\\env`):
    the word itself to the shell. Any other quoted string is emptied, its
    quotes kept: what is inside is an argument (a script for another program,
    a message), and `print(env)` in it runs nothing in this shell. A
    double-quoted string that holds a `$(` or a backtick is kept whole, because
    the shell runs that part. Where a quote never closes, every quoted word in
    the text is read as a word and nothing is emptied: the careful reading for
    a refusal."""
    out: list[str] = []
    scripts: list[str] = []
    i, n = 0, len(text)
    while i < n:
        m = _BARE_SPECIAL.search(text, i)
        if m is None:
            out.append(text[i:])
            break
        at = m.start()
        out.append(text[i:at])
        ch = text[at]
        if ch == "\\":
            nxt = text[at + 1:at + 2]
            if nxt != "\n":                 # a backslash and a line break join two lines
                out.append(nxt if nxt.isalnum() or nxt == "_" else ch + nxt)
            i = at + 2
            continue
        j = at + 1
        while j < n and text[j] != ch:
            j += 2 if ch == '"' and text[j] == "\\" else 1
        if j >= n:
            return _QUOTED_WORD.sub(lambda q: q.group(2) or q.group(3) or "", text), []
        inner = text[at + 1:j]
        if _BARE_WORD.fullmatch(inner):
            if inner and _HANDED_OVER.search(text, max(0, at - 240), at):
                scripts.append(inner)       # `su x -c "env"`: one word, and a script
            if out and out[-1].endswith("$"):
                out[-1] = out[-1][:-1]      # `$'...'` and `$"..."`: the `$` goes with the quote
            out.append(inner)
        else:
            if _HANDED_OVER.search(text, max(0, at - 240), at):
                scripts.append(inner)
            keep = ch == '"' and ("$(" in inner or "`" in inner)
            out.append(text[at:j + 1] if keep else ch + ch)
        i = j + 1
    return "".join(out), scripts


def _ps_with_environments(line: str) -> bool:
    """`ps` with the BSD `e` flag: a dashless word of letters with an `e` in
    it among the arguments of one `ps` command. The word after an option that
    takes a value (`-o args`, `-C node`, `-u postgres`) is that value."""
    done = -1
    for m in _PS_HEAD.finditer(line):
        if m.end() <= done:
            continue            # inside a `ps` command that was read to its end
        stop = _PS_STOP.search(line, m.end())
        end = stop.start() if stop else len(line)
        value_next = False
        for word in line[m.end():end].split():
            if value_next:
                value_next = False
            elif word.startswith("--"):
                value_next = word in _PS_LONG_VALUE_OPTIONS
            elif word.startswith("-"):
                value_next = word[-1] in _PS_VALUE_OPTIONS
            elif word.isascii() and word.isalpha() and "e" in word:
                return True
        done = end
    return False


def _line_dumps(line: str) -> str:
    """"shell" or "ps" when a command line (as _command_text gives it) prints
    the whole environment by a form that needs a command position, else ""."""
    for m in _ENV_COMMAND.finditer(line):
        if _CMD_END.match(line, m.end()):
            return "shell"
    if _BUILTIN_DUMP.search(line):
        return "shell"
    return "ps" if _ps_with_environments(line) else ""


def _command_dump(text: str, depth: int = 0) -> str:
    """_line_dumps for a command, and for each script it hands to a second
    shell (`sh -c 'export -p'`, `eval '...'`), two levels down."""
    line, scripts = _command_text(text)
    found = _line_dumps(line)
    if found or depth >= 2:
        return found
    for script in scripts:
        if _command_dump(script, depth + 1):
            return "shell"
    return ""


def _in_set(ch: str, members: str) -> bool:
    k, n = 0, len(members)
    while k < n:
        if k + 2 < n and members[k + 1] == "-":
            if members[k] <= ch <= members[k + 2]:
                return True
            k += 3
        else:
            if members[k] == ch:
                return True
            k += 1
    return False


def _glob_is(pattern: str, name: str) -> bool:
    """Whether the shell pattern can expand to `name`, a short fixed word.
    `[!x]` and `[^x]` both negate, as in bash. A set with a class in it
    (`[[:alpha:]]`, `[^[:digit:]]`, `[[.e.]]`, `[[=e=]]`) is not judged and is
    taken to match any one character, and a pattern too long to be a spelling
    of the word is taken to match."""
    pattern = pattern.lower()
    if not any(ch in pattern for ch in "*?["):
        return pattern == name
    if len(pattern) > 64:
        return True
    at = {0}                    # how much of `name` the pattern so far can have matched
    i, n = 0, len(pattern)
    while i < n and at:
        c = pattern[i]
        if c == "*":
            at = set(range(min(at), len(name) + 1))
            i += 1
            continue
        if c == "[":
            whole = _BRACKET.match(pattern, i)
            if whole:
                body = whole.group(0)[1:-1]
                negated = body[:1] in ("!", "^")
                members = body[1:] if negated else body
                unjudged = any(mark in members for mark in ("[:", "[.", "[="))
                at = {s + 1 for s in at if s < len(name)
                      and (unjudged or _in_set(name[s], members) != negated)}
                i = whole.end()
                continue
        at = {s + 1 for s in at if s < len(name) and (c == "?" or name[s] == c)}
        i += 1
    return len(name) in at


def _brace_expansions(word: str) -> list[str]:
    """What a word's brace lists and letter sequences (`{a,b}`, `{e..g}`)
    expand to, or [] when that is more than a command would hold (64 results,
    eight rounds). A name written by braces past that is a name built when the
    command runs, which text does not show."""
    out = [word]
    for _ in range(8):
        if not any("{" in w for w in out):
            return out
        grown: list[str] = []
        for w in out:
            m = _BRACE_GROUP.search(w)
            if m is None:
                grown.append(w)
                continue
            letters = _BRACE_LETTERS.fullmatch(m.group(1))
            if letters:
                lo, hi = sorted((ord(letters.group(1)), ord(letters.group(2))))
                alts = [chr(k) for k in range(lo, hi + 1)]
            else:
                alts = m.group(1).split(",")
            grown.extend(w[:m.start()] + alt + w[m.end():] for alt in alts)
            if len(grown) > 64:
                return []
        out = grown
    return out if not any(_BRACE_GROUP.search(w) for w in out) else []


def _proc_environ_pattern(text: str) -> bool:
    """A path the shell can expand to a process environment file: `environ`
    two or four parts below `proc`, with either word written as a glob or a
    brace list, and any number of slashes between the parts. Also `environ`
    reached through a `..` from under `/dev` or `/proc`: `/dev/fd` is a link
    into `/proc/self`."""
    judged = 0
    for m in _PATH_WORD.finditer(text):
        word = m.group(0)
        if not _PROC_HINT.search(word):
            continue
        judged += 1
        if judged > _MAX_PROC_WORDS:
            return True             # more patterns than any real command holds
        for path in _brace_expansions(word[word.index("/"):]):
            parts = [p for p in path.split("/") if p]
            if len(parts) < 3 or not _glob_is(parts[-1], "environ"):
                continue
            if any(i >= 0 and _glob_is(parts[i], "proc")
                   for i in (len(parts) - 3, len(parts) - 5)):
                return True
            if ".." in parts and parts[0].lower() in ("dev", "proc"):
                return True
    return False


def _jq_string_emptied(m) -> str:
    """A jq string without its text, unless it runs a filter inside (`\\(`)."""
    return m.group(0) if "\\(" in m.group(0) else '""'


def _jq_filter_names_environment(word: str) -> bool:
    """Whether one jq filter names the whole environment. `{name, env}` and
    `{env}` are jq's shorthand for a field of that name (`{env: .env}`), so
    `env` as a bare key of an object is a field and is left alone."""
    text = _JQ_STRING.sub(_jq_string_emptied, word)
    open_brackets: list[str] = []
    at = 0
    for m in _JQ_ENV_FILTER.finditer(text):
        for ch in text[at:m.start()]:
            if ch in "{[(":
                open_brackets.append(ch)
            elif ch in "}])" and open_brackets:
                open_brackets.pop()
        at = m.start()
        if m.group(0) != "env":
            return True                     # `$ENV`
        i, j = m.start() - 1, m.end()
        while i >= 0 and text[i].isspace():
            i -= 1
        while j < len(text) and text[j].isspace():
            j += 1
        key = (open_brackets[-1:] == ["{"] and text[i:i + 1] in ("{", ",")
               and text[j:j + 1] in ("}", ","))
        if not key:
            return True
    return False


def _jq_env_filter(cmd: str) -> bool:
    """A jq filter that names the whole environment: `$ENV`, or `env` where a
    filter or a term starts. Read from the shell's words, so a string inside a
    filter is not taken for one, and the name and value after `--arg` and
    everything after `--args` are skipped."""
    try:
        words = shlex.split(cmd)
    except ValueError:
        words = cmd.split()
    skip, in_jq = 0, False
    for word in words:
        if not in_jq:
            in_jq = word == "jq" or word.endswith("/jq")
        elif word in ("|", "||", "&&", ";"):
            skip, in_jq = 0, False
        elif skip:
            skip -= 1
        elif word in ("--args", "--jsonargs"):
            in_jq = False
        elif word in _JQ_NAMED_ARG:
            skip = 2
        elif _jq_filter_names_environment(word):
            return True
    return False


def _env_word_dumps(full: str) -> bool:
    """True when the first dump form finds `env`, `printenv` or `set` in front
    of a pipe, a redirect or the end and the word is run there: it starts its
    command, or the command is not one that takes a name in that place."""
    matches = _ENV_DUMP.finditer(full)
    first = next(matches, None)
    if first is None:
        return False
    starts = [0] + [m.end() for m in _ENV_SEGMENT_BREAK.finditer(full)]
    for n, m in enumerate([first, *matches]):
        if n >= 64:
            return True
        text = m.group()
        word_at = m.start() + len(text) - len(text.lstrip(";&| \t\n\r\f\v"))
        seg = starts[bisect.bisect_right(starts, word_at) - 1]
        words = [w for w in full[seg:word_at].split() if not re.fullmatch(r"[A-Za-z_]\w*=\S*", w)]
        if not words:
            return True
        lead = os.path.basename(words[0].strip("'\"")).lower()
        if lead not in _ENV_NAME_TAKERS or any(w in _ENV_HANDS_ON for w in words[1:]):
            return True
        if lead in _ENV_PRINTERS and text.rstrip().endswith("|"):
            return True  # `echo env | sh`
        if lead in ("fd", "fdfind") and any(re.fullmatch(r"-[A-Za-z]*[xX]", w) for w in words[1:]):
            return True  # `fd -Ix env`
    return False


def _dumps_environment(full: str, cmd: str) -> str:
    """Which way the command prints the whole environment, or "": "shell" for
    the shell's own commands, "proc" for a process environment file, "ps" for a
    listing with environments, "python" and "interpreter" for an inline
    interpreter that names its environment as a whole.

    `full` is the whole command and `cmd` its first 16,000 characters. All but
    the jq rule read the whole command: padding must not hide a dump. The file
    name is also looked for with quotes removed."""
    if _env_word_dumps(full):
        return "shell"
    found = _command_dump(full)
    if found:
        return found
    plain = full.replace("\\\n", "").translate(_QUOTE_CHARS)
    if (_PROC_ENVIRON.search(full) or _PROC_EXTGLOB.search(plain)
            or _proc_environ_pattern(plain)):
        return "proc"
    if _PY_ENVIRON.search(full) or _then_on_line(full, _PY_IMPORT_OS, _PY_ENVIRON_WORD):
        return "python"
    if not _ANY_INTERPRETER.search(full):
        return ""
    for at, (interpreter, body) in enumerate(_ENVIRON_OF):
        word = interpreter.search(full)
        if word and body.search(full, word.end()):
            return "python" if at == 0 else "interpreter"
    if _JQ_WORD.search(cmd) and _jq_env_filter(cmd):
        return "interpreter"
    return ""


def _is_scp_push(cmd: str) -> bool:
    if not _SCP_RSYNC_TOOL.search(cmd):
        return False
    try:
        toks = shlex.split(cmd)
    except ValueError:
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


# --- names the shell builds when the command runs ----------------------------
# `f=.en; cat "${f}v"`, `r=tac; $r .env`, `tac $UNSET.env`, `cat .en{v,}` and
# `tac .e$'n'v` read the same file as `cat .env`. The rules are run again over
# the command with these written out the way the shell writes them.
_ASSIGN_AT = re.compile(
    r"(?:(?:export|local|declare|readonly|typeset)(?:[ \t]+-\w+)*[ \t]+)?([A-Za-z_]\w*)(\+?)=")
_VALUE_PART = re.compile(r"'[^']*'|\"[^\"$`\\]*\"|[^\s;&|()<>'\"`$\\]+")
_VALUE_SUBSTITUTION = re.compile(r"\$\([^()]*\)|`[^`]*`")
# A parameter: `$name`, `${name}`, `${name<op>word}`, and the special ones
# (`$1`, `$@`, `${#}`). Groups: braced name, its operator text, plain name,
# plain special.
_PARAM = re.compile(r"\$(?:\{([A-Za-z_]\w*|[0-9@*#?$!-])([^{}]*)\}|([A-Za-z_]\w*)|([0-9@*#?$!-]))")
_DQ_ESCAPE = re.compile(r"\\([$`\"\\])")
# The script a shell or eval is given, in quotes: `bash -c '...'`, `eval "..."`.
_INNER_SCRIPT = re.compile(
    r"(?:^|(?<=\s))(?:-[A-Za-z]*c|eval)[ \t]+(?:'([^']*)'|\"((?:[^\"\\]|\\.)*)\")"
    # text a shell reads as its script: `echo '...' | sh`, `sh <<< '...'`
    r"|(?:echo|printf)[ \t]+(?:-[A-Za-z]+[ \t]+)*(?:'([^']*)'|\"((?:[^\"\\]|\\.)*)\")[ \t]*\|[ \t]*"
    r"(?:[\w./-]*/)?(?:sh|bash|zsh|dash|ksh)\b"
    r"|(?:^|(?<=[\s;&|(]))(?:[\w./-]*/)?(?:sh|bash|zsh|dash|ksh)(?:[ \t]+-[A-Za-z]+)*[ \t]*<<<[ \t]*"
    r"(?:'([^']*)'|\"((?:[^\"\\]|\\.)*)\")")
_DOLLAR_QUOTE = re.compile(r"\$'((?:[^'\\]|\\.)*)'")
_DOLLAR_QUOTE_ESCAPE = re.compile(r"x([0-9A-Fa-f]{1,2})|([0-7]{1,3})")
# A command word the shell fills in: `$r`, `"${r}"`, `$(which tac)`, a backquote.
_FILLED_COMMAND_WORD = re.compile(
    r"\"?(?:\$\{?[A-Za-z_]\w*\}?|\$\([^()]*\)|`[^`]*`)\"?(?=[ \t])")
_COMMAND_FOLLOWS = frozenset({"do", "then", "else", "elif", "if", "while", "until", "!", "time"})
_FOR_LIST = re.compile(r"(?<![\w.-])for[ \t]+([A-Za-z_]\w*)[ \t]+in[ \t]+([^;\n]{1,512}?)[ \t]*(?=;|\n|\bdo\b)")
_PLAIN_WORD = re.compile(r"[^\s;&|()<>'\"]+")
_ESCAPED = {"n": "\n", "t": "\t", "\\": "\\", "'": "'", '"': '"', "a": "\a", "b": "\b",
            "e": "\x1b", "E": "\x1b", "f": "\f", "r": "\r", "v": "\v"}
_VALUE_CAP = 1024
_VALUE_END = " \t;&|\n)"
# An unset variable is dropped only where it is glued to a name (`$X.env`,
# `.e*$X`), not where a path goes on after it (`rm -rf $OUT/`).
_GLUE = re.compile(r"[\w.*?\[\]-]")


def _dollar_quote(body: str) -> str:
    """What a `$'..'` quote holds once its backslash escapes are read."""
    out, i = [], 0
    while i < len(body):
        c = body[i]
        if c != "\\" or i + 1 >= len(body):
            out.append(c)
            i += 1
            continue
        m = _DOLLAR_QUOTE_ESCAPE.match(body, i + 1)
        if m and m.group(1):
            out.append(chr(int(m.group(1), 16)))
            i = m.end()
        elif m and m.group(2):
            out.append(chr(int(m.group(2), 8) & 0xFF))
            i = m.end()
        else:
            out.append(_ESCAPED.get(body[i + 1], "\\" + body[i + 1]))
            i += 2
    return "".join(out)


def _param_value(m: re.Match, known: dict, drop: bool) -> str | None:
    """What the shell writes for one parameter: the value the command gave
    it, the word of `${x:-word}` or `${x:+word}`, '' for an unset one when
    `drop`, or None to leave the text as written."""
    name = m.group(1) or m.group(3) or m.group(4)
    op = m.group(2) or ""
    value = known.get(name) if name[:1].isalpha() or name[:1] == "_" else None
    if value is not None:
        if op.startswith(":+") or op.startswith("+"):
            return op[2:] if op.startswith(":") else op[1:]
        return value
    if op.startswith((":-", ":=")):
        return op[2:]
    if op[:1] in ("-", "="):
        return op[1:]
    return "" if drop else None


def _glued(cmd: str, start: int, end: int) -> bool:
    """True when the text from `start` to `end` is glued to a name on either
    side, looking past the quotes around it: `$X.env`, `.en"$x"v`, `.e*$X`.
    Not `rm -rf $OUT/`: a `/` goes on to a path, not a name."""
    j = end
    while j < len(cmd) and cmd[j] in "\"'":
        j += 1
    k = start - 1
    while k >= 0 and cmd[k] in "\"'":
        k -= 1
    return bool(_GLUE.match(cmd, j)) or (k >= 0 and bool(_GLUE.match(cmd, k)))


def _quoted_value(inner: str, known: dict, drop_unset: bool) -> str | None:
    """A double-quoted value with its parameters written out, or None when it
    runs a command or escapes a character."""
    if "`" in inner or "$(" in inner or "\\" in inner:
        return None
    out, last = [], 0
    for m in _PARAM.finditer(inner):
        got = _param_value(m, known, drop_unset)
        if got is None:
            return None
        out.append(inner[last:m.start()] + got)
        last = m.end()
    return "".join(out) + inner[last:]


def _assigned_value(cmd: str, at: int, known: dict | None = None,
                    drop_unset: bool = False) -> tuple | None:
    """(value, end) of what an assignment gives from `at`, quotes removed: a
    literal, the values of the variables it uses (`b=${a}n`), or a whole
    `$(...)` the later reference stands for. None when it is put together in
    a way this does not follow."""
    known = known or {}
    m = _VALUE_SUBSTITUTION.match(cmd, at)
    if m and (m.end() == len(cmd) or cmd[m.end()] in _VALUE_END):
        return m.group(0), m.end()
    parts, i = [], at
    while i < len(cmd) and sum(map(len, parts)) <= _VALUE_CAP:
        c = cmd[i]
        if c == "$":
            pm = _PARAM.match(cmd, i)
            got = _param_value(pm, known, drop_unset) if pm else None
            if got is None:
                return None
            parts.append(got)
            i = pm.end()
            continue
        if c == '"':
            j = cmd.find('"', i + 1)
            got = _quoted_value(cmd[i + 1:j], known, drop_unset) if j > i else None
            if got is None:
                return None
            parts.append(got)
            i = j + 1
            continue
        m = _VALUE_PART.match(cmd, i)
        if not m:
            break
        p = m.group(0)
        parts.append(p[1:-1] if p[:1] == "'" else p)
        i = m.end()
    if i < len(cmd) and cmd[i] not in _VALUE_END:
        return None
    value = "".join(parts)
    return (value, i) if len(value) <= _VALUE_CAP else None


def _expand_shell_names(cmd: str, drop_unset: bool) -> str:
    """The command with the names the shell builds from its own text written
    out: each variable it assigns a value it can read, `$'..'` decoded, an
    unset variable glued to a name dropped (`drop_unset`), and a command word
    it fills in at run time read as `cat` when the command names something
    secret-looking. Single quotes are left as they are."""
    return _expand(cmd, drop_unset)[0]


def _expand(cmd: str, drop_unset: bool, inherited: dict | None = None) -> tuple:
    """(_expand_shell_names's text, the variables the command left set),
    starting from the variables a script inherits."""
    out, known = [], dict(inherited or {})
    i, n, quote, at_start = 0, len(cmd), "", True
    readish = bool(_SECRET_FILE.search(cmd) or _SENSITIVE.search(cmd)
                   or any(c in cmd for c in "*?["))
    while i < n:
        c = cmd[i]
        if quote == "'":
            out.append(c)
            quote = "" if c == "'" else quote
            i += 1
            continue
        if c == "\\":
            out.append(cmd[i:i + 2])
            i, at_start = i + 2, False
            continue
        if not quote:
            if c in " \t":
                out.append(c)
                i += 1
                continue
            if c in ";&|\n(":
                out.append(c)
                i, at_start = i + 1, True
                continue
            if c == "'":
                out.append(c)
                i, quote, at_start = i + 1, "'", False
                continue
            if at_start:
                m = _FOR_LIST.match(cmd, i)
                if m:
                    # A for loop sets its variable to each word of its list; the
                    # word that names something secret is the one to read it as.
                    words = [w.strip("'\"") for w in m.group(2).split()[:64]]
                    pick = next((w for w in words if _is_secret_name(w) or _SECRET_FILE.search(w)),
                                words[0] if words else "")
                    if "$" not in pick and "`" not in pick:
                        known[m.group(1)] = pick
                m = _ASSIGN_AT.match(cmd, i)
                got = _assigned_value(cmd, m.end(), known, drop_unset) if m else None
                if got is not None:
                    known[m.group(1)] = (known.get(m.group(1), "") if m.group(2) else "") + got[0]
                    out.append(cmd[i:got[1]])
                    i = got[1]
                    continue
                w = _PLAIN_WORD.match(cmd, i)
                if w and w.group(0) in _COMMAND_FOLLOWS:
                    out.append(w.group(0))
                    i = w.end()
                    continue
                m = _FILLED_COMMAND_WORD.match(cmd, i)
                if m:
                    ref = _PARAM.fullmatch(m.group(0).strip('"'))
                    value = _param_value(ref, known, False) if ref else None
                    if value is not None and "$" not in value and "`" not in value:
                        out.append(value)
                    else:
                        out.append("cat" if readish else m.group(0))
                    i, at_start = m.end(), False
                    continue
                at_start = False
        if c == '"':
            out.append(c)
            i, quote, at_start = i + 1, "" if quote == '"' else '"', False
            continue
        if c == "$" and not quote and cmd.startswith('$"', i):
            i += 1                  # `$"..."` is the string, translated: the `$` writes nothing
            continue
        if c == "$":
            m = _DOLLAR_QUOTE.match(cmd, i) if not quote else None
            if m:
                text = _dollar_quote(m.group(1))
                out.append(shlex.quote(text) if text else "''")
                i, at_start = m.end(), False
                continue
            m = _PARAM.match(cmd, i)
            if m:
                got = _param_value(m, known, drop_unset and _glued(cmd, i, m.end()))
                out.append(m.group(0) if got is None else got)
                i, at_start = m.end(), False
                continue
            m = _VALUE_SUBSTITUTION.match(cmd, i) if drop_unset else None
            if m and _glued(cmd, i, m.end()):
                # `.en$(true)v`: one form of what the command prints is nothing
                i, at_start = m.end(), False
                continue
        if c == "`" and drop_unset and not quote:
            m = _VALUE_SUBSTITUTION.match(cmd, i)
            if m and _glued(cmd, i, m.end()):
                i, at_start = m.end(), False
                continue
        out.append(c)
        i, at_start = i + 1, False
    return "".join(out), known


def _expand_braces(text: str) -> str:
    """The text with each unquoted word's brace lists written out
    (`.en{v,}` is `.env .en`), as far as `_brace_expansions` goes."""
    out, last = [], 0
    for m in _PLAIN_WORD.finditer(text):
        word = m.group(0)
        if "{" not in word or "${" in word or not _BRACE_LIST.search(word):
            continue
        got = _brace_expansions(word)
        if got:
            out.append(text[last:m.start()])
            out.append(" ".join(got))
            last = m.end()
    out.append(text[last:])
    return "".join(out)


def _shell_built_variants(cmd: str) -> list:
    """The command as the shell would build it, at most two forms: with the
    variables it assigns and the brace lists it expands written out, and the
    same with an unset variable glued to a name dropped. [] when it has
    neither a `$` nor a `{`."""
    out = _forms_of(cmd)
    # A script a shell is given in quotes (`-c`, `eval`, `echo ... | sh`,
    # `sh <<<`) is left as written by the pass over the whole command; it gets
    # its own, with the variables the command set before it.
    inherited = _expand(cmd, False)[1] if "=" in cmd else {}
    for m in list(_INNER_SCRIPT.finditer(cmd))[:4]:
        single = next((g for g in (m.group(1), m.group(3), m.group(5)) if g is not None), None)
        double = next((g for g in (m.group(2), m.group(4), m.group(6)) if g is not None), "")
        # inside double quotes the shell removes the backslash of \$ \` \" \\
        inner = single if single is not None else _DQ_ESCAPE.sub(r"\1", double)
        for form in _forms_of(inner, inherited, force=bool(inherited)):
            if form not in out:
                out.append(form)
    return out[:8]


def _forms_of(cmd: str, inherited: dict | None = None, force: bool = False) -> list:
    names = force or any(c in cmd for c in "$`") or bool(_FOR_LIST.search(cmd))
    if not names and "{" not in cmd:
        return []
    out = []
    for drop in (False, True):
        form = _expand(cmd, drop, inherited)[0] if names else cmd
        if "{" in form:
            form = _expand_braces(form)
        if form != cmd and len(form) <= _MAX_CMD_LEN and form not in out:
            out.append(form)
    return out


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
    reason = _judge(cmd, prof, cwd)
    if reason:
        return reason
    # The same rules over the names the shell builds from the command's own
    # text: a variable it assigns, an unset one it drops, a brace list and a
    # `$'..'` quote it expands, and a command word it fills in when the
    # command runs.
    for variant in _shell_built_variants(cmd[:_MAX_CMD_LEN]):
        reason = _judge(variant, prof, cwd)
        if reason:
            return reason
    return None


def _judge(cmd: str, prof: str, cwd: str | None) -> str | None:
    """The rules, in order, over one form of the command."""
    full = cmd          # the environment rules read all of it: padding must not hide a dump
    if len(cmd) > _MAX_CMD_LEN:
        if prof == "strict":
            return "command exceeds length cap (strict: denied)"
        # Only the first 16,000 characters are judged as commands. A secret
        # file named after them is not let pass on that account: padding in
        # front of `cat .env` used to be all it took.
        if _SECRET_FILE.search(cmd, _MAX_CMD_LEN - 64):
            return "secret file named past the length the guard reads (shorten the command)"
        if _destroys_project(cmd[_MAX_CMD_LEN - 64:][-_MAX_CMD_LEN:], cwd):
            return "recursive delete of the project, its .git, its tests or the home folder (ask the operator)"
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
    if _heredoc_secret(cmd):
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
    if _destroys_project(cmd, cwd):
        return "recursive delete of the project, its .git, its tests or the home folder (ask the operator)"
    if _RM_WORD.search(cmd) and _STORE_FOLDER.search(cmd):
        return "delete in the vault's store folder (.agent-substrate), ask the operator"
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
    if _interp_reads_and_sends(cmd):
        return "inline interpreter reading a file and making a network call"
    if prof == "starter":
        return None
    # --- standard + strict tiers ---
    over = _search_over_secret_file(commands, cwd) if cwd else ""
    if not over and cwd:
        walk = _walk_gives_secret_to_reader(cmd, cwd)
        over = "exec" if walk else "unknown" if walk is None else ""
    if over == "grep":
        return ("recursive grep over a directory that holds a secret file "
                "(use git grep or rg, or add --exclude)")
    if over == "hidden":
        return ("rg/ag over hidden or ignored files in a directory that holds a secret file "
                "(drop -uu, --no-ignore or the glob)")
    if over == "other":
        return ("search tool over a folder that holds a secret file "
                "(ack, ugrep -., pcre2grep -r, git grep --no-index)")
    if over == "exec":
        return "find or fd giving each file of a folder that holds a secret file to a reader (add -name)"
    if over == "unknown":
        return ("recursive search over more files than the guard looks at "
                "(use git grep or plain rg, or name a smaller directory)")
    dump = _dumps_environment(full, cmd)
    if dump == "shell":
        return "whole-environment dump (env/printenv/set), for the names alone use compgen -e"
    if dump == "proc":
        return "read of a process environment file (/proc/.../environ), for one variable use printenv NAME"
    if dump == "ps":
        return "process listing with environments (ps e), use ps aux or ps -ef"
    if dump == "python":
        return "reading os.environ from an inline interpreter"
    if dump == "interpreter":
        return "reading the whole environment from an inline interpreter, name the variable you need"
    if _then_on_line(cmd, _GIT_GREP_WORD, _GIT_GREP_KEYWORD):
        return "git grep for secret/token/key patterns"
    if _ARCHIVE_EXFIL.search(cmd):
        return "archiving files to a public/tmp path (exfil staging)"
    if _find_exec_secret(cmd):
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
