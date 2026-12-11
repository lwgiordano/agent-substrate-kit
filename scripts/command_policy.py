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

import contextlib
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
# and the caller refuses the command. Measured on 2026-12-11: the slowest
# megabyte-long command took about 2.5 seconds, and 16,000 characters of
# `http ` about one (an older pattern, bounded by the length cap); before the
# patterns below were made one pass each, 16,000 characters of `python <<`
# took minutes.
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
# verb (see _READ_VERBS / _EXFIL) for a block.
#
# The run of name characters in front of a keyword leaves `/` out. A `/` is a
# boundary itself, so a match can always start after the last one, and the
# verdict is the same on every input. With `/` in the run, every `/` of a long
# path was a new start that scanned to the end of the word: 3 seconds on a
# 16,000-character path, against a 10-second hook timeout. The run after the
# keyword decided nothing and is gone.
_SENSITIVE = re.compile(
    r"(?i)(?:^|[\s=@'\"/])(?:\.env(?:\.[\w.-]+)?|"
    r"[\w.-]*(?:secret|credential|password|passwd|private[_-]?key)|"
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
# The whole environment, printed by the shell's own commands. _ENV_DUMP is the
# first form of the rule and is kept as it was: the word `env` or `printenv`
# anywhere, directly in front of a pipe, a redirect or the end. `env -0`,
# `env; true`, `env 2>&1`, `export -p`, `declare -x` and a bare `set` all
# passed it.
#
# The forms added for those are matched only where a command starts (after a
# separator, `then`/`do`/`else`, a wrapper such as `sudo`, or `-exec`), with
# the command's own case, and on the text with quoted strings masked
# (_command_text). Anywhere else the word is a folder or a variable: `cd env &&
# ls`, `python3 -m venv env && env/bin/pip install x`, `print(env)` inside a
# quoted script and `ENV A=b` in a Dockerfile body are not commands.
#   env / printenv  with flags and assignments and nothing to run or name after
#                   them (`env FOO=1 make` runs make; `printenv HOME` is one
#                   variable), under any folder (`/usr/bin/env`)
#   export -p, declare -x, declare -p, typeset -x, typeset -p   with no name
#   export, set, declare, typeset     alone
#
# Each piece is written to cost one pass over the command, because these rules
# read all of it and not the first 16,000 characters. _ENV_COMMAND stops after
# the flags and never fails once it has found `env` or `printenv`, so a word it
# took as an argument (`env -u env -u env ...`) is not tried again as a new
# start; what follows the flags is checked apart, by _CMD_END.
_ENV_DUMP = re.compile(
    r"(?i)(?:^|[;&|]|\s)(?:printenv\b\s*$|printenv\b\s*[|>]|"
    r"env\b\s*$|env\b\s*[|>]|set\b\s*[|>])"
)
_WRAPPERS = r"sudo|doas|nohup|nice|time|command|builtin|exec|xargs|parallel|stdbuf|setsid|env"
# What a wrapper takes in front of the command: options, each with at most one
# value (`sudo -u bob`, `nice -n 1`), and assignments (`env A=1`). None of it
# may be something a command can start at: not a separator character, not
# `-exec`, not `then`/`do`/`else`, not a word that is a command here. Otherwise
# one stretch of text is read from many starts, and `env -u env` or `do sudo -a`
# repeated cost more than a second on 16,000 characters.
_WRAPPER_OPTION = r"-(?!exec(?:dir)?[ \t])[^\s;|&(){}`<>]+"
_OPTION_VALUE = (r"(?:[ \t]+(?![-(])(?!(?:" + _WRAPPERS +
                 r"|printenv|ps|export|set|declare|typeset|then|do|else)\b)[\w.:/@%+,]+)?")
_CMD_START = (r"(?:^|[;&|({`)\n]|<<<|\b(?:then|do|else)[ \t]|-exec(?:dir)?[ \t])[ \t]*"
              r"(?:(?:" + _WRAPPERS + r")"
              r"(?:[ \t]+(?:" + _WRAPPER_OPTION + _OPTION_VALUE +
              r"|[A-Za-z_]\w*=[^\s;|&(){}`<>]*))*"
              r"[ \t]+)*")
# What ends a command with nothing more to run: the end, a comment, a redirect
# (`2>&1`, `</dev/null`), `\;` after `-exec`, or a separator.
_CMD_END_SRC = r"\s*(?:$|#|(?:\d*|\{\w+\})[<>]|\\;|:::|[|;&)}`\n\r])"
_CMD_END = re.compile(_CMD_END_SRC)
_ANY_DIR = r"(?:[\w.+~-]*/+){0,12}"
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
# The same values under other names. A process's environment is a file
# (`/proc/self/environ`, `/proc/<pid>/task/<tid>/environ`), and `ps` prints it
# with the BSD `e` flag in a dashless argument (`ps e`, `ps auxe`, `ps ax e`,
# `ps -ww e`; `ps -e` is another option and prints none).
_PROC_ENVIRON = re.compile(r"(?i)/+proc/+(?:[^/\s]+/+){1,8}environ\b")
_BRACE_GROUP = re.compile(r"\{([^{}]*)\}")
_BRACE_LETTERS = re.compile(r"([A-Za-z])\.\.([A-Za-z])")
# One bracket expression of a glob, classes inside it included (`[^[:digit:]]`).
_BRACKET = re.compile(r"\[[!^]?\]?(?:\[[:.=][^\]]*[:.=]\]|[^\]])*\]")
# An extended glob in the place of the file's name (`@(environ)`, `+(e)nviron`),
# which a shell expands with `extglob` on: refused wherever it stands under `/proc`.
_PROC_EXTGLOB = re.compile(r"(?i)/+proc/+(?:[^/\s]+/+){1,3}[^/\s()]*[@?+!*]\(")
# A word with a `/` in it, found from its first character (a search that could
# start anywhere in a long word would read the word once per character).
_PATH_WORD = re.compile(r"(?<![^\s;|&()<>`])[^\s;|&()<>`]*/[^\s;|&()<>`]*")
_PROC_HINT = re.compile(r"(?i)[*?\[{]|proc|environ")
_PS_HEAD = re.compile(_CMD_START + _ANY_DIR + r"ps(?=[ \t])")
_PS_STOP = re.compile(r"[|;&()\n`<>]")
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
     re.compile(r"(?<![\w$.:])ENV(?![\w\[=]|\.fetch\b|\.key\?|\.has_key\?|\.include\?)")),
    (re.compile(r"(?i)\bperl\b"), re.compile(r"%ENV\b")),
    (re.compile(r"(?i)\bphp\b"),
     re.compile(r"\$_(?:ENV|SERVER)\b(?!\s*\[)|\bgetenv\(\s*\)")),
    (re.compile(r"(?i)\b[gmn]?awk\b"), re.compile(r"ENVIRON\[\s*[A-Za-z_]\w*\s*\]")),
    (re.compile(r"(?i)\b(?:pwsh|powershell)\b"),
     re.compile(r"(?i)\b(?:gci|dir|ls|get-childitem)\s+env:(?!\w)|GetEnvironmentVariables\(")),
    (re.compile(r"(?i)\b(?:jshell|java|groovy|kotlin|kotlinc|scala)\b"),
     re.compile(r"System\.getenv\(\s*\)")),
)
# jq has two names for it: `$ENV`, and the filter `env` where a filter or a
# term starts (`jq -n env`, `jq -n 'env | keys'`, `jq -n '[env]'`). Both are
# looked for in the shell's words (_jq_env_filter): `"env"` as a string inside a
# filter, `{env: 1}`, and the name and value after `--arg` are ordinary JSON work.
_JQ_WORD = re.compile(r"(?i)\bjq\b")
_JQ_ENV_FILTER = re.compile(r"(?:^|[|\[(,])\s*env\b(?!\s*[.\[:(=\w])|\$ENV\b(?!\s*[.\[])")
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
_C_FLAG = re.compile(r"-\w*c")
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
        "`awk 'BEGIN{for (k in ENVIRON) print k}'`. One variable by name "
        "(`printenv HOME`, `echo \"$HOME\"`) runs.",
    "read of a process environment file (/proc/.../environ)":
        "That file is the whole environment of the process. One variable by name "
        "(`printenv HOME`) runs.",
    "process listing with environments (ps e)":
        "The BSD `e` flag prints each process's environment after its command. "
        "`ps aux` and `ps -ef` list processes without it.",
    "reading the whole environment from an inline interpreter":
        "Name the variable you need (`process.env.NODE_ENV`, `ENV['HOME']`, "
        "`$ENV{HOME}`, `getenv('HOME')`).",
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
    "ENV_COMMAND": _ENV_COMMAND.pattern,
    "BUILTIN_DUMP": _BUILTIN_DUMP.pattern,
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


def _unquoted(text: str) -> str:
    """The text with every quote character and backslash deleted, and the `$`
    of `$'...'` with them: what the shell joins into one word."""
    return _DOLLAR_QUOTE.sub("", text.replace("\\\n", "")).translate(_QUOTE_CHARS)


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
    to try: a word that follows a later one follows it too."""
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


@functools.lru_cache(maxsize=1)
def _words_of(text: str) -> tuple:
    """_shell_words, kept for the one command being judged: the name rules and
    the environment rules both need the words of the same text."""
    return tuple(_shell_words(text))


@functools.lru_cache(maxsize=2)
def _inner_shell(text: str) -> bool:
    return bool(_INNER_SHELL.search(text))


def _command_text(text: str) -> str:
    """The command as the environment rules read it. A quoted plain word is
    written without its quotes (`'env'`, `e""nv`, `$'env'`, `"-0"`) and an
    escaped letter without its backslash (`\\env`): the word itself to the
    shell. Any other quoted string is emptied, its quotes kept: what is inside
    is an argument (a script for another program, a message), and `print(env)`
    in it runs nothing in this shell. A double-quoted string that holds a `$(`
    or a backtick is kept whole, because the shell runs that part. Where a
    quote never closes, every quoted word in the text is read as a word and
    nothing is emptied: the careful reading for a refusal."""
    out: list[str] = []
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
            return _QUOTED_WORD.sub(lambda q: q.group(2) or q.group(3) or "", text)
        inner = text[at + 1:j]
        if _BARE_WORD.fullmatch(inner):
            if out and out[-1].endswith("$"):
                out[-1] = out[-1][:-1]      # `$'...'` and `$"..."`: the `$` goes with the quote
            out.append(inner)
        elif ch == '"' and ("$(" in inner or "`" in inner):
            out.append(text[at:j + 1])
        else:
            out.append(ch + ch)
        i = j + 1
    return "".join(out)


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


def _command_dump(text: str) -> str:
    """"shell" or "ps" when the command line prints the whole environment by a
    form that needs a command position, else ""."""
    line = _command_text(text)
    for m in _ENV_COMMAND.finditer(line):
        if _CMD_END.match(line, m.end()):
            return "shell"
    if _BUILTIN_DUMP.search(line):
        return "shell"
    return "ps" if _ps_with_environments(line) else ""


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
        if judged > _MAX_GLOB_PARTS:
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


def _jq_env_filter(text: str) -> bool:
    """A jq filter that names the whole environment: `$ENV`, or `env` where a
    filter or a term starts. Read from the shell's words, so a string inside a
    filter is not taken for one, and the name and value after `--arg` and
    everything after `--args` are skipped."""
    skip = 0
    for word, _ in _words_of(text):
        if skip:
            skip -= 1
        elif word in ("--args", "--jsonargs"):
            break
        elif word in _JQ_NAMED_ARG:
            skip = 2
        elif _JQ_ENV_FILTER.search(word):
            return True
    return False


def _dumps_environment(full: str, plain: str) -> str:
    """Which way the command prints the whole environment, or "": "shell" for
    the shell's own commands, "proc" for a process environment file, "ps" for a
    listing with environments, "python" and "interpreter" for an inline
    interpreter that names its environment as a whole.

    Reads the whole command and, for the file name, the text with quotes
    removed. A string handed to a second shell (`sh -c 'export -p'`) is read as
    a command line of its own."""
    if _ENV_DUMP.search(full):
        return "shell"
    found = _command_dump(full)
    if found:
        return found
    if _inner_shell(full):
        prev = ""
        for word, _ in _words_of(full):
            # The string after `-c` or `eval`, and any word with a space in it
            # (it was quoted): each is a command line for the second shell.
            handed_over = prev == "eval" or _C_FLAG.fullmatch(prev) or " " in word
            if handed_over and _command_dump(word):
                return "shell"
            if not (word == "--" and _C_FLAG.fullmatch(prev)):   # `bash -c -- set`
                prev = word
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
    if _JQ_WORD.search(full) and _jq_env_filter(full):
        return "interpreter"
    return ""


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


def _read_denied(full: str, plain: str, readme_copy: bool) -> str:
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
    bare = _VARIABLE_REF.sub("", plain)
    if not readme_copy and (_names_env_file(full)
                            or _names_env_file(plain)
                            or _names_env_file(bare)):
        return "file"
    if any(_DENIED_FOLDER.search(t) for t in (full, plain, bare, _collapse_dot_dot(bare))):
        return "folder"
    if len(full) > _MAX_GLOB_SCAN:
        return "long"
    words = _words_of(full)
    if _glob_reaches_denied(words, full):
        return "glob"
    if "$" in full:
        # `.e*$UNSET` is `.e*` once the shell has put nothing in place of the variable.
        stripped = _VARIABLE_REF.sub("", full)
        if _glob_reaches_denied(_shell_words(stripped), stripped):
            return "glob"
    if _inner_shell(full):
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
    full, plain = cmd, _unquoted(cmd)
    named = _read_denied(full, plain, readme_copy)
    if len(cmd) > _MAX_CMD_LEN:
        if prof == "strict":
            return "command exceeds length cap (strict: denied)"
        cmd = cmd[:_MAX_CMD_LEN]
    has_sensitive = bool(_SENSITIVE.search(cmd))
    # --- base tier (all profiles) ---
    if (_GREP_TOOL.search(cmd) and _RECURSIVE_FLAG.search(cmd)
            and _SECRET_KEYWORD.search(cmd)):
        return "recursive grep for secret/token/key patterns"
    if _heredoc_secret(cmd):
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
    if _interp_reads_and_sends(cmd):
        return "inline interpreter reading a file and making a network call"
    if prof == "starter":
        return None
    # --- standard + strict tiers ---
    # The environment rules read the whole command, like the name rules: each
    # is one pass, and padding must not hide a dump either.
    dump = _dumps_environment(full, plain)
    if dump == "shell":
        return "whole-environment dump (env/printenv/set)"
    if dump == "proc":
        return "read of a process environment file (/proc/.../environ)"
    if dump == "ps":
        return "process listing with environments (ps e)"
    if dump == "python":
        return "reading os.environ from an inline interpreter"
    if dump == "interpreter":
        return "reading the whole environment from an inline interpreter"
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
