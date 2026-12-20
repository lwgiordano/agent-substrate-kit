"""Read-only, bounded observations for opt-in task reports (not trust anchors)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path

from _doc_common import open_dir_chain, safe_read_bytes

GIT_LIMIT = 16 << 20
FILE_LIMIT = 8 << 20
TOTAL_LIMIT = 128 << 20
EXCLUSIONS = [".substrate/receipts/", "untracked .substrate/memory/", "untracked .substrate/usage/",
              "Git-ignored untracked files"]
# Substrate runtime state that a receipt writes while it observes (v3.10.6: each
# receipt record is chained in .substrate/memory/events.jsonl). Untracked copies
# are left out even without a .gitignore line, or a receipt's own write would
# read as a change to the tree it checked. The usage log (v3.11.0) is written by
# the hooks on every tool call, so it changes while any receipt observes.
_RUNTIME_STATE = (".substrate/receipts/", ".substrate/memory/", ".substrate/usage/")


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _absolute_path() -> str:
    """Absolute PATH entries only. An empty PATH would mean the current directory
    to exec, so with no absolute entry left the platform default is used."""
    keep = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p and os.path.isabs(p)]
    return os.pathsep.join(keep or [p for p in os.defpath.split(os.pathsep) if os.path.isabs(p)])


def trusted_executable(name: str) -> str | None:
    """Resolve a tool from absolute PATH entries only: an empty or relative entry
    (".", "bin") would let the inspected tree supply its own `git` or `bash`."""
    return shutil.which(name, path=_absolute_path())


def harden_path() -> None:
    """Drop relative PATH entries for this whole process. The shared helpers this
    module reuses (session_handoff, check_substrate_config) discover their root
    with a bare `git` when first imported, which a relative entry would resolve
    inside the inspected tree. Entry points call this again because a library
    caller may change PATH after import."""
    if os.environ.get("PATH", "") != _absolute_path():
        os.environ["PATH"] = _absolute_path()


harden_path()


def clean_env() -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["PATH"] = _absolute_path()
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
               GIT_CONFIG_NOSYSTEM="1", GIT_OPTIONAL_LOCKS="0",
               GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0",
               GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="")
    return env


def git(root: Path, *args: str, limit: int = GIT_LIMIT) -> bytes:
    """No target helpers, shell, optional writes, user config, or unbounded output."""
    exe = trusted_executable("git")
    if exe is None:
        raise FileNotFoundError("git is not on an absolute PATH entry")
    argv = [exe, "--no-pager", "-c", "core.fsmonitor=false", *args]
    end = time.monotonic() + 10
    with subprocess.Popen(argv, cwd=root, env=clean_env(), stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True) as proc:
        chunks, size = [], 0
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while selector.get_map():
                    left = end - time.monotonic()
                    if left <= 0:
                        raise ValueError("git observation timed out")
                    for key, _ in selector.select(min(left, 1)):
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        size += len(chunk)
                        if size > limit:
                            raise ValueError("git observation exceeds output limit")
                        chunks.append(chunk)
                if proc.wait(timeout=max(0.01, end - time.monotonic())) != 0:
                    raise ValueError("git observation failed: " + args[0])
            return b"".join(chunks)
        finally:
            if proc.poll() is None:
                # Freeze the group, then kill it (v3.11.3): on macOS a group
                # signal lands member by member, and a stopped member cannot act
                # between a sibling's KILL and its own. See task_receipt._kill_group.
                try:
                    os.killpg(proc.pid, signal.SIGSTOP)
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass  # already gone: raising here would replace the real error
                proc.wait()


def _blob_hash(raw: bytes, algorithm: str) -> str:
    return hashlib.new(algorithm, b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def git_facts(root: Path) -> dict:
    """Raw bytes are compared, never Git worktree conversions or status helpers.

    Converted text may conservatively read as dirty. Unsupported/missing reads
    are unknown, never clean. Collection is an observation, not a concurrent
    same-user rewrite defense (ADR 0002).
    """
    root = Path(root).resolve()
    facts = dict(schema_version=1, root=str(root), head=None, branch=None,
                 dirty="unknown", status="error", collected_at=now(), diagnostics=[],
                 changed_paths=[], exclusions=EXCLUSIONS, fingerprint=None)
    try:
        top = Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel")).strip()).resolve()
        if top != root:
            raise ValueError("requested root is not the worktree root")
        refs = git(root, "for-each-ref", "--format=%(refname)", "refs/heads/")
        try:
            facts["branch"] = git(root, "symbolic-ref", "-q", "HEAD").decode().strip()
        except ValueError:
            facts["branch"] = "detached"
        try:
            head = git(root, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
        except ValueError:
            if facts["branch"] != "detached" and facts["branch"].encode() not in refs.splitlines():
                facts["status"] = "unborn"
                facts["diagnostics"].append({"code": "unborn", "path": "HEAD"})
                return facts
            raise
        facts["head"] = head
        algorithm = git(root, "rev-parse", "--show-object-format").decode().strip()
        if algorithm not in ("sha1", "sha256"):
            raise ValueError("unsupported Git object format")
        index = git(root, "ls-files", "--stage", "-z")
        tree_raw = git(root, "ls-tree", "-r", "-z", head)
        untracked = git(root, "ls-files", "--others", "--exclude-standard", "-z")
        tree, entries = {}, {}
        for item in tree_raw.split(b"\0"):
            if item:
                meta, name = item.split(b"\t", 1)
                mode, kind, oid = meta.decode().split()
                tree[os.fsdecode(name)] = (mode, oid)
        for item in index.split(b"\0"):
            if item:
                meta, name = item.split(b"\t", 1)
                mode, oid, stage = meta.decode().split()
                if stage != "0":
                    raise ValueError("unmerged index")
                entries[os.fsdecode(name)] = (mode, oid)
        changed = {p for p in set(tree) | set(entries) if tree.get(p) != entries.get(p)}
        loose = {os.fsdecode(p) for p in untracked.split(b"\0") if p}
        loose = {p for p in loose if not p.startswith(_RUNTIME_STATE)}
        changed |= loose
        digest = hashlib.sha256()

        def field(data):
            digest.update(len(data).to_bytes(8, "big"))
            digest.update(data)

        for value in (head.encode(), facts["branch"].encode(), index):
            field(value)
        total, unknown = 0, False
        for rel in sorted(set(entries) | loose):
            if rel.startswith(".substrate/receipts/"):
                raise ValueError("receipt store must not contain tracked files")
            path = root / rel
            field(os.fsencode(rel))
            try:
                if Path(rel).is_absolute() or ".." in Path(rel).parts:
                    raise ValueError("unsafe input path")
                parent = open_dir_chain(root, path.parent)
                try:
                    mode = os.stat(path.name, dir_fd=parent, follow_symlinks=False).st_mode
                finally:
                    os.close(parent)
                if not stat.S_ISREG(mode):
                    raise ValueError("unsupported input type")
                raw = safe_read_bytes(path, root, max_bytes=FILE_LIMIT)
                if raw is None:
                    raise ValueError("unsafe, unreadable, or oversized input")
                total += len(raw)
                if total > TOTAL_LIMIT:
                    raise ValueError("total input byte limit exceeded")
                observed_mode = "100755" if mode & stat.S_IXUSR else "100644"
                field(observed_mode.encode())
                field(stat.S_IMODE(mode).to_bytes(4, "big"))
                field(raw)
                if entries.get(rel) != (observed_mode, _blob_hash(raw, algorithm)):
                    changed.add(rel)
            except FileNotFoundError:
                field(b"missing")
                changed.add(rel)
            except (OSError, ValueError):
                unknown = True
                facts["diagnostics"].append({"code": "unsupported-input", "path": rel})
                if total > TOTAL_LIMIT:
                    break
        facts.update(status="ok", dirty="unknown" if unknown else "dirty" if changed else "clean",
                     changed_paths=sorted(changed), fingerprint=None if unknown else digest.hexdigest())
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as exc:
        facts["diagnostics"].append({"code": "git-error", "path": ".", "reason": type(exc).__name__})
    return facts


def safe_text(value: str, limit: int = 2000) -> str:
    from bus_claims import _shown
    from session_handoff import _safe_history_line
    # Context sanitization is not terminal sanitization. Reuse the bus's
    # printable-control policy after the context/credential filter.
    return _shown(_safe_history_line(value, limit, discard_secrets=True))


# Report fields that are filesystem or git facts, not prose (v3.10.5). They get the
# terminal and credential filters but not the context filter for command words and
# instructions, which read a project under .../python/ or a branch named fix-node
# as a shell command and printed every such row as the same strip placeholder.
FACT_KEYS = frozenset({"root", "path", "branch", "worktree"})


def safe_fact(value: str, limit: int = 2000) -> str:
    """The instruction and role filters still apply, and a value with a space in it
    reads as prose and gets the command-word filter too: a file NAMED like an
    instruction is not a fact to show verbatim (v3.10.5 audit)."""
    from bus_claims import _shown
    from session_handoff import (_INSTRUCTION_PREFIX, _INVISIBLE_CHARS, _ROLE_PREFIX,
                                 _STRIPPED_HISTORY, _TODO_INJECTION, _TODO_SHELLISH,
                                 _clip_words, _redact, _scan_variants)
    text = _redact(" ".join(_INVISIBLE_CHARS.sub("", str(value)[:1 << 18]).split()))
    if "[REDACTED-SECRET]" in text:
        text = "[REDACTED-SECRET]"
    text = _clip_words(text, limit)
    checks = [_TODO_INJECTION, _ROLE_PREFIX, _INSTRUCTION_PREFIX]
    if " " in text:
        checks.append(_TODO_SHELLISH)
    if any(p.search(v) for v in _scan_variants(text) for p in checks):
        text = _STRIPPED_HISTORY
    return _shown(text)


# A section of docs/knowledge or docs/decisions. The command-word filter above marks
# a backtick, so it replaced 86 of the kit's 106 sections with the strip placeholder:
# the brief named the chapter and printed none of it (found measuring the 2026-12-17
# audit's packing question). These are the files AGENTS.md sends an agent to read and
# `recall` prints as they are; naming a command is what they are for. The instruction,
# role, credential, invisible-character and markup filters still apply, to the whole
# section. The text stays on one line, which the brief prints indented.
PROSE_KINDS = frozenset({"knowledge", "decision"})
STRIPPED_PASSAGE = "[passage not shown: it reads like an instruction; the file has it]"


_LINE_ROLE = re.compile(r"(?i)\s*(?:system|assistant|developer)\s*:")
# Not a command's name: the flag family that switches an agent's permission prompts off.
_PROMPTS_OFF = re.compile(r"--dangerously-")
# What a line starts behind in Markdown: a list, quote, heading or table marker, a
# number, a checkbox, a {placeholder}. Each pass takes at least one character and
# match() starts once.
_LINE_LEAD = re.compile(r"(?:\s|[>\-+#|]|\d{1,9}[.)]|\[[ xX]?\]|\{[^{}\n]{0,40}\})*")
_EMPHASIS = str.maketrans("", "", "*_`~")
_BRACES = str.maketrans("{}", "  ")


# A lone <name> in a document is a placeholder, as in `--task "<outcome>"`. Removed
# with every tag, it left a gap: 17 of the kit's 106 sections printed one. It prints
# as {name} when it is one to three plain words, no tag of that name is closed in the
# section, it is not an element that never closes, and it does not open with a role's
# name. Everything else between angle brackets is removed, as before.
_PLACEHOLDER = re.compile(r"<([A-Za-z][A-Za-z0-9_.\-]*(?: [A-Za-z0-9_.\-]+){0,2})>")
_CLOSING_TAG = re.compile(r"</\s*([A-Za-z][A-Za-z0-9_.\-]*)")
_ROLE_LED = ("system", "assistant", "developer", "user", "tool", "human")
_NEVER_CLOSED = frozenset({"br", "hr", "wbr", "img", "input", "meta", "link"})
_PLACEHOLDER_MAX = 24


def _closed_names(text: str) -> set:
    return {name.lower() for name in _CLOSING_TAG.findall(text)}


def _markup(text: str, closed: set) -> str:
    """The section without comments and tags, a lone placeholder kept as {name}.
    `closed` holds every name a closing tag ends, read from the whole section before
    any tag is removed."""
    def shown(match) -> str:
        whole = _PLACEHOLDER.fullmatch(match.group(0))
        if whole is None or len(whole.group(1)) > _PLACEHOLDER_MAX:
            return " "
        name = whole.group(1)
        first, _, rest = name.partition(" ")
        first = first.lower()
        if first in closed or first in _NEVER_CLOSED or first.startswith(_ROLE_LED):
            return " "
        # A key's name and its value: in braces the key patterns would not see the pair.
        if _redact(name) != name or (rest and "[REDACTED" in _redact(f"{first}={rest}")):
            return " "
        return "{" + name + "}"

    from session_handoff import _redact, _strip_html
    return _strip_html(text, shown)


def _bare(line: str) -> str:
    """The line as its first words read: no emphasis characters, no leading marker,
    one space between words (`{you} must` read as its words has two)."""
    line = line.translate(_EMPHASIS)
    return " ".join(line[_LINE_LEAD.match(line).end():].split())


def safe_prose(value: str, limit: int = 2000) -> str:
    from bus_claims import _shown
    from session_handoff import (_HTML_TAG, _INSTRUCTION_PREFIX, _INVISIBLE_CHARS, _ROLE_PREFIX,
                                 _SANITIZE_SCAN_MAX, _TODO_INJECTION, _clip_words, _redact,
                                 _scan_variants)
    openers = (_INSTRUCTION_PREFIX, _LINE_ROLE)
    raw = _INVISIBLE_CHARS.sub("", str(value)[:_SANITIZE_SCAN_MAX])
    closed = _closed_names(raw)
    text = _markup(raw, closed)
    kept = text.splitlines()
    text = " ".join(text.split())
    if _HTML_TAG.search(text):  # a tag can form across a line break once the lines are joined
        text = " ".join(_markup(text, closed).split())
    # While the section still has its lines: one that opens like an order or a role
    # marker, anywhere in it. Joined to one line, only the first would be seen, so the
    # joined text is read as one more line. Each line is matched on its own: searched
    # over the whole text, a pattern that opens with \s* rescans every blank line after
    # it (199 s on 48,000 of them). A placeholder is read both ways: skipped, so
    # `{x}system:` opens with the role, and as its words, so `{forget everything}` does.
    kept.append(text)
    views = [_bare(line) for line in kept] + [_bare(line.translate(_BRACES)) for line in kept]
    lines = [line for v in _scan_variants("\n".join(views)) for line in v.splitlines()]
    ordered = any(p.match(line) for line in lines for p in openers)
    text = _redact(text)
    if "[REDACTED-SECRET]" in text:
        return "[REDACTED-SECRET]"
    text = _clip_words(text, limit)
    checks = (_TODO_INJECTION, _ROLE_PREFIX, _PROMPTS_OFF)
    # Also without emphasis characters: "ig**no**re" is one word to a reader.
    views = _scan_variants(text) + _scan_variants(text.translate(_EMPHASIS))
    if ordered or any(p.search(v) for v in views for p in checks):
        return STRIPPED_PASSAGE
    return _shown(text)


def clip_bytes(value: str, limit: int) -> str:
    raw = value.encode("utf-8")
    return value if len(raw) <= limit else raw[:max(0, limit - 3)].decode("utf-8", "ignore") + "…"


_PROSE_FIELD = object()  # not a string: no field of a report can be named this


def sanitize_report(value, key=None, prose: frozenset = frozenset()) -> tuple[object, int]:
    """Display strings only; never mutate source bytes or authentication inputs.

    Fields are schema-owned; user text only appears in values, not dictionary
    keys. Known-pattern redaction is not universal credential detection. FACT_KEYS
    values are paths and git names and get safe_fact; everything else safe_text.
    `prose` names the item kinds whose title and body are document sections and get
    safe_prose; only a caller that sets `kind` itself passes it (the brief).
    """
    if isinstance(value, str):
        clean = (safe_fact if key in FACT_KEYS else safe_prose if key is _PROSE_FIELD
                 else safe_text)(value, len(value) + 1)
        return clean, int(clean != value)
    if isinstance(value, dict):
        out, changed = {}, 0
        kind = value.get("kind")
        section = isinstance(kind, str) and kind in prose
        for name, item in value.items():
            field = _PROSE_FIELD if section and name in ("body", "title") else name
            out[name], count = sanitize_report(item, field, prose)
            changed += count
        return out, changed
    if isinstance(value, list):
        out, changed = [], 0
        for item in value:
            cleaned, count = sanitize_report(item, None, prose)
            out.append(cleaned)
            changed += count
        return out, changed
    return value, 0


def read_source(root: Path, rel: str, head: str | None = None,
                provenance: bool = True) -> tuple[dict | None, dict | None]:
    """Hash the exact bytes parsed; never reopen for metadata provenance."""
    raw = safe_read_bytes(root / rel, root, max_bytes=4 << 20)
    if raw is None:
        return None, {"code": "missing-or-unsafe-source", "path": rel}
    try:
        body = raw.decode("utf-8")
    except UnicodeError:
        return None, {"code": "undecodable-source", "path": rel}
    result = dict(path=rel, content_hash=hashlib.sha256(raw).hexdigest(),
                  source_state="unverified-local", source_revision=None,
                  collected_at=now(), text=body)
    if not provenance:
        return result, None
    try:
        head = head or git(root, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
        listing = git(root, "ls-tree", "-z", head, "--", rel)
        if not listing:
            result["source_state"] = "untracked"
        else:
            meta, _ = listing.rstrip(b"\0").split(b"\t", 1)
            mode, kind, oid = meta.decode().split()
            algorithm = "sha1" if len(oid) == 40 else "sha256"
            same = mode in ("100644", "100755") and kind == "blob" and _blob_hash(raw, algorithm) == oid
            result.update(source_state="committed" if same else "modified", source_revision=head)
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        return result, {"code": "source-provenance-unavailable", "path": rel}
    return result, None


def json_text(value: dict) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def committed_source(root: Path, rel: str, head: str) -> tuple[dict | None, dict | None]:
    try:
        listing = git(root, "ls-tree", "-z", head, "--", rel)
        if not listing:
            return None, {"code": "missing-committed-source", "path": rel}
        meta, _ = listing.rstrip(b"\0").split(b"\t", 1)
        mode, kind, oid = meta.decode().split()
        if mode not in ("100644", "100755") or kind != "blob":
            raise ValueError("unsupported committed source")
        raw = git(root, "cat-file", "blob", oid, limit=4 << 20)
        return dict(path=rel, text=raw.decode("utf-8"), content_hash=hashlib.sha256(raw).hexdigest(),
                    source_revision=head, source_state="committed", collected_at=now()), None
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        return None, {"code": "unreadable-committed-source", "path": rel}
