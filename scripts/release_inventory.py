#!/usr/bin/env python3
"""The release archive is built from the files Git tracks, and from nothing else.

`package_release.sh` used to zip the kit's folder and leave out a list of known
cache and state paths. Any other file that happened to be in the folder went in:
a dotenv file, the machine's own Claude settings, the vault's index. The hygiene
check looked for cache paths only, and the manifest named the commit although the
archive held files no commit had. The source hash was a hash of the sorted
content hashes, so a renamed file or a changed mode gave the same hash.

This tool is the one place that decides what a release holds:

  state   Print HEAD's short id and whether the files a release would hold are
          exactly that commit's. Each file's bytes are compared with the commit;
          `git status` is not trusted, because it skips a file marked
          skip-worktree or assume-unchanged.
  build   Write the archive from the tracked files, as they stand in the working
          tree. A file Git does not track cannot enter. A tracked file whose name
          is on the never-ship list stops the build: it should not be tracked.
          Prints the source identity, the file count, and clean or dirty.
  verify  Read an archive back and require that it holds exactly the tracked
          files, each with the same mode and content, and nothing on the
          never-ship list. Prints the identity and the SHA-256 of the bytes it
          read. `package_release.sh` runs this before it signs.

The source identity is the SHA-256 of one line per file, sorted by path:

    <git mode> <sha256 of content>  <path>

so a different set of paths, a different mode or different content gives a
different identity, and a changed timestamp does not. The archive itself is
written the same way every time (sorted members, a fixed date, the mode Git
records), so two builds of one commit are the same bytes.

Exit codes: 0 ok | 1 refused (the reason is on stderr) | 2 usage.

Usage:
    release_inventory.py state  --root DIR
    release_inventory.py build  --root DIR --name NAME --zip OUT.zip
    release_inventory.py verify --root DIR --name NAME --zip IN.zip [--expect SHA256]
"""
from __future__ import annotations

import argparse
import hashlib
import io
import os
import subprocess
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _doc_common import safe_read_bytes  # noqa: E402
from sandbox_detect import is_secret_env_name  # noqa: E402

MAX_FILE = 64 << 20   # bytes of one file a release may hold
MAX_FILES = 20000     # more tracked files than this is not this kit
FIXED_DATE = (1980, 1, 1, 0, 0, 0)  # the earliest date a zip member can carry

# Paths that are local state or private by their name. None is ever part of a
# release, whether or not someone tracked it. Compared on the lower-cased path.
_NEVER_TOP = ("dist/",)  # the packager's own output, in the kit's folder only
_NEVER_DIRS = (".git/", ".venv/", "node_modules/", ".superpowers/",
               ".substrate/venv/", ".substrate/traces/", ".substrate/memory/",
               ".substrate/vault/", ".substrate/bus/", ".claude/sessions/", ".claude/projects/",
               ".aws/", ".gnupg/", ".kube/", ".docker/", ".ssh/",
               ".substrate/receipts/", ".substrate/usage/", ".agent-substrate/")
# In the kit's folder or in any folder under it.
_NEVER_FILES = (".claude/settings.local.json", ".substrate/vault-index.json",
                ".substrate/install.json", ".claude.json")
_NEVER_NAMES = (".netrc", ".npmrc", ".pypirc", ".ds_store", "id_rsa", "id_dsa", "id_ecdsa",
                "id_ed25519", ".envrc", ".git-credentials", ".pgpass", ".htpasswd", ".boto",
                "kubeconfig", "service-account.json", "vault-index.json")
_NEVER_SUFFIXES = (".pem", ".p12", ".pfx", ".key", ".keystore", ".jks", ".pyc", ".env",
                   ".tfstate", ".tfstate.backup")
# `secrets.yml` is a credential store by its name; `secrets.md` and `secrets.py`
# are a document and a module.
_NEVER_STORES = tuple(f"{stem}.{ext}" for stem in ("secrets", "secret", "credentials")
                      for ext in ("yml", "yaml", "json", "toml", "ini", "txt", "env"))
_NEVER_PARTS = ("__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache")


class Refused(Exception):
    """The build or the check cannot go on; the text says why."""


def never_ships(path: str) -> str:
    """Why this path is never part of a release, or ""."""
    low = path.lower()
    name = low.rsplit("/", 1)[-1]
    if low.startswith(_NEVER_TOP) or any(("/" + d) in ("/" + low) for d in _NEVER_DIRS):
        return "local state"
    if any(low == f or low.endswith("/" + f) for f in _NEVER_FILES):
        return "this machine's own file"
    if is_secret_env_name(name):
        return "a dotenv file"
    if name in _NEVER_NAMES or name.endswith(_NEVER_SUFFIXES) or name in _NEVER_STORES:
        return "a credential or key file by its name"
    if any(part in _NEVER_PARTS for part in low.split("/")):
        return "a cache"
    return ""


def _git(root: Path, *args: str) -> bytes:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    # A replace ref makes Git answer for another object: `git replace` on HEAD
    # made a changed tree read as the commit's own.
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    p = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", str(root), *args],
                       capture_output=True, timeout=120, env=env)
    if p.returncode != 0:
        raise Refused("git " + " ".join(args[:2]) + " failed: "
                      + p.stderr.decode("utf-8", "replace").strip()[:200])
    return p.stdout


def tracked(root: Path) -> list[tuple[str, str]]:
    """(path, git mode) of every tracked file, sorted by path. Refuses a folder
    that is not the top of a Git work tree: without Git there is no reviewed
    list of what belongs in a release."""
    return [(path, mode) for path, mode, _ in _index(root)]


def _index(root: Path) -> list[tuple[str, str, str]]:
    """(path, git mode, blob id) of every entry of the index, sorted by path."""
    try:
        top = _git(root, "rev-parse", "--show-toplevel").decode("utf-8", "replace").strip()
    except (Refused, OSError, subprocess.SubprocessError) as exc:
        raise Refused(f"{root} is not a Git checkout, so there is no reviewed list of files "
                      f"to ship. Package from a clone of the repository. ({exc})") from exc
    if os.path.realpath(top) != os.path.realpath(root):
        raise Refused(f"{root} is inside the Git checkout {top}, not its top folder. "
                      "Package from the top of a clone.")
    out = []
    for row in _git(root, "ls-files", "-s", "-z").split(b"\0"):
        if not row:
            continue
        meta, _, raw = row.partition(b"\t")
        mode, oid, stage = meta.decode("ascii", "replace").split()
        try:
            path = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise Refused(f"a tracked path is not UTF-8: {raw[:80]!r}") from exc
        if stage != "0":
            raise Refused(f"{path!r} has an unresolved merge; finish the merge first")
        if mode not in ("100644", "100755"):
            raise Refused(f"{path!r} is tracked as mode {mode} (a link or a submodule); "
                          "a release holds regular files only")
        if not path.isprintable() or path.startswith("/") or "\\" in path \
                or any(part in ("", ".", "..") for part in path.split("/")):
            raise Refused(f"a tracked path cannot go into an archive as written: {path!r}")
        out.append((path, mode, oid))
    if len(out) > MAX_FILES:
        raise Refused(f"{len(out)} tracked files is more than a release may hold ({MAX_FILES})")
    if len({p.lower() for p, _, _ in out}) != len(out):
        raise Refused("two tracked paths differ only by letter case; an archive extracted on "
                      "macOS or Windows would lose one")
    return sorted(out)


def inventory(root: Path) -> list[tuple[str, str, bytes]]:
    """(path, git mode, content) of every file a release holds. Refuses a tracked
    file that is on the never-ship list, is missing, or cannot be read as a plain
    file inside the checkout."""
    rows = []
    private = [(p, never_ships(p)) for p, _ in tracked(root) if never_ships(p)]
    if private:
        listed = "; ".join(f"{p} ({why})" for p, why in private[:10])
        raise Refused("these files are tracked but must never be in a release: " + listed
                      + ". Remove them from Git (`git rm --cached`) and commit.")
    for path, mode in tracked(root):
        data = safe_read_bytes(root / path, root, max_bytes=MAX_FILE)
        if data is None:
            raise Refused(f"{path} is tracked but is missing, is a link, has a second hard "
                          f"link, or is over {MAX_FILE >> 20} MiB in the working tree")
        rows.append((path, mode, data))
    return rows


def _blob_id(data: bytes, like: str) -> str:
    """The id Git gives a blob with this content, in the repository's hash."""
    h = hashlib.sha256() if len(like) == 64 else hashlib.sha1(usedforsecurity=False)  # Git's object id
    h.update(b"blob %d\0" % len(data))
    h.update(data)
    return h.hexdigest()


def head_commit(root: Path) -> str:
    """HEAD's short id, or "" where nothing is committed."""
    try:
        return _git(root, "rev-parse", "--short", "--verify", "-q",
                    "HEAD^{commit}").decode("ascii", "replace").strip()
    except Refused:
        return ""


def tree_state(root: Path, rows) -> str:
    """"" when the files a release would hold are exactly HEAD's, or what differs.

    `git status` is not asked. It skips a file marked skip-worktree or
    assume-unchanged, so a changed tracked file read as clean, the archive held
    the changed bytes, and the manifest and a signature named the commit. Here
    each file's own bytes are hashed the way Git hashes a blob and compared with
    the commit's tree, mode included."""
    if not head_commit(root):
        return "nothing is committed"
    head = {}
    for row in _git(root, "ls-tree", "-r", "-z", "HEAD").split(b"\0"):
        if not row:
            continue
        meta, _, raw = row.partition(b"\t")
        mode, _kind, oid = meta.decode("ascii", "replace").split()
        head[raw.decode("utf-8", "replace")] = (mode, oid)
    like = next(iter(head.values()))[1] if head else "0" * 40
    differ = sorted(p for p, mode, data in rows if head.get(p) != (mode, _blob_id(data, like)))
    differ += sorted(set(head) - {p for p, _, _ in rows})
    if not differ:
        return ""
    return (f"{len(differ)} tracked file(s) differ from the commit ("
            + ", ".join(differ[:5]) + (", ..." if len(differ) > 5 else "") + ")")


def identity(rows) -> str:
    """The source identity of (path, mode, content-or-digest) rows."""
    h = hashlib.sha256()
    for path, mode, data in sorted(rows, key=lambda r: r[0]):
        digest = data if isinstance(data, str) else hashlib.sha256(data).hexdigest()
        h.update(f"{mode} {digest}  {path}\n".encode("utf-8"))
    return h.hexdigest()


def build(root: Path, name: str, out: Path) -> tuple[str, int, str]:
    """Write the archive. Returns its source identity, its file count, and what
    differs from HEAD ("" when it is exactly the commit)."""
    rows = inventory(root)
    if out.parent.is_symlink():
        raise Refused(f"{out.parent} is a link; the archive is written into a real folder")
    tmp = out.with_name(out.name + ".part")
    if os.path.lexists(tmp):
        os.unlink(tmp)
    try:
        # A new file of our own: never a link someone left at that name.
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                     0o644)
        with os.fdopen(fd, "wb") as raw, \
                zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for path, mode, data in rows:
                info = zipfile.ZipInfo(f"{name}/{path}", date_time=FIXED_DATE)
                info.create_system = 3  # Unix: the mode below is read as a Unix mode
                info.external_attr = (0o100755 if mode == "100755" else 0o100644) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(info, data)
        os.replace(tmp, out)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)
    return identity(rows), len(rows), tree_state(root, rows)


def read_back(name: str, archive) -> list[tuple[str, str, str]]:
    """(path, git mode, sha256) of every member of a built archive."""
    rows = []
    prefix = name + "/"
    with zipfile.ZipFile(archive) as z:
        infos = z.infolist()
        if len(infos) > MAX_FILES * 2:
            raise Refused(f"the archive holds {len(infos)} members")
        for info in infos:
            if info.is_dir():
                raise Refused(f"the archive holds a folder entry, {info.filename!r}; "
                              "a release is written with files only")
            if not info.filename.startswith(prefix):
                raise Refused(f"the archive holds {info.filename!r}, outside {prefix}")
            if info.file_size > MAX_FILE:
                raise Refused(f"{info.filename} is over {MAX_FILE >> 20} MiB")
            unix = info.external_attr >> 16
            if unix and (unix & 0o170000) not in (0o100000, 0):
                raise Refused(f"{info.filename} is not a regular file in the archive")
            mode = "100755" if unix & 0o111 else "100644"
            rows.append((info.filename[len(prefix):], mode,
                         hashlib.sha256(z.read(info)).hexdigest()))
    return rows


def verify(root: Path, name: str, archive: Path, expect: str | None) -> tuple[str, str]:
    """Require that the archive is exactly the tracked files. Returns its source
    identity and the SHA-256 of the bytes that were checked, so the caller can
    tell that what it signs is what was read here."""
    blob = Path(archive).read_bytes()
    have = read_back(name, io.BytesIO(blob))
    paths = [p for p, _, _ in have]
    if len(set(paths)) != len(paths):
        raise Refused("the archive holds a path more than once")
    private = [(p, never_ships(p)) for p in paths if never_ships(p)]
    if private:
        raise Refused("the archive holds files that must never be in a release: "
                      + "; ".join(f"{p} ({why})" for p, why in private[:10]))
    want = {p: (m, hashlib.sha256(d).hexdigest()) for p, m, d in inventory(root)}
    got = {p: (m, d) for p, m, d in have}
    extra = sorted(set(got) - set(want))
    missing = sorted(set(want) - set(got))
    changed = sorted(p for p in set(want) & set(got) if want[p] != got[p])
    if extra or missing or changed:
        parts = []
        for label, names in (("not tracked", extra), ("tracked but absent", missing),
                             ("different mode or content", changed)):
            if names:
                parts.append(f"{len(names)} {label} ({', '.join(names[:5])}"
                             + (", ..." if len(names) > 5 else "") + ")")
        raise Refused("the archive is not the tracked files: " + "; ".join(parts))
    ident = identity(have)
    if expect and ident != expect:
        raise Refused(f"the archive's source identity is {ident}, not the recorded {expect}")
    return ident, hashlib.sha256(blob).hexdigest()


def source_gate(root: Path, commit: str) -> str:
    """Whether this checkout holds a verified release-pass for `commit`, in words
    a manifest can carry. The release gate runs on a checkout and the packager on
    an archive; one having passed says nothing about the other."""
    from _doc_common import release_evidence_status
    state, why = release_evidence_status(root, commit)
    if state == "verified":
        return f"release-pass recorded for {commit}"
    if state == "unavailable":
        return "none recorded in this checkout"
    said = "".join(ch if ch.isprintable() else " " for ch in str(why))
    return "invalid: " + " ".join(said.split())[:120].replace('"', "'").replace("\\", "/")


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv[:1] == ["state"]:
        sp = argparse.ArgumentParser(prog="release_inventory.py state")
        sp.add_argument("--root", required=True)
        s = sp.parse_args(argv[1:])
        try:
            where = Path(s.root).resolve()
            differs = tree_state(where, inventory(where))
            print((head_commit(where) or "none") + (" dirty: " + differs if differs else " clean"))
        except Refused as exc:
            print(f"release-inventory: BLOCK — {exc}", file=sys.stderr)
            return 1
        return 0
    if argv[:1] == ["source-gate"]:
        gp = argparse.ArgumentParser(prog="release_inventory.py source-gate")
        gp.add_argument("--root", required=True)
        gp.add_argument("--commit", required=True)
        g = gp.parse_args(argv[1:])
        try:
            print(source_gate(Path(g.root).resolve(), g.commit))
        except Exception as exc:  # noqa: BLE001 - a manifest field, never a failed build
            print("not checked: " + type(exc).__name__)
        return 0
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for cmd in ("build", "verify"):
        sp = sub.add_parser(cmd)
        sp.add_argument("--root", required=True)
        sp.add_argument("--name", required=True)
        sp.add_argument("--zip", required=True)
        if cmd == "verify":
            sp.add_argument("--expect", default=None)
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    if not a.name or "/" in a.name or a.name in (".", "..") or not a.name.isprintable():
        print("release-inventory: --name must be one folder name", file=sys.stderr)
        return 2
    try:
        if a.cmd == "build":
            ident, count, differs = build(root, a.name, Path(a.zip))
            print(f"{ident} {count} " + ("dirty" if differs else "clean"))
        else:
            print(" ".join(verify(root, a.name, Path(a.zip), a.expect)))
    except Refused as exc:
        print(f"release-inventory: BLOCK — {exc}", file=sys.stderr)
        return 1
    except (OSError, zipfile.BadZipFile, subprocess.SubprocessError) as exc:
        print(f"release-inventory: BLOCK — {type(exc).__name__}: {str(exc)[:200]}",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
