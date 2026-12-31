#!/usr/bin/env python3
"""Write .substrate/install.json — the provenance + drift baseline the upgrade engine
reads (v3.7.14, installer/upgrade Phase 1b).

Records: the kit version/commit/source this repo was installed or upgraded from, the FULL
bootstrap answer set (profile/lang/runner/ui/workflow/sandbox/remote — ui+workflow are NOT
in .substrate/config, so a faithful re-render on upgrade needs them here), a SHA-256 of every
file the kit wrote, as it wrote it (the drift baseline: an upgrade refuses to overwrite a machinery
file whose local hash no longer matches, unless --force), and a timestamp.

Called by bootstrap.sh at install and by substrate_upgrade.py after applying an upgrade.
Read-only w.r.t. everything except .substrate/install.json. Stdlib only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# v3.8.43 (round-26): shared guarded file-IO helpers. Fallbacks fail CLOSED —
# a reader yields None (no usable content) and a writer RAISES; neither
# degrades to an unguarded operation.

try:
    from _doc_common import refuse_linked_leaf as _refuse_linked_leaf
    from _doc_common import safe_atomic_write as _safe_atomic_write
    from _doc_common import safe_read_bytes as _safe_read_bytes
    from _doc_common import safe_read_text as _safe_read_text
except Exception:  # pragma: no cover - stripped install
    def _safe_read_text(path, root=None, max_bytes=None, tail_bytes=None):
        return None

    def _safe_read_bytes(path, root=None, max_bytes=None, tail_bytes=None):
        return None

    def _refuse_linked_leaf(path):
        return "guard unavailable"

    def _safe_atomic_write(*a, **k):
        raise OSError("safe_atomic_write unavailable — refusing an unguarded write")
try:
    from _substrate_surfaces import (
        COVERAGE_SKIP_PARTS, OPTIONAL_DIRS, OPTIONAL_FILES, OWNED_DIRS, OWNED_FILES,
    )
except Exception:  # fail-soft: a baseline is a safety aid, not a gate
    # Keep this fallback in exact parity with the install-owned inventory in
    # _substrate_surfaces.py. It deliberately does NOT include governed
    # project-authored knowledge directories, which are CODEOWNER-reviewed
    # context but not substrate provenance/drift baseline.
    OWNED_DIRS = ["scripts", "tests", ".claude", ".codex", ".agents",
                  "docs/decisions", "docs/blind-spot-checklists", "docs/templates",
                  ".github/hooks", ".github/instructions", ".github/workflows"]
    OWNED_FILES = ["AGENTS.md", "CLAUDE.md", "DESIGN.md", "AGENT_BUS.md", "manage.sh",
                   "bootstrap.sh", "agentsync.sh", "package_release.sh", "kit-update.sh", "pytest.ini",
                   ".pre-commit-config.yaml", ".gitattributes", ".gitignore",
                   ".github/copilot-instructions.md", ".github/dependabot.yml",
                   ".substrate/config", ".substrate/required_profile",
                   "docs/HISTORY.md", "docs/REJECTED.md", "docs/README.md",
                   "docs/ARCHITECTURE.md", "docs/INTENT.md",
                   "docs/knowledge/00_substrate.md", "docs/knowledge/_template.md"]
    OPTIONAL_FILES = [".mcp.json", ".substrate/trust/minisign.pub",
                      ".substrate/trust/sigstore_identity.json", ".substrate/install.json"]
    OPTIONAL_DIRS = [".github/skills", "docs/postmortems", "design-system", "templates"]
    COVERAGE_SKIP_PARTS = {"__pycache__", "venv", "node_modules", ".pytest_cache",
                           ".ruff_cache", ".mypy_cache", ".DS_Store"}


def owned_files(root: Path) -> list[str]:
    """Every substrate-owned file present under root (repo-relative, sorted)."""
    out: set[str] = set()
    # v3.9.1: a registered linked worktree nested under root (the Claude app's
    # .claude/worktrees/<name>) is another tree. Hashing it made the install baseline
    # vouch for a session's scratch copy (288 of 470 entries in one consumer).
    from _substrate_surfaces import nested_worktrees, under
    trees = nested_worktrees(root)
    for f in OWNED_FILES + OPTIONAL_FILES:
        if (root / f).is_file():
            out.add(f)
    for d in OWNED_DIRS + OPTIONAL_DIRS:
        base = root / d
        if not base.is_dir():
            continue
        for p in base.rglob("*"):
            inside = p.relative_to(root)        # a project may itself be in a folder called `venv`
            if p.is_file() and not any(part in COVERAGE_SKIP_PARTS for part in inside.parts):
                rel = str(inside).replace("\\", "/")
                if trees and under(rel, trees):
                    continue
                out.add(rel)
    return sorted(out)


# install.json must NOT be part of its own baseline: it records the hash map, so hashing
# it would embed a hash-of-itself that can never match after the file is rewritten — every
# subsequent upgrade would then false-report .substrate/install.json as "locally modified"
# (v3.7.16 P1). It stays a governed/owned surface; it is just excluded from the DRIFT baseline.
# v3.9.1: tests/conftest_project.py is the PROJECT's fixture file, loaded by the
# substrate-owned tests/conftest.py. It is inventoried (tests/ is owned) but never
# hashed: editing a project's own fixtures is not drift.
# v3.15.2: `.gitignore`, `.gitattributes` and `.claude/settings.local.json` are
# never overwritten by a render (the first two are appended to, the third is the
# machine's own and only merged into), and each changes in ordinary use. Hashing
# them made the next upgrade refuse on a line a person added or a permission
# Claude Code saved. substrate_upgrade.NEVER_OVERWRITTEN holds the same names.
_BASELINE_EXCLUDE = {".substrate/install.json", "tests/conftest_project.py",
                     ".gitignore", ".gitattributes", ".claude/settings.local.json",
                     ".substrate/.installing"}      # there only while the installer runs


def _plain_names(names) -> set[str]:
    """The names that are a plain path inside the project."""
    out = set()
    for rel in names if isinstance(names, (list, tuple, set, dict)) else []:
        if isinstance(rel, str) and rel and not rel.startswith("/") and not any(c in rel for c in "\\\n\0") \
                and not any(p in ("", ".", "..") for p in rel.split("/")):
            out.add(rel)
    return out


def valid_project_files(root: Path, names) -> list[str]:
    """The names that may stand in `project_files`: a file that is here, by a
    plain path inside the project, and never a reserved one. The record is a
    file an agent can write, and a name in it is a file an upgrade will not
    restore: scripts/, manage.sh and .substrate/ cannot be claimed."""
    return sorted(
        rel for rel in _plain_names(names)
        if rel.split("/")[0] not in ("scripts", ".substrate", ".git") and rel != "manage.sh"
        and (root / rel).is_file() and not (root / rel).is_symlink())


def read_record(root: Path) -> dict:
    """The record already here, or {} when there is none that can be read."""
    try:
        data = json.loads(_safe_read_text(root / ".substrate" / "install.json", root,
                                          max_bytes=8 << 20) or "null")
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) and isinstance(data.get("owned_file_sha256"), dict) else {}


def _hashes(root: Path, names) -> dict[str, str]:
    result: dict[str, str] = {}
    for rel in names:
        # v3.8.43 (round-26): hashing THROUGH a link records the wrong bytes as
        # this repo's provenance — an outside file's hash stored as if it were
        # ours. An owned surface is never legitimately a link, so skip it here
        # (the harness BLOCKs it separately) rather than attest a false hash.
        if rel in _BASELINE_EXCLUDE or _refuse_linked_leaf(root / rel) is not None:
            continue
        try:
            result[rel] = hashlib.sha256((root / rel).read_bytes()).hexdigest()
        except OSError:
            pass
    return result


def hash_owned(root: Path, project_files=()) -> dict[str, str]:
    """Every file in the kit's folders. What the record held before v3.15.10, and what it
    still holds when nobody says which files the kit wrote."""
    theirs = set(project_files)
    return _hashes(root, [rel for rel in owned_files(root) if rel not in theirs])


def _vouched(root: Path, rel: str) -> bool:
    """Whether the baseline names this file at all. The templates under .substrate/ and the
    copies in .substrate/kit-version/ are outside it, as they always were."""
    return rel not in _BASELINE_EXCLUDE and \
        (not rel.startswith(".substrate/") or rel in OWNED_FILES + OPTIONAL_FILES)


def written(root: Path, wrote, before: dict, first: bool) -> dict[str, str]:
    """The baseline (v3.15.10): the files the kit WROTE, with the hash of what it wrote.
    A file the installer skipped keeps the hash it had, or has none. The whole folders were
    hashed until then, so a project's own file was taken for the kit's and replaced by the
    next upgrade, and running the installer again made any change to a kit file "unmodified"."""
    now = _hashes(root, sorted(r for r in _plain_names(wrote) if _vouched(root, r)))
    kept = {} if first else {rel: before[rel] for rel in _plain_names(before)
                             if isinstance(before[rel], str) and rel not in now and _vouched(root, rel)
                             and (root / rel).is_file()}
    return {**kept, **now}


def _kits_scripts() -> set[str] | None:
    """What this kit has in scripts/, for every profile. None when this file is a project's
    copy, which has the project's own scripts beside it."""
    kit = Path(__file__).resolve().parent.parent
    if not (kit / "templates" / "manage.sh.template").is_file() or not (kit / "extras").is_dir():
        return None
    return {f"scripts/{p.name}" for d in ("scripts", "extras") for p in (kit / d).iterdir() if p.is_file()}


def _kit_versions(root: Path, project_files) -> dict[str, str]:
    out = {}
    for rel in project_files:
        data = _safe_read_bytes(root / ".substrate" / "kit-version" / rel, root, max_bytes=8 << 20)
        if data is not None:
            out[rel] = hashlib.sha256(data).hexdigest()
    return out


def build(root: Path, version: str, commit: str, source: str, answers: dict,
          installed_at: str, project_files=None, wrote=None, how: str = "",
          unsettled: bool = False) -> dict:
    """`wrote` names what the kit wrote in this run, and `how` which run it was: "first"
    install, "full" render over an install, or "" for one that skips what is there."""
    old = read_record(root)
    if project_files is None and isinstance(old.get("project_files"), list):
        project_files = valid_project_files(root, old["project_files"])
        unsettled = bool(old.get("project_files_unsettled"))
    precise = old.get("schema") == 2
    if wrote is None and precise:        # nothing written: nothing to hash again
        owned = {r: h for r, h in old["owned_file_sha256"].items() if (root / r).is_file()}
    elif wrote is None:
        owned = hash_owned(root, project_files or ())
    else:
        before = old.get("owned_file_sha256", {})
        if how == "full" and not precise:    # an older baseline names the project's files too
            before = {r: h for r, h in before.items() if isinstance(r, str) and r.startswith("scripts/")}
        owned = written(root, wrote, before, how == "first")
        precise = bool(how) or precise
    # What the kit wrote is the kit's; of the rest, what is the project's has no hash here.
    wrote_now = set(wrote or ())
    owned = {r: h for r, h in owned.items() if r in wrote_now or r not in (project_files or ())}
    # A script the kit does not have is the project's too (v3.15.11). Hashed, a change to it was
    # a change to the kit, and a later kit's script of that name replaced it without a word.
    kits = _kits_scripts()
    if kits is not None:
        owned = {r: h for r, h in owned.items() if not r.startswith("scripts/") or r in kits}
    data = {
        # 2: `owned_file_sha256` names what the kit wrote and nothing else (v3.15.10).
        "schema": 2 if precise else 1,
        "kit_version": version,
        "kit_commit": commit,
        "source": source,
        "answers": answers,
        "owned_file_sha256": owned,
        "installed_at": installed_at,
    }
    if wrote is not None and not how and old.get("kit_version"):
        # Files that were here were left as they are, so this is still the older version.
        data.update({k: old[k] for k in ("kit_version", "kit_commit", "source") if k in old})
    if project_files is not None:
        # Files that were the project's before the kit (v3.15.10): not in the
        # baseline above, and never replaced by an upgrade.
        data["project_files"] = [rel for rel in project_files if rel not in owned]
        # The kit's version of each, as put beside it. A project's file that comes to
        # hold these bytes was replaced by its owner, and is the kit's from then on.
        data["kit_version_sha256"] = _kit_versions(root, data["project_files"])
        if unsettled:       # that list may be short, so the next upgrade asks Git again
            data["project_files_unsettled"] = True
    return data


def add(root: Path, paths, profile: str = "") -> dict | None:
    """The record after a command of the kit wrote `paths`, and nothing else in it changed.
    None when there is no record to add to."""
    data = read_record(root)
    if not data:
        return None
    now = _hashes(root, sorted(r for r in _plain_names(paths) if _vouched(root, r)))
    data["owned_file_sha256"].update(now)
    if isinstance(data.get("project_files"), list):
        data["project_files"] = [r for r in data["project_files"] if r not in now]
    if isinstance(data.get("kit_version_sha256"), dict):
        data["kit_version_sha256"] = {r: h for r, h in data["kit_version_sha256"].items() if r not in now}
    if profile:
        answers = data.get("answers")
        data["answers"] = {**(answers if isinstance(answers, dict) else {}), "profile": profile}
    return data


def _names_in(path: str | None) -> list[str] | None:
    """One name to a line. Split on the newline only, and undecodable bytes kept: a file
    name may hold U+2028, or bytes that are no UTF-8."""
    if path is None:
        return None
    return [n for n in os.fsdecode(Path(path).read_bytes()).split("\n") if n]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Write .substrate/install.json provenance.")
    ap.add_argument("--root", default=".")
    ap.add_argument("--version", default="")
    ap.add_argument("--commit", default="none")
    ap.add_argument("--source", default="")
    ap.add_argument("--installed-at", default="", help="ISO-8601 UTC timestamp (caller-supplied)")
    for k in ("profile", "lang", "runner", "ui", "workflow", "sandbox", "remote-governance"):
        ap.add_argument(f"--{k}", default="")
    ap.add_argument("--project-files-from", metavar="FILE", default=None,
                    help="one path per line: files that were the project's before the kit. "
                         "Without it, what the record already says is kept.")
    ap.add_argument("--unsettled", action="store_true",
                    help="that list may be short: the next upgrade asks Git again")
    ap.add_argument("--wrote-from", metavar="FILE", default=None,
                    help="one path per line: what the kit wrote in this run")
    ap.add_argument("--as-written", metavar="DIR", default=None,
                    help="what the kit wrote at paths that were changed since: their hash is recorded")
    how = ap.add_mutually_exclusive_group()
    how.add_argument("--first", dest="how", action="store_const", const="first", default="",
                     help="a first install: nothing in a record already here counts")
    how.add_argument("--full", dest="how", action="store_const", const="full",
                     help="every file of the kit was written, over an install")
    ap.add_argument("--add", action="append", metavar="PATH",
                    help="only record that a command of the kit wrote PATH (repeatable)")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    if a.add:
        data = add(root, a.add, a.profile)
        if data is None:
            print("write_install_json: no install record to add to", file=sys.stderr)
            return 1
    else:
        if not a.version or not a.installed_at:
            ap.error("--version and --installed-at are required")
        project_files = _names_in(a.project_files_from)
        if project_files is not None:
            project_files = valid_project_files(root, project_files)
        answers = {
            "profile": a.profile, "lang": a.lang, "runner": a.runner, "ui": a.ui,
            "workflow": a.workflow, "sandbox": a.sandbox,
            "remote_governance": getattr(a, "remote_governance"),
        }
        data = build(root, a.version, a.commit, a.source, answers, a.installed_at, project_files,
                     _names_in(a.wrote_from), a.how, a.unsettled)
        if a.as_written and Path(a.as_written).is_dir():
            was = Path(a.as_written)
            data["owned_file_sha256"].update(_hashes(was, [
                rel for rel in (p.relative_to(was).as_posix() for p in was.rglob("*") if p.is_file())
                if _vouched(root, rel)]))
    dest = root / ".substrate" / "install.json"
    # v3.8.25 fixed the original instance of this class HERE, with a hand-rolled
    # same-dir temp + os.replace: a plain write_text() writes THROUGH the existing
    # inode, so a HARD-LINKED install.json had its outside twin overwritten with
    # provenance while the install reported success. That reasoning was right and
    # is now the shared helper's — but this site kept its own copy for eighteen
    # versions, still resolving dest.parent as a path and chmod'ing by name.
    # v3.8.44 routes the first instance of the class through the centralized
    # primitive: component-walk descent, mode set on the temp fd, atomic replace.
    _safe_atomic_write(dest, json.dumps(data, indent=2, sort_keys=True) + "\n",
                       root=root, tmp_prefix=".install.", make_parents=True, mode=0o644)
    print(f"write_install_json: wrote {dest.relative_to(root)} "
          f"({len(data['owned_file_sha256'])} owned files, kit {data.get('kit_version')})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
