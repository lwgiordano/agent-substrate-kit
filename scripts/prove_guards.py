#!/usr/bin/env python3
"""Prove every registered guard is load-bearing — `./manage.sh prove`.

    ./manage.sh prove                 # every guard in tests/guards.json
    ./manage.sh prove --only ID ...   # a subset
    ./manage.sh prove --list
    ./manage.sh prove --jobs 4        # split the guards over 4 private copies

A regression test that still passes with its guard removed proves nothing, and
it looks identical to proof. Four audit rounds running (v3.8.54–57) the probes
that were supposed to show a guard mattered did not: a redundant guard that a
single revert could not pin, a whole-line check that a sibling kept green, a
string search satisfied by an import. Each time the check was a person
remembering to revert the guard by hand. This makes it a gate.

Each registry entry names a guard by an EXACT source snippet (`find`), the
neutralized form (`replace`), and the pytest node ids that must catch it:

    {"id": "record-verify", "file": "scripts/memory_log.py",
     "find": "...", "replace": "...", "tests": ["tests/x.py::test_y"],
     "why": "one line: what an attacker gets if this guard goes"}

An entry may also say how its tests fail when that is not on an assertion:
`"raises": ["KeyError"]` names what a mapped test raises with the guard gone,
and `"traceback": true` says the failure shows a traceback from the code under
test. See step 5.

A REDUNDANT guard — two checks that each block the attack alone — cannot be
pinned by reverting one (carry-forward 22), so an entry may give `edits`, a list
of {file, find, replace} reverted together, and must say so in `why`.

For each guard, in a PRIVATE COPY of the working tree (never the live one — an
interrupted run must not leave a guard neutralized in place):
  1. every `find` must occur EXACTLY once. Zero means the registry is stale (a
     refactor moved the guard); more than one means the snippet does not
     identify one guard. Either is a failure, not a skip.
  2. With the snippet neutralized, every edited file must still PARSE: Python
     compiles, a shell script passes `bash -n`, JSON loads, YAML loads where
     PyYAML is importable. Most tests here run a script as a subprocess, and a
     script that cannot be read fails every one of them, with the guard or
     without it. A removal that breaks its file is refused before any test
     runs (v3.15.8: one registered guard had been proven that way).
  3. The mapped tests must PASS unmodified (one baseline run for all guards):
     a test that already fails proves nothing when it fails again.
  4. With the snippet neutralized they must FAIL — pytest rc 1 with a failed
     test. rc 2/3/4/5 (collection error, internal error, usage, nothing
     collected) is NOT proof: a nonzero exit is not evidence of the failure you
     meant, and a typo'd node id is the most common way to get one.
  5. The failure must be one the registry expects (v3.15.9). Every mapped test
     that fails must fail on an assertion (`AssertionError`, or pytest's
     `Failed`), or raise an exception the entry names in `raises`; and a
     failure that shows a Python traceback from the code under test needs
     `"traceback": true`. Anything else is UNEXPLAINED and fails the run: the
     test failed, and nobody has said that this is what the guard's absence
     looks like. Three guards had been proven by a crash the removal itself
     caused: a regex left with two capture groups fewer, and a None that the
     removed line used to stop. What each test raised comes from pytest's own
     report objects, written to a file by `_REPORTER`; no output is parsed
     for it.
  6. A guard whose mapped tests were all SKIPPED here is reported as NOT RUN,
     with each skip reason: a skipped test exits 0 with the guard and without
     it, so it is neither proof nor a survival. It still fails the run.

What steps 2 and 5 do not show: a declared exception is matched by its type,
so an accident of the removal that raises the same type as the expected
failure passes. Reading the failure when the entry is written is still the
author's job; the registry now records what was read.

Exit codes: 0 every guard proven | 1 a guard survived its removal, its tests
failed for a reason the registry does not expect, none of its tests ran on
this host, a snippet is stale/ambiguous, a removal leaves a file that does not
parse, or the baseline failed | 2 usage / environment error.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _doc_common import repo_root, safe_read_bytes, safe_read_text  # noqa: E402

REGISTRY = "tests/guards.json"
_TIMEOUT = int(os.environ.get("SUBSTRATE_PROVE_TIMEOUT", "600"))
_REQUIRED = ("id", "tests", "why")
_EXC_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# How a test fails when it checks something: an assert, or pytest.fail / a
# pytest.raises that did not raise.
ASSERTS = frozenset({"AssertionError", "Failed"})
_REPORT_MAX = 64 << 20

# Runs pytest and writes what each test did to the file named first, from
# pytest's own report objects. Run with `python -c`, it starts as
# `python -m pytest` does (the current directory first on the path), and the
# file's name is taken out of the arguments before any test code is imported.
# Nothing a test prints is in the file. Used here and by confirm_lessons.
_REPORTER = r"""
import json, os, sys
sys.path[0] = os.getcwd()
out = sys.argv.pop(1)
import pytest
MARK = "Traceback (most recent call last)"


class Seen:
    def __init__(self):
        self.nodes = {}

    def rec(self, nodeid):
        return self.nodes.setdefault(nodeid, {"passed": 0, "failed": 0, "skipped": 0,
                                              "raised": [], "traceback": False})

    def pytest_runtest_logreport(self, report):
        rec = self.rec(report.nodeid)
        marked = hasattr(report, "wasxfail")
        if report.failed:
            rec["failed"] += 1
            if MARK in report.capstdout + report.capstderr:
                rec["traceback"] = True
        elif report.skipped:
            rec["skipped"] += 0 if marked else 1
        elif report.when == "call" and not marked:
            rec["passed"] += 1

    def pytest_exception_interact(self, node, call, report):
        nodeid = getattr(node, "nodeid", "")
        if call.excinfo is None or not nodeid:
            return
        rec = self.rec(nodeid)
        if call.excinfo.typename not in rec["raised"]:
            rec["raised"].append(call.excinfo.typename)
        if MARK in str(call.excinfo.value):
            rec["traceback"] = True


seen = Seen()
code = int(pytest.main(sys.argv[1:], plugins=[seen]))
with open(out + ".part", "w", encoding="utf-8") as fh:
    json.dump({"exit": code, "nodes": seen.nodes}, fh)
os.replace(out + ".part", out)
sys.exit(code)
"""


def pytest_command(report_file: str, args: list[str]) -> list[str]:
    """pytest on `args`, leaving what each test did in `report_file`."""
    return [sys.executable, "-c", _REPORTER, report_file, *args]


def read_report(path) -> dict[str, dict] | None:
    """Test id -> what it did (`passed`, `failed`, `skipped` counts, `raised`
    type names, `traceback`), or None when the run left no report to read."""
    try:
        if os.path.getsize(path) > _REPORT_MAX:
            return None
        data = json.loads(Path(path).read_bytes())
    except (OSError, ValueError, RecursionError):
        return None
    nodes = data.get("nodes") if isinstance(data, dict) else None
    if not isinstance(nodes, dict):
        return None
    seen: dict[str, dict] = {}
    for nodeid, rec in nodes.items():
        if not isinstance(rec, dict):
            return None
        counts = {k: rec.get(k) for k in ("passed", "failed", "skipped")}
        raised = rec.get("raised")
        if not all(isinstance(v, int) and not isinstance(v, bool) and v >= 0
                   for v in counts.values()) \
                or not isinstance(raised, list) or not all(isinstance(t, str) for t in raised):
            return None
        seen[str(nodeid)] = {**counts, "raised": raised, "traceback": rec.get("traceback") is True}
    return seen


def unexplained(gd: dict, seen: dict[str, dict] | None) -> str:
    """Why a guard's failed tests are not yet proof of it, or "" when they are.

    Every mapped test that failed must have failed on an assertion or raised a
    type the entry names; a traceback from the code under test must be named
    too. A test that fails some other way has not shown that the guard matters:
    it may only show that the removal broke the code."""
    if seen is None:
        return "the run left no report of what its tests raised"
    mapped = set(gd["tests"])
    failed = [rec for nodeid, rec in seen.items() if rec["failed"]
              and (nodeid in mapped or nodeid.split("[", 1)[0] in mapped)]
    if not failed:
        return "no test mapped to it is among the tests that failed"
    odd = sorted({t for rec in failed for t in rec["raised"]}
                 - ASSERTS - set(gd.get("raises", ())))
    said = []
    if any(not rec["raised"] for rec in failed):
        # pytest failed it itself: a strict xfail that passed, an outcome a plugin set
        said.append("failed without raising anything")
    if odd:
        said.append("raised " + ", ".join(odd))
    if any(rec["traceback"] for rec in failed) and gd.get("traceback") is not True:
        said.append("showed a traceback from the code under test")
    return " and ".join(said)


def unshown(gd: dict, seen: dict[str, dict] | None) -> list[str]:
    """What a proven guard's entry names and its failed tests did not show
    here. Not a failure: a test may raise one thing on one host and another
    elsewhere. It is printed, so an explanation nobody needs any more is seen."""
    mapped = set(gd["tests"])
    failed = [rec for nodeid, rec in (seen or {}).items() if rec["failed"]
              and (nodeid in mapped or nodeid.split("[", 1)[0] in mapped)]
    raised = {t for rec in failed for t in rec["raised"]}
    extra = sorted(set(gd.get("raises", ())) - raised)
    if gd.get("traceback") is True and not any(rec["traceback"] for rec in failed):
        extra.append("a traceback")
    return extra


def _edits(gd: dict) -> list[dict] | None:
    """A guard's neutralization as a list of {file, find, replace}, or None if
    malformed."""
    raw = gd.get("edits") if "edits" in gd else [
        {k: gd.get(k) for k in ("file", "find", "replace")}]
    if not isinstance(raw, list) or not raw:
        return None
    for e in raw:
        if not isinstance(e, dict) or not all(isinstance(e.get(k), str)
                                              for k in ("file", "find", "replace")):
            return None
        if not e["file"] or not e["find"] or e["find"] == e["replace"]:
            return None
        if Path(e["file"]).is_absolute() or ".." in Path(e["file"]).parts:
            return None
    return raw


def load_registry(root: Path, rel: str) -> tuple[list[dict] | None, str]:
    text = safe_read_text(root / rel, root, max_bytes=4 << 20)
    if text is None:
        return None, f"{rel} is absent or not a private regular file"
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as e:  # RecursionError: nested past the reader
        return None, f"{rel} is not valid JSON: {type(e).__name__}: {str(e)[:200]}"
    guards = data.get("guards") if isinstance(data, dict) else None
    if not isinstance(guards, list):
        return None, f'{rel} must be an object with a "guards" list'
    seen: set[str] = set()
    for i, gd in enumerate(guards):
        if not isinstance(gd, dict) or any(k not in gd for k in _REQUIRED):
            return None, f"{rel}: guard #{i} lacks one of {', '.join(_REQUIRED)}"
        if not all(isinstance(gd[k], str) and gd[k] for k in ("id", "why")) or _edits(gd) is None:
            return None, (f"{rel}: guard {gd.get('id', i)!r} needs a non-empty, repo-relative "
                          "file/find/replace (or an `edits` list of them) that changes something")
        if not isinstance(gd["tests"], list) or not gd["tests"] or \
                not all(isinstance(t, str) and "::" in t for t in gd["tests"]):
            return None, f"{rel}: guard {gd['id']!r} needs pytest node ids (file::test)"
        raises = gd.get("raises", [])
        if not isinstance(raises, list) or not all(
                isinstance(t, str) and _EXC_NAME.fullmatch(t) for t in raises) \
                or ("raises" in gd and not raises) \
                or ("traceback" in gd and not isinstance(gd["traceback"], bool)):
            return None, (f"{rel}: guard {gd['id']!r}: `raises` is a list of exception "
                          "names and `traceback` is true or false")
        if gd["id"] in seen:
            return None, f"{rel}: duplicate guard id {gd['id']!r}"
        seen.add(gd["id"])
    return guards, ""


def _removed(gd: dict, originals: dict[str, str]) -> dict[str, str]:
    """Each file a guard edits, as it reads with the guard neutralized."""
    mutated: dict[str, str] = {}
    for e in _edits(gd) or []:
        cur = mutated.get(e["file"], originals[e["file"]])
        mutated[e["file"]] = cur.replace(e["find"], e["replace"], 1)
    return mutated


_PARSED_KINDS = (".py", ".sh", ".json", ".yml", ".yaml")


def _kind(rel: str) -> str:
    """The suffix that says how a file is read, in lower case; a `.template`
    wears its target's."""
    name = rel.lower()
    return Path(name[:-len(".template")] if name.endswith(".template") else name).suffix


def _parse_error(rel: str, text: str) -> str | None:
    """Why `text` cannot be read as the kind of file `rel` names; None when it
    can, or when this has no reader for that kind. Nothing in `text` is run."""
    kind = _kind(rel)
    try:
        if kind == ".py":
            with warnings.catch_warnings():     # an odd escape is a warning, not a break
                warnings.simplefilter("ignore")
                compile(text, rel, "exec", dont_inherit=True)
        elif kind == ".json":
            json.loads(text)
        elif kind in (".yml", ".yaml"):
            try:
                import yaml
            except ImportError:
                return None
            try:
                yaml.safe_load(text)
            except yaml.YAMLError as e:
                return f"YAML: {str(e).splitlines()[0][:160]}"
        elif kind == ".sh":
            try:        # -n reads the script and runs none of it
                p = subprocess.run(["bash", "-n"], input=text, capture_output=True,
                                   text=True, timeout=60)
            except (OSError, subprocess.SubprocessError):
                return None
            if p.returncode != 0:
                return f"bash -n: {(p.stderr.strip().splitlines() or ['syntax error'])[-1][:160]}"
    except SyntaxError as e:
        return f"{type(e).__name__}: {e.msg} (line {e.lineno})"
    except (ValueError, RecursionError, MemoryError, OverflowError) as e:
        return f"{type(e).__name__}: {str(e)[:160]}"
    return None


def broken_removals(guards: list[dict], originals: dict[str, str]) -> list[str]:
    """Guards whose removal leaves a file that no longer parses.

    A file is judged only when it parses as it stands: a template that holds
    placeholders is not valid JSON or YAML before the edit either, and says
    nothing about the edit."""
    stands: dict[str, bool] = {}
    out: list[str] = []
    for gd in guards:
        for f, text in _removed(gd, originals).items():
            if _kind(f) not in _PARSED_KINDS:
                continue
            if f not in stands:
                stands[f] = _parse_error(f, originals[f]) is None
            why = _parse_error(f, text) if stands[f] else None
            if why:
                out.append(f"{gd['id']}: with the guard removed {f} no longer parses ({why}). "
                           "Its tests would fail because the file is broken, with the guard "
                           "or without it, which proves nothing about the guard — give a "
                           "`replace` that still parses")
    return out


def _forget_bytecode(copy: Path, files) -> None:
    """Remove the compiled form of each file just written.

    A .pyc is trusted while the source has the size and the whole-second mtime
    it was compiled from, and a neutralization is often the guard's own length.
    PYTHONDONTWRITEBYTECODE stops only a child that reads it: most tests here
    run a script with `python -I`, which ignores the environment and writes the
    cache. Within one second a removal then ran the original code, and the next
    guard ran the last one's removal: a false SURVIVED and a false "proven", in
    turn, on the same tree (v3.15.10)."""
    for rel in files:
        path = copy / rel
        cache = path.parent / "__pycache__"
        if path.suffix == ".py" and cache.is_dir() and not cache.is_symlink():
            for pyc in cache.glob(f"{path.stem}.*.pyc"):
                pyc.unlink(missing_ok=True)


def _tracked(root: Path) -> list[str]:
    p = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                       cwd=root, capture_output=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError("git ls-files failed: " + p.stderr.decode(errors="replace").strip())
    return [f for f in p.stdout.decode().split("\0") if f]


def make_copy(root: Path, dest: Path) -> None:
    """The working tree's tracked + unignored files, as a fresh git repo (some
    tests ask git about the tree they run in). Links are copied AS links and
    never followed, so a planted symlink cannot pull an outside file in."""
    for rel in _tracked(root):
        src, dst = root / rel, dest / rel
        if not os.path.lexists(src):
            continue                                  # deleted in the work tree
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_symlink():
            os.symlink(os.readlink(src), dst)
            continue
        if src.is_dir():
            continue                                  # a submodule/gitlink
        # The guarded reader: a hard-linked or special tracked file is refused,
        # loudly — a copy missing a file would fail the baseline for the wrong
        # reason, and an outside inode must not be read in.
        data = safe_read_bytes(src, root, max_bytes=64 << 20)
        if data is None:
            raise RuntimeError(f"refusing to copy {rel}: linked, special, or over 64 MiB")
        dst.write_bytes(data)
        os.chmod(dst, os.lstat(src).st_mode & 0o755)
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    for args in (["init", "-q"], ["add", "-A"],
                 ["-c", "user.email=prove@substrate.invalid", "-c", "user.name=prove",
                  "commit", "-qm", "prove baseline", "--no-verify"]):
        subprocess.run(["git", *args], cwd=dest, capture_output=True, timeout=120,
                       env=env, check=True)


# Where a tree keeps the tools its checks use, relative to its root.
_TOOL_DIRS = (".venv/bin", ".substrate/venv/bin")


def _path_with_tree_tools(root: Path, path: str) -> str:
    """PATH for the copy's tests: the caller's, then the proven tree's tool dirs.

    The copy holds tracked files only, so a tool that lives in the tree's own
    environment is not in it. Under `uv` that is ruff: the interpreter running
    this file has none beside it, and the copy has no `.venv`. A test that needs
    the tool then skipped in the copy, with the guard and without it, so the
    guard SURVIVED for want of a linter (found releasing v3.11.2 on a host with
    no ruff on PATH). Appended, never prepended: a name the caller's PATH already
    resolves keeps resolving to the same file."""
    extra = [str(root / d) for d in _TOOL_DIRS if os.path.isdir(root / d)]
    return os.pathsep.join(([path] if path else []) + extra)


def run_tests(copy: Path, nodes: list[str], root: Path | None = None,
              report: str = "fE") -> tuple[int, str]:
    rc, out, _seen = run_tests_seen(copy, nodes, root, report)
    return rc, out


def run_tests_seen(copy: Path, nodes: list[str], root: Path | None = None,
                   report: str = "fE") -> tuple[int, str, dict[str, dict] | None]:
    """pytest on `nodes` in `copy`: its exit code, its output, and what each
    test did (None when the run left no report)."""
    # Strip, never set: a project-dir variable naming the live repo would point
    # the copy's tests back at it, and setting it to the copy overrides the
    # temp-repo fixtures the tests build for themselves.
    env = {k: v for k, v in os.environ.items()
           if k not in ("CLAUDE_PROJECT_DIR", "SUBSTRATE_PROJECT_DIR", "PYTEST_ADDOPTS",
                        "PYTHONPYCACHEPREFIX")}
    # NO BYTECODE CACHE (and _forget_bytecode, for the children that write one anyway). A .pyc is validated by source mtime (1s resolution) and
    # size, and a neutralization is often the same length as the guard
    # (`if x < 0:` / `if False:`). Within one second the cache then served the
    # ORIGINAL code to the mutated run — a false SURVIVED — or, worse, the
    # previous guard's MUTATED code to the next run, a failure credited to the
    # wrong guard: a false "proven". Found by this file's own test flaking.
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if root is not None:
        env["PATH"] = _path_with_tree_tools(root, env.get("PATH", ""))
    with tempfile.TemporaryDirectory(prefix="substrate-seen.") as td:
        seen_file = os.path.join(td, "seen.json")
        cmd = pytest_command(seen_file, ["-q", f"-r{report}", "-p", "no:randomly", "-p",
                                         "no:cacheprovider", *nodes])
        try:
            p = subprocess.run(cmd, cwd=copy, env=env, capture_output=True, text=True,
                               timeout=_TIMEOUT)
        except subprocess.TimeoutExpired:
            return 124, "timed out", None
        return p.returncode, p.stdout + p.stderr, read_report(seen_file)


def _tail(out: str, n: int = 6) -> str:
    return "\n".join("      " + ln for ln in out.strip().splitlines()[-n:])


# Short-summary lines of a `-rfEsXp` run. They name each test that passed or was
# skipped whatever the -q level; the totals line does not survive the second -q
# that the kit's own pytest.ini adds.
_RAN_LINE = re.compile(r"^(?:PASSED|XPASS) ", re.MULTILINE)
_SKIP_LINE = re.compile(r"^SKIPPED \[(\d+)\] (.+)$", re.MULTILINE)


def _skipped(out: str) -> tuple[bool, int, list[str]]:
    """Of a run that exited 0: whether any test passed, how many were skipped, and
    why. pytest folds skips with one reason into a single `SKIPPED [n]` line.

    Found releasing v3.11.2: a guard whose only test skipped on the host exits 0
    with the guard and without it, and was reported as `its tests still PASS
    without it`. Nothing had run. `_path_with_tree_tools` removed the cause of
    that one skip; a test skipped for any other reason read the same way. Output
    that names no skip counts as a pass, which is the verdict it had before."""
    skips = _SKIP_LINE.findall(out)
    return (_RAN_LINE.search(out) is not None or not skips,
            sum(int(n) for n, _ in skips), [why for _, why in skips])


def prove(root: Path, guards: list[dict]) -> int:
    # An interpreter without pytest makes every run exit nonzero for a reason
    # that has nothing to do with any guard. Say that, as an environment error,
    # instead of reporting a baseline failure the operator would chase.
    import importlib.util
    if importlib.util.find_spec("pytest") is None:
        print(f"prove: pytest is not installed for {sys.executable} — run "
              "`./manage.sh setup` (the substrate venv carries it)", file=sys.stderr)
        return 2
    t0 = time.time()
    with tempfile.TemporaryDirectory(prefix="substrate-prove.") as td:
        copy = Path(td) / "repo"
        copy.mkdir()
        make_copy(root, copy)
        problems: list[str] = []
        originals: dict[str, str] = {}
        for gd in guards:
            for e in _edits(gd) or []:
                path = copy / e["file"]
                if path.is_symlink() or not path.is_file():
                    problems.append(f"{gd['id']}: {e['file']} is missing or not a regular file")
                    continue
                text = originals.setdefault(e["file"], path.read_text(encoding="utf-8"))
                n = text.count(e["find"])
                if n != 1:
                    problems.append(f"{gd['id']}: snippet occurs {n} times in {e['file']} — "
                                    + ("the registry is STALE (was the guard moved or renamed?)"
                                       if n == 0 else "it does not identify one guard"))
        # Only once every snippet is known to sit in its file exactly once: a
        # stale one has no removal to judge.
        problems = problems or broken_removals(guards, originals)
        if problems:
            for p in problems:
                print(f"prove: FAIL {p}", file=sys.stderr)
            return 1
        nodes = sorted({t for gd in guards for t in gd["tests"]})
        rc, out = run_tests(copy, nodes, root)
        if rc != 0:
            print(f"prove: FAIL baseline — the mapped tests do not pass on the unmodified "
                  f"tree (pytest rc {rc}), so their failing later would prove nothing:\n"
                  + _tail(out, 12), file=sys.stderr)
            return 1
        proven, survived, not_run, odd, notes = 0, [], [], [], []
        for gd in guards:
            mutated = _removed(gd, originals)
            try:
                for f, txt in mutated.items():
                    (copy / f).write_text(txt, encoding="utf-8")
                _forget_bytecode(copy, mutated)
                rc, out, seen = run_tests_seen(copy, gd["tests"], root, report="fEsXp")
            finally:
                for f in mutated:
                    (copy / f).write_text(originals[f], encoding="utf-8")
                _forget_bytecode(copy, mutated)
            passed, n_skipped, skips = _skipped(out) if rc == 0 else (True, 0, [])
            if rc == 1 and ("failed" in out or "FAILED" in out):
                why_not = unexplained(gd, seen)
                if why_not:
                    odd.append(gd["id"])
                    print(f"  UNEXPLAINED {gd['id']}: its tests failed, and not on an "
                          f"assertion alone ({why_not}).\n"
                          "      Read the failure. If that is what the guard's absence looks "
                          "like, say so in its entry (`raises`, `traceback`); if the removal "
                          f"broke the code, fix its `replace`.\n      guards against: {gd['why']}",
                          file=sys.stderr)
                else:
                    proven += 1
                    print(f"  proven   {gd['id']}")
                    extra = unshown(gd, seen)
                    if extra:
                        notes.append(f"{gd['id']} ({', '.join(extra)})")
            elif not passed:
                not_run.append(gd["id"])
                print(f"  NOT RUN  {gd['id']}: every test mapped to it was skipped here, so "
                      "nothing was proven\n" + "".join(f"      skipped: {s}\n" for s in skips)
                      + f"      guards against: {gd['why']}", file=sys.stderr)
            else:
                why = ("its tests still PASS without it" if rc == 0 else
                       f"pytest rc {rc} is not a test failure (collection/usage/timeout)")
                if skips:
                    why += f" ({n_skipped} skipped here: {'; '.join(skips)})"
                survived.append(gd["id"])
                print(f"  SURVIVED {gd['id']} — {why}\n      guards against: {gd['why']}"
                      + ("\n" + _tail(out) if rc not in (0, 1) else ""), file=sys.stderr)
    dt = time.time() - t0
    if notes:
        print(f"prove: note: {len(notes)} entr{'y names' if len(notes) == 1 else 'ies name'} a "
              "failure that the tests did not show on this host: " + "; ".join(notes),
              file=sys.stderr)
    if survived or not_run or odd:
        said = []
        if odd:
            said.append(f"{len(odd)}/{len(guards)} guard(s) failed their tests for a reason "
                        f"the registry does not expect: {', '.join(odd)}. A test that fails "
                        "because the removal broke the code is not evidence for the guard.")
        if survived:
            said.append(f"{len(survived)}/{len(guards)} guard(s) survived their own removal: "
                        f"{', '.join(survived)}. A test that passes without its guard is not "
                        "evidence for it.")
        if not_run:
            said.append(f"{len(not_run)}/{len(guards)} guard(s) could not be proven on this "
                        f"host: {', '.join(not_run)}. Every test mapped to them was skipped, "
                        "and a skipped test is not evidence either. Make them runnable here "
                        "(each skip reason is above) and run again.")
        print(f"prove: FAIL — {' '.join(said)} ({dt:.0f}s)", file=sys.stderr)
        return 1
    print(f"prove: {proven}/{len(guards)} guards proven — removing each one made its "
          f"tests fail ({dt:.0f}s)")
    return 0


def prove_in_shards(root: Path, registry: str, guards: list[dict], jobs: int) -> int:
    """The same proof over `jobs` processes, each with its own private copy and
    every jobs-th guard. The verdict is the children's exit codes: 0 when every
    one of them is 0, 2 when one could not run, else 1."""
    shards = [s for s in (guards[i::jobs] for i in range(jobs)) if s]
    t0 = time.time()
    with tempfile.TemporaryDirectory(prefix="substrate-shards.") as td:
        running = []
        for i, shard in enumerate(shards):
            log = open(Path(td) / f"{i}.log", "w+", encoding="utf-8")  # noqa: SIM115 - closed below
            running.append((log, subprocess.Popen(
                [sys.executable, "-I", str(Path(__file__).resolve()), "--registry", registry,
                 "--jobs", "1", "--only", *(g["id"] for g in shard)],
                cwd=root, stdout=log, stderr=subprocess.STDOUT)))
        codes = []
        for log, proc in running:
            codes.append(proc.wait())
            log.seek(0)
            sys.stdout.write(log.read())
            log.close()
    dt = time.time() - t0
    if any(codes):
        print(f"prove: FAIL — {sum(1 for c in codes if c)} of {len(shards)} parts did not prove "
              f"every guard they hold; each says why above ({dt:.0f}s)", file=sys.stderr)
        return 2 if 2 in codes else 1
    print(f"prove: {len(guards)}/{len(guards)} guards proven in {len(shards)} parts — removing each "
          f"one made its tests fail ({dt:.0f}s)")
    return 0


def _jobs(asked: int | None) -> int:
    """How many parts: what was asked, else SUBSTRATE_PROVE_JOBS, else half the
    processors and never more than four. Many tests here start processes of
    their own and hold time limits, so a full machine would fail them."""
    try:
        n = asked if asked is not None else int(os.environ.get("SUBSTRATE_PROVE_JOBS", ""))
    except ValueError:
        n = min(4, (os.cpu_count() or 2) // 2)
    return max(1, min(n, 32))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="prove", description=__doc__.split("\n", 1)[0])
    ap.add_argument("--registry", default=REGISTRY)
    ap.add_argument("--only", nargs="+", metavar="ID")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--jobs", type=int, default=None, metavar="N",
                    help="split the guards over N private copies (default: half the processors, at most 4)")
    a = ap.parse_args(argv)
    root = repo_root()
    guards, err = load_registry(root, a.registry)
    if guards is None:
        print(f"prove: {err}", file=sys.stderr)
        return 2
    if a.only:
        unknown = sorted(set(a.only) - {g["id"] for g in guards})
        if unknown:
            print(f"prove: unknown guard id(s): {', '.join(unknown)}", file=sys.stderr)
            return 2
        guards = [g for g in guards if g["id"] in set(a.only)]
    if a.list:
        for g in guards:
            files = ", ".join(sorted({e["file"] for e in _edits(g) or []}))
            print(f"{g['id']:<34} {files}  — {g['why']}")
        return 0
    if not guards:
        print("prove: the registry lists no guards", file=sys.stderr)
        return 2
    jobs = _jobs(a.jobs)
    try:
        if jobs > 1 and len(guards) >= 4 * jobs:
            return prove_in_shards(root, a.registry, guards, jobs)
        return prove(root, guards)
    except (OSError, RuntimeError, subprocess.SubprocessError) as e:
        print(f"prove: environment error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
