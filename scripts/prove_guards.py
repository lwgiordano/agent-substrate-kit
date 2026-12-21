#!/usr/bin/env python3
"""Prove every registered guard is load-bearing — `./manage.sh prove`.

    ./manage.sh prove                 # every guard in tests/guards.json
    ./manage.sh prove --only ID ...   # a subset
    ./manage.sh prove --list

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
  5. A guard whose mapped tests were all SKIPPED here is reported as NOT RUN,
     with each skip reason: a skipped test exits 0 with the guard and without
     it, so it is neither proof nor a survival. It still fails the run.

What step 2 does not show: a removal can leave a file that parses and still
fails for a reason of its own, such as a name that is no longer bound when the
code runs. The parse check closes the commonest wrong reason, not every one.

Exit codes: 0 every guard proven | 1 a guard survived its removal, none of its
tests ran on this host, a snippet is stale/ambiguous, a removal leaves a file
that does not parse, or the baseline failed | 2 usage / environment error.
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
    # Strip, never set: a project-dir variable naming the live repo would point
    # the copy's tests back at it, and setting it to the copy overrides the
    # temp-repo fixtures the tests build for themselves.
    env = {k: v for k, v in os.environ.items()
           if k not in ("CLAUDE_PROJECT_DIR", "SUBSTRATE_PROJECT_DIR", "PYTEST_ADDOPTS")}
    # NO BYTECODE CACHE. A .pyc is validated by source mtime (1s resolution) and
    # size, and a neutralization is often the same length as the guard
    # (`if x < 0:` / `if False:`). Within one second the cache then served the
    # ORIGINAL code to the mutated run — a false SURVIVED — or, worse, the
    # previous guard's MUTATED code to the next run, a failure credited to the
    # wrong guard: a false "proven". Found by this file's own test flaking.
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if root is not None:
        env["PATH"] = _path_with_tree_tools(root, env.get("PATH", ""))
    try:
        p = subprocess.run([sys.executable, "-m", "pytest", "-q", f"-r{report}", "-p",
                            "no:randomly", "-p", "no:cacheprovider", *nodes], cwd=copy, env=env,
                           capture_output=True, text=True, timeout=_TIMEOUT)
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    return p.returncode, p.stdout + p.stderr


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
        proven, survived, not_run = 0, [], []
        for gd in guards:
            mutated = _removed(gd, originals)
            try:
                for f, txt in mutated.items():
                    (copy / f).write_text(txt, encoding="utf-8")
                rc, out = run_tests(copy, gd["tests"], root, report="fEsXp")
            finally:
                for f in mutated:
                    (copy / f).write_text(originals[f], encoding="utf-8")
            passed, n_skipped, skips = _skipped(out) if rc == 0 else (True, 0, [])
            if rc == 1 and ("failed" in out or "FAILED" in out):
                proven += 1
                print(f"  proven   {gd['id']}")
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
    if survived or not_run:
        said = []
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="prove", description=__doc__.split("\n", 1)[0])
    ap.add_argument("--registry", default=REGISTRY)
    ap.add_argument("--only", nargs="+", metavar="ID")
    ap.add_argument("--list", action="store_true")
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
    try:
        return prove(root, guards)
    except (OSError, RuntimeError, subprocess.SubprocessError) as e:
        print(f"prove: environment error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
