#!/usr/bin/env python3
"""Re-run each lesson's evidence and move `last_confirmed` — `./manage.sh lessons confirm`.

    ./manage.sh lessons confirm               # every lesson behind VERSION
    ./manage.sh lessons confirm L07 L22       # those lessons only
    ./manage.sh lessons confirm --skip-gates  # leave gate lessons as they are

check_lessons warns when a lesson's `last_confirmed` is three or more releases
behind VERSION, and tells the reader to re-run its evidence. Nothing did. By
v3.15.7 the warning fired for 61 of the kit's 65 lessons on every run, and a
warning that fires for nearly every line is one nobody reads. This runs the
evidence:

  tests/<file>.py::<name>         pytest on that node: a case of it passed and none failed
  evals::<t_function>             the eval runner's record for that task says `ok`
  gate::scripts/check_<name>.py   the validator, run here with no arguments, exits 0
  gate::scripts/prove_guards.py   the guard prover, the same way

and writes VERSION into `last_confirmed` for each lesson whose evidence passed.
A lesson whose evidence failed, was skipped, or did not run keeps its version
and is named with the reason: a skipped test is not evidence. Only that one
value changes in the file; every other byte stays as it was. A line that is no
longer the lesson that was checked, because the file changed while the evidence
ran, is left alone and named.

What a confirmation says: the evidence ran and passed in this tree, on this
host, at this version. It does not say the rule is still the right rule, or
that the test or the validator checks that rule. Those are a reader's
judgement, made when the lesson and its evidence are reviewed, and
`superseded_by` is where a changed judgement goes.

What is run, and what is not. Everything this runs is already in the
repository: a test under tests/, the eval runner, a validator under scripts/.
A reference of any other shape is refused, a gate that is not a validator by
name is refused (a hook exits 0 on no input and would confirm anything), and
nothing is given an argument taken from the lessons file. The tests run the way
`./manage.sh check` runs them, in this tree and with the caller's environment,
so a test is as trusted here as it is there.

Where a test's verdict comes from. Each test file is run in a process of its
own, and what each test did is taken from pytest's own report objects, written
to a file outside the repository (`prove_guards._REPORTER`). Nothing a test
prints is read: a test that printed a closing summary of its own, at exit, was
once read as passed. Only the tests that were asked for are read from a run, so
a test cannot report on a test in another file. What is left is what cannot be
taken away. The code in a test file runs in the process that reports on that
file, so a file written to reach into the reporter can change the verdict of
its own tests, which its author could also do by editing them. And the
separate processes stop a test from reporting on other files within one run,
not from leaving something behind: a file in the tree, or a process of its
own that outlives it, as any test can under `./manage.sh check`. The tests
are as trusted here as they are there.

Each child runs in its own process group with no terminal to read, and the
group is killed on a timeout. A run started by a piece of this run's own
evidence, on the same repository, is refused: evidence that starts the
confirmer again has no end.

Exit codes: 0 every selected lesson is confirmed (or none was behind) | 1 a
lesson was not confirmed, or the lessons file has a finding | 2 usage /
environment error.
"""
from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _doc_common import repo_root, safe_atomic_write, safe_read_bytes, safe_read_text  # noqa: E402
from check_lessons import _VERSION, LESSONS, _vtuple, check  # noqa: E402
from prove_guards import _path_with_tree_tools, pytest_command, read_report  # noqa: E402

_EVALS = "scripts/run_substrate_evals.py"
_RUNNING = "SUBSTRATE_LESSONS_CONFIRMING"
_REFUSED = "not a reference this command will run"

# What may be run. A reference is read from a file an agent can write, so its
# shape is checked here and not taken from the validator that accepted it.
_TEST_REF = re.compile(r"tests/[A-Za-z0-9_][A-Za-z0-9_/]*\.py::[A-Za-z_][A-Za-z0-9_]*")
_EVAL_REF = re.compile(r"evals::(t_[A-Za-z0-9_]+)")
_GATE_REF = re.compile(r"gate::(scripts/(?:check_[A-Za-z0-9_]+|prove_guards)\.py)")
_CONFIRMED_FIELD = re.compile(r'("last_confirmed":\s*")[^"\\]*(")')


def _seconds(name: str, default: int) -> int:
    """A timeout from the environment; a value that is not a positive whole
    number is the default, not a traceback."""
    try:
        n = int(os.environ.get(name, ""))
    except ValueError:
        return default
    return n if n > 0 else default


_TIMEOUT = _seconds("SUBSTRATE_LESSONS_TIMEOUT", 1800)
_GATE_TIMEOUT = _seconds("SUBSTRATE_LESSONS_GATE_TIMEOUT", 7200)


def _env(root: Path) -> dict[str, str]:
    """The caller's environment without the variables that point a test at
    another repository, asking the tests to write no bytecode into this one (a
    child run with -I ignores the environment; it is given -B), and with the
    tree's own tools findable: a test that skips for want of a linter the tree
    carries has not run, and a test that has not run confirms nothing. It also
    says which repository is being confirmed, so a child cannot start again."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("CLAUDE_PROJECT_DIR", "SUBSTRATE_PROJECT_DIR", "PYTEST_ADDOPTS")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PATH"] = _path_with_tree_tools(root, env.get("PATH", ""))
    env[_RUNNING] = os.path.realpath(root)
    return env


def _kill_group(proc: subprocess.Popen) -> None:
    """Stop the child's whole group, then kill it. Stopping first means a parent
    in the group cannot start anything between its child's death and its own."""
    try:
        pgid = os.getpgid(proc.pid)
        if pgid != proc.pid:    # not a group of its own: killing it would kill this run too
            raise ProcessLookupError
        os.killpg(pgid, signal.SIGSTOP)
        os.killpg(pgid, signal.SIGKILL)
    except Exception:       # no process groups on this host, or the child is gone
        proc.kill()


def _run(cmd: list[str], root: Path, timeout: int) -> tuple[int, str, str]:
    """One child, in its own process group, reading from nowhere. A hook given
    an open stdin waits on it; a gate that started children of its own would
    leave them running after a timeout that killed only the gate."""
    try:
        proc = subprocess.Popen(cmd, cwd=root, env=_env(root), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                encoding="utf-8", errors="replace", start_new_session=True)
    except OSError as e:
        return 126, "", f"could not be started ({e})"
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        try:        # a descendant that left the group can still hold the pipe open
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        return 124, "", f"timed out after {timeout}s"
    return proc.returncode, out, err


def _last_line(text: str, limit: int = 160) -> str:
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    return lines[-1][:limit] if lines else "no output"


def _pytest(root: Path, nodes: list[str]) -> tuple[int, dict[str, dict] | None, str]:
    """pytest on `nodes`: its exit code, what each test did (None when the run
    left no report), and the last line it printed, for a message."""
    with tempfile.TemporaryDirectory(prefix="substrate-seen.") as td:
        seen_file = os.path.join(td, "seen.json")
        rc, out, err = _run(pytest_command(seen_file, ["-q", "-p", "no:randomly", "-p",
                                                       "no:cacheprovider", *nodes]),
                            root, _TIMEOUT)
        return rc, read_report(seen_file), _last_line(out or err)


def _node_verdicts(nodes: list[str], seen: dict[str, dict]) -> dict[str, tuple[bool, str]]:
    """Each requested node's verdict from what pytest reported. A parametrized
    test reports once per case, all under the node's name. Only `nodes` are
    read: what a run says about any other test is not asked for."""
    passed: dict[str, int] = {}
    failed: dict[str, int] = {}
    for nodeid, rec in seen.items():
        base = nodeid.split("[", 1)[0]
        passed[base] = passed.get(base, 0) + rec["passed"]
        failed[base] = failed.get(base, 0) + rec["failed"]
    verdicts = {}
    for node in nodes:
        if failed.get(node):
            verdicts[node] = (False, f"{failed[node]} case(s) of it failed")
        elif passed.get(node):
            verdicts[node] = (True, f"{passed[node]} case(s) passed")
        else:
            verdicts[node] = (False, "no case of it ran and passed (skipped, or not collected)")
    return verdicts


def _by_file(nodes: list[str]) -> list[list[str]]:
    """The nodes grouped by test file, one group per pytest process."""
    groups: dict[str, list[str]] = {}
    for node in nodes:
        groups.setdefault(node.split("::", 1)[0], []).append(node)
    return list(groups.values())


def run_tests(root: Path, nodes: list[str]) -> dict[str, tuple[bool, str]]:
    verdicts: dict[str, tuple[bool, str]] = {}
    for group in _by_file(nodes):
        rc, seen, _last = _pytest(root, group)
        if rc in (0, 1) and seen is not None:
            verdicts.update(_node_verdicts(group, seen))
            continue
        # Anything else (a node pytest cannot find, a collection error, a
        # timeout, a run that left no report) is about the run, not about each
        # test: one bad node must not unconfirm the rest of its file, so each
        # is run alone and judged on its own run.
        for node in group:
            rc, seen, last = _pytest(root, [node])
            if rc in (0, 1) and seen is not None:
                verdicts[node] = _node_verdicts([node], seen)[node]
            elif rc in (0, 1):
                verdicts[node] = (False, f"the run left no report of what the test did "
                                         f"(exit {rc})")
            else:
                verdicts[node] = (False, f"pytest exit {rc}, not a test result: {last}")
    return verdicts


def eval_task_ids(source: str) -> dict[str, str]:
    """Function name -> task id, read from the runner's TASKS table as text. The
    two differ for some tasks, and importing the runner to ask it would run it."""
    names: dict[str, str] = {}
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return names
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AugAssign):
            targets, value = [node.target], node.value
        else:
            continue
        if not any(isinstance(t, ast.Name) and t.id == "TASKS" for t in targets) \
                or not isinstance(value, ast.List):
            continue
        for row in value.elts:
            if isinstance(row, ast.Tuple) and len(row.elts) >= 4 \
                    and isinstance(row.elts[0], ast.Constant) \
                    and isinstance(row.elts[0].value, str) and isinstance(row.elts[3], ast.Name):
                names[row.elts[3].id] = row.elts[0].value
    return names


def run_evals(root: Path, fns: list[str]) -> dict[str, tuple[bool, str]]:
    ids = eval_task_ids(safe_read_text(root / _EVALS, root, max_bytes=16 << 20) or "")
    rc, out, err = _run([sys.executable, "-I", "-B", _EVALS, "--json", "--no-trace"], root, _TIMEOUT)
    try:
        data = json.loads(out)
    except (ValueError, RecursionError):
        why = f"the eval runner printed no result (exit {rc}): {_last_line(err or out)}"
        return dict.fromkeys(fns, (False, why))
    rows = data.get("results") if isinstance(data, dict) else None
    records = {r["id"]: r for r in rows or [] if isinstance(r, dict)
               and isinstance(r.get("id"), str)}
    verdicts = {}
    for fn in fns:
        rec = records.get(ids.get(fn, ""))
        if rec is None:
            verdicts[fn] = (False, "the eval runner has no record for this task")
        elif rec.get("status") == "ok":
            verdicts[fn] = (True, "the eval record says ok")
        else:
            verdicts[fn] = (False, f"the eval record says {str(rec.get('status'))[:40]}: "
                                   f"{str(rec.get('detail'))[:120]}")
    return verdicts


def run_gates(root: Path, scripts: list[str]) -> dict[str, tuple[bool, str]]:
    verdicts = {}
    for rel in scripts:
        path = root / rel
        if path.is_symlink() or not path.is_file():
            verdicts[rel] = (False, "not a regular file in this repository")
            continue
        print(f"lessons-confirm: running {rel} ...", flush=True)
        rc, out, err = _run([sys.executable, "-I", "-B", rel], root, _GATE_TIMEOUT)
        verdicts[rel] = ((True, "exit 0") if rc == 0 else
                         (False, f"exit {rc}: {_last_line(err or out)}"))
    return verdicts


def run_evidence(root: Path, refs: list[str]) -> dict[str, tuple[bool, str]]:
    """Each evidence reference, run once: (confirmed, why)."""
    verdicts: dict[str, tuple[bool, str]] = {}
    tests, evals, gates = [], {}, {}
    for ref in refs:
        if _TEST_REF.fullmatch(ref):
            tests.append(ref)
        elif m := _EVAL_REF.fullmatch(ref):
            evals[m.group(1)] = ref
        elif m := _GATE_REF.fullmatch(ref):
            gates[m.group(1)] = ref
        elif ref.startswith("gate::"):
            verdicts[ref] = (False, f"{_REFUSED}: a gate is scripts/check_<name>.py or "
                                    "scripts/prove_guards.py")
        else:
            verdicts[ref] = (False, _REFUSED)
    if tests:
        verdicts.update(run_tests(root, tests))
    if evals:
        for fn, verdict in run_evals(root, sorted(evals)).items():
            verdicts[evals[fn]] = verdict
    if gates:
        for rel, verdict in run_gates(root, sorted(gates)).items():
            verdicts[gates[rel]] = verdict
    return verdicts


def read_lessons(root: Path) -> tuple[str | None, str]:
    """The lessons file as text, or None and why not. It is decoded strictly: a
    byte that is not UTF-8 would be replaced on the way in and written back
    changed, on a line this run was never asked to touch."""
    raw = safe_read_bytes(root / LESSONS, root, max_bytes=4 << 20)
    if raw is None:
        return None, "is linked, special, or too large"
    try:
        return raw.decode("utf-8"), ""
    except UnicodeDecodeError as e:
        return None, f"is not valid UTF-8 (byte {e.start})"


def restamp(text: str, checked: dict[int, dict], version: str) -> tuple[str, dict[int, str]]:
    """`text` with `last_confirmed` set to `version` on the lines numbered in
    `checked`, and why each line it left alone was left: `changed` when the
    line is no longer the lesson that was checked there, `form` when the one
    value cannot be changed cleanly. Lines are counted as check_lessons counts
    them."""
    out, refused = [], {}
    for n, ln in enumerate(text.splitlines(keepends=True), 1):
        want = checked.get(n)
        if want is not None:
            new, count = _CONFIRMED_FIELD.subn(rf"\g<1>{version}\g<2>", ln)
            try:
                was, now = json.loads(ln), json.loads(new)
            except (ValueError, RecursionError):
                was, now = None, 0
            if was != want:
                refused[n] = "changed"
            elif count == 1 and now == {**was, "last_confirmed": version}:
                ln = new
            else:
                refused[n] = "form"
        out.append(ln)
    return "".join(out), refused


def _write(root: Path, passed: list[dict], version: str) -> tuple[dict[int, str], str]:
    """Stamp the lessons that passed. Returns the lines left alone and why, and
    an error that stopped the write (in which case nothing was written)."""
    text, why = read_lessons(root)
    if text is None:
        return {}, f"{LESSONS} {why} now"
    checked = {d["_line"]: {k: v for k, v in d.items() if k != "_line"} for d in passed}
    new, refused = restamp(text, checked, version)
    if new != text:
        try:
            safe_atomic_write(root / LESSONS, new.encode("utf-8"), root=root,
                              tmp_prefix=".lessons.")
        except OSError as e:
            return {}, f"could not write {LESSONS} ({e})"
    return refused, ""


def confirm(root: Path, version: str, only: list[str], skip_gates: bool) -> int:
    findings, _warns, lessons = check(root, version)
    if findings:
        for f in findings:
            print(f"lessons-confirm: {f}", file=sys.stderr)
        print("lessons-confirm: fix these first; nothing was run or written", file=sys.stderr)
        return 1
    by_id = {d["id"]: d for d in lessons}
    unknown = [i for i in only if i not in by_id]
    if unknown:
        print(f"lessons-confirm: no lesson named {', '.join(unknown)}", file=sys.stderr)
        return 2
    live = [d for d in lessons if d["status"] in ("test", "gate") and d["superseded_by"] is None
            and (d["id"] in only if only else True)]
    todo = [d for d in live if _vtuple(d["last_confirmed"]) < _vtuple(version)]
    left = [d for d in todo if skip_gates and d["status"] == "gate"]
    todo = [d for d in todo if d not in left]
    if not todo:
        print(f"lessons-confirm: no lesson to confirm at {version}"
              + (f" ({len(left)} gate lesson(s) left as they are)" if left else ""))
        return 0
    refs = sorted({d["evidence"]["test"] for d in todo})
    print(f"lessons-confirm: {len(todo)} lesson(s) behind {version}, {len(refs)} piece(s) of "
          "evidence to run", flush=True)
    verdicts = run_evidence(root, refs)
    passed = [d for d in todo if verdicts[d["evidence"]["test"]][0]]
    failed = [d for d in todo if d not in passed]
    refused: dict[int, str] = {}
    if passed:
        refused, error = _write(root, passed, version)
        if error:
            print(f"lessons-confirm: {error}; nothing was changed", file=sys.stderr)
            return 2
    for d in failed:
        print(f"  NOT CONFIRMED {d['id']}  {d['evidence']['test']}: "
              f"{verdicts[d['evidence']['test']][1]}", file=sys.stderr)
    for d in passed:
        why = refused.get(d["_line"])
        if why == "changed":
            print(f"  NOT WRITTEN   {d['id']}  {LESSONS}:{d['_line']}: its evidence passed, but "
                  "the line changed while the evidence ran; run this again", file=sys.stderr)
        elif why:
            print(f"  NOT WRITTEN   {d['id']}  {LESSONS}:{d['_line']}: its evidence passed, but "
                  "the line holds `last_confirmed` in a form this will not rewrite; set it to "
                  f"{version} by hand", file=sys.stderr)
    done = len(passed) - len(refused)
    print(f"lessons-confirm: {done}/{len(todo)} lesson(s) confirmed at {version}"
          + (f"; {LESSONS} updated" if done else "")
          + (f"; {len(left)} gate lesson(s) left as they are" if left else ""))
    return 0 if done == len(todo) else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="manage.sh lessons confirm",
        description="Re-run each lesson's evidence and move last_confirmed to VERSION.")
    ap.add_argument("ids", nargs="*", metavar="ID", help="confirm only these lessons (L07 ...)")
    ap.add_argument("--skip-gates", action="store_true",
                    help="leave gate lessons as they are (a gate can take long to run)")
    a = ap.parse_args(argv)
    root = repo_root()
    if os.environ.get(_RUNNING) == os.path.realpath(root):
        print("lessons-confirm: a run is already confirming this repository and a piece of its "
              "evidence started another; refusing, since that has no end", file=sys.stderr)
        return 2
    path = root / LESSONS
    if not path.exists() and not path.is_symlink():
        print(f"lessons-confirm: no {LESSONS} (nothing to confirm)")
        return 0
    text, why = read_lessons(root)
    if text is None:
        print(f"lessons-confirm: {LESSONS} {why} — refusing; nothing was run or written",
              file=sys.stderr)
        return 1
    version = (safe_read_text(root / "VERSION", root, max_bytes=64) or "").strip()
    if not (_VERSION.match(version) and version.isascii()):   # \d matches other scripts' digits
        print("lessons-confirm: VERSION is missing or is not a version like 3.9.0, so there "
              "is nothing to write into last_confirmed", file=sys.stderr)
        return 2
    if importlib.util.find_spec("pytest") is None:
        print(f"lessons-confirm: pytest is not installed for {sys.executable} — run "
              "`./manage.sh setup` (the substrate venv carries it)", file=sys.stderr)
        return 2
    return confirm(root, version, a.ids, a.skip_gates)


if __name__ == "__main__":
    sys.exit(main())
