"""What the session hooks, the gates and the guard prover do with input nobody
tidied for them (v3.15.10)."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / "scripts").is_dir() and (p / "manage.sh").is_file())
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))


def run(cwd: Path, *cmd: str, stdin: str = "", **more) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("GIT_", "CLAUDE_", "SUBSTRATE_")) and k != "PYTHONDONTWRITEBYTECODE"}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull, SUBSTRATE_USAGE_LOG="0",
               GIT_AUTHOR_NAME="T", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="T", GIT_COMMITTER_EMAIL="t@example.invalid", **more)
    return subprocess.run(list(cmd), cwd=cwd, env=env, input=stdin, capture_output=True,
                          text=True, timeout=120)


@pytest.fixture()
def repo(tmp_path):
    td = tmp_path / "r"
    td.mkdir()
    assert run(td, "git", "init", "-q").returncode == 0
    for name in ("a.py", "old name.txt", "gone.txt", "café.txt"):
        (td / name).write_text("line one\nline two\nline three\n")
    run(td, "git", "add", "-A")
    assert run(td, "git", "commit", "-qm", "base").returncode == 0
    return td


def script(repo: Path, name: str, *args: str, stdin: str = "", **more) -> subprocess.CompletedProcess:
    return run(repo, sys.executable, "-I", str(SCRIPTS / name), *args, stdin=stdin,
               SUBSTRATE_PROJECT_DIR=str(repo), **more)


# --- git status, read whole ------------------------------------------------------------------


def test_changed_paths_are_whole_names(repo) -> None:
    from _substrate_root import git_changed
    (repo / "a.py").write_text("x\n")
    (repo / "gone.txt").unlink()
    (repo / "café.txt").write_text("x\n")
    (repo / "new file.txt").write_text("x\n")
    assert run(repo, "git", "mv", "old name.txt", "new name.txt").returncode == 0
    assert sorted(git_changed(repo, "-uall")) == sorted([
        (" M", "a.py"), (" D", "gone.txt"), (" M", "café.txt"), ("R ", "new name.txt"),
        ("??", "new file.txt")])
    assert git_changed(repo / "not-here") is None


def test_the_handoff_keeps_the_first_changed_line_and_name(repo) -> None:
    """The output was stripped, so ` M a.py` (changed) read as `M a.py` (staged)
    and the path taken from it was `.py`."""
    import session_handoff as sh
    (repo / "a.py").write_text("x\n")
    r = script(repo, "session_handoff.py", "capture", stdin="{}")
    assert r.returncode == 0, r.stderr
    state = json.loads((repo / ".substrate/memory/tasks/current.json").read_text())
    assert state["working_tree"][0] == " M a.py"
    assert "\n M a.py\n" in (repo / "docs/CURRENT_SESSION.md").read_text()
    old = sh.ROOT
    sh.ROOT = repo
    try:
        assert "a.py" in sh._changed_paths()
    finally:
        sh.ROOT = old


@pytest.mark.parametrize("todos", ["[]", "5", '"x"', "null", '{"items": 3}'])
def test_a_todo_file_of_another_shape_does_not_stop_the_handoff(repo, todos) -> None:
    (repo / "docs").mkdir()
    (repo / "docs/.todo_state.json").write_text(todos)
    r = script(repo, "session_handoff.py", "capture", stdin="{}")
    assert r.returncode == 0 and "Traceback" not in r.stderr, r.stderr
    assert (repo / "docs/CURRENT_SESSION.md").is_file()
    assert (repo / ".substrate/memory/tasks/current.json").is_file()


@pytest.mark.parametrize("payload", ["[]", "5", '"x"', "null"])
def test_the_session_hooks_take_a_payload_that_is_no_object(repo, payload) -> None:
    for name, args in (("session_handoff.py", ["capture"]), ("session_handoff.py", ["restore"]),
                       ("todo_state_hook.py", [])):
        r = script(repo, name, *args, stdin=payload)
        assert r.returncode == 0 and "Traceback" not in r.stderr, (name, r.stderr)
    assert (repo / "docs/CURRENT_SESSION.md").is_file()


def test_a_hook_run_outside_a_project_leaves_nothing_behind(tmp_path) -> None:
    """One guard run in a plain folder made a `.substrate` there, and every folder
    below it with no repository of its own then took it for its project."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SUBSTRATE_", "CLAUDE_"))}

    def guard():
        return subprocess.run([sys.executable, "-I", str(SCRIPTS / "check_exfil_guard.py")], env=env,
                              input='{"tool_name": "Bash", "tool_input": {"command": "ls"}}',
                              cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert guard().returncode == 0 and list(tmp_path.iterdir()) == []
    (tmp_path / ".substrate").mkdir()
    assert guard().returncode == 0
    assert (tmp_path / ".substrate/usage/events.jsonl").is_file()


# --- the finish gate ------------------------------------------------------------------------------


@pytest.fixture()
def audited(repo):
    """A session with a verified self-audit recorded after the last commit."""
    head = run(repo, "git", "rev-parse", "--short", "HEAD").stdout.strip()
    mem = repo / ".substrate/memory"
    mem.mkdir(parents=True)
    (mem / "session_start.json").write_text(
        json.dumps({"head": head, "branch": "x", "ts": "2026-01-01T00:00:00+00:00"}))
    r = run(repo, sys.executable, "-I", "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); import memory_log as m; "
            "sys.exit(m.append('skill-run', {'skill': 'self-audit', 'result': 'pass', "
            "'verified': True}))", str(SCRIPTS), SUBSTRATE_PROJECT_DIR=str(repo))
    assert r.returncode == 0, r.stderr
    event = [json.loads(ln) for ln in (mem / "events.jsonl").read_text().splitlines()][-1]
    from datetime import datetime
    return repo, datetime.fromisoformat(event["ts"]).timestamp()


def warns(repo: Path) -> bool:
    r = script(repo, "completion_gate.py", stdin="{}", SUBSTRATE_COMPLETION_GATE="1")
    assert r.returncode == 0, r.stderr
    return "systemMessage" in r.stdout


@pytest.mark.parametrize("name", ["a.py", "café.txt", "a new file with spaces.txt", "日本.txt"])
def test_work_after_the_audit_is_seen_whatever_the_file_is_called(audited, name) -> None:
    repo, at = audited
    (repo / name).write_text("changed\n")
    os.utime(repo / name, (at - 5, at - 5))
    assert not warns(repo), "the audit covers it"
    os.utime(repo / name, (at + 5, at + 5))
    assert warns(repo)


def test_a_deletion_and_a_rename_after_the_audit_are_seen(audited) -> None:
    repo, at = audited
    (repo / "gone.txt").unlink()
    os.utime(repo, (at - 5, at - 5))
    assert not warns(repo), "the audit covers it"
    os.utime(repo, (at + 5, at + 5))
    assert warns(repo)
    run(repo, "git", "checkout", "-q", "--", "gone.txt")
    os.utime(repo, (at - 5, at - 5))
    assert run(repo, "git", "mv", "old name.txt", "new name.txt").returncode == 0
    os.utime(repo / "new name.txt", (at + 5, at + 5))
    assert warns(repo)


def test_a_status_git_cannot_give_is_said(audited, tmp_path) -> None:
    """`git status` failed, the gate read that as no change and said nothing."""
    repo, _at = audited
    assert not warns(repo)
    (repo / ".git/index").write_bytes(b"not an index")
    r = script(repo, "completion_gate.py", stdin="{}", SUBSTRATE_COMPLETION_GATE="1")
    assert "systemMessage" in r.stdout and "gave no answer" in r.stdout, (r.stdout, r.stderr)
    plain = tmp_path / "plain"          # no repository: nothing to ask Git about
    plain.mkdir()
    assert not warns(plain)


def test_a_name_the_locale_cannot_encode_does_not_silence_the_gate(repo, monkeypatch) -> None:
    import completion_gate as cg
    monkeypatch.setattr(cg, "ROOT", repo)
    monkeypatch.setattr(cg, "_git_changed", lambda *_a, **_k: [("??", "bad\0name")])
    changed, cutoff = cg._work_happened()
    assert changed and cutoff is not None


# --- the release gate --------------------------------------------------------------------------------


def gate_block(repo: Path, profile: str, runner: str) -> subprocess.CompletedProcess:
    """The gate's own memory block, run with a stand-in for its validator runner."""
    src = (SCRIPTS / "release_gate.sh").read_text(encoding="utf-8")
    block = src[src.index("_MEMORY_IN_RELEASE=0"):src.index('if [ "$SUBSTRATE_LANG" = "python" ]; then')]
    return run(repo, "bash", "-c", f"set -euo pipefail\nSUBSTRATE_PROFILE={profile}\n{runner}\n{block}\n"
                                   'echo "in release: $_MEMORY_IN_RELEASE"')


def test_a_strict_release_with_no_memory_log_is_refused(repo) -> None:
    """The log is Git-ignored, so deleting it leaves nothing to see, and the gate
    skipped every check that would have noticed."""
    real = f'run_py(){{ "{sys.executable}" -I "$@"; }}'
    shutil.copytree(SCRIPTS, repo / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    r = gate_block(repo, "strict", real)
    assert r.returncode != 0 and "NO ANCHOR" in r.stdout + r.stderr, r.stdout + r.stderr
    r = gate_block(repo, "standard", real)
    assert r.returncode == 0 and "in release: 0" in r.stdout, r.stderr


def test_the_gate_runs_a_validator_once_and_shows_what_it_said(repo) -> None:
    src = (SCRIPTS / "release_gate.sh").read_text(encoding="utf-8")
    start = src.index("run_py(){")
    body = src[start:src.index("; }\n", start) + 4] if src[start:].split("\n", 1)[0].endswith("; }") \
        else src[start:src.index('"$@"; }\n', start) + len('"$@"; }\n')]
    (repo / "v.py").write_text("import sys\nopen('runs', 'a').write('x')\nprint('why it failed', file=sys.stderr)\n"
                               "sys.exit(3)\n")
    r = run(repo, "bash", "-c", f"set -u\nSUBVENV=.none\nRUN=()\n{body}\nrun_py v.py")
    assert r.returncode == 3 and "why it failed" in r.stderr
    assert (repo / "runs").read_text() == "x"


# --- manage.sh -------------------------------------------------------------------------------------------


def manage_in(folder: Path, rel: str) -> None:
    if not (ROOT / rel).is_file():
        pytest.skip(f"no {rel} here")
    (folder / "scripts").mkdir()
    shutil.copy(SCRIPTS / "_substrate_config.sh", folder / "scripts")
    (folder / "manage.sh").write_text((ROOT / rel).read_text())


@pytest.mark.parametrize("rel", ["manage.sh", "templates/manage.sh.template"])
def test_a_mistyped_command_is_an_error_and_help_is_not(tmp_path, rel) -> None:
    manage_in(tmp_path, rel)
    r = run(tmp_path, "bash", "manage.sh", "chekc")
    assert (r.returncode, r.stdout) == (2, "")
    assert r.stderr.startswith("manage.sh: no command named 'chekc'\n") and "doctor" in r.stderr
    for ok in ([], ["help"], ["--help"], ["-h"]):
        r = run(tmp_path, "bash", "manage.sh", *ok)
        assert (r.returncode, r.stderr) == (0, "") and "doctor" in r.stdout, ok


@pytest.mark.parametrize("rel", ["manage.sh", "templates/manage.sh.template"])
def test_enable_security_check_runs_the_scanners(tmp_path, rel) -> None:
    """`exec` of a shell function: "run_py_system: not found", exit 127."""
    manage_in(tmp_path, rel)
    (tmp_path / "scripts/run_security_scanners.py").write_text(
        "import sys\nprint('scanned', sys.argv[1:])\nsys.exit(7)\n")
    r = run(tmp_path, "bash", "manage.sh", "enable", "security", "--check")
    assert (r.returncode, r.stdout) == (7, "scanned ['--scan']\n"), r.stderr


@pytest.mark.parametrize("rel", ["manage.sh", "templates/manage.sh.template"])
def test_check_before_setup_says_so_in_one_line(tmp_path, rel) -> None:
    manage_in(tmp_path, rel)
    r = run(tmp_path, "bash", "manage.sh", "check")
    assert r.returncode == 1 and "substrate venv missing" in r.stderr and "manage.sh setup" in r.stderr


# --- the frozen-files workflow -------------------------------------------------------------------------------


def test_a_comparison_git_cannot_make_is_not_an_empty_one(repo) -> None:
    tpl = ROOT / "workflows/trusted-base-audit.yml.template"
    if not tpl.is_file():
        pytest.skip("no workflow template here")
    text = tpl.read_text()
    listed = text.index('TRUSTED="scripts')
    block = text[text.index("\n", listed):text.index('if [ -n "$changed" ]')]
    body = f'set -eo pipefail\nTRUSTED="scripts manage.sh"\n{block}\necho "changed=[$changed]"'
    r = run(repo, "bash", "-c", body, BASE_REF="main")
    assert r.returncode == 1 and "::error::cannot compare this branch" in r.stdout
    run(repo, "git", "update-ref", "refs/remotes/origin/main", "HEAD")
    assert run(repo, "bash", "-c", body, BASE_REF="main").stdout == "changed=[]\n"
    (repo / "scripts").mkdir()
    for name in ("harness_patterns.json", "x.py"):
        (repo / "scripts" / name).write_text("1\n")
    run(repo, "git", "add", "-A")
    run(repo, "git", "commit", "-qm", "c")
    assert run(repo, "bash", "-c", body, BASE_REF="main").stdout == "changed=[scripts/x.py]\n"


# --- HISTORY with its header and no entry --------------------------------------------------------------------------


def test_a_history_with_only_its_own_header_has_no_entries_yet(repo) -> None:
    from append_history import HISTORY_HEADER
    (repo / "docs").mkdir()
    shutil.copytree(SCRIPTS, repo / "scripts", ignore=shutil.ignore_patterns("__pycache__"))

    def check():      # as on a person's machine: in CI it asks for a base branch first
        return run(repo, "env", "-u", "GITHUB_ACTIONS", sys.executable, "-I",
                   "scripts/check_history_sha.py")
    (repo / "docs/HISTORY.md").write_text(HISTORY_HEADER)
    r = check()
    assert r.returncode == 0 and "no entries yet" in r.stdout, r.stdout + r.stderr
    (repo / "docs/HISTORY.md").write_text(HISTORY_HEADER + "an entry\nwith a header\nthat drifted\n")
    assert check().returncode == 1


# --- the prover ----------------------------------------------------------------------------------------------------------


@pytest.fixture()
def provable(tmp_path):
    """Three guards in one script of one length, and tests that run it with `-I`,
    as most of the kit's do: that child ignores PYTHONDONTWRITEBYTECODE."""
    td = tmp_path / "proof"
    (td / "scripts").mkdir(parents=True)
    (td / "tests").mkdir()
    for name in ("prove_guards.py", "_doc_common.py", "_substrate_root.py"):
        shutil.copy(SCRIPTS / name, td / "scripts" / name)
    (td / "scripts/m.py").write_text(
        "def check(x):\n    if x > 9:\n        return 'big'\n    if x < 0:\n        return 'neg'\n"
        "    if x is 7:\n        return 'ok'\n    return 'ok'\n".replace("is 7", "== 7"))
    (td / "scripts/cli.py").write_text(
        "import sys, pathlib\nsys.path.insert(0, str(pathlib.Path(__file__).parent))\nimport m\n"
        "print(m.check(int(sys.argv[1])))\n")
    (td / "tests/test_m.py").write_text(
        "import subprocess, sys\n\ndef say(x):\n"
        "    return subprocess.run([sys.executable, '-I', 'scripts/cli.py', x], capture_output=True, text=True).stdout\n\n"
        "def test_big():\n    assert say('10') == 'big\\n'\n\n"
        "def test_neg():\n    assert say('-1') == 'neg\\n'\n\n"
        "def test_seven():\n    assert say('7') == 'ok\\n'\n")

    def guard(gid, find, replace, test):
        assert len(find) == len(replace), "the same length is the case under test"
        return {"id": gid, "file": "scripts/m.py", "find": find, "replace": replace,
                "tests": [f"tests/test_m.py::{test}"], "why": gid}
    guards = [guard("big", "if x > 9:", "if x > x:", "test_big"),
              guard("neg", "if x < 0:", "if x < x:", "test_neg"),
              guard("idle", "if x == 7:", "if x != x:", "test_seven")]
    (td / "tests/guards.json").write_text(json.dumps({"guards": guards}))
    run(td, "git", "init", "-q")
    run(td, "git", "add", "-A")
    return td


def test_a_removal_is_judged_on_its_own_code_and_not_on_a_cached_one(provable) -> None:
    """Written within one second at one length, the file's .pyc still matched it:
    a removal ran the original, and the next guard ran the last one's removal."""
    r = run(provable, sys.executable, "-I", "scripts/prove_guards.py", "--jobs", "1")
    assert r.returncode == 1, r.stdout + r.stderr
    said = r.stdout + r.stderr
    survived = [ln for ln in said.splitlines() if "SURVIVED" in ln]
    assert len(survived) == 1 and "idle" in survived[0], said


def test_the_bytecode_of_a_written_file_goes_and_no_other(tmp_path) -> None:
    import prove_guards as pg
    cache = tmp_path / "scripts/__pycache__"
    cache.mkdir(parents=True)
    for name in ("m.cpython-312.pyc", "m.cpython-312.opt-1.pyc", "m2.cpython-312.pyc", "other.cpython-312.pyc"):
        (cache / name).write_bytes(b"x")
    pg._forget_bytecode(tmp_path, ["scripts/m.py", "scripts/run.sh", "nowhere/x.py"])
    assert sorted(p.name for p in cache.iterdir()) == ["m2.cpython-312.pyc", "other.cpython-312.pyc"]


def test_no_run_of_the_prover_starts_beside_bytecode_of_a_file_it_wrote(provable, monkeypatch) -> None:
    """The same without the clock: each run leaves a cache behind, as a child does,
    and none may still be there for a file this prover has written since."""
    import prove_guards as pg
    reg = json.loads((provable / "tests/guards.json").read_text())["guards"]
    other = {"id": "cli", "file": "scripts/cli.py", "find": "print(", "replace": "repr(",
             "tests": ["tests/test_m.py::test_big"], "why": "cli"}
    stale = []

    def seen(copy, nodes, root=None, report=""):
        cache = copy / "scripts/__pycache__"
        cache.mkdir(exist_ok=True)
        now = {n: (copy / "scripts" / n).read_text() for n in ("m.py", "cli.py")}
        for name, text in now.items():
            pyc = cache / f"{name[:-3]}.cpython-312.pyc"
            if pyc.exists() and pyc.read_text() != text:
                stale.append((name, nodes))
            pyc.write_text(text)
        return 0, "1 passed", {}
    monkeypatch.setattr(pg, "run_tests_seen", seen)
    pg.prove(provable, [reg[0], other, reg[1]])
    assert stale == []


def test_parts_give_the_verdict_of_the_whole(provable) -> None:
    reg = json.loads((provable / "tests/guards.json").read_text())["guards"]
    good = [{**g, "id": f"{g['id']}{i}"} for i in range(4) for g in reg[:2]]

    def prove(guards, *flags):
        (provable / "tests/guards.json").write_text(json.dumps({"guards": guards}))
        return run(provable, sys.executable, "-I", "scripts/prove_guards.py", *flags)
    r = prove(good, "--jobs", "2")
    assert r.returncode == 0 and "prove: 8/8 guards proven in 2 parts" in r.stdout, r.stdout + r.stderr
    r = prove([*good, reg[2]], "--jobs", "2")
    assert r.returncode == 1 and "1 of 2 parts did not prove" in r.stderr
    assert "idle" in r.stdout and "SURVIVED" in r.stdout, "the part's own words are shown"
    r = prove([*good, {**reg[0], "id": "stale", "find": "if y > 9:"}], "--jobs", "2")
    assert r.returncode != 0


def test_the_number_of_parts_is_bounded(monkeypatch) -> None:
    import prove_guards as pg
    monkeypatch.delenv("SUBSTRATE_PROVE_JOBS", raising=False)
    for cpus, want in ((1, 1), (2, 1), (4, 2), (64, 4), (None, 1)):
        monkeypatch.setattr(pg.os, "cpu_count", lambda c=cpus: c)
        assert pg._jobs(None) == want
    monkeypatch.setenv("SUBSTRATE_PROVE_JOBS", "3")
    assert pg._jobs(None) == 3 and pg._jobs(1) == 1
    monkeypatch.setenv("SUBSTRATE_PROVE_JOBS", "many")
    assert pg._jobs(None) == 1
    assert pg._jobs(0) == 1 and pg._jobs(10_000) == 32


def test_a_suite_stopped_by_its_time_bound_says_so(tmp_path) -> None:
    """The bound writes the threads to a file and exits 1 in the middle of the
    dots, so `./manage.sh check` ended at 78% with no failure and no reason. The
    gate names the file, and says nothing of it when a test failed or an older
    run left one."""
    repo = tmp_path / "p"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy2(SCRIPTS / "run_python_gate.sh", repo / "scripts" / "run_python_gate.sh")
    fake = repo / ".venv" / "bin" / "pytest"
    fake.parent.mkdir(parents=True)
    dump = repo / ".pytest_cache" / "watchdog-dump.txt"
    dump.parent.mkdir()

    def gate(body: str) -> subprocess.CompletedProcess:
        fake.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        fake.chmod(0o755)
        return subprocess.run(["bash", "scripts/run_python_gate.sh", "test"], cwd=repo,
                              capture_output=True, text=True, timeout=60)

    stopped = gate("echo Timeout > .pytest_cache/watchdog-dump.txt; exit 1")
    assert stopped.returncode == 1 and "ran past its time bound" in stopped.stderr, stopped.stderr
    assert dump.read_text(encoding="utf-8") == "Timeout\n"
    failed = gate("exit 1")
    assert failed.returncode == 1 and "time bound" not in failed.stderr, failed.stderr
    passed = gate("exit 0")
    assert passed.returncode == 0 and "time bound" not in passed.stderr, passed.stderr
