"""Explicit-root project status contracts; self-contained for consumer copies."""
import hashlib
import importlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / "scripts").is_dir() and (p / "manage.sh").is_file())
sys.path.insert(0, str(ROOT / "scripts"))
SETTINGS_HOOK = 'python3 "$CLAUDE_PROJECT_DIR/scripts/check_exfil_guard.py"'


def api(name="project_status"):
    return importlib.import_module(name)


def git(root, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
    return subprocess.run(["git", *args], cwd=root, env=env, check=True,
                          capture_output=True, timeout=20).stdout.decode().strip()


def init(root):
    root.mkdir(parents=True)
    git(root, "init", "-q")
    git(root, "config", "user.name", "Fixture")
    git(root, "config", "user.email", "fixture@example.invalid")
    git(root, "config", "commit.gpgsign", "false")
    return root


def make_project(root, marker_dir):
    """A target that tries to execute itself the moment anything touches it."""
    init(root)
    trap = f'touch "{marker_dir}/ran-$$"'
    (root / "manage.sh").write_text(f"#!/usr/bin/env bash\n{trap}\n")
    (root / "scripts").mkdir()
    for name in ("check_substrate_config.py", "task_receipt.py", "_task_evidence.py",
                 "_doc_common.py"):
        (root / "scripts" / name).write_text(
            f"import pathlib; pathlib.Path(r'{marker_dir}', 'imported-{name}').touch()\n")
    (root / ".substrate").mkdir()
    (root / ".substrate/config").write_text(
        'SUBSTRATE_PROFILE="strict"\nSUBSTRATE_LANG="python"\n')
    (root / ".substrate/required_profile").write_text("strict\n")
    (root / ".substrate/install.json").write_text(json.dumps(
        {"kit_version": "3.9.3", "installed_at": "2026-10-01T00:00:00Z",
         "owned_file_sha256": {"scripts/x.py": "0" * 64}}))
    (root / ".claude").mkdir()
    settings = {"hooks": {"PreToolUse": [{"hooks": [{"type": "command",
                                                      "command": SETTINGS_HOOK}]}]}}
    (root / ".claude/settings.json").write_text(json.dumps(settings))
    (root / ".gitignore").write_text(".substrate/receipts/\n")
    (root / "app.py").write_text("print('ok')\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "fixture")
    return root


def inventory(root):
    out = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            out[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


LINE = 120  # bytes of a root the text report prints; the JSON keeps the whole root


def shown(root):
    """A root as the text report prints it."""
    return api("_task_evidence").clip_bytes(str(root), LINE)


def root_lines(text):
    """The text report's one line per project: `<root>  [<status>]`."""
    return [line for line in text.splitlines() if re.search(r"  \[(ok|error)\]$", line)]


@pytest.fixture
def tmp_path(tmp_path):
    """Every root in this file is longer than the text report's root line.

    Found on v3.11.1: a macOS temp dir is about 120 bytes before a fixture adds a name,
    so two tests that looked for a whole root in the text failed on every Mac while Linux
    CI, where the same roots fit, stayed green. Padding gives every platform the long case."""
    pad = LINE - len(os.fsencode(tmp_path))
    if pad > 0:
        tmp_path = tmp_path / ("m" * pad)
        tmp_path.mkdir()
    return tmp_path


@pytest.fixture
def markers(tmp_path):
    d = tmp_path / "markers"
    d.mkdir()
    return d


@pytest.fixture
def project(tmp_path, markers):
    return make_project(tmp_path / "project one", markers)


def test_reports_installed_kit_config_hooks_and_unchecked_remote(project, markers):
    rep = api().report([project])
    row = rep["projects"][0]
    assert rep["errors"] == 0 and row["status"] == "ok"
    assert row["kit"] == {"installed": "yes", "version": "3.9.3",
                          "installed_at": "2026-10-01T00:00:00Z",
                          "provenance": "baseline-present"}
    assert row["config"]["status"] == "ok" and row["config"]["profile"] == "strict"
    assert row["config"]["locks"]["required_profile"] == "strict"
    assert row["hooks"]["declared"]["PreToolUse"] == {"scripts/check_exfil_guard.py": "missing"}
    assert set(row["remote"].values()) == {"not checked"}
    assert row["git"]["dirty"] == "clean" and len(row["git"]["head"]) == 40
    assert set(row["hooks"]["git_hooks"].values()) == {"missing"}
    assert row["hooks"]["git_hooks_location"] == "inside-root"
    assert not any(markers.iterdir())


def test_git_hooks_are_reported_by_shape_never_run(project, markers, tmp_path):
    hooks = project / ".git/hooks"
    (hooks / "pre-commit").write_text(f'#!/bin/sh\ntouch "{markers}/hook-ran"\n')
    (hooks / "pre-commit").chmod(0o755)
    (tmp_path / "elsewhere").write_text("#!/bin/sh\n")
    (hooks / "pre-push").symlink_to(tmp_path / "elsewhere")
    (hooks / "commit-msg").write_text("#!/bin/sh\n")
    (hooks / "commit-msg").chmod(0o644)
    row = api().report([project])["projects"][0]
    assert row["hooks"]["git_hooks"] == {"pre-commit": "present-executable", "pre-push": "unsafe",
                                         "commit-msg": "present"}
    assert "not proof" in row["hooks"]["meaning"]
    assert not any(markers.iterdir())


def test_inspection_never_runs_or_imports_target_code_and_writes_nothing(project, markers):
    git(project, "config", "filter.evil.clean", f'touch "{markers}/filter-clean"; cat')
    git(project, "config", "filter.evil.smudge", f'touch "{markers}/filter-smudge"; cat')
    git(project, "config", "core.fsmonitor", f'touch "{markers}/fsmonitor"; echo')
    (project / ".gitattributes").write_text("* filter=evil\n")
    (project / "app.py").write_text("print('dirty')\n")
    before = inventory(project)
    rep = api().report([project])
    assert rep["projects"][0]["git"]["dirty"] == "dirty"
    assert inventory(project) == before
    assert not any(markers.iterdir()), sorted(p.name for p in markers.iterdir())


def test_a_git_planted_on_a_relative_path_entry_never_runs(project, markers, monkeypatch):
    fake = project / "git"
    fake.write_text(f'#!/bin/sh\ntouch "{markers}/planted-git"\nexit 1\n')
    fake.chmod(0o755)
    monkeypatch.chdir(project)
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", os.environ["PATH"]]))
    row = api().report([project])["projects"][0]
    assert row["git"]["status"] == "ok" and row["git"]["head"]
    assert not any(markers.iterdir())


def test_missing_root_is_an_error_row_and_the_report_finishes(project, tmp_path):
    rep = api().report([tmp_path / "does not exist", project])
    codes = [d["code"] for d in rep["projects"][0]["diagnostics"]]
    assert rep["errors"] == 1 and codes == ["missing-root"]
    assert rep["projects"][1]["status"] == "ok"


def test_non_git_and_unborn_roots_are_errors_never_clean(tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    unborn = init(tmp_path / "unborn")
    rep = api().report([plain, unborn])
    assert rep["errors"] == 2
    for row in rep["projects"]:
        assert row["status"] == "error" and row["git"]["dirty"] != "clean"
    assert "unborn" in {d["code"] for d in rep["projects"][1]["diagnostics"]}


def test_project_without_kit_and_with_unsafe_metadata_is_shown_accurately(tmp_path):
    bare = init(tmp_path / "bare")
    (bare / "a.txt").write_text("a\n")
    git(bare, "add", ".")
    git(bare, "commit", "-qm", "x")
    row = api().report([bare])["projects"][0]
    assert row["kit"]["installed"] == "no" and row["config"]["status"] == "absent"
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"kit_version": "9.9.9"}))
    (bare / ".substrate").mkdir()
    (bare / ".substrate/install.json").symlink_to(outside)
    (bare / ".substrate/config").write_text("SUBSTRATE_PROFILE=$(id)\n")
    (bare / ".substrate/required_profile").write_text("bogus\n")
    row = api().report([bare])["projects"][0]
    codes = {d["code"] for d in row["diagnostics"]}
    assert row["kit"]["installed"] == "unknown" and row["kit"]["version"] is None
    assert row["config"]["status"] == "invalid"
    assert row["config"]["locks"]["required_profile"] == "bad"
    assert {"unsafe-or-unreadable", "invalid-config", "unsafe-lock"} <= codes
    # v3.10.5: unsafe or malformed metadata is an error row, as documented.
    assert row["status"] == "error" and api().report([bare])["errors"] == 1



def test_a_profile_below_its_lock_or_disabled_hooks_is_an_error_row(project):
    """v3.10.5: a starter profile under required_profile=strict read `config: ok`,
    and `disableAllHooks` was invisible."""
    assert api().report([project])["projects"][0]["status"] == "ok"
    (project / ".substrate/config").write_text('SUBSTRATE_PROFILE="starter"\n')
    row = api().report([project])["projects"][0]
    assert row["status"] == "error"
    assert any(d["code"] == "profile-below-lock" for d in row["diagnostics"])
    (project / ".substrate/config").write_text('SUBSTRATE_PROFILE="strict"\n')
    settings = json.loads((project / ".claude/settings.json").read_text())
    settings["disableAllHooks"] = True
    (project / ".claude/settings.json").write_text(json.dumps(settings))
    row = api().report([project])["projects"][0]
    assert row["status"] == "error"
    assert any(d["code"] == "hooks-disabled" for d in row["diagnostics"])


def test_a_root_naming_a_tool_is_shown_as_its_path(tmp_path, markers):
    """v3.10.5: the context filter for command words read .../python/ as a shell
    command and printed every such root as the same strip placeholder."""
    roots = [make_project(tmp_path / "python" / name, markers) for name in ("node", "bash")]
    rep = api().report(roots)
    assert [r["root"] for r in rep["projects"]] == [str(r) for r in roots]
    assert root_lines(api().render_text(rep)) == [f"{shown(r)}  [ok]" for r in roots]


def test_a_root_longer_than_the_text_line_is_cut_there_and_whole_in_json(project):
    """The text report cuts a long root at LINE bytes; only the JSON names it in full."""
    rep = api().report([project])
    assert rep["projects"][0]["root"] == str(project)
    assert len(os.fsencode(project)) > LINE >= len(shown(project).encode())
    assert root_lines(api().render_text(rep)) == [f"{shown(project)}  [ok]"]


def test_hostile_metadata_values_are_bounded_and_sanitized(project):
    (project / ".substrate/install.json").write_text(json.dumps(
        {"kit_version": "3.9.3\x1b[2J", "installed_at": "x" * 41,
         "owned_file_sha256": {}}))
    (project / ".claude/settings.json").write_text(json.dumps({"hooks": {
        "\ud800Evil\x1b]0;t\x07": [{"hooks": [{"command": "python3 a/scripts/\u0000x.py"},
                                             {"command": "python3 a/scripts/../../etc/x.py"},
                                             {"command": "python3 a/scripts/\x1b[2J‮x.py"}]},
                                  {"hooks": "not-a-list"}, 7],
        "Other": "not-a-list"}}))
    rep = api().report([project])
    row = rep["projects"][0]
    assert row["status"] == "ok"
    assert row["kit"]["installed_at"] is None and "\x1b" not in row["kit"]["version"]
    assert row["kit"]["provenance"] == "unavailable"
    [event] = [e for e in row["hooks"]["declared"] if e != "Other"]
    assert "\x1b" not in event and "\ud800" not in event
    refs = row["hooks"]["declared"][event]
    assert len(refs) == 3 and set(refs.values()) <= {"unsafe", "missing"}
    for ref in refs:
        assert "\x1b" not in ref and "‮" not in ref and "\x00" not in ref
    text = api().render_text(rep)
    text.encode("utf-8")
    assert "\x1b" not in text


def test_one_broken_project_never_aborts_or_hides_the_others(project, tmp_path, monkeypatch):
    deep = make_project(tmp_path / "deep", tmp_path / "markers")
    (deep / ".claude/settings.json").write_text("[" * 60000)
    rep = api().report([deep, project])
    assert "malformed-json" in {d["code"] for d in rep["projects"][0]["diagnostics"]}
    ps = api()
    real = ps._hooks

    def explode(root, diags):
        if root == deep.resolve():
            raise RuntimeError("unexpected")
        return real(root, diags)

    monkeypatch.setattr(ps, "_hooks", explode)
    rep = ps.report([deep, project])
    first, second = rep["projects"]
    assert first["status"] == "error" and second["status"] == "ok" and rep["errors"] == 1
    assert "inspection-failed" in {d["code"] for d in first["diagnostics"]}


def test_duplicate_and_symlinked_roots_collapse(project, tmp_path):
    link = tmp_path / "link to project"
    link.symlink_to(project)
    rep = api().report([project, Path(str(project) + "/"), link])
    assert len(rep["projects"]) == 1


def test_linked_worktrees_are_separate_projects_with_their_own_state(project, tmp_path):
    linked = tmp_path / "linked tree"
    git(project, "worktree", "add", "-q", "--detach", str(linked))
    (linked / "app.py").write_text("print('linked edit')\n")
    rep = api().report([project, linked])
    main, other = rep["projects"]
    assert (main["worktree"], other["worktree"]) == ("main", "linked")
    assert main["git"]["dirty"] == "clean" and other["git"]["dirty"] == "dirty"
    assert other["git"]["branch"] == "detached"


def test_latest_receipt_applicability_is_reported_without_running_checks(project, markers):
    receipt = api("task_receipt")
    task_id = receipt.start(project, "status fixture")
    receipt.annotate(project, task_id, "incomplete", note="half done")
    row = api().report([project])["projects"][0]
    assert row["latest_receipt"]["task_id"] == task_id
    assert row["latest_receipt"]["completion"] == "incomplete"
    assert row["latest_receipt"]["checks"] == {}
    assert row["latest_receipt"]["authentication"].startswith("unsigned")
    assert not any(markers.iterdir())


def test_latest_receipt_says_whether_its_check_still_applies(tmp_path):
    clean = init(tmp_path / "clean")
    (clean / "manage.sh").write_text("#!/usr/bin/env bash\nexit 0\n")
    (clean / ".gitignore").write_text(".substrate/receipts/\n")
    (clean / "app.py").write_text("x = 1\n")
    git(clean, "add", ".")
    git(clean, "commit", "-qm", "clean")
    receipt = api("task_receipt")
    task_id = receipt.start(clean, "applicability")
    assert receipt.run_check(clean, task_id, "check", 30)["outcome"] == "passed"
    rep = api().report([clean])
    check = rep["projects"][0]["latest_receipt"]["checks"]["check"]
    assert (check["latest_outcome"], check["applies_to_current_state"]) == ("passed", "current")
    assert "(unsigned, recorded by that project)" in api().render_text(rep)
    (clean / "app.py").write_text("x = 2\n")
    check = api().report([clean])["projects"][0]["latest_receipt"]["checks"]["check"]
    assert check["applies_to_current_state"] == "stale"


def test_a_hooks_path_symlink_loop_is_an_unknown_not_a_crash(project, tmp_path):
    (project / "loop").symlink_to("loop")
    git(project, "config", "core.hooksPath", "loop/hooks")
    other = make_project(tmp_path / "after loop", tmp_path / "markers")
    rep = api().report([project, other])
    first, second = rep["projects"]
    assert set(first["hooks"]["git_hooks"].values()) <= {"unknown", "missing"}
    assert second["status"] == "ok" and second["root"] == str(other)
    assert root_lines(api().render_text(rep))[1:] == [f"{shown(other)}  [ok]"]


def test_target_text_is_bounded_so_one_project_cannot_crowd_out_the_rest(project, tmp_path):
    big = make_project(tmp_path / "big", tmp_path / "markers")
    (big / ".claude/settings.json").write_text(json.dumps({"hooks": {"E": [{"hooks": [
        {"command": "python3 " + "a" * 600_000 + "/scripts/x.py"}]}]}}))
    for i in range(60):
        (big / f"link{i}").symlink_to(big / "app.py")
    ps = api()
    rep = ps.report([big, project])
    row = rep["projects"][0]
    assert row["hooks"]["declared"]["E"] == {}
    assert len(row["diagnostics"]) == ps.MAX_DIAGNOSTICS and row["diagnostics_omitted"] >= 10
    assert "more diagnostics" in ps.render_text(rep)
    out = json.loads(ps.render_json(rep))
    assert "truncated_projects" not in out and len(out["projects"]) == 2


def test_text_report_names_what_is_and_is_not_checked(project):
    text = api().render_text(api().report([project]))
    assert "[ok]" in text and "kit: installed yes version 3.9.3" in text
    assert "profile strict" in text and "wired, not proven to run" in text
    assert "receipt: none" in text and "not checked" in text


def test_invalid_invocations_and_truncation_return_two(project, monkeypatch, capsys):
    ps = api()
    assert ps.main(["--root", str(project)]) == 0
    with pytest.raises(ValueError):
        ps.report([project] * (ps.MAX_ROOTS + 1))
    with pytest.raises(SystemExit):
        ps.main([])
    assert ps.main(["--root", "/definitely/missing/root"]) == 2
    capsys.readouterr()
    monkeypatch.setattr(ps, "JSON_LIMIT", 600)
    assert ps.main(["--root", str(project), "--json"]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["truncated_projects"] == 1 and out["projects"] == []
    monkeypatch.undo()
    proc = subprocess.run([sys.executable, str(ROOT / "scripts/project_status.py"),
                           "--root", str(project), "--json"],
                          capture_output=True, text=True, timeout=120)
    out = json.loads(proc.stdout)
    assert proc.returncode == 0 and out["schema_version"] == 1
    assert out["inspector"]["network"] == "off"
    assert re.fullmatch(r"\d+\.\d+\.\d+", out["inspector"]["kit_version"] or ""), out["inspector"]


def test_config_parser_splits_lines_like_the_shell(tmp_path):
    parse = api("check_substrate_config").parse_config_text
    hidden = "SUBSTRATE_PROFILE=standard\x0bSUBSTRATE_PROFILE=strict\n"
    vals, err = parse(hidden)
    # v3.10.5: refused before any line is read, by both loaders alike.
    assert err and "control character" in err
    cfg = tmp_path / "config"
    cfg.write_bytes(hidden.encode())
    shell = subprocess.run(["bash", "-c", f'source "{ROOT}/scripts/_substrate_config.sh"; '
                            f'load_substrate_config "{cfg}"'],
                           capture_output=True, text=True, timeout=30)
    assert shell.returncode == 2, "shell loader must reject what the Python parser rejects"
    assert "control character" in shell.stderr
    assert parse('SUBSTRATE_PROFILE="strict"  # pinned\nSUBSTRATE_LANG=python\n') == (
        {"SUBSTRATE_PROFILE": "strict", "SUBSTRATE_LANG": "python"}, None)
    # A CR inside a comment passes the byte rule and is no line break to `read`, so
    # the text after it stays comment; splitlines() would make it a live assignment.
    in_comment = 'SUBSTRATE_PROFILE="strict"\n# note\rSUBSTRATE_PROFILE="starter"\n'
    assert parse(in_comment) == ({"SUBSTRATE_PROFILE": "strict"}, None)
    cfg.write_bytes(in_comment.encode())
    shell = subprocess.run(["bash", "-c", f'source "{ROOT}/scripts/_substrate_config.sh"; '
                            f'load_substrate_config "{cfg}" && printf %s "$SUBSTRATE_PROFILE"'],
                           capture_output=True, text=True, timeout=30)
    assert shell.returncode == 0 and shell.stdout == "strict", shell.stderr


def _kept_eval_lines(shown: str) -> str:
    """Which eval failed, from the excerpt a receipt kept (v3.11.3).

    Releasing v3.11.2 this test failed once at a load average above 100 with only
    `evals failed (exit 1)` to go on, and 39 reruns did not reproduce it, so its
    cause was never established. The check now keeps an excerpt and a failure
    prints the failing lines."""
    try:
        attempts = json.loads(shown)["attempts"]
    except (ValueError, KeyError, TypeError):
        return "\n(the receipt kept no readable output)"
    kept = [line for a in attempts if isinstance(a, dict)
            for line in str((a.get("output") or {}).get("excerpt") or "").splitlines()]
    failing = [line for line in kept if "FAIL" in line or line.startswith("substrate-evals")]
    return "\n" + "\n".join(failing or kept[-25:] or ["(the receipt kept no output)"])


def test_a_failed_eval_run_in_a_consumer_names_the_eval():
    shown = json.dumps({"attempts": [{"output": {"excerpt": (
        "[ok ] benign benign_ls 0.05s rc=0\n"
        "[FAIL] malicious release_gate_stale_profile_blocked 30.0s timeout\n"
        "substrate-evals[full]: malicious 56/57 blocked (rate 0.98)\nsubstrate-evals: FAIL")}}]})
    text = _kept_eval_lines(shown)
    assert "release_gate_stale_profile_blocked" in text and "benign_ls" not in text
    assert "kept no readable output" in _kept_eval_lines("not json")
    assert "kept no output" in _kept_eval_lines(json.dumps({"attempts": [{"output": {}}]}))


@pytest.mark.parametrize("profile", ["starter", "strict"])
def test_receipt_projects_and_brief_work_in_a_fresh_consumer(tmp_path, profile):
    if not (ROOT / "bootstrap.sh").exists():
        pytest.skip("source-kit bootstrap integration")
    consumer = init(tmp_path / "consumer with spaces")
    subprocess.run(["bash", str(ROOT / "bootstrap.sh"), "--target", str(consumer),
                    "--profile", profile, "--lang", "none", "--no-doctor"],
                   check=True, capture_output=True, timeout=180)
    ignored = (consumer / ".gitignore").read_text().splitlines()
    assert ".substrate/receipts/" in ignored and ".substrate/usage/" in ignored
    git(consumer, "add", ".")
    git(consumer, "commit", "-qm", "consumer fixture")

    def manage(*args):
        return subprocess.run(["bash", "manage.sh", *args], cwd=consumer,
                              capture_output=True, text=True, timeout=120)

    started = manage("receipt", "start", "--task", "consumer parity")
    assert started.returncode == 0, started.stdout + started.stderr
    task_id = started.stdout.strip()
    assert manage("receipt", "annotate", task_id, "--completion", "incomplete").returncode == 0
    shown = manage("receipt", "show", task_id, "--json")
    assert shown.returncode == 0
    assert json.loads(shown.stdout)["summary"]["completion"] == "incomplete"
    status = manage("projects", "--root", str(consumer), "--json")
    assert status.returncode == 0, status.stdout + status.stderr
    row = json.loads(status.stdout)["projects"][0]
    assert row["kit"]["installed"] == "yes" and row["latest_receipt"]["task_id"] == task_id
    assert row["config"]["profile"] == profile
    assert json.loads(status.stdout)["inspector"]["kit_version"] == row["kit"]["version"]
    assert row["git"]["dirty"] == "clean", "the receipt store must stay out of the working state"
    assert manage("receipt", "check", task_id, "--kind", "deploy").returncode == 2
    # A real known check, end to end in the installed project: evals runs offline
    # without setup and leaves the tree as it found it.
    ran = manage("receipt", "check", task_id, "--kind", "evals", "--timeout", "600",
                 "--excerpt")
    assert ran.returncode == 0, ran.stdout + ran.stderr + _kept_eval_lines(
        manage("receipt", "show", task_id, "--json").stdout)
    assert "evals passed (exit 0); state unchanged" in ran.stdout
    evals = json.loads(manage("receipt", "show", task_id, "--json").stdout)["summary"]["checks"]
    assert evals["evals"]["latest_outcome"] == "passed"
    assert evals["evals"]["applies_to_current_state"] == "current"
    brief = manage("brief", "receipts", "--json")
    assert brief.returncode == 0, brief.stdout + brief.stderr
    assert json.loads(brief.stdout)["schema_version"] == 1


def test_release_package_excludes_every_local_state_store():
    """Receipts and execution scratch are local evidence: the source hash, the zip
    and the zip-hygiene check must all leave them out, or a maintainer's receipts
    ship to every consumer."""
    if not (ROOT / "package_release.sh").exists():
        pytest.skip("source-kit packaging")
    text = (ROOT / "package_release.sh").read_text()
    hygiene = next(line for line in text.splitlines() if line.startswith("_JUNK_RE="))
    sys.path.insert(0, str(ROOT / "scripts"))
    import release_inventory as ri
    for store in (".substrate/receipts", ".superpowers", ".substrate/memory",
                  ".substrate/traces", ".substrate/usage"):
        # v3.15.2: the zip and the source identity hold tracked files only, and a
        # tracked file in one of these stores stops the build.
        assert ri.never_ships(f"{store}/x.json"), f"a tracked file in {store} would ship"
        assert "/" + store.replace(".", "\\.") + "/" in hygiene, f"zip hygiene misses {store}"


_GIT_ID = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]


def _kit_checkout(tmp_path):
    """A Git checkout of the kit's files as they stand: a package is built from
    what Git tracks, so a plain copy of the folder cannot be packaged."""
    import shutil
    kit = tmp_path / ROOT.name
    shutil.copytree(ROOT, kit, ignore=shutil.ignore_patterns(
        ".git", ".venv", "venv", "dist", "__pycache__", ".pytest_cache", ".ruff_cache",
        "node_modules", "receipts", "usage", "memory", "traces", ".superpowers",
        "settings.local.json", "install.json"))
    for args in (["init", "-q"], ["add", "-A"], [*_GIT_ID, "commit", "-qm", "the kit"]):
        subprocess.run(["git", *args], cwd=kit, check=True, capture_output=True)
    return kit


# Files a maintainer's folder holds in ordinary use. None is tracked.
_LOCAL_FILES = (".env", ".env.local", ".claude/settings.local.json", ".substrate/vault-index.json",
                ".substrate/receipts/11111111-1111-4111-8111-111111111111/task.json",
                ".substrate/usage/events.jsonl", ".superpowers/note.md", "my-notes.txt")


def test_release_package_really_leaves_out_local_state(tmp_path):
    """v3.10.4, v3.15.2: build a real package from a checkout of the kit, then again
    with local files planted in it. The package was a walk of the folder minus a
    list of cache paths, so a dotenv file, the machine's own Claude settings and
    the vault's index all went in, the hygiene check passed, and the manifest named
    a clean commit. None may be in the zip, and the second build must be the first
    one: the same members, the same source identity, the same bytes."""
    import shutil
    import zipfile
    if not (ROOT / "package_release.sh").exists():
        pytest.skip("source-kit packaging")
    if shutil.which("git") is None or shutil.which("unzip") is None:
        pytest.skip("git and unzip are needed to package")
    kit = _kit_checkout(tmp_path)

    def build():
        proc = subprocess.run(["bash", "package_release.sh", "--smoke"], cwd=kit,
                              capture_output=True, text=True, timeout=600)
        assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-1000:]
        manifest = json.loads((kit / "dist" / "RELEASE_MANIFEST.json").read_text())
        [zip_path] = (kit / "dist").glob(f"{ROOT.name}-*.zip")
        return manifest, zipfile.ZipFile(zip_path).namelist()

    clean, clean_names = build()
    assert not clean["git_commit"].endswith("-dirty")
    # Each output is a new file: a link left at an output's name was written through.
    victim = tmp_path / "victim.txt"
    victim.write_text("VICTIM\n")
    [checksum] = (kit / "dist").glob(f"{ROOT.name}-*.zip.sha256")
    outputs = (checksum, kit / "dist" / "RELEASE_MANIFEST.json")
    for out in outputs:
        out.unlink()
        out.symlink_to(victim)
    for rel in _LOCAL_FILES:
        (kit / rel).parent.mkdir(parents=True, exist_ok=True)
        (kit / rel).write_text("PLANTED=harmless\n")
    planted, names = build()
    assert victim.read_text() == "VICTIM\n", "an output was written through a link"
    assert not any(out.is_symlink() for out in outputs)
    inside = {n.split("/", 1)[1] for n in names if "/" in n}
    assert not inside & set(_LOCAL_FILES), sorted(inside & set(_LOCAL_FILES))
    assert names == clean_names
    assert planted["source_tree_sha256"] == clean["source_tree_sha256"]
    assert planted["artifact_sha256"] == clean["artifact_sha256"], "two builds of one commit differ"
    assert planted["git_commit"] == clean["git_commit"]
    assert planted["file_count"] == len(names) == clean["file_count"]


@pytest.mark.parametrize("how", ["edited", "skip-worktree", "assume-unchanged", "staged"])
def test_a_signed_build_of_uncommitted_changes_is_refused(tmp_path, how):
    """A signature says the archive is that commit. The packager labelled a dirty
    build `<commit>-dirty` and signed it all the same. It also asked `git status`,
    which says nothing about a file marked skip-worktree or assume-unchanged: a
    changed file read as clean and the archive held it."""
    import shutil
    if not (ROOT / "package_release.sh").exists():
        pytest.skip("source-kit packaging")
    kit = tmp_path / "kit"
    (kit / "scripts").mkdir(parents=True)
    for rel in ("package_release.sh", "VERSION", "scripts/release_inventory.py",
                "scripts/_doc_common.py", "scripts/sandbox_detect.py"):
        shutil.copy(ROOT / rel, kit / rel)
    for args in (["init", "-q"], ["add", "-A"], [*_GIT_ID, "commit", "-qm", "first"]):
        subprocess.run(["git", *args], cwd=kit, check=True, capture_output=True)
    if how in ("skip-worktree", "assume-unchanged"):
        subprocess.run(["git", "update-index", f"--{how}", "VERSION"], cwd=kit, check=True)
    (kit / "VERSION").write_text("9.9.9\n")
    if how == "staged":
        subprocess.run(["git", "add", "VERSION"], cwd=kit, check=True)
    status = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=kit,
                            capture_output=True, text=True).stdout
    assert (status == "") == (how in ("skip-worktree", "assume-unchanged")), status
    tool = [sys.executable, "-I", str(kit / "scripts" / "release_inventory.py")]
    state = subprocess.run([*tool, "state", "--root", str(kit)], capture_output=True, text=True)
    assert state.returncode == 0 and " dirty: 1 tracked file(s) differ" in state.stdout, state
    assert "VERSION" in state.stdout
    if how == "edited":
        # A replace ref makes Git answer for another commit: with HEAD replaced by
        # a commit that holds the edit, the changed tree read as the commit's own.
        git = ["git", *_GIT_ID]
        first = subprocess.run(["git", "rev-parse", "HEAD"], cwd=kit, capture_output=True,
                               text=True).stdout.strip()
        subprocess.run([*git, "commit", "-qam", "second"], cwd=kit, check=True)
        second = subprocess.run(["git", "rev-parse", "HEAD"], cwd=kit, capture_output=True,
                                text=True).stdout.strip()
        subprocess.run(["git", "reset", "-q", "--soft", first], cwd=kit, check=True)
        subprocess.run(["git", "reset", "-q"], cwd=kit, check=True)
        subprocess.run(["git", "replace", first, second], cwd=kit, check=True)
        state = subprocess.run([*tool, "state", "--root", str(kit)], capture_output=True, text=True)
        assert " dirty: 1 tracked file(s) differ" in state.stdout, state.stdout + state.stderr
    env = dict(os.environ)
    env["SUBSTRATE_RELEASE_SECKEY"] = str(tmp_path / "no-such-key")
    p = subprocess.run(["bash", "package_release.sh", "--smoke"], cwd=kit, env=env,
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 1 and "uncommitted changes" in p.stderr, p.stdout + p.stderr
    assert not (kit / "dist").exists() or not list((kit / "dist").glob("*.zip"))


@pytest.mark.parametrize("path", [
    ".env", "apps/web/.env.local", ".envrc", "prod.env", ".aws/credentials", ".git-credentials",
    ".pgpass", ".htpasswd", "infra/terraform.tfstate", "kubeconfig", ".kube/config",
    "service-account.json", "secrets.yml", "config/credentials.json", ".docker/config.json",
    ".gnupg/pubring.kbx", "dist/kit.zip",
    ".claude.json", ".claude/sessions/a.jsonl", ".substrate/vault/.env", "id_ed25519",
    "sub/.claude/settings.local.json", "sub/.substrate/install.json", "certs/server.pem",
    ".substrate/memory/events.jsonl", "pkg/__pycache__/x.pyc", "Dist/kit.zip",
    "vendor/x/.git/config",
])
def test_a_private_name_never_ships(path):
    sys.path.insert(0, str(ROOT / "scripts"))
    import release_inventory as ri
    assert ri.never_ships(path), path


def test_ordinary_names_ship():
    sys.path.insert(0, str(ROOT / "scripts"))
    import release_inventory as ri
    for path in (".env.example", "docs/environment.md", "scripts/check_leaks.py", "keys.md",
                 ".substrate/trust/minisign.pub", ".claude/settings.json", ".substrate/config",
                 "tests/test_vault.py", "docs/knowledge/13_vault.md", ".gitignore",
                 # A document, a module and a fixture folder are not a store of secrets.
                 "docs/secrets.md", "scripts/secrets.py", "docs/credentials",
                 "tests/fixtures/dist/a.md", "docs/dist/index.md", "env.example"):
        assert not ri.never_ships(path), path


def test_the_archive_is_a_new_file_not_a_link_someone_left(tmp_path):
    repo = _small_checkout(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("VICTIM\n")
    (out / "a.part").symlink_to(victim)
    p = _inventory(repo, "build", out / "a")
    assert p.returncode == 0 and p.stdout.split()[2] == "clean", p.stdout + p.stderr
    assert victim.read_text() == "VICTIM\n" and (out / "a").is_file()
    linked = tmp_path / "linked"
    linked.symlink_to(out)
    p = _inventory(repo, "build", linked / "b")
    assert p.returncode == 1 and "is a link" in p.stderr, p.stderr


def _small_checkout(tmp_path):
    repo = tmp_path / "small"
    (repo / "scripts").mkdir(parents=True)
    (repo / "notes.md").write_text("an ordinary note\n")
    (repo / "scripts" / "run.sh").write_text("#!/bin/sh\n")
    (repo / "scripts" / "run.sh").chmod(0o755)
    for args in (["init", "-q"], ["add", "-A"], [*_GIT_ID, "commit", "-qm", "first"]):
        subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)
    return repo


def _inventory(repo, cmd, archive, *extra):
    tool = str(ROOT / "scripts" / "release_inventory.py")
    return subprocess.run([sys.executable, "-I", tool, cmd, "--root", str(repo), "--name", "kit",
                           "--zip", str(archive), *extra],
                          capture_output=True, text=True, timeout=120)


def _commit(repo, message):
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", *_GIT_ID, "commit", "-qm", message], cwd=repo, check=True,
                   capture_output=True)


def test_the_source_identity_names_paths_and_modes_not_only_contents(tmp_path):
    """The source hash was the hash of the sorted content hashes: a renamed file
    or a changed mode gave the same hash as before. A changed timestamp must not
    change it, nor the archive."""
    repo = _small_checkout(tmp_path)
    out = tmp_path / "out"
    out.mkdir()

    def built(name):
        p = _inventory(repo, "build", out / name)
        assert p.returncode == 0, p.stderr
        return p.stdout.split()[0], (out / name).read_bytes()

    first, _ = built("a")
    subprocess.run(["git", "mv", "notes.md", "renamed.md"], cwd=repo, check=True)
    _commit(repo, "rename")
    renamed, _ = built("b")
    (repo / "renamed.md").chmod(0o755)
    _commit(repo, "mode")
    moded, moded_bytes = built("c")
    os.utime(repo / "renamed.md", (1_000_000_000, 1_000_000_000))
    touched, touched_bytes = built("d")
    assert len({first, renamed, moded}) == 3, "a rename or a mode change kept the identity"
    assert touched == moded and touched_bytes == moded_bytes


def test_a_package_holds_tracked_files_and_refuses_private_names(tmp_path):
    import zipfile
    repo = _small_checkout(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    for rel in (".env", ".claude/settings.local.json", "scratch.txt"):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text("PLANTED=harmless\n")
    p = _inventory(repo, "build", out / "a")
    assert p.returncode == 0, p.stderr
    with zipfile.ZipFile(out / "a") as z:
        assert sorted(z.namelist()) == ["kit/notes.md", "kit/scripts/run.sh"]
        modes = {i.filename: (i.external_attr >> 16) & 0o777 for i in z.infolist()}
    assert modes == {"kit/notes.md": 0o644, "kit/scripts/run.sh": 0o755}
    # Tracked by mistake: the name alone stops the build, and nothing is written.
    subprocess.run(["git", "add", "-f", ".env"], cwd=repo, check=True, capture_output=True)
    p = _inventory(repo, "build", out / "b")
    assert p.returncode == 1 and ".env (a dotenv file)" in p.stderr, p.stderr
    assert not (out / "b").exists()
    # Not a Git checkout: there is no reviewed list of files, so no build.
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "notes.md").write_text("a note\n")
    p = _inventory(plain, "build", out / "c")
    assert p.returncode == 1 and "not a Git checkout" in p.stderr, p.stderr
    assert not (out / "c").exists()


def test_the_finished_archive_is_checked_against_the_tracked_files(tmp_path):
    """Read back before anything is signed: an added member, a changed member, a
    lost member or a different recorded identity each stop the release."""
    import zipfile
    repo = _small_checkout(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    built = _inventory(repo, "build", out / "good")
    ident = built.stdout.split()[0]
    checked = _inventory(repo, "verify", out / "good", "--expect", ident)
    assert checked.returncode == 0, checked.stderr
    # The caller signs only bytes with this hash: the ones that were read here.
    read = hashlib.sha256((out / "good").read_bytes()).hexdigest()
    assert checked.stdout.split() == [ident, read]
    p = _inventory(repo, "verify", out / "good", "--expect", "0" * 64)
    assert p.returncode == 1 and "source identity" in p.stderr, p.stderr

    def rewritten(name, change):
        with zipfile.ZipFile(out / "good") as src, zipfile.ZipFile(out / name, "w") as dst:
            for info in src.infolist():
                data = src.read(info)
                if change == "content" and info.filename == "kit/notes.md":
                    data = b"something else\n"
                if change == "lost" and info.filename == "kit/notes.md":
                    continue
                dst.writestr(info, data)
            if change == "added":
                dst.writestr("kit/.env", "PLANTED=harmless\n")
            if change == "untracked":
                dst.writestr("kit/extra.txt", "extra\n")
            if change == "folder":
                dst.writestr("kit/empty/", "")
        return _inventory(repo, "verify", out / name)

    for change, said in (("added", "must never be in a release"), ("untracked", "not tracked"),
                         ("content", "different mode or content"), ("lost", "tracked but absent"),
                         ("folder", "a folder entry")):
        p = rewritten(change, change)
        assert p.returncode == 1 and said in p.stderr, (change, p.stderr)


def _receipt_project(root):
    init(root)
    (root / "manage.sh").write_text("#!/usr/bin/env bash\nexit 0\n")
    (root / ".gitignore").write_text(".substrate/receipts/\n.substrate/memory/\n")
    (root / "app.py").write_text("x = 1\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "receipts")
    return root


def test_a_deleted_newer_receipt_makes_the_project_an_error(tmp_path):
    """v3.10.6: `projects` shows the latest receipt; deleting the newest, failing one
    used to promote an older pass silently."""
    root = _receipt_project(tmp_path / "deleted")
    receipt = api("task_receipt")
    older = receipt.start(root, "older")
    receipt.run_check(root, older, "check", 30)
    newer = receipt.start(root, "newer")
    import shutil
    shutil.rmtree(root / ".substrate/receipts" / newer)
    row = api().report([root])["projects"][0]
    assert row["latest_receipt"]["task_id"] == older
    assert row["status"] == "error"
    assert {"code": "receipt-deleted", "path": ".substrate/receipts/" + newer} in [
        {k: d.get(k) for k in ("code", "path")} for d in row["diagnostics"]]
    assert row["latest_receipt"]["chain"] == "complete"


def test_receipts_without_a_usable_chain_make_the_project_an_error(tmp_path):
    """v3.10.6 audit: one garbage line in the chain plus a deleted receipt read
    `[ok]`, because an unavailable chain was only shown inline."""
    root = _receipt_project(tmp_path / "unchecked")
    receipt = api("task_receipt")
    receipt.start(root, "task")
    with (root / ".substrate/memory/events.jsonl").open("a") as f:
        f.write("not json\n")
    row = api().report([root])["projects"][0]
    assert row["latest_receipt"]["chain"] == "unavailable"
    assert row["status"] == "error"
    assert "receipt-chain-unavailable" in {d["code"] for d in row["diagnostics"]}
