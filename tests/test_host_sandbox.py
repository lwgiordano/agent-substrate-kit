"""Host sandbox: one command switches on Claude Code's own OS sandbox from the
kit's policy file, and the shell guard trusts that sandbox only when the
settings Claude Code would actually apply say it is on and strict.
Self-contained so copied consumer tests can run."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / "scripts").is_dir() and (p / "manage.sh").is_file())
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
hs = pytest.importorskip("host_sandbox")
guard = pytest.importorskip("check_exfil_guard")

STRICT = {"sandbox": {"enabled": True, "allowUnsandboxedCommands": False}}
ON = {"sandbox": {"enabled": True}}
OFF = {"sandbox": {"enabled": False}}
OPEN = {"sandbox": {"allowUnsandboxedCommands": True}}
EXCLUDES = {"sandbox": {"enabled": True, "allowUnsandboxedCommands": False,
                        "excludedCommands": ["docker *"]}}
LINK = "a link"
BROKEN = "not json"


def _repo(tmp_path: Path, profile: str = "standard", policy: dict | None = None) -> Path:
    root = tmp_path / "repo"
    (root / ".substrate").mkdir(parents=True)
    (root / ".claude").mkdir()
    (root / ".substrate" / "config").write_text(
        f'SUBSTRATE_PROFILE="{profile}"\n', encoding="utf-8")
    if policy is not None:
        (root / ".substrate" / "sandbox.json").write_text(json.dumps(policy), encoding="utf-8")
    return root


def _put(path: Path, value, tmp_path: Path) -> None:
    if value is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    if value == LINK:
        elsewhere = tmp_path / f"elsewhere-{path.parent.parent.name}.json"
        elsewhere.write_text(json.dumps(OFF), encoding="utf-8")
        path.symlink_to(elsewhere)
    elif value == BROKEN:
        path.write_text("{ this is not json", encoding="utf-8")
    else:
        path.write_text(json.dumps(value), encoding="utf-8")


def _local(root: Path) -> Path:
    return root / ".claude" / "settings.local.json"


def _run(root: Path, home: Path, *args: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("SUBSTRATE_") and k != "CLAUDE_CONFIG_DIR"}
    env["HOME"] = str(home)
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "host_sandbox.py"), "--root", str(root), *args],
        capture_output=True, text=True, env=env, timeout=30)


# (project local, project shared, user) -> is every shell command provably sandboxed?
# Claude Code applies project local over project shared over user.
CASES = [
    ("nothing set", None, None, None, False),
    ("shared strict", None, STRICT, None, True),
    ("user strict", None, None, STRICT, True),
    ("local strict", STRICT, None, None, True),
    ("on with the retry left open", None, ON, None, False),
    # The two shapes the guard used to accept: a strict file under one that undoes it.
    ("shared strict, local switches it off", OFF, STRICT, None, False),
    ("shared strict, local reopens the retry", OPEN, STRICT, None, False),
    ("user strict, shared switches it off", None, OFF, STRICT, False),
    ("local strict over a shared off", STRICT, OFF, None, True),
    ("project strict, user switches it off", None, STRICT, OFF, False),
    ("shared strict, local unreadable as json", BROKEN, STRICT, None, False),
    ("shared strict, local is a link", LINK, STRICT, None, False),
    ("local strict, shared unreadable as json", STRICT, BROKEN, None, False),
    # A user file that is there but unreadable may hold the `false` that wins.
    ("project strict, user file is a link", STRICT, None, LINK, False),
    ("project strict, user file unreadable as json", STRICT, None, BROKEN, False),
    # Excluded commands run outside the sandbox even with the retry closed.
    ("strict, with commands excluded from the sandbox", EXCLUDES, None, None, False),
    ("project strict, user file excludes commands", STRICT, None,
     {"sandbox": {"excludedCommands": ["git push *"]}}, False),
    ("strict, with an empty exclusion list", {"sandbox": {**STRICT["sandbox"],
                                                          "excludedCommands": []}},
     None, None, True),
]


@pytest.mark.parametrize("name,local,shared,user,contained", CASES, ids=[c[0] for c in CASES])
def test_the_guard_trusts_the_settings_claude_code_would_apply(
        tmp_path, monkeypatch, name, local, shared, user, contained) -> None:
    root = _repo(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    _put(_local(root), local, tmp_path)
    _put(root / ".claude" / "settings.json", shared, tmp_path)
    _put(home / ".claude" / "settings.json", user, tmp_path)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    assert guard._claude_strict_sandbox(root) is contained, name
    # The doctor's reader and the guard's must never disagree about the same files.
    assert hs.effective(root, home)["strict"] is contained, name
    assert hs.effective(root)["strict"] is contained, name


def test_user_settings_are_read_from_the_config_dir_claude_code_was_given(
        tmp_path, monkeypatch) -> None:
    root = _repo(tmp_path)
    home, elsewhere = tmp_path / "home", tmp_path / "claude-config"
    _put(home / ".claude" / "settings.json", STRICT, tmp_path)
    elsewhere.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(elsewhere))
    # Claude Code never loads ~/.claude here, so its strict block proves nothing.
    assert guard._claude_strict_sandbox(root) is False
    assert hs.effective(root)["strict"] is False
    _put(elsewhere / "settings.json", STRICT, tmp_path)
    assert guard._claude_strict_sandbox(root) is True
    assert hs.effective(root)["strict"] is True


def test_the_reader_says_what_is_on_and_why_it_cannot_tell(tmp_path) -> None:
    root = _repo(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    assert hs.effective(root, home) == {"enabled": False, "strict": False, "why": "", "open": ""}
    _put(_local(root), ON, tmp_path)
    assert hs.effective(root, home) == {
        "enabled": True, "strict": False, "why": "", "open": "retry"}
    _local(root).write_text(json.dumps(EXCLUDES), encoding="utf-8")
    assert hs.effective(root, home) == {
        "enabled": True, "strict": False, "why": "", "open": "excluded"}
    _local(root).write_text("{ not json", encoding="utf-8")
    now = hs.effective(root, home)
    assert (now["enabled"], now["strict"]) == (False, False)
    assert "settings.local.json" in now["why"], now
    r = _run(root, home, "--check")
    assert r.returncode == 1 and "cannot tell" in r.stdout, r.stdout + r.stderr


def test_check_passes_a_strict_sandbox_and_says_so(tmp_path) -> None:
    root = _repo(tmp_path, profile="strict")
    _put(_local(root), STRICT, tmp_path)
    r = _run(root, tmp_path, "--check")
    assert r.returncode == 0 and "strict" in r.stdout, r.stdout + r.stderr
    _local(root).write_text(json.dumps(EXCLUDES), encoding="utf-8")
    r = _run(root, tmp_path, "--check")
    assert r.returncode == 1 and "excludedCommands" in r.stdout, r.stdout + r.stderr


def test_check_with_the_strict_flag_wants_the_retry_closed(tmp_path) -> None:
    root = _repo(tmp_path)
    _put(_local(root), ON, tmp_path)
    assert _run(root, tmp_path, "--check").returncode == 0
    assert _run(root, tmp_path, "--check", "--strict").returncode == 1


@pytest.mark.parametrize("path", ["/", "~", "~/", "~/.ssh", "~/.ssh/keys", "~/.config",
                                  "~/build/*"])
def test_a_write_path_that_is_too_wide_or_read_denied_is_refused(tmp_path, path) -> None:
    root = _repo(tmp_path)
    r = _run(root, tmp_path, "--write", "--allow-write", path)
    assert r.returncode == 2, r.stdout + r.stderr
    assert not _local(root).exists()


def test_a_policy_that_allows_every_host_is_refused(tmp_path) -> None:
    root = _repo(tmp_path, policy={"network": "allowlist", "allowed_domains": ["pypi.org", "*"]})
    r = _run(root, tmp_path, "--write")
    assert r.returncode == 2 and "every host" in r.stderr, r.stdout + r.stderr
    assert not _local(root).exists()


def test_the_plan_prints_the_block_and_writes_nothing(tmp_path) -> None:
    root = _repo(tmp_path)
    r = _run(root, tmp_path, "--plan")
    assert r.returncode == 0, r.stderr
    assert '"enabled": true' in r.stdout and "~/.ssh" in r.stdout, r.stdout
    assert not _local(root).exists()


def test_write_switches_the_sandbox_on_from_the_policy_file(tmp_path) -> None:
    root = _repo(tmp_path, policy={"deny_read": ["~/.ssh", "secrets/prod.key"]})
    assert _run(root, tmp_path, "--check").returncode == 1
    r = _run(root, tmp_path, "--write")
    assert r.returncode == 0, r.stdout + r.stderr
    sb = json.loads(_local(root).read_text(encoding="utf-8"))["sandbox"]
    assert sb["enabled"] is True
    assert sb["filesystem"]["denyRead"] == ["~/.ssh", "secrets/prod.key"]
    assert "network" not in sb and "allowUnsandboxedCommands" not in sb
    assert _run(root, tmp_path, "--check").returncode == 0


def test_write_adds_to_a_settings_file_and_removes_nothing(tmp_path) -> None:
    root = _repo(tmp_path)
    mine = {"permissions": {"allow": ["Bash(ls *)"]},
            "sandbox": {"allowUnsandboxedCommands": False, "excludedCommands": ["docker *"],
                        "filesystem": {"denyRead": ["~/private", "~/.ssh"],
                                       "allowWrite": ["~/build"]}}}
    _put(_local(root), mine, tmp_path)
    r = _run(root, tmp_path, "--write", "--allow-write", "~/.cache/uv", "--allow-write", "~/build")
    assert r.returncode == 0, r.stdout + r.stderr
    got = json.loads(_local(root).read_text(encoding="utf-8"))
    assert got["permissions"] == mine["permissions"]
    sb = got["sandbox"]
    assert sb["enabled"] is True
    assert sb["allowUnsandboxedCommands"] is False and sb["excludedCommands"] == ["docker *"]
    assert sb["filesystem"]["denyRead"][:2] == ["~/private", "~/.ssh"]
    assert sorted(sb["filesystem"]["denyRead"]) == sorted(
        ["~/private", "~/.ssh", "~/.aws", "~/.config/gh", ".env"])
    assert sb["filesystem"]["allowWrite"] == ["~/build", "~/.cache/uv"]


def test_a_second_write_changes_nothing(tmp_path) -> None:
    root = _repo(tmp_path)
    assert _run(root, tmp_path, "--write").returncode == 0
    first = _local(root).read_bytes()
    r = _run(root, tmp_path, "--write")
    assert r.returncode == 0 and _local(root).read_bytes() == first, r.stdout + r.stderr


def test_the_strict_profile_closes_the_unsandboxed_retry(tmp_path) -> None:
    root = _repo(tmp_path, profile="strict")
    assert _run(root, tmp_path, "--write").returncode == 0
    sb = json.loads(_local(root).read_text(encoding="utf-8"))["sandbox"]
    assert sb["allowUnsandboxedCommands"] is False and sb["failIfUnavailable"] is True
    assert hs.effective(root, tmp_path)["strict"] is True


def test_strict_can_be_asked_for_under_any_profile(tmp_path) -> None:
    root = _repo(tmp_path)
    assert _run(root, tmp_path, "--write", "--strict").returncode == 0
    sb = json.loads(_local(root).read_text(encoding="utf-8"))["sandbox"]
    assert sb["allowUnsandboxedCommands"] is False and sb["failIfUnavailable"] is True


def test_a_strict_profile_is_not_satisfied_by_an_open_sandbox(tmp_path) -> None:
    root = _repo(tmp_path, profile="strict")
    _put(_local(root), ON, tmp_path)
    r = _run(root, tmp_path, "--check")
    assert r.returncode == 1 and "strict" in r.stdout, r.stdout + r.stderr


def test_allowed_domains_come_from_the_policy_only_when_it_is_an_allowlist(tmp_path) -> None:
    hosts = ["pypi.org", "files.pythonhosted.org"]
    listed = _repo(tmp_path / "a", policy={"network": "allowlist", "allowed_domains": hosts})
    assert _run(listed, tmp_path, "--write").returncode == 0
    sb = json.loads(_local(listed).read_text(encoding="utf-8"))["sandbox"]
    assert sb["network"]["allowedDomains"] == hosts
    denied = _repo(tmp_path / "b", policy={"network": "deny", "allowed_domains": hosts})
    assert _run(denied, tmp_path, "--write").returncode == 0
    assert "network" not in json.loads(_local(denied).read_text(encoding="utf-8"))["sandbox"]


@pytest.mark.parametrize("bad", [BROKEN, LINK, ["a", "list"]], ids=["not json", "link", "list"])
def test_a_settings_file_it_cannot_merge_into_is_left_alone(tmp_path, bad) -> None:
    root = _repo(tmp_path)
    _put(_local(root), bad, tmp_path)
    before = _local(root).read_bytes()
    r = _run(root, tmp_path, "--write")
    assert r.returncode == 2, r.stdout + r.stderr
    assert _local(root).read_bytes() == before
    assert _local(root).is_symlink() is (bad == LINK)


def test_a_policy_file_that_does_not_validate_stops_the_write(tmp_path) -> None:
    root = _repo(tmp_path, policy={"network": "sometimes"})
    r = _run(root, tmp_path, "--write")
    assert r.returncode == 2, r.stdout + r.stderr
    assert not _local(root).exists()
