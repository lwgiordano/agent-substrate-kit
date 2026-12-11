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


def _run(root: Path, home: Path, *args: str, backend: bool = True) -> subprocess.CompletedProcess:
    """`backend` decides whether this machine seems to have the tool Claude
    Code's sandbox needs (bubblewrap, or Seatbelt on macOS): a stand-in for it
    is put first on PATH, or PATH holds nothing at all. The answer must not
    depend on what the machine running the tests has installed."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("SUBSTRATE_") and k != "CLAUDE_CONFIG_DIR"}
    env["HOME"] = str(home)
    bin_dir = home / (".bin-with-backend" if backend else ".bin-empty")
    bin_dir.mkdir(exist_ok=True)
    if backend:
        tool = bin_dir / ("sandbox-exec" if sys.platform == "darwin" else "bwrap")
        tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        tool.chmod(0o755)
    env["PATH"] = str(bin_dir) + (os.pathsep + env.get("PATH", "") if backend else "")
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


# The same places as above, spelled another way. Each `{home}` is the home folder
# written out in full; the project is `{home}/repo`.
OTHER_SPELLINGS = [
    ("the home folder in full", "{home}", "too wide"),
    ("the home folder with a slash", "{home}/", "too wide"),
    ("the folder above home", "{home}/..", "too wide"),
    ("two slashes for the disk root", "//", "too wide"),
    ("up from the project", "..", "too wide"),
    ("further up from the project", "../..", "too wide"),
    ("a read-denied folder in full", "{home}/.ssh", "read-denied"),
    ("a read-denied folder through a dot", "~/./.ssh", "read-denied"),
    ("a read-denied folder through dot-dot", "~/cache/../.ssh/keys", "read-denied"),
    ("a read-denied file in the project", "{home}/repo/.env", "read-denied"),
    ("the user's Claude settings folder", "~/.claude", "Claude settings"),
    ("a folder inside it", "{home}/.claude/projects", "Claude settings"),
    ("a variable", "$HOME/cache", "cannot be checked"),
    ("another user's home", "~other/cache", "cannot be checked"),
    ("a glob that is not a star", "~/build/?", "cannot be checked"),
    ("nothing but a space", " ", "cannot be checked"),
    # Joined to `/.ssh`, pathlib drops the home folder: `~//.ssh` was judged as
    # `/.ssh` while the settings file received `~//.ssh`.
    ("a read-denied folder after a doubled slash", "~//.ssh", "read-denied"),
    ("the settings folder after three slashes", "~///.claude", "Claude settings"),
    ("the file of servers Claude Code starts", "~/.claude.json", "Claude settings"),
    # The string as written reaches the settings file, so it is not trimmed first.
    ("a space in front", " ~/cache", "cannot be checked"),
    ("a space behind", "~/cache ", "cannot be checked"),
]


@pytest.mark.parametrize("name,path,why", OTHER_SPELLINGS, ids=[c[0] for c in OTHER_SPELLINGS])
def test_a_write_path_is_judged_by_where_it_leads_not_how_it_is_spelled(
        tmp_path, name, path, why) -> None:
    """The check compared text, so `/home`, the home folder in full and
    `~/./.ssh` all passed where `~` and `~/.ssh` were refused."""
    root = _repo(tmp_path)
    r = _run(root, tmp_path, "--write", "--allow-write", path.format(home=tmp_path))
    assert r.returncode == 2 and why in r.stderr, r.stdout + r.stderr
    assert not _local(root).exists()


def test_a_link_to_a_read_denied_folder_is_refused(tmp_path) -> None:
    root = _repo(tmp_path)
    (tmp_path / "shortcut").symlink_to(tmp_path / ".ssh")
    (tmp_path / ".ssh").mkdir()
    r = _run(root, tmp_path, "--write", "--allow-write", "~/shortcut")
    assert r.returncode == 2 and "read-denied" in r.stderr, r.stdout + r.stderr


def test_dot_dot_after_a_link_is_applied_where_the_link_leads(tmp_path) -> None:
    """`link/..` is the folder above where the link leads. Collapsed as text
    first, it read as the folder the link is in, here the project."""
    root = _repo(tmp_path)
    (root / "lnk").symlink_to(tmp_path)
    r = _run(root, tmp_path, "--write", "--allow-write", "lnk/..")
    assert r.returncode == 2 and "too wide" in r.stderr, r.stdout + r.stderr
    assert not _local(root).exists()


def test_one_slash_is_also_read_as_the_project(tmp_path) -> None:
    """Claude Code reads `/x` in a permission rule as a path in the project. If
    a sandbox path is read the same way, `/lnk` is the link in the project."""
    root = _repo(tmp_path)
    (root / "lnk").symlink_to(tmp_path)
    r = _run(root, tmp_path, "--write", "--allow-write", "/lnk")
    assert r.returncode == 2 and "too wide" in r.stderr, r.stdout + r.stderr
    assert not _local(root).exists()


@pytest.mark.parametrize("name", [".claude.json", ".claude/settings.json"])
def test_a_claude_file_that_is_a_link_is_refused_where_it_leads(tmp_path, name) -> None:
    """A dotfiles setup keeps the real file elsewhere and leaves a link in its
    place. The folder that holds the real file then decides what Claude Code
    runs outside the sandbox."""
    root = _repo(tmp_path)
    real = tmp_path / "dotfiles" / "claude" / Path(name).name
    real.parent.mkdir(parents=True)
    real.write_text("{}", encoding="utf-8")
    link = tmp_path / name
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(real)
    for path in ("~/dotfiles", "~/dotfiles/claude", f"~/dotfiles/claude/{real.name}"):
        r = _run(root, tmp_path, "--write", "--allow-write", path)
        assert r.returncode == 2 and "Claude settings" in r.stderr, path + r.stdout + r.stderr
    assert not _local(root).exists()
    # A folder beside it is still one plain directory.
    r = _run(root, tmp_path, "--write", "--allow-write", "~/dotfiles2")
    assert r.returncode != 2 and "~/dotfiles2" in _local(root).read_text(encoding="utf-8")


def test_a_read_denied_entry_with_a_nul_is_skipped_and_said(tmp_path) -> None:
    root = _repo(tmp_path, policy={"deny_read": ["a\x00b", "~/.ssh"]})
    r = _run(root, tmp_path, "--write", "--allow-write", "~/cache")
    assert "Traceback" not in r.stderr and r.returncode == 0, r.stdout + r.stderr
    assert "could not be compared" in r.stderr and "a\\x00b" in r.stderr, r.stderr


@pytest.mark.parametrize("policy", [{"network": {}}, {"backend": []}, {"write_scope": []},
                                    {"env": {"mode": []}}])
def test_a_policy_value_of_the_wrong_type_is_refused_without_a_traceback(tmp_path, policy) -> None:
    """The policy loader tests each name against a set, so a list or an object
    in place of a name raised TypeError and the tool died with a traceback."""
    root = _repo(tmp_path, policy=policy)
    for mode in ("--plan", "--write"):
        r = _run(root, tmp_path, mode)
        assert r.returncode == 2 and "nothing was changed" in r.stderr, r.stdout + r.stderr
        assert "Traceback" not in r.stderr, r.stderr
    assert not _local(root).exists()


def test_a_read_denied_glob_is_judged_by_the_folder_in_front_of_it(tmp_path) -> None:
    root = _repo(tmp_path, policy={"deny_read": ["~/vault/*.pem"]})
    r = _run(root, tmp_path, "--write", "--allow-write", "~/vault/keys")
    assert r.returncode == 2 and "read-denied" in r.stderr, r.stdout + r.stderr
    assert _run(root, tmp_path, "--write", "--allow-write", "~/vault2").returncode == 0


def test_a_read_denied_entry_that_names_no_one_place_is_said_to_be_skipped(tmp_path) -> None:
    """An entry that starts with a glob still denies reads, but no write path
    can be compared with it. That is said, not passed over in silence."""
    root = _repo(tmp_path, policy={"deny_read": ["**/.env", "~/.ssh"]})
    r = _run(root, tmp_path, "--write", "--allow-write", "~/cache")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "could not be compared" in r.stderr and "'**/.env'" in r.stderr, r.stderr
    assert "~/.ssh" not in r.stderr
    # Nothing to say when no write path was asked for.
    assert "could not be compared" not in _run(root, tmp_path, "--plan").stderr


@pytest.mark.parametrize("path", ["~/.cache/uv", "{home}/cache", "//{home}/cache", "build"])
def test_one_directory_outside_the_read_denied_ones_is_accepted(tmp_path, path) -> None:
    root = _repo(tmp_path)
    given = path.format(home=str(tmp_path).lstrip("/") if path.startswith("//") else tmp_path)
    r = _run(root, tmp_path, "--write", "--allow-write", given)
    assert r.returncode == 0, r.stdout + r.stderr
    sb = json.loads(_local(root).read_text(encoding="utf-8"))["sandbox"]
    assert sb["filesystem"]["allowWrite"] == [given]


def test_a_policy_that_allows_every_host_is_refused(tmp_path) -> None:
    root = _repo(tmp_path, policy={"network": "allowlist", "allowed_domains": ["pypi.org", "*"]})
    r = _run(root, tmp_path, "--write")
    assert r.returncode == 2 and "every host" in r.stderr, r.stdout + r.stderr
    assert not _local(root).exists()


@pytest.mark.parametrize("host", ["*.com", "*.*", "**", "*.", "*.com.", "a*.example.com",
                                  "*.example.*", "", "  ", "*.localhost", "*.0.0",
                                  "*..example.com", "*.a.b.", "＊.example.com"])
def test_a_wildcard_wider_than_one_domain_is_refused(tmp_path, host) -> None:
    """Only a bare `*` was refused, so `*.com` reached the settings file."""
    root = _repo(tmp_path, policy={"network": "allowlist", "allowed_domains": ["pypi.org", host]})
    r = _run(root, tmp_path, "--write")
    assert r.returncode == 2 and "allowed_domains" in r.stderr, r.stdout + r.stderr
    assert not _local(root).exists()


@pytest.mark.parametrize("entry", ["0.0.0.0/0", "pypi.org/simple", "py pi.org", " pypi.org",
                                   "pypi.org\t", "pypi.org:443", "[::1]", "user@pypi.org",
                                   "pypi.org#x", "py,pi.org", "{a,b}.org", "py?i.org",
                                   "x%2f.org", "a\\b.org", "a_b.org", "pypi..org", "pypi.org.",
                                   ".pypi.org", "-", "-a.org", "a-.org", "a\x00b.org",
                                   "a\x1bb.org", "a​b.org", "exampleſ.org",
                                   "bücher.example", "a" * 64 + ".org"])
def test_an_entry_that_is_not_a_host_name_is_refused(tmp_path, entry) -> None:
    root = _repo(tmp_path, policy={"network": "allowlist", "allowed_domains": [entry]})
    r = _run(root, tmp_path, "--write")
    assert r.returncode == 2 and "not a host name" in r.stderr, r.stdout + r.stderr
    assert not _local(root).exists()


@pytest.mark.parametrize("entry", ["localhost", "10.0.0.5", "PyPI.org", "files.pythonhosted.org",
                                   "xn--bcher-kva.example", "a-b.example", "*.xn--p1ai.example"])
def test_one_host_name_is_accepted(tmp_path, entry) -> None:
    root = _repo(tmp_path, policy={"network": "allowlist", "allowed_domains": [entry]})
    r = _run(root, tmp_path, "--write")
    assert r.returncode == 0, r.stdout + r.stderr
    sb = json.loads(_local(root).read_text(encoding="utf-8"))["sandbox"]
    assert sb["network"]["allowedDomains"] == [entry]


def test_a_wildcard_in_front_of_one_full_domain_is_accepted(tmp_path) -> None:
    hosts = ["pypi.org", "*.pythonhosted.org", "*.s3.amazonaws.com"]
    root = _repo(tmp_path, policy={"network": "allowlist", "allowed_domains": hosts})
    assert _run(root, tmp_path, "--write").returncode == 0
    sb = json.loads(_local(root).read_text(encoding="utf-8"))["sandbox"]
    assert sb["network"]["allowedDomains"] == hosts


def test_write_does_not_say_strict_when_an_exclusion_keeps_it_open(tmp_path) -> None:
    """`--write --strict` printed "(strict)" and exited 0 while `--check --strict`,
    run next, said it was not: an existing `excludedCommands` entry is kept by
    the merge and lets those commands run outside the sandbox."""
    root = _repo(tmp_path)
    _put(_local(root), {"sandbox": {"excludedCommands": ["docker *"]}}, tmp_path)
    r = _run(root, tmp_path, "--write", "--strict")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "not strict" in r.stderr and "excludedCommands" in r.stderr, r.stderr
    assert "(strict)" not in r.stdout + r.stderr
    # The block is written all the same, and the exclusion is still there.
    sb = json.loads(_local(root).read_text(encoding="utf-8"))["sandbox"]
    assert sb["enabled"] is True and sb["allowUnsandboxedCommands"] is False
    assert sb["excludedCommands"] == ["docker *"]
    assert _run(root, tmp_path, "--check", "--strict").returncode == 1
    # Asking again changes nothing in the file and still does not claim strict.
    before = _local(root).read_bytes()
    again = _run(root, tmp_path, "--write", "--strict")
    assert again.returncode == 1 and "not strict" in again.stderr, again.stdout + again.stderr
    assert _local(root).read_bytes() == before
    # Without strict asked for, the same file is simply on.
    assert _run(root, tmp_path, "--write").returncode == 0


def test_write_does_not_say_on_when_the_users_own_settings_switch_it_off(tmp_path) -> None:
    root = _repo(tmp_path)
    _put(tmp_path / ".claude" / "settings.json", OFF, tmp_path)
    r = _run(root, tmp_path, "--write")
    assert r.returncode == 1 and "still off" in r.stderr, r.stdout + r.stderr
    assert "runs sandboxed" not in r.stdout + r.stderr
    assert json.loads(_local(root).read_text(encoding="utf-8"))["sandbox"]["enabled"] is True
    assert _run(root, tmp_path, "--check").returncode == 1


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


# --- v3.13.0: the reports say what this machine can do, and what is already in the files -------

ON = {"sandbox": {"enabled": True}}


def test_check_says_when_this_machine_cannot_start_the_sandbox(tmp_path) -> None:
    """`--check` answered from the settings files alone, so it said "on" on a
    machine with no bubblewrap, where Claude Code runs every command unsandboxed."""
    root = _repo(tmp_path)
    _put(_local(root), ON, tmp_path)
    r = _run(root, tmp_path, "--check")
    assert r.returncode == 0 and r.stdout.startswith("host sandbox: on"), r.stdout + r.stderr
    r = _run(root, tmp_path, "--check", backend=False)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "cannot start it on this machine" in r.stdout, r.stdout


def test_write_does_not_say_on_when_this_machine_cannot_start_the_sandbox(tmp_path) -> None:
    root = _repo(tmp_path)
    r = _run(root, tmp_path, "--write", backend=False)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "cannot start the sandbox on this machine" in r.stderr, r.stderr
    assert "The next shell command" not in r.stdout
    # The block is written all the same: it is right for a machine that has the tool.
    assert json.loads(_local(root).read_text(encoding="utf-8"))["sandbox"]["enabled"] is True


def test_check_lists_entries_this_tool_would_have_refused(tmp_path) -> None:
    """The merge never removes an entry, so a write path of `/` or a host of `*`
    that was already in a settings file stayed there and the report said "on"."""
    root = _repo(tmp_path)
    _put(_local(root), {"sandbox": {
        "enabled": True, "allowUnsandboxedCommands": False,
        "filesystem": {"allowWrite": ["/", "build"]},
        "network": {"allowedDomains": ["pypi.org", "*"]}}}, tmp_path)
    r = _run(root, tmp_path, "--check")
    assert r.returncode == 0, r.stdout + r.stderr  # listed; a failure only where strict is asked
    assert r.stdout.count("weak entry") == 2, r.stdout
    assert "allowWrite '/' is too wide" in r.stdout and "allowedDomains holds '*'" in r.stdout
    assert "'build'" not in r.stdout and "pypi.org" not in r.stdout
    r = _run(root, tmp_path, "--check", "--strict")
    assert r.returncode == 1 and "weak entry" in r.stdout, r.stdout + r.stderr


def test_weak_entries_in_the_users_own_settings_are_listed(tmp_path) -> None:
    root = _repo(tmp_path)
    _put(_local(root), ON, tmp_path)
    _put(tmp_path / ".claude" / "settings.json",
         {"sandbox": {"filesystem": {"allowWrite": ["~", "cache", 7]}}}, tmp_path)
    r = _run(root, tmp_path, "--check")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "the user's Claude settings: allowWrite '~' is too wide" in r.stdout, r.stdout
    assert "an allowWrite entry is not text" in r.stdout
    # A relative path there starts at the user's settings folder, which the
    # tool never lets commands write to; in a project file `cache` is fine.
    assert "/.claude/cache' overlaps the user's own Claude settings" in r.stdout, r.stdout
    assert r.stdout.count("weak entry") == 3


def test_strict_write_fails_on_a_weak_entry_already_in_the_file(tmp_path) -> None:
    root = _repo(tmp_path)
    _put(_local(root), {"sandbox": {"filesystem": {"allowWrite": ["/"]}}}, tmp_path)
    r = _run(root, tmp_path, "--write", "--strict")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "weak entry" in r.stderr and "(strict)" not in r.stdout
    r = _run(root, tmp_path, "--write")
    assert r.returncode == 0 and "weak entry" in r.stderr, r.stdout + r.stderr


def test_the_audit_of_existing_entries_is_bounded(tmp_path) -> None:
    """A settings file can hold hundreds of thousands of entries, and each one
    costs a path resolution: the report took half a minute on a large file."""
    root = _repo(tmp_path)
    _put(_local(root), {"sandbox": {"enabled": True,
                                   "filesystem": {"allowWrite": ["/"] * 250}}}, tmp_path)
    r = _run(root, tmp_path, "--check")
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.count("is too wide") == 200, r.stdout.count("is too wide")
    assert "50 more entries were not looked at" in r.stdout
