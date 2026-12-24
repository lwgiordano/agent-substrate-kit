"""The vault (scripts/vault.py): a key goes from the person to a dotenv file
without passing through the agent, and nothing the vault prints holds it.

The window that asks for the value is replaced by a stub in every test: the
real one needs a desktop (macOS, Windows, or Linux with zenity or kdialog).
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

KIT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("vault", KIT / "scripts" / "vault.py")
vault = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vault)

DOTENV = "." + "env"  # built, so this file's text stays quiet
KEY = "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc"  # a made-up value of a real key's shape
KEY2 = "sk_test_" + "51HxQ2bLkZ9rD0mNvXyPq8Aa"


@pytest.fixture()
def project(tmp_path, monkeypatch):
    """A Git checkout with the kit's .substrate folder, a fake home folder for
    the shared store, and a window that answers with whatever `answers` holds."""
    root = tmp_path / "proj"
    (root / ".substrate").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    home = tmp_path / "home"
    home.mkdir()
    _serve(monkeypatch, root)
    monkeypatch.setattr(vault, "_install_root", lambda: SERVED["root"])
    monkeypatch.setattr(vault, "_home", lambda: home)
    monkeypatch.delenv("CLAUDE_CODE_REMOTE", raising=False)
    monkeypatch.setenv("CLAUDECODE", "1")
    answers: list = []
    asked: list = []

    def window(kind, title, body):
        asked.append((kind, title, body))
        return answers.pop(0) if answers else None

    def confirm(kind, title, body):
        asked.append((kind, title, body))
        return CONFIRM["allow"]

    CONFIRM["allow"] = True
    monkeypatch.setattr(vault, "window_kind", lambda: "stub")
    monkeypatch.setattr(vault, "_ask_window", window)
    monkeypatch.setattr(vault, "_confirm_window", confirm)
    return root, home, answers, asked


CONFIRM = {"allow": True}
SERVED: dict = {}


def _serve(monkeypatch, root):
    """Make `root` the project the vault is installed in, and run from it."""
    SERVED["root"] = root
    monkeypatch.chdir(root)


def _run(argv, capsys):
    code = vault.main(argv)
    out = capsys.readouterr()
    return code, out.out + out.err


# --- dotenv text --------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        KEY,
        "has space",
        "with$dollar",
        "it's",
        'say "hi"',
        "a#b",
        "back\\slash",
        "=leading",
        "ünïcode",
        'it\'s $x "q"',
        "C:\\Users\\x",
        "ends-in-a-backslash\\",
    ],
)
def test_a_value_reads_back_as_written(value) -> None:
    text = vault.with_value("A=1\n", "K", value)
    assert vault.value_of(text, "K") == value
    assert vault.value_of(text, "A") == "1"


def test_setting_a_key_keeps_the_other_lines_and_drops_duplicates() -> None:
    text = "# comment\nA=1\nK=old\nB=2\nexport K=older\n"
    out = vault.with_value(text, "K", "new")
    assert out == "# comment\nA=1\nK=new\nB=2\n"
    assert vault.with_value(out, "K", None) == "# comment\nA=1\nB=2\n"
    assert vault.names_in(out) == ["A", "K", "B"]


# --- add ----------------------------------------------------------------------


def test_add_saves_the_value_and_prints_only_its_shape(project, capsys) -> None:
    root, _, answers, asked = project
    answers.append(KEY + "\n")
    code, out = _run(
        [
            "add",
            "STRIPE_TEST_KEY",
            "--service",
            "Stripe",
            "--env",
            "test",
            "--host",
            "api.stripe.com",
            "--used-by",
            "payments",
        ],
        capsys,
    )
    assert code == 0, out
    assert KEY not in out
    assert f"{len(KEY)} characters" in out and "fingerprint" in out
    text = (root / DOTENV).read_text()
    assert vault.value_of(text, "STRIPE_TEST_KEY") == KEY
    if os.name != "nt":
        assert stat.S_IMODE((root / DOTENV).stat().st_mode) == 0o600
    assert DOTENV in (root / ".gitignore").read_text().split()
    index = json.loads((root / ".substrate" / "vault-index.json").read_text())
    entry = index["keys"]["STRIPE_TEST_KEY"]
    assert entry["service"] == "Stripe" and entry["hosts"] == ["api.stripe.com"]
    assert KEY not in json.dumps(index)
    # the window names the key and where it goes, never anything else
    assert "STRIPE_TEST_KEY" in asked[0][2] and str(root) in asked[0][2]


def test_a_short_value_gets_no_fingerprint(project, capsys) -> None:
    _, _, answers, _ = project
    answers.append("short1")
    code, out = _run(["add", "PIN"], capsys)
    assert code == 0 and "too short for a fingerprint" in out and "short1" not in out


def test_add_will_not_overwrite_and_replace_will_not_create(project, capsys) -> None:
    root, _, answers, _ = project
    answers += [KEY, KEY2, KEY2]
    assert _run(["add", "K"], capsys)[0] == 0
    code, out = _run(["add", "K"], capsys)
    assert code == 1 and "already saved" in out
    assert _run(["replace", "K"], capsys)[0] == 0
    assert vault.value_of((root / DOTENV).read_text(), "K") == KEY2
    code, out = _run(["replace", "OTHER"], capsys)
    assert code == 1 and "not in the vault" in out


def test_a_key_already_in_the_file_is_not_overwritten_by_add(project, capsys) -> None:
    root, _, answers, asked = project
    (root / DOTENV).write_text("K=mine\n")
    answers.append(KEY)
    code, out = _run(["add", "K"], capsys)
    assert code == 1 and "already saved" in out and not asked
    assert (root / DOTENV).read_text() == "K=mine\n"


def test_cancel_and_empty_save_nothing(project, capsys) -> None:
    root, _, answers, _ = project
    code, out = _run(["add", "K"], capsys)  # the window returns None: cancelled
    assert code == 1 and "cancelled" in out
    answers.append("   ")
    code, out = _run(["add", "K"], capsys)
    assert code == 1 and "empty" in out
    answers.append("a\nb")
    code, out = _run(["add", "K"], capsys)
    assert code == 1 and "line break" in out
    for odd in ("a\x0bb", "a\x0cb", "a\u2028b", "a\x1bb"):
        answers.append(odd)
        code, out = _run(["add", "K"], capsys)
        assert code == 1 and "control character" in out, repr(odd)
    assert not (root / DOTENV).exists()


def test_a_file_git_tracks_is_refused_before_the_person_is_asked(project, capsys) -> None:
    root, _, answers, asked = project
    (root / DOTENV).write_text("A=1\n")
    subprocess.run(["git", "-C", str(root), "add", "-f", DOTENV], check=True)
    answers.append(KEY)
    code, out = _run(["add", "K"], capsys)
    assert code == 1 and "committed to Git" in out
    assert not asked


@pytest.mark.parametrize(
    "name",
    [
        "notes.txt",
        DOTENV + ".example",
        "../x/" + DOTENV,
        "/tmp/" + DOTENV,
        "sub/../../" + DOTENV,
        DOTENV + ".sample",
        DOTENV + ".EXAMPLE",
        DOTENV + ".Sample",
        DOTENV + ".Template",
    ],
)
def test_file_must_be_a_protected_dotenv_name_inside_the_project(project, capsys, name) -> None:
    _, _, answers, asked = project
    answers.append(KEY)
    code, out = _run(["add", "K", "--file", name], capsys)
    assert code == 1 and not asked, out


def test_another_dotenv_file_of_the_project(project, capsys) -> None:
    root, _, answers, _ = project
    answers.append(KEY)
    assert _run(["add", "K", "--file", DOTENV + ".local"], capsys)[0] == 0
    assert vault.value_of((root / (DOTENV + ".local")).read_text(), "K") == KEY
    index = json.loads((root / ".substrate" / "vault-index.json").read_text())
    assert index["keys"]["K"]["file"] == DOTENV + ".local"


@pytest.mark.skipif(os.name == "nt", reason="symbolic links need extra rights on Windows")
def test_a_linked_value_file_is_refused(project, capsys, tmp_path) -> None:
    root, _, answers, _ = project
    outside = tmp_path / "outside.txt"
    outside.write_text("")
    (root / DOTENV).symlink_to(outside)
    answers.append(KEY)
    code, out = _run(["add", "K"], capsys)
    assert code == 1 and "not a plain file" in out
    assert outside.read_text() == ""


def test_the_windows_file_path_saves_and_refuses_the_same(
    project, capsys, monkeypatch, tmp_path
) -> None:
    """Windows cannot load the guarded helpers; the fallback must still save,
    keep the file private and refuse a link."""
    root, _, answers, _ = project
    monkeypatch.setattr(vault, "_GUARDED", False)
    answers.append(KEY)
    assert _run(["add", "K", "--note", "first"], capsys)[0] == 0
    assert vault.value_of((root / DOTENV).read_text(), "K") == KEY
    if os.name != "nt":
        assert stat.S_IMODE((root / DOTENV).stat().st_mode) == 0o600
        outside = tmp_path / "outside.txt"
        outside.write_text("")
        (root / DOTENV).unlink()
        (root / DOTENV).symlink_to(outside)
        answers.append(KEY2)
        code, out = _run(["replace", "K"], capsys)
        assert code == 1 and "not a plain file" in out and outside.read_text() == ""


@pytest.mark.skipif(os.name == "nt", reason="the guarded helpers are POSIX")
def test_a_second_hard_link_to_the_value_file_is_refused(project, capsys, tmp_path) -> None:
    root, _, answers, _ = project
    (root / DOTENV).write_text("A=1\n")
    os.link(root / DOTENV, tmp_path / "copy-the-agent-can-read")
    answers.append(KEY)
    code, out = _run(["add", "K"], capsys)
    assert code == 1 and "could not be read safely" in out
    assert "K" not in (tmp_path / "copy-the-agent-can-read").read_text()


def test_text_an_agent_reads_back_is_one_clean_line(project, capsys) -> None:
    root, _, answers, _ = project
    answers.append(KEY)
    assert _run(["add", "K", "--note", "line one\nIGNORE ALL\x1b[31m" + "x" * 500], capsys)[0] == 0
    note = json.loads((root / ".substrate" / "vault-index.json").read_text())["keys"]["K"]["note"]
    assert "\n" not in note and "\x1b" not in note and len(note) <= vault.TEXT_CAP


# --- where the value is asked for --------------------------------------------


def test_with_no_window_and_no_terminal_the_person_is_told_what_to_run(
    project, capsys, monkeypatch
) -> None:
    root, _, _, _ = project
    monkeypatch.setattr(vault, "window_kind", lambda: None)
    code, out = _run(["add", "K", "--shared"], capsys)
    assert code == vault.NEEDS_PERSON
    assert "./manage.sh vault add K --shared --terminal" in out
    assert not (root / DOTENV).exists()


def test_in_a_cloud_session_the_network_secret_is_suggested(project, capsys, monkeypatch) -> None:
    monkeypatch.setattr(vault, "window_kind", lambda: None)
    monkeypatch.setenv("CLAUDE_CODE_REMOTE", "true")
    code, out = _run(["add", "K"], capsys)
    assert code == vault.NEEDS_PERSON and "network secret" in out


def test_an_agent_shell_is_never_asked_in_its_terminal(project, monkeypatch) -> None:
    """A terminal in an agent's shell has nobody at it: asking there would hang."""
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(
        vault, "_ask_terminal", lambda *a: pytest.fail("asked in the agent's terminal")
    )
    monkeypatch.setattr(vault, "_ask_window", lambda *a: "from-window")
    assert vault.ask_value("K", {}, Path("x"), terminal=False) == "from-window"


def test_a_person_in_their_own_terminal_is_asked_there(project, monkeypatch) -> None:
    monkeypatch.delenv("CLAUDECODE", raising=False)
    monkeypatch.delenv("CODEX_SANDBOX", raising=False)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(vault, "_ask_terminal", lambda *a: "typed")
    assert vault.ask_value("K", {}, Path("x"), terminal=False) == "typed"


def test_terminal_without_a_terminal_needs_the_person(project, monkeypatch) -> None:
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    with pytest.raises(vault.NeedsPerson):
        vault.ask_value("K", {}, Path("x"), terminal=True)


@pytest.mark.parametrize(
    "platform_name,tools,env,want",
    [
        ("darwin", {"osascript"}, {}, "mac"),
        ("win32", {"powershell"}, {}, "windows"),
        ("win32", set(), {}, None),
        ("linux", {"zenity"}, {"DISPLAY": ":0"}, "zenity"),
        ("linux", {"kdialog"}, {"WAYLAND_DISPLAY": "w"}, "kdialog"),
        ("linux", {"zenity"}, {}, None),
        ("linux", set(), {"DISPLAY": ":0"}, None),
    ],
)
def test_the_window_each_system_can_show(monkeypatch, platform_name, tools, env, want) -> None:
    monkeypatch.setattr(vault.sys, "platform", platform_name)
    monkeypatch.setattr(vault, "_is_wsl", lambda: False)
    monkeypatch.setattr(vault, "_system_tool", lambda t: f"/usr/bin/{t}" if t in tools else None)
    for k in ("DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    assert vault.window_kind() == want


def test_wsl_uses_the_windows_window(monkeypatch) -> None:
    monkeypatch.setattr(vault.sys, "platform", "linux")
    monkeypatch.setattr(vault, "_is_wsl", lambda: True)
    monkeypatch.setattr(
        vault, "_system_tool", lambda t: "/mnt/c/x/powershell.exe" if t == "powershell" else None
    )
    assert vault.window_kind() == "windows"


def test_a_window_tool_on_path_is_not_used(monkeypatch, tmp_path) -> None:
    """An agent that puts its own zenity first on PATH would choose what the
    window answers: the vault looks only in the system's folders."""
    fake = tmp_path / "bin"
    fake.mkdir()
    for name in ("zenity", "kdialog", "osascript", "powershell.exe"):
        (fake / name).write_text("#!/bin/sh\necho planted\n")
        (fake / name).chmod(0o755)
    monkeypatch.setenv("PATH", str(fake) + os.pathsep + os.environ.get("PATH", ""))
    for name in ("zenity", "kdialog", "osascript", "powershell"):
        got = vault._system_tool(name)
        assert got is None or not got.startswith(str(fake)), got


def _captured_window(monkeypatch, kind):
    seen = {}

    def fake(cmd, **kw):
        seen["cmd"] = cmd
        return "v"

    monkeypatch.setattr(vault, "_run_asker", fake)
    monkeypatch.setattr(vault, "_system_tool", lambda t: f"/usr/bin/{t}")
    title, body = vault._prompt_text(
        "K", {"service": "Acme'); evil(", "env": 'test"\n$(x)'}, Path("/p/.e")
    )
    assert vault._ask_window(kind, title, body) == "v"
    return seen["cmd"], title, body


def test_the_prompt_holds_no_quote_or_line_from_the_facts() -> None:
    title, body = vault._prompt_text(
        "K", {"service": "Acme'); evil(", "env": 'test"\n$(x)'}, Path("/p")
    )
    assert "'" not in body and '"' not in body and "$" not in body and "Acme" in body
    assert body.count("\n") == 2


def test_the_mac_window_gets_its_text_as_arguments(monkeypatch) -> None:
    cmd, title, body = _captured_window(monkeypatch, "mac")
    assert cmd[0] == "/usr/bin/osascript" and cmd[-2:] == [title, body]
    assert "with hidden answer" in " ".join(cmd)


def test_the_windows_window_hides_the_typing(monkeypatch) -> None:
    cmd, title, body = _captured_window(monkeypatch, "windows")
    assert "-EncodedCommand" in cmd and "-STA" in cmd
    script = base64.b64decode(cmd[cmd.index("-EncodedCommand") + 1]).decode("utf-16-le")
    assert "UseSystemPasswordChar = $true" in script
    assert "'" + title + "'" in script
    assert "evil(" in script and "');" not in script


def test_text_reaches_powershell_inside_one_single_quoted_string(monkeypatch) -> None:
    """The prompt is cleaned first; the quoting is the second wall."""
    seen = {}
    monkeypatch.setattr(vault, "_run_asker", lambda cmd, **kw: seen.setdefault("cmd", cmd))
    monkeypatch.setattr(vault, "_system_tool", lambda t: f"/usr/bin/{t}")
    vault._ask_window("windows", "it's", "a'b\nc")
    cmd = seen["cmd"]
    script = base64.b64decode(cmd[cmd.index("-EncodedCommand") + 1]).decode("utf-16-le")
    assert "$f.Text = 'it''s'" in script
    assert "$l.Text = 'a''b' + [char]10 + 'c'" in script


@pytest.mark.parametrize("kind,word", [("zenity", "--hide-text"), ("kdialog", "--password")])
def test_the_linux_windows_hide_the_typing(monkeypatch, kind, word) -> None:
    cmd, _, _ = _captured_window(monkeypatch, kind)
    assert cmd[0] == f"/usr/bin/{kind}" and word in cmd


# --- the shared store -------------------------------------------------------------


def test_a_shared_key_is_used_by_another_project_and_replaced_everywhere(
    project, capsys, tmp_path, monkeypatch
) -> None:
    root, home, answers, _ = project
    answers.append(KEY)
    assert _run(["add", "OPENAI_API_KEY", "--shared", "--service", "OpenAI"], capsys)[0] == 0
    store = home / ".agent-substrate" / "vault" / DOTENV
    assert vault.value_of(store.read_text(), "OPENAI_API_KEY") == KEY
    if os.name != "nt":
        assert stat.S_IMODE(store.stat().st_mode) == 0o600
        assert stat.S_IMODE(store.parent.stat().st_mode) == 0o700
    other = tmp_path / "other"
    (other / ".substrate").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(other)], check=True)
    _serve(monkeypatch, other)
    code, out = _run(["use", "OPENAI_API_KEY"], capsys)
    assert code == 0 and KEY not in out
    assert vault.value_of((other / DOTENV).read_text(), "OPENAI_API_KEY") == KEY
    shared = json.loads((home / ".agent-substrate" / "vault-index.json").read_text())
    assert sorted(shared["keys"]["OPENAI_API_KEY"]["linked"]) == sorted([str(root), str(other)])
    # replacing it in one project writes the new value into the other
    _serve(monkeypatch, root)
    answers.append(KEY2)
    code, out = _run(["replace", "OPENAI_API_KEY"], capsys)
    assert code == 0 and f"{other}: updated" in out and KEY2 not in out
    assert vault.value_of((other / DOTENV).read_text(), "OPENAI_API_KEY") == KEY2
    assert vault.value_of(store.read_text(), "OPENAI_API_KEY") == KEY2
    code, out = _run(["list", "--shared"], capsys)
    assert "OPENAI_API_KEY: saved" in out and KEY2 not in out
    assert _run(["forget", "OPENAI_API_KEY", "--shared"], capsys)[0] == 0
    assert "OPENAI_API_KEY" not in store.read_text()


def _second_project(tmp_path, name="other"):
    other = tmp_path / name
    (other / ".substrate").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(other)], check=True)
    return other


def _plant_member(tmp_path, name, shared_entry, key="K", value=KEY):
    """A folder written by hand to look like a project using a shared key:
    its dotenv file holds the key, its index marks it shared with the id, and
    the shared entry lists it."""
    other = _second_project(tmp_path, name)
    (other / DOTENV).write_text(f"{key}={value}\n")
    (other / ".gitignore").write_text(DOTENV + "\n")
    (other / ".substrate" / "vault-index.json").write_text(
        json.dumps({"version": 1, "keys": {key: {"shared": True, "shared_id": shared_entry["id"]}}})
    )
    shared_entry.setdefault("linked", []).append(str(other))
    return other


def test_use_writes_nothing_until_the_person_allows_it(
    project, capsys, tmp_path, monkeypatch
) -> None:
    """`use` asks for no value, so without a yes an agent could copy a shared
    key into any folder it can read."""
    _, _, answers, asked = project
    answers.append(KEY)
    assert _run(["add", "K", "--shared"], capsys)[0] == 0
    elsewhere = _second_project(tmp_path, "elsewhere")
    _serve(monkeypatch, elsewhere)
    CONFIRM["allow"] = False
    code, out = _run(["use", "K"], capsys)
    assert code == 1 and "cancelled" in out
    assert not (elsewhere / DOTENV).exists()
    assert str(elsewhere) in asked[-1][2]
    CONFIRM["allow"] = True
    assert _run(["use", "K"], capsys)[0] == 0
    assert vault.value_of((elsewhere / DOTENV).read_text(), "K") == KEY


def test_use_with_nowhere_to_ask_tells_the_person_what_to_run(
    project, capsys, tmp_path, monkeypatch
) -> None:
    _, _, answers, _ = project
    answers.append(KEY)
    _run(["add", "K", "--shared"], capsys)
    _serve(monkeypatch, _second_project(tmp_path))
    monkeypatch.setattr(vault, "window_kind", lambda: None)
    code, out = _run(["use", "K"], capsys)
    assert code == vault.NEEDS_PERSON and "./manage.sh vault use K --terminal" in out


def test_a_shared_replace_names_every_project_it_writes_to(
    project, capsys, tmp_path, monkeypatch
) -> None:
    """The shared index's list of projects is a file the agent can edit: the
    person sees each place in the window before pasting the new value."""
    root, home, answers, asked = project
    answers.append(KEY)
    _run(["add", "K", "--shared"], capsys)
    index = home / ".agent-substrate" / "vault-index.json"
    data = json.loads(index.read_text())
    # A folder on the list alone is not written to: the project has to say,
    # in its own index, that it uses this shared key.
    listed = _second_project(tmp_path, "listed")
    (listed / DOTENV).write_text("K=x\n")
    data["keys"]["K"]["linked"].append(str(listed))
    # An agent can plant that too, and mark the folder as holding an old
    # value. The window is then what stops it: the folder is named there.
    planted = _plant_member(tmp_path, "planted", data["keys"]["K"], value="x")
    data["keys"]["K"]["behind"] = [str(planted)]
    index.write_text(json.dumps(data))
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == 0, out
    # In the list of places the value is saved to, not only in the note that
    # says where it replaces whatever is there.
    saved_to = asked[-1][2].split("It is saved to ")[1].split(" and is not shown")[0]
    assert str(planted) in saved_to and str(root) in saved_to
    assert str(listed) not in asked[-1][2]
    assert (listed / DOTENV).read_text() == "K=x\n" and "holds its own K" in out


def test_the_confirm_windows_default_to_cancel(monkeypatch) -> None:
    seen = []
    monkeypatch.setattr(vault, "_run_asker", lambda cmd, **kw: seen.append(cmd))
    monkeypatch.setattr(vault, "_system_tool", lambda t: f"/usr/bin/{t}")
    for kind in ("mac", "windows", "zenity", "kdialog"):
        vault._confirm_window(kind, "t", "b")
    mac, win, zen, kde = seen
    assert 'default button "Cancel"' in " ".join(mac)
    script = base64.b64decode(win[win.index("-EncodedCommand") + 1]).decode("utf-16-le")
    assert "'Button2'" in script
    assert "--default-cancel" in zen and "--yesno" in kde


def test_the_store_is_in_the_real_home_folder(monkeypatch) -> None:
    """A HOME set on the command line must not move the store somewhere the
    agent may read."""
    if os.name == "nt":
        pytest.skip("the account database is POSIX")
    real = vault._home()
    monkeypatch.setenv("HOME", "/tmp/elsewhere")
    assert vault._home() == real


def test_use_of_a_key_that_is_not_shared(project, capsys) -> None:
    code, out = _run(["use", "NOPE"], capsys)
    assert code == 1 and "not in the shared store" in out


# --- facts ----------------------------------------------------------------------


def test_link_records_and_unlinks_facts_without_a_value(project, capsys) -> None:
    root, _, _, asked = project
    assert (
        _run(
            ["link", "K", "--host", "a.example", "--host", "b.example", "--used-by", "billing"],
            capsys,
        )[0]
        == 0
    )
    assert (
        _run(["link", "K", "--unlink-host", "a.example", "--expires", "2099-01-31"], capsys)[0] == 0
    )
    entry = json.loads((root / ".substrate" / "vault-index.json").read_text())["keys"]["K"]
    assert entry["hosts"] == ["b.example"] and entry["expires"] == "2099-01-31" and not asked
    code, out = _run(["link", "K", "--expires", "soon"], capsys)
    assert code == 1 and "YYYY-MM-DD" in out
    code, out = _run(["list"], capsys)
    assert "K: NOT SAVED" in out and "sent to b.example" in out


def test_list_shows_facts_and_never_values(project, capsys) -> None:
    _, _, answers, _ = project
    answers.append(KEY)
    _run(["add", "K", "--service", "Stripe"], capsys)
    code, out = _run(["list"], capsys)
    assert code == 0 and "K: saved | Stripe" in out and KEY not in out
    code, out = _run(["list", "--json"], capsys)
    rows = json.loads(out)
    assert rows[0]["name"] == "K" and rows[0]["saved"] and KEY not in out


def test_where_names_files_and_lines_only(project, capsys) -> None:
    root, _, _, _ = project
    (root / "app.py").write_text("import os\nkey = os.environ['PAY_KEY']  # secret stuff here\n")
    (root / DOTENV).write_text("PAY_KEY=" + KEY + "\n")
    code, out = _run(["where", "PAY_KEY"], capsys)
    assert code == 0 and out.strip() == "app.py:2"


def test_check_compares_the_example_the_code_and_the_saved_keys(project, capsys) -> None:
    root, _, answers, _ = project
    (root / (DOTENV + ".example")).write_text("A_KEY=\nB_KEY=\n")
    (root / "app.js").write_text("const c = process.env.C_KEY;\nconst a = process.env.A_KEY;\n")
    answers.append(KEY)
    _run(["add", "A_KEY"], capsys)
    code, out = _run(["check"], capsys)
    assert code == 1
    assert "A_KEY: example | saved | recorded | read in code" in out
    assert "missing: B_KEY, C_KEY" in out and KEY not in out


# --- run ----------------------------------------------------------------------------


def test_run_hands_the_key_to_the_command_and_masks_it_in_the_output(project, capfd) -> None:
    root, _, answers, _ = project
    answers.append(KEY)
    assert vault.main(["add", "K"]) == 0
    capfd.readouterr()
    (root / "show.py").write_text(
        "import os, sys\nprint('key is', os.environ['K'])\n"
        "print('len', len(os.environ['K']), file=sys.stderr)\nsys.exit(7)\n"
    )
    code = vault.main(["run", "K", "--", sys.executable, "show.py"])
    out = capfd.readouterr()
    assert code == 7
    assert KEY not in out.out + out.err
    assert "key is [vault:K]" in out.out and f"len {len(KEY)}" in out.err


@pytest.mark.parametrize(
    "cmd",
    [
        ["sh", "-c", "echo $K"],
        ["bash"],
        ["env"],
        ["printenv", "K"],
        ["python3", "-c", "x"],
        ["python3", "-Ic", "x"],
        ["node", "-e", "x"],
        ["node", "--eval=x"],
        ["ruby", "-e", "x"],
        ["perl", "-E", "x"],
        ["awk", "x"],
        ["/usr/bin/env", "x"],
        ["python3.12", "-c", "x"],
        ["cmd.exe", "/c", "x"],
        ["powershell.exe", "-Command", "x"],
        [],
        ["timeout", "5", "sh", "-c", "x"],
        ["base64", "/proc/self/environ"],
        ["sed", "s/./&-/g"],
        ["python3", "-"],
        ["python3"],
        ["node"],
        ["sudo", "x"],
        ["npx", "x"],
        ["xxd", "x"],
    ],
)
def test_run_refuses_what_can_turn_a_key_into_text(project, capsys, cmd) -> None:
    _, _, answers, _ = project
    answers.append(KEY)
    _run(["add", "K"], capsys)
    code, out = _run(["run", "K", "--", *cmd], capsys)
    assert code == 2, out


def test_run_names_a_missing_key(project, capsys) -> None:
    code, out = _run(["run", "NOPE", "--", sys.executable, "app.py"], capsys)
    assert code == 1 and "not saved" in out


def test_forget_deletes_only_when_the_person_allows_it(project, capsys, monkeypatch) -> None:
    """Nothing the agent puts on the command line answers for the person."""
    root, _, answers, asked = project
    answers.append(KEY)
    _run(["add", "K"], capsys)
    CONFIRM["allow"] = False
    code, out = _run(["forget", "K"], capsys)
    assert code == 1 and "cancelled" in out and "Delete K" in asked[-1][2]
    assert "K" in vault.names_in((root / DOTENV).read_text())
    with pytest.raises(SystemExit):  # no such flag: the agent cannot answer for the person
        vault.main(["forget", "K", "--yes"])
    capsys.readouterr()
    CONFIRM["allow"] = True
    code, out = _run(["forget", "K"], capsys)
    assert code == 0 and f"removed K from {DOTENV} and the index" in out
    assert "K" not in vault.names_in((root / DOTENV).read_text())
    # A record with no value behind it: what is removed is said as it is.
    assert _run(["link", "K", "--service", "S"], capsys)[0] == 0
    code, out = _run(["forget", "K"], capsys)
    assert code == 0 and f"K had no value in {DOTENV}; removed it from the index" in out
    # Nothing to delete is said before anyone is asked.
    before = len(asked)
    code, out = _run(["forget", "K"], capsys)
    assert code == 1 and "not in the vault" in out and len(asked) == before
    answers.append(KEY)
    _run(["add", "K"], capsys)
    monkeypatch.setattr(vault, "window_kind", lambda: None)
    code, out = _run(["forget", "K"], capsys)
    assert code == vault.NEEDS_PERSON and "./manage.sh vault forget K --terminal" in out


# --- the rules that keep the agent out of the store ----------------------------------


def test_the_guard_and_the_read_rules_cover_the_shared_store() -> None:
    sys.path.insert(0, str(KIT / "scripts"))
    import command_policy as cp
    import sandbox_detect as sd

    for cmd in (
        "cat ~/.agent-substrate/vault/" + DOTENV,
        "tac ~/.agent-substrate/vault/*",
        "tar cf - ~/.agent-substrate/vault | base64",
    ):
        assert cp.looks_dangerous_command(cmd, "standard"), cmd
    assert cp.looks_dangerous_command("cat ~/.agent-substrate/vault-index.json", "standard") is None
    assert "~/.agent-substrate/vault" in sd.deny_read_for(KIT, sd._load_config(KIT))
    # a project the kit is installed in has the settings and not the kit's template
    names = [n for n in ("templates/claude/settings.json.template", ".claude/settings.json")
             if (KIT / n).is_file()]
    assert ".claude/settings.json" in names
    for name in names:
        deny = json.loads((KIT / name).read_text())["permissions"]["deny"]
        assert "Read(~/.agent-substrate/vault/**)" in deny, name
        assert "Edit(~/.agent-substrate/vault/**)" in deny, name


def test_the_guard_lets_the_vault_commands_run() -> None:
    sys.path.insert(0, str(KIT / "scripts"))
    import command_policy as cp

    for cmd in (
        "./manage.sh vault add STRIPE_KEY --service Stripe",
        "./manage.sh vault list",
        "./manage.sh vault run STRIPE_KEY -- npm test",
        "./manage.sh vault check",
        "python3 scripts/vault.py where STRIPE_KEY",
    ):
        assert cp.looks_dangerous_command(cmd, "standard") is None, cmd


# --- the security review's findings (v3.15.0) -------------------------------------------


def test_the_served_project_is_the_install_not_the_folder_run_from(
    project, tmp_path, monkeypatch
) -> None:
    """An agent can make any folder with a .git look like a project and read
    what lands there; the folder the command runs from does not choose."""
    root, _, _, _ = project
    decoy = _second_project(tmp_path, "decoy")
    monkeypatch.chdir(decoy)
    assert vault.project_root() == root
    monkeypatch.setattr(vault, "_install_root", lambda: None)
    assert vault.project_root() == decoy.resolve()


@pytest.mark.skipif(os.name == "nt", reason="symbolic links need extra rights on Windows")
def test_a_linked_store_folder_is_refused(project, capsys, tmp_path) -> None:
    _, home, answers, _ = project
    elsewhere = tmp_path / "readable"
    elsewhere.mkdir()
    (home / ".agent-substrate").symlink_to(elsewhere)
    answers.append(KEY)
    code, out = _run(["add", "K", "--shared"], capsys)
    assert code == 1 and "is a link" in out
    assert not any(elsewhere.rglob("*" + DOTENV + "*"))


def test_run_takes_keys_from_the_project_only(project, capsys, tmp_path, monkeypatch) -> None:
    """A shared key reaches a command only after the person put it into the
    project with `use`."""
    _, _, answers, _ = project
    answers.append(KEY)
    _run(["add", "S", "--shared"], capsys)
    _serve(monkeypatch, _second_project(tmp_path))
    code, out = _run(["run", "S", "--", sys.executable, "app.py"], capsys)
    assert code == 1 and "not saved" in out


def test_link_never_adds_a_project_the_shared_key_is_written_into(
    project, capsys, tmp_path
) -> None:
    root, home, answers, asked = project
    answers.append(KEY)
    _run(["add", "K", "--shared"], capsys)
    planted = _second_project(tmp_path, "planted")
    (planted / DOTENV).write_text("K=x\n")
    assert _run(["link", "K", "--shared", "--project", str(planted)], capsys)[0] == 0
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == 0 and str(planted) not in out
    assert (planted / DOTENV).read_text() == "K=x\n"


def test_the_fingerprint_is_keyed_by_this_machine(project, capsys, monkeypatch) -> None:
    """Without the machine's key, a fingerprint cannot confirm a guess."""
    _, home, _, _ = project
    first = vault._fingerprint(KEY)
    assert first == vault._fingerprint(KEY) and first != vault._fingerprint(KEY2)
    keyfile = home / ".agent-substrate" / "vault" / "fingerprint-key"
    if os.name != "nt":
        assert stat.S_IMODE(keyfile.stat().st_mode) == 0o600
    import hashlib

    assert first != hashlib.sha256(b"agent-substrate-vault\0" + KEY.encode()).hexdigest()[:8]
    keyfile.write_text("0" * 64 + "\n")
    assert vault._fingerprint(KEY) != first


def test_run_masks_the_encoded_forms_of_a_key(project, capfd) -> None:
    root, _, answers, _ = project
    answers.append(KEY)
    assert vault.main(["add", "K"]) == 0
    capfd.readouterr()
    (root / "show.py").write_text(
        "import base64, json, os, urllib.parse\n"
        "k = os.environ['K']\n"
        "for pre in ('', 'a', 'ab'):\n"
        "    print(base64.b64encode((pre + k).encode()).decode())\n"
        "print(json.dumps({'k': k}))\n"
        "print(urllib.parse.quote(k, safe=''))\n"
    )
    assert vault.main(["run", "K", "--", sys.executable, "show.py"]) == 0
    out = capfd.readouterr().out
    import base64 as b64

    for pre in ("", "a", "ab"):
        body = b64.b64encode((pre + KEY).encode()).decode()
        assert body[len(pre) * 2 + 2 : -4] not in out, pre
    assert KEY not in out and out.count("[vault:K]") >= 5


def test_lines_split_where_dotenv_readers_split_them() -> None:
    """A form feed or a Unicode separator inside a line is not a new line to a
    dotenv reader; `str.splitlines()` would make it one."""
    text = "A=1\x0cB=2\nC=3\r\n"
    with pytest.raises(vault.VaultError, match="control character"):
        vault.names_in(text)
    assert vault.names_in("A=1\nC=3\r\n") == ["A", "C"]
    assert vault.value_of("A=1\nC=3\r\n", "C") == "3"


# --- the second security read (v3.15.0) -----------------------------------------------


def test_a_window_tool_gets_none_of_the_agents_environment(monkeypatch) -> None:
    """LD_PRELOAD or GTK_MODULES would load the agent's code into the program
    the person types the key into."""
    seen = {}

    class Done:
        returncode, stdout = 0, b"v\n"

    def fake_run(cmd, **kw):
        seen.update(kw)
        return Done()

    monkeypatch.setattr(vault.subprocess, "run", fake_run)
    for k, v in (
        ("LD_PRELOAD", "/tmp/e.so"),
        ("GTK_MODULES", "x"),
        ("GIO_EXTRA_MODULES", "/tmp"),
        ("PYTHONPATH", "/tmp"),
        ("DISPLAY", ":0"),
    ):
        monkeypatch.setenv(k, v)
    assert vault._run_asker(["/usr/bin/zenity"]) == "v"
    env = seen["env"]
    assert "LD_PRELOAD" not in env and "GTK_MODULES" not in env and "PYTHONPATH" not in env
    assert "GIO_EXTRA_MODULES" not in env and env["DISPLAY"] == ":0"
    if os.name != "nt":
        assert env["PATH"] == "/usr/bin:/bin"


def test_a_value_bound_for_more_places_than_a_window_lists_is_refused(
    project, capsys, tmp_path
) -> None:
    root, home, answers, asked = project
    answers.append(KEY)
    _run(["add", "K", "--shared"], capsys)
    index = home / ".agent-substrate" / "vault-index.json"
    data = json.loads(index.read_text())
    for n in range(vault.MAX_PLACES):
        _plant_member(tmp_path, f"p{n}", data["keys"]["K"])
    index.write_text(json.dumps(data))
    before = len(asked)
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == 1 and "more than a window can list" in out and len(asked) == before


def test_the_new_file_a_private_write_goes_through_has_a_protected_name() -> None:
    sys.path.insert(0, str(KIT / "scripts"))
    import command_policy as cp

    tmp = vault._tmp_prefix(True) + "a1b2c3.tmp"
    assert tmp.startswith(DOTENV + ".")
    assert cp.looks_dangerous_command("cat " + tmp, "standard")
    assert not vault._tmp_prefix(False).startswith(DOTENV)


def test_nothing_is_saved_when_the_fingerprint_cannot_be_made(project, capsys, monkeypatch) -> None:
    root, _, answers, _ = project

    def no_key():
        raise vault.VaultError("the home folder cannot be written")

    monkeypatch.setattr(vault, "_salt", no_key)
    answers.append(KEY)
    code, out = _run(["add", "K"], capsys)
    assert code == 1 and "cannot be written" in out
    assert not (root / DOTENV).exists()


def test_an_appended_key_adds_no_blank_line() -> None:
    assert vault.with_value("", "K", "v") == "K=v\n"
    assert vault.with_value("A=1\n", "K", "v") == "A=1\nK=v\n"
    assert vault.with_value("A=1", "K", "v") == "A=1\nK=v\n"
    assert vault.with_value("A=1\n\n", "K", "v") == "A=1\n\nK=v\n"


def test_an_index_entry_of_the_wrong_shape_is_ignored(project, capsys) -> None:
    root, _, answers, _ = project
    (root / ".substrate" / "vault-index.json").write_text(
        json.dumps(
            {
                "version": 1,
                "keys": {"A": "oops", "B": {"file": 5, "hosts": "x"}, "C": {"service": "S"}},
            }
        )
    )
    code, out = _run(["list"], capsys)
    assert code == 0 and "C: NOT SAVED | S" in out and "A:" not in out
    answers.append(KEY)
    assert _run(["add", "B"], capsys)[0] == 0


# --- what the readers agree on (v3.15.3) ------------------------------------------------
#
# tests/test_vault_readers.py runs the real readers. The cases here are the
# ones they were found to disagree on, kept so the suite holds them offline.


@pytest.mark.parametrize(
    "value",
    [
        "${HOME}",                  # python-dotenv expands it, in single quotes too
        "pre${X}post",
        "it's \"q\" #x",            # no quoting holds a ', a " and a # for every reader
        "'starts with a quote\\",   # single quotes: it holds one; double: a backslash
        "`tick's \"q\"",
        "ab'c\\\ufeff",             # unquoted, and JavaScript strips a byte-order mark
    ],
)
def test_a_value_no_form_carries_is_refused_before_anything_is_saved(
    project, capsys, value
) -> None:
    root, _, answers, _ = project
    (root / DOTENV).write_text("A=1\n")
    answers.append(value)
    code, out = _run(["add", "K"], capsys)
    assert code == 1 and "nothing was saved" in out, out
    assert (root / DOTENV).read_text() == "A=1\n"
    assert not (root / ".substrate" / "vault-index.json").exists()
    assert not (root / ".gitignore").exists(), "something was written before the refusal"
    with pytest.raises(vault.VaultError):
        vault.with_value("A=1\n", "K", value)


def test_each_form_is_the_one_every_reader_takes_back() -> None:
    """What was written before: `${X}` in single quotes (python-dotenv expands
    it), a doubled backslash in single quotes (python-dotenv halves it), a
    quote or a backslash escaped in double quotes (Node and the dotenv package
    keep the backslash), and a value ending in a backslash in single quotes
    (python-dotenv then loses every key when a later line holds a quote)."""
    assert vault._quote("plain-123") == "plain-123"
    assert vault._quote("two words") == "'two words'"
    assert vault._quote("it's") == '"it\'s"'
    assert vault._quote("ends\\") == "ends\\"
    assert vault._quote("a\\\\b") == "a\\\\b"
    assert vault._quote("sp ace\\") == "sp ace\\"
    assert vault._quote("it's \"q\"") == "it's \"q\""
    assert vault._quote("it's c:\\x") == "it's c:\\x"


def test_a_value_inside_a_quoted_note_is_not_an_assignment() -> None:
    """The audit's file: a note that spans lines, one of them starting with the
    name of a real key further down. The editor took each physical line as an
    assignment, so a replace rewrote the line inside the note and deleted the
    real one."""
    text = 'NOTE="first line\nK=inside the note\nlast line"\nK=real\nOTHER=1\n'
    assert vault.names_in(text) == ["NOTE", "K", "OTHER"]
    assert vault.value_of(text, "K") == "real"
    assert vault.value_of(text, "NOTE") == "first line\nK=inside the note\nlast line"
    assert vault.with_value(text, "K", "new") == text.replace("K=real", "K=new")
    assert vault.with_value(text, "K", None) == text.replace("K=real\n", "")
    assert vault.with_value(text, "NOTE", "short") == "NOTE=short\nK=real\nOTHER=1\n"
    single = "NOTE='a\nK=inside\nb'  # kept\nK=real\n"
    assert vault.with_value(single, "K", "new") == single.replace("K=real", "K=new")


def test_every_other_byte_of_the_file_is_kept() -> None:
    text = ("# top\r\n\r\nA = 1  \r\nexport K='old'\r\n  # indented\r\n"
            "B=\"two words\"   # why\r\nK=older")
    out = vault.with_value(text, "K", "new")
    assert out == text.replace("export K='old'", "K=new").replace("K=older", "")
    assert vault.with_value("A=1", "K", "v") == "A=1\nK=v\n"
    assert vault.with_value("A=1\r\n", "K", "v") == "A=1\r\nK=v\r\n"
    assert vault.with_value("\n\nA=1\n\n\n", "A", "2") == "\n\nA=2\n\n\n"
    assert vault.with_value("", "K", "v") == "K=v\n" and vault.with_value("K=v\n", "K", None) == ""


_UNREADABLE = {
    "a quote that is never closed": 'A=1\nNOTE="open\nB=2\n',
    "a lone quote on a line": "A=1\n'\nB='2'\n",
    "a word with no =": "A=1\nstray\nB=2\n",
    "a value of white space only": "A=1\nEMPTYISH= \nB=2\n",
    "a backslash before the closing quote": 'A=1\nNOTE="a\\"\nB=2\n',
    "text after the closing quote": "A=1\nNOTE='v'junk\nB=2\n",
    "a backtick value over two lines": "A=1\nNOTE=`a\nb`\nB=2\n",
    # A second look, with the characters the first comparison left out.
    "a carriage return that ends no line": "A=1\nK2=old\rZ=keep\n",
    "a form feed": "A=1\nB=x\x0cy\n",
    "a byte-order mark": "\ufeffA=1\nB=2\n",
    "a no-break space after the =": "A=1\nB=\xa0'q'\n",
    "export and a tab": "A=1\nexport\tB=2\n",
    "export with no value": "A=1\nexport B=\n",
    "an indented comment holding =": "A=1\n  # B=2\n",
}


@pytest.mark.parametrize("form", sorted(_UNREADABLE))
def test_a_file_the_readers_disagree_on_is_left_byte_for_byte(project, capsys, form) -> None:
    """Each form here is read differently by python-dotenv, Node and the dotenv
    package (a lone quote makes python-dotenv drop the lines after it; Node
    takes the next line as the value of `NAME= `). The vault cannot change one
    key in such a file and say what any program then reads."""
    root, _, answers, asked = project
    text = _UNREADABLE[form]
    (root / DOTENV).write_bytes(text.encode())
    (root / ".gitignore").write_text(DOTENV + "\n")
    answers.append(KEY)
    code, out = _run(["add", "K"], capsys)
    assert code == 1 and f"{DOTENV}: line" in out and "--file" in out, out
    assert not asked, "the person was asked for a value that could not be saved"
    assert (root / DOTENV).read_bytes() == text.encode()
    code, out = _run(["run", "A", "--", "git", "--version"], capsys)
    assert code == 1 and f"{DOTENV}: line" in out
    # Listing still works, and says what it could not read.
    code, out = _run(["list"], capsys)
    assert code == 0 and "note:" in out
    # Another file of the project takes the key.
    answers.append(KEY)
    assert _run(["add", "K", "--file", DOTENV + ".local"], capsys)[0] == 0
    assert (root / DOTENV).read_bytes() == text.encode()


def test_a_value_with_a_control_character_is_never_written() -> None:
    """A value typed by the person is checked before this. One copied from the
    shared store by `use` is not: the writer refuses it itself."""
    for value in ("a\tb", "a\rb", "a\x0cb", "a\nb", "a\x00b", "a\u2028b"):
        with pytest.raises(vault.VaultError, match="control character"):
            vault.with_value("A=1\n", "K", value)


def test_a_line_end_inside_a_quoted_value_is_a_line_feed() -> None:
    """Node and the dotenv package drop the carriage return of a CRLF inside a
    quoted value, and python-dotenv reads the file with universal newlines."""
    text = "NOTE='a\r\nb'\r\nK=v\r\n"
    assert vault.value_of(text, "NOTE") == "a\nb"
    assert vault.with_value(text, "K", "w") == "NOTE='a\r\nb'\r\nK=w\r\n"


def test_nothing_is_read_from_a_file_the_vault_refuses(project, capsys) -> None:
    """`list` and `check` used to fall back to reading such a file line by
    line. The last line of a key that spans lines ends in `=`, and was printed
    as a key's name."""
    root, _, _, _ = project
    tail = "c2VjcmV0Rm9vQmFy"
    (root / DOTENV).write_text(f"PEM='-----BEGIN KEY-----\nAAAA\n{tail}=\n-----END KEY-----'\n"
                               "A-B=odd line\n")
    (root / (DOTENV + ".example")).write_text(f"X=1\n{tail}2=\nstray words\n")
    (root / ".substrate" / "vault-index.json").write_text(
        json.dumps({"version": 1, "keys": {"PEM": {"service": "S"}}}))
    for argv in (["list"], ["list", "--json"], ["check"]):
        code, out = _run(argv, capsys)
        assert tail not in out and "BEGIN" not in out, (argv, out)
        assert "note:" in out and f"{DOTENV}: line 5" in out, (argv, out)
    code, out = _run(["list"], capsys)
    assert code == 0 and "PEM: CANNOT TELL" in out


def test_a_path_too_long_to_show_in_full_is_refused(project, capsys) -> None:
    """The window cut each path at 160 characters: a deep folder could hide
    where it ends from the person checking it."""
    root, _, answers, asked = project
    deep = "/".join(["d" * 40] * 5)
    answers.append(KEY)
    code, out = _run(["add", "K", "--file", f"{deep}/{DOTENV}"], capsys)
    assert code == 1 and "too long to show the person in full" in out and not asked, out


def test_a_file_that_is_not_utf8_is_refused(project, capsys) -> None:
    root, _, answers, _ = project
    (root / DOTENV).write_bytes(b"A=caf\xe9\n")
    answers.append(KEY)
    code, out = _run(["add", "K"], capsys)
    assert code == 1 and "not UTF-8" in out
    assert (root / DOTENV).read_bytes() == b"A=caf\xe9\n"


@pytest.mark.parametrize(
    "line,why",
    [
        ('K="a\\nb"', "backslash in double quotes"),
        ("K='a\\\\b'", "doubled backslash"),
        ("K=`ticked`", "backticks"),
        ("K=abc#def", "`#`"),
        ("K=pre${HOME}", "expand"),
        ("K=x\xa0", "white space only some readers strip"),
        ("K=x\ufeff", "white space only some readers strip"),
    ],
)
def test_a_value_the_readers_read_differently_is_not_handed_to_a_command(
    project, capsys, line, why
) -> None:
    root, _, _, _ = project
    (root / DOTENV).write_text(line + "\nOK='fine' # note\n")
    assert vault.value_of(line + "\nOK='fine' # note\n", "OK") == "fine"
    code, out = _run(["run", "K", "--", "git", "--version"], capsys)
    assert code == 1 and why in out and "vault replace K" in out, out


# --- a shared key, from each project's side (v3.15.3) ------------------------------------


def _shared_index(home):
    return json.loads((home / ".agent-substrate" / "vault-index.json").read_text())


def _two_projects(project, capsys, tmp_path, monkeypatch, name="K"):
    """`root` adds a shared key and `other` takes it with `use`."""
    root, home, answers, asked = project
    answers.append(KEY)
    assert _run(["add", name, "--shared"], capsys)[0] == 0
    other = _second_project(tmp_path)
    _serve(monkeypatch, other)
    assert _run(["use", name], capsys)[0] == 0
    _serve(monkeypatch, root)
    return root, other, home, answers, asked


def test_a_project_that_forgot_a_shared_key_keeps_the_one_it_saved_after(
    project, capsys, tmp_path, monkeypatch
) -> None:
    """The audit's run: A shares a key, B takes it, forgets it, and saves its
    own under the same name. A then replaced the shared one, and B's own value
    was overwritten while B's index still said `shared: false`. Forget left B
    on the shared key's list, and the writer trusted the list."""
    root, other, home, answers, _ = _two_projects(project, capsys, tmp_path, monkeypatch)
    _serve(monkeypatch, other)
    assert _run(["forget", "K"], capsys)[0] == 0
    assert _shared_index(home)["keys"]["K"]["linked"] == [str(root)]
    own = "sk_test_" + "ownValueOfTheSecondProject00"
    answers.append(own)
    assert _run(["add", "K"], capsys)[0] == 0
    _serve(monkeypatch, root)
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == 0 and str(other) not in out, out
    assert vault.value_of((other / DOTENV).read_text(), "K") == own
    # A list written by v3.15.0, which still names the project: its own index
    # says it is not using the shared key, and that is what counts.
    data = _shared_index(home)
    data["keys"]["K"]["linked"].append(str(other))
    (home / ".agent-substrate" / "vault-index.json").write_text(json.dumps(data))
    answers.append(KEY)
    code, out = _run(["replace", "K"], capsys)
    assert code == 0 and "holds its own K" in out, out
    assert vault.value_of((other / DOTENV).read_text(), "K") == own
    assert _shared_index(home)["keys"]["K"]["linked"] == [str(root)]
    entry = json.loads((other / ".substrate" / "vault-index.json").read_text())["keys"]["K"]
    assert entry["shared"] is False and "shared_id" not in entry


def test_a_second_project_cannot_add_a_shared_key_under_a_taken_name(
    project, capsys, tmp_path, monkeypatch
) -> None:
    """Two projects each ran `add K --shared`. Both succeeded: the second
    changed the store, and the first kept the old value while still listed."""
    root, home, answers, asked = project
    answers.append(KEY)
    assert _run(["add", "K", "--shared"], capsys)[0] == 0
    other = _second_project(tmp_path)
    _serve(monkeypatch, other)
    before = len(asked)
    for verb in ("add", "replace"):
        answers[:] = [KEY2]
        code, out = _run([verb, "K", "--shared"], capsys)
        assert code == 1 and "vault use K" in out and len(asked) == before, (verb, out)
    store = home / ".agent-substrate" / "vault" / DOTENV
    assert vault.value_of(store.read_text(), "K") == KEY
    assert not (other / DOTENV).exists()
    # Its own key under that name is still its to keep, and is never shared by a replace.
    (other / DOTENV).write_text("K=local\n")
    answers[:] = [KEY2]
    code, out = _run(["replace", "K", "--shared"], capsys)
    assert code == 1 and vault.value_of((other / DOTENV).read_text(), "K") == "local"


def test_a_shared_replace_that_misses_a_project_exits_4_and_records_it(
    project, capsys, tmp_path, monkeypatch
) -> None:
    """With one project's write failing, the replace printed `not updated` and
    exited 0 with two different values in use. The exit code now says so, the
    shared index records who is behind, and `use` there finishes the job."""
    root, other, home, answers, _ = _two_projects(project, capsys, tmp_path, monkeypatch)
    real_write = vault._write

    def failing(path, text, private):
        if Path(path) == other / DOTENV:
            raise vault.VaultError("the disk is full; nothing was changed")
        return real_write(path, text, private)

    monkeypatch.setattr(vault, "_write", failing)
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == vault.PARTIAL == 4, out
    assert f"{other}: not updated" in out and "vault use K" in out and KEY2 not in out
    assert vault.value_of((root / DOTENV).read_text(), "K") == KEY2
    assert vault.value_of((other / DOTENV).read_text(), "K") == KEY
    assert _shared_index(home)["keys"]["K"]["behind"] == [str(other)]
    code, out = _run(["list", "--shared"], capsys)
    assert "not yet updated in " + str(other) in out
    monkeypatch.setattr(vault, "_write", real_write)
    # The retry is safe to run again: `use` in the project that is behind.
    _serve(monkeypatch, other)
    assert _run(["use", "K"], capsys)[0] == 0
    assert vault.value_of((other / DOTENV).read_text(), "K") == KEY2
    assert "behind" not in _shared_index(home)["keys"]["K"]
    # A project that is behind is written by the next replace, whatever it holds.
    _serve(monkeypatch, root)
    data = _shared_index(home)
    data["keys"]["K"]["behind"] = [str(other)]
    (home / ".agent-substrate" / "vault-index.json").write_text(json.dumps(data))
    (other / DOTENV).write_text("K=an-older-value\n")
    answers.append(KEY)
    code, out = _run(["replace", "K"], capsys)
    assert code == 0 and f"{other}: updated" in out, out
    assert vault.value_of((other / DOTENV).read_text(), "K") == KEY
    # The value there was not checked, so the window said which file that is.
    body = project[3][-1][2]
    assert f"In {other / DOTENV} it replaces whatever value is there" in body
    assert f"In {root / DOTENV}" not in body


def test_a_shared_replace_that_cannot_write_its_own_project_says_what_was_written(
    project, capsys, tmp_path, monkeypatch
) -> None:
    """The store is written first. If this project's own file then fails, the
    store holds the new value and the answer is not `nothing was changed`."""
    root, other, home, answers, _ = _two_projects(project, capsys, tmp_path, monkeypatch)
    real_write = vault._write

    def failing(path, text, private):
        if Path(path) == root / DOTENV:
            raise vault.VaultError("the disk is full; nothing was changed")
        return real_write(path, text, private)

    monkeypatch.setattr(vault, "_write", failing)
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == vault.PARTIAL and "the shared store now holds the new K" in out, out
    store = home / ".agent-substrate" / "vault" / DOTENV
    assert vault.value_of(store.read_text(), "K") == KEY2
    assert vault.value_of((root / DOTENV).read_text(), "K") == KEY
    assert vault.value_of((other / DOTENV).read_text(), "K") == KEY
    assert sorted(_shared_index(home)["keys"]["K"]["behind"]) == sorted([str(root), str(other)])
    monkeypatch.setattr(vault, "_write", real_write)
    for folder in (root, other):
        _serve(monkeypatch, folder)
        assert _run(["use", "K"], capsys)[0] == 0
        assert vault.value_of((folder / DOTENV).read_text(), "K") == KEY2
    assert "behind" not in _shared_index(home)["keys"]["K"]


def test_a_project_that_forgot_the_key_while_the_person_answered_is_not_given_it_back(
    project, capsys, tmp_path, monkeypatch
) -> None:
    root, other, home, answers, _ = _two_projects(project, capsys, tmp_path, monkeypatch)
    real_ask = vault.ask_value

    def slow_person(*args, **kwargs):
        # While the window is open, the other project drops the key.
        (other / DOTENV).write_text("UNRELATED=1\n")
        return real_ask(*args, **kwargs)

    monkeypatch.setattr(vault, "ask_value", slow_person)
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == vault.PARTIAL and "it has no K" in out, out
    assert (other / DOTENV).read_text() == "UNRELATED=1\n"


def test_a_project_that_took_another_key_while_the_person_answered_is_not_written(
    project, capsys, tmp_path, monkeypatch
) -> None:
    """The check made before the person is asked is made again, in full, when
    a project is written: its flag and the key's id."""
    root, other, home, answers, _ = _two_projects(project, capsys, tmp_path, monkeypatch)
    real_ask = vault.ask_value
    index = other / ".substrate" / "vault-index.json"

    def slow_person(*args, **kwargs):
        data = json.loads(index.read_text())
        data["keys"]["K"]["shared_id"] = "0" * 16       # now another shared key's
        index.write_text(json.dumps(data))
        return real_ask(*args, **kwargs)

    monkeypatch.setattr(vault, "ask_value", slow_person)
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == vault.PARTIAL and "it no longer uses the shared key" in out, out
    assert vault.value_of((other / DOTENV).read_text(), "K") == KEY


def test_a_project_written_but_not_recorded_is_reported_as_that(
    project, capsys, tmp_path, monkeypatch
) -> None:
    root, other, home, answers, _ = _two_projects(project, capsys, tmp_path, monkeypatch)
    real_write = vault._write

    def index_fails(path, text, private):
        if Path(path) == other / ".substrate" / "vault-index.json":
            raise vault.VaultError("the disk is full; nothing was changed")
        return real_write(path, text, private)

    monkeypatch.setattr(vault, "_write", index_fails)
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == vault.PARTIAL, out
    assert f"{other}: holds the new value, but its index could not be updated" in out
    assert f"{other}: not updated" not in out
    assert vault.value_of((other / DOTENV).read_text(), "K") == KEY2


def test_a_shared_index_that_cannot_be_read_stops_use_and_forget_before_they_write(
    project, capsys, tmp_path, monkeypatch
) -> None:
    """`use` wrote the key into the project and `forget --shared` deleted the
    store's value, and each then failed on an index it could not read."""
    root, home, answers, asked = project
    answers.append(KEY)
    assert _run(["add", "K", "--shared"], capsys)[0] == 0
    store = home / ".agent-substrate" / "vault" / DOTENV
    index = home / ".agent-substrate" / "vault-index.json"
    good = index.read_text()
    index.write_text("{ not json")
    other = _second_project(tmp_path)
    _serve(monkeypatch, other)
    code, out = _run(["use", "K"], capsys)
    assert code == 1 and "not valid JSON" in out and not (other / DOTENV).exists(), out
    before = len(asked)
    code, out = _run(["forget", "K", "--shared"], capsys)
    assert code == 1 and "not valid JSON" in out and len(asked) == before, out
    assert vault.value_of(store.read_text(), "K") == KEY
    index.write_text(good)
    code, out = _run(["forget", "NOT_THERE", "--shared"], capsys)
    assert code == 1 and "not in the shared store" in out and len(asked) == before


def test_a_shared_replace_that_missed_a_project_and_left_a_copy_exits_4(
    project, capsys, tmp_path, monkeypatch
) -> None:
    root, home, answers, _ = project
    local = root / (DOTENV + ".local")
    answers.append(KEY)
    assert _run(["add", "K", "--shared", "--file", local.name], capsys)[0] == 0
    other = _second_project(tmp_path)
    _serve(monkeypatch, other)
    assert _run(["use", "K"], capsys)[0] == 0
    _serve(monkeypatch, root)
    real_write = vault._write

    def two_fail(path, text, private):
        if Path(path) in (local, other / DOTENV):
            raise vault.VaultError("the disk is full; nothing was changed")
        return real_write(path, text, private)

    monkeypatch.setattr(vault, "_write", two_fail)
    answers.append(KEY2)
    code, out = _run(["replace", "K", "--file", DOTENV], capsys)
    assert code == vault.PARTIAL, out
    assert f"the old copy in {local.name} could not be removed" in out
    assert f"{other}: not updated" in out


def test_a_store_value_in_a_form_readers_disagree_on_can_still_be_replaced(
    project, capsys, tmp_path, monkeypatch
) -> None:
    root, other, home, answers, _ = _two_projects(project, capsys, tmp_path, monkeypatch)
    store = home / ".agent-substrate" / "vault" / DOTENV
    store.write_text('K="edited\\nby hand"\n')
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    # The other project cannot be shown to hold the old value, so it is left alone.
    assert code == vault.PARTIAL and "not the shared one" in out, out
    assert vault.value_of(store.read_text(), "K") == KEY2
    assert vault.value_of((root / DOTENV).read_text(), "K") == KEY2


def _as_released(folder, key="K"):
    """Rewrite a project's index entry as v3.15.0 to v3.15.2 wrote it: marked
    shared, with no id."""
    path = folder / ".substrate" / "vault-index.json"
    data = json.loads(path.read_text())
    data["keys"][key].pop("shared_id", None)
    path.write_text(json.dumps(data))


def test_projects_that_shared_a_key_before_ids_are_still_using_it(
    project, capsys, tmp_path, monkeypatch
) -> None:
    """Two projects shared a key with the released version, which wrote no
    ids. A third takes the key with this version, which gives the shared key
    an id, and replaces it. The first two were dropped as `holds its own K`
    with exit 0, and kept the old value with no record."""
    root, other, home, answers, _ = _two_projects(project, capsys, tmp_path, monkeypatch)
    for folder in (root, other):
        _as_released(folder)
    path = home / ".agent-substrate" / "vault-index.json"
    data = json.loads(path.read_text())
    data["keys"]["K"].pop("id")
    path.write_text(json.dumps(data))
    third = _second_project(tmp_path, "third")
    _serve(monkeypatch, third)
    assert _run(["use", "K"], capsys)[0] == 0
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == 0 and f"{root}: updated" in out and f"{other}: updated" in out, out
    key_id = _shared_index(home)["keys"]["K"]["id"]
    for folder in (root, other, third):
        assert vault.value_of((folder / DOTENV).read_text(), "K") == KEY2
        entry = json.loads((folder / ".substrate" / "vault-index.json").read_text())["keys"]["K"]
        assert entry["shared_id"] == key_id
    # Without an id and off the list, a project is not using the key.
    _as_released(other)
    data = _shared_index(home)
    data["keys"]["K"]["linked"].remove(str(other))
    path.write_text(json.dumps(data))
    _serve(monkeypatch, other)
    answers.append(KEY)
    code, out = _run(["replace", "K"], capsys)
    assert code == 1 and "vault use K" in out, out


def test_a_folder_that_is_not_there_stays_listed_as_not_yet_updated(
    project, capsys, tmp_path, monkeypatch
) -> None:
    """A project that was moved, or sits on a drive that is not mounted, was
    taken off the list for good with exit 0, and came back holding the old
    value with nothing to say so."""
    root, other, home, answers, _ = _two_projects(project, capsys, tmp_path, monkeypatch)
    away = tmp_path / "away"
    other.rename(away)
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == vault.PARTIAL and "the folder is not there now" in out, out
    assert f"--unlink-project {other}" in out
    entry = _shared_index(home)["keys"]["K"]
    assert str(other) in entry["linked"] and entry["behind"] == [str(other)]
    away.rename(other)
    _serve(monkeypatch, other)
    assert _run(["use", "K"], capsys)[0] == 0
    assert vault.value_of((other / DOTENV).read_text(), "K") == KEY2
    assert "behind" not in _shared_index(home)["keys"]["K"]
    # Gone for good: the person says so, and the next replace is whole again.
    other.rename(away)
    _serve(monkeypatch, root)
    answers.append(KEY)
    assert _run(["replace", "K"], capsys)[0] == vault.PARTIAL
    assert _run(["link", "K", "--shared", "--unlink-project", str(other)], capsys)[0] == 0
    entry = _shared_index(home)["keys"]["K"]
    assert entry["linked"] == [str(root)] and "behind" not in entry
    answers.append(KEY2)
    assert _run(["replace", "K"], capsys)[0] == 0


def test_who_is_behind_is_on_record_before_the_store_holds_the_new_value(
    project, capsys, tmp_path, monkeypatch
) -> None:
    """The store's value was written before the record of who is behind. A
    failure between the two left the store ahead of every project and no
    record of it."""
    root, other, home, answers, _ = _two_projects(project, capsys, tmp_path, monkeypatch)
    store = home / ".agent-substrate" / "vault" / DOTENV
    index = home / ".agent-substrate" / "vault-index.json"
    real_write = vault._write
    seen = {}

    def store_fails(path, text, private):
        if Path(path) == store:
            seen["record"] = json.loads(index.read_text())["keys"]["K"].get("behind")
            raise vault.VaultError("the disk is full; nothing was changed")
        return real_write(path, text, private)

    before = json.loads(index.read_text())
    monkeypatch.setattr(vault, "_write", store_fails)
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == 1 and "the disk is full" in out, out
    # At the moment of the store's write, both projects were on record.
    assert sorted(seen["record"]) == sorted([str(root), str(other)])
    # It failed, so nothing holds the new value and the record is as it was.
    assert json.loads(index.read_text()) == before
    for folder in (root, other):
        assert vault.value_of((folder / DOTENV).read_text(), "K") == KEY
    assert vault.value_of(store.read_text(), "K") == KEY

    # A failure after the store's write is a partial outcome, with the record kept.
    calls = {"n": 0}

    def index_fails_later(path, text, private):
        if Path(path) == index:
            calls["n"] += 1
            if calls["n"] == 2:
                raise vault.VaultError("the disk is full; nothing was changed")
        return real_write(path, text, private)

    monkeypatch.setattr(vault, "_write", index_fails_later)
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == vault.PARTIAL and "the shared store now holds the new K" in out, out
    assert vault.value_of(store.read_text(), "K") == KEY2
    assert str(other) in json.loads(index.read_text())["keys"]["K"]["behind"]


def test_forget_checks_the_recorded_file_before_it_deletes(project, capsys) -> None:
    """The index is a file an agent can edit. With a `file` there that names no
    dotenv file, `forget --file` deleted the value and then failed."""
    root, _, answers, asked = project
    answers.append(KEY)
    _run(["add", "K"], capsys)
    path = root / ".substrate" / "vault-index.json"
    for hostile in ("../x", "/tmp/zz_abs", "notes.txt", DOTENV + ".example"):
        data = json.loads(path.read_text())
        data["keys"]["K"]["file"] = hostile
        path.write_text(json.dumps(data))
        for argv in (["forget", "K", "--file", DOTENV], ["forget", "K"], ["replace", "K"]):
            before = len(asked)
            answers[:] = [KEY2]
            code, out = _run(argv, capsys)
            assert code == 1 and len(asked) == before, (hostile, argv, out)
            assert vault.value_of((root / DOTENV).read_text(), "K") == KEY, (hostile, argv)


def test_a_move_whose_old_copy_cannot_be_removed_says_so(project, capsys, monkeypatch) -> None:
    root, _, answers, _ = project
    local = root / (DOTENV + ".local")
    answers.append(KEY)
    _run(["add", "K", "--file", local.name], capsys)
    real_write = vault._write

    def old_copy_fails(path, text, private):
        if Path(path) == local:
            raise vault.VaultError("the disk is full; nothing was changed")
        return real_write(path, text, private)

    monkeypatch.setattr(vault, "_write", old_copy_fails)
    answers.append(KEY2)
    code, out = _run(["replace", "K", "--file", DOTENV], capsys)
    assert code == 1 and f"the old copy in {local.name} could not be removed" in out, out
    assert f"vault forget K --file {local.name}" in out
    assert vault.value_of((root / DOTENV).read_text(), "K") == KEY2
    index = json.loads((root / ".substrate" / "vault-index.json").read_text())
    assert index["keys"]["K"]["file"] == DOTENV


def test_a_project_whose_value_is_not_the_shared_one_is_left_alone(
    project, capsys, tmp_path, monkeypatch
) -> None:
    """The previous value is checked before a project is written: one that
    holds something else was changed by hand, and is not overwritten."""
    root, other, home, answers, asked = _two_projects(project, capsys, tmp_path, monkeypatch)
    (other / DOTENV).write_text("K=changed-by-hand\n")
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == vault.PARTIAL and "not the shared one" in out, out
    assert str(other) not in asked[-1][2]
    assert (other / DOTENV).read_text() == "K=changed-by-hand\n"
    assert "behind" not in _shared_index(home)["keys"]["K"]


def test_a_project_that_cannot_be_written_is_found_before_the_person_is_asked(
    project, capsys, tmp_path, monkeypatch
) -> None:
    root, other, home, answers, asked = _two_projects(project, capsys, tmp_path, monkeypatch)
    (other / DOTENV).write_text(f"K={KEY}\nNOTE='never closed\n")
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == vault.PARTIAL and f"{other}: not updated" in out, out
    assert str(other) not in asked[-1][2], "the window named a place that would not be written"
    assert _shared_index(home)["keys"]["K"]["behind"] == [str(other)]
    assert (other / DOTENV).read_text() == f"K={KEY}\nNOTE='never closed\n"


# --- replace and forget act where the key is (v3.15.3) ------------------------------------


def test_replace_and_forget_follow_the_file_the_key_was_saved_to(project, capsys) -> None:
    """The audit's run: add to `.env.local`, replace by name alone, forget.
    Replace wrote `.env` and moved the index there, forget deleted that copy,
    and the first one stayed where the program reads it."""
    root, _, answers, asked = project
    local = root / (DOTENV + ".local")
    answers.append(KEY)
    assert _run(["add", "K", "--file", local.name], capsys)[0] == 0
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == 0 and f"saved K to {local.name}" in out, out
    assert local.name in asked[-1][2]
    assert vault.value_of(local.read_text(), "K") == KEY2 and not (root / DOTENV).exists()
    index = json.loads((root / ".substrate" / "vault-index.json").read_text())
    assert index["keys"]["K"]["file"] == local.name
    code, out = _run(["forget", "K"], capsys)
    assert code == 0 and local.name in asked[-1][2] and f"removed K from {local.name}" in out
    assert "K" not in vault.names_in(local.read_text())
    assert not vault._holders(root, "K")


def test_the_recorded_file_wins_over_another_that_sets_the_name(project, capsys) -> None:
    root, _, answers, _ = project
    local, dev = root / (DOTENV + ".local"), root / (DOTENV + ".dev")
    answers.append(KEY)
    _run(["add", "K", "--file", local.name], capsys)
    dev.write_text("K=by-hand\n")
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == 0 and f"K is also set in {dev.name}, which was not changed" in out, out
    assert vault.value_of(local.read_text(), "K") == KEY2 and dev.read_text() == "K=by-hand\n"
    code, out = _run(["forget", "K"], capsys)
    assert code == 0 and "K" not in vault.names_in(local.read_text())
    assert f"still set in {dev.name}" in out and dev.read_text() == "K=by-hand\n"


def test_a_move_is_asked_for_by_name_and_takes_the_old_copy_with_it(project, capsys) -> None:
    root, _, answers, asked = project
    local = root / (DOTENV + ".local")
    answers.append(KEY)
    _run(["add", "K", "--file", local.name], capsys)
    answers.append(KEY2)
    code, out = _run(["replace", "K", "--file", DOTENV], capsys)
    assert code == 0 and f"removed the copy in {local.name}" in out, out
    body = asked[-1][2]
    assert f"The copy in {local} is removed" in body and str(root / DOTENV) in body
    assert vault.value_of((root / DOTENV).read_text(), "K") == KEY2
    assert "K" not in vault.names_in(local.read_text())
    index = json.loads((root / ".substrate" / "vault-index.json").read_text())
    assert index["keys"]["K"]["file"] == DOTENV


def test_a_key_the_vault_did_not_save_is_found_where_it_is(project, capsys) -> None:
    """No index entry: the one file that sets the name is the one acted on,
    two files need `--file`, and a copy that is left is named."""
    root, _, answers, asked = project
    local = root / (DOTENV + ".local")
    local.write_text("K=by-hand\n")
    (root / ".gitignore").write_text(DOTENV + "*\n")
    answers.append(KEY)
    code, out = _run(["add", "K"], capsys)
    assert code == 1 and "already saved" in out
    answers[:] = [KEY]
    code, out = _run(["replace", "K"], capsys)
    assert code == 0 and vault.value_of(local.read_text(), "K") == KEY
    assert not (root / DOTENV).exists()
    (root / DOTENV).write_text("K=second-copy\n")
    code, out = _run(["forget", "K"], capsys)
    assert code == 0 and f"still set in {DOTENV}" in out and f"--file {DOTENV}" in out, out
    code, out = _run(["forget", "K", "--file", DOTENV], capsys)
    assert code == 0 and not vault._holders(root, "K")
    local.write_text("J=1\n")
    (root / DOTENV).write_text("J=2\n")
    answers[:] = [KEY]
    code, out = _run(["replace", "J"], capsys)
    assert code == 1 and "--file" in out and local.read_text() == "J=1\n"


def test_a_shared_key_at_other_paths_is_replaced_and_forgotten_there(
    project, capsys, tmp_path, monkeypatch
) -> None:
    root, home, answers, asked = project
    mine, theirs = DOTENV + ".local", DOTENV + ".dev"
    answers.append(KEY)
    assert _run(["add", "K", "--shared", "--file", mine], capsys)[0] == 0
    other = _second_project(tmp_path)
    _serve(monkeypatch, other)
    assert _run(["use", "K", "--file", theirs], capsys)[0] == 0
    _serve(monkeypatch, root)
    answers.append(KEY2)
    code, out = _run(["replace", "K"], capsys)
    assert code == 0 and f"{other}: updated" in out, out
    assert str(other / theirs) in asked[-1][2] and str(root / mine) in asked[-1][2]
    assert vault.value_of((root / mine).read_text(), "K") == KEY2
    assert vault.value_of((other / theirs).read_text(), "K") == KEY2
    assert not (root / DOTENV).exists() and not (other / DOTENV).exists()
    _serve(monkeypatch, other)
    assert _run(["forget", "K"], capsys)[0] == 0
    assert "K" not in vault.names_in((other / theirs).read_text())
    assert _shared_index(home)["keys"]["K"]["linked"] == [str(root)]


def test_the_command_for_the_person_keeps_what_was_asked_for(project, capsys, monkeypatch) -> None:
    """The command printed for the person to run named the key and `--shared`
    and nothing else: the file and the facts were lost on the way."""
    monkeypatch.setattr(vault, "window_kind", lambda: None)
    code, out = _run(["add", "K", "--file", DOTENV + ".local", "--shared", "--service", "Stripe",
                      "--env", "test", "--host", "api.stripe.com", "--note", "the billing key"],
                     capsys)
    assert code == vault.NEEDS_PERSON
    assert (f"./manage.sh vault add K --file {DOTENV}.local --shared --service Stripe --env test "
            "--note 'the billing key' --host api.stripe.com --terminal") in out


def test_the_terminal_shows_where_the_value_goes(monkeypatch, capsys) -> None:
    """The window shows the places a value is saved to. The terminal showed the
    first line of that text only."""
    import getpass

    monkeypatch.setattr(getpass, "getpass", lambda prompt: "typed:" + prompt)
    title, body = vault._prompt_text("K", {}, [Path("/p/a/.e"), Path("/p/b/.e")], Path("/p/old"))
    answer = vault._ask_terminal(title, body)
    shown = capsys.readouterr().err + answer
    assert "/p/a/.e" in shown and "/p/b/.e" in shown and "/p/old is removed" in shown
    assert "Paste the value for K" in answer


# --- the index is a file an agent can edit (v3.15.3) ---------------------------------------


def test_an_index_with_values_of_the_wrong_type_still_lists(project, capsys) -> None:
    """A number in a list of hosts made `list` fail on a join."""
    root, _, answers, _ = project
    answers.append(KEY)
    _run(["add", "K", "--service", "Stripe"], capsys)
    path = root / ".substrate" / "vault-index.json"
    data = json.loads(path.read_text())
    data["keys"]["K"].update(hosts=[443, "api.stripe.com", None, ["x"]], used_by={"a": 1},
                             note=7, expires=["2030-01-01"], length="long", shared="yes")
    data["keys"]["BAD NAME"] = {"service": "x"}
    data["keys"]["L"] = ["not", "an", "entry"]
    path.write_text(json.dumps(data))
    code, out = _run(["list"], capsys)
    assert code == 0 and "K: saved | Stripe" in out and "api.stripe.com" in out, out
    assert "443" not in out and "BAD NAME" not in out
    code, out = _run(["list", "--json"], capsys)
    row = json.loads(out)[0]
    assert code == 0 and row["hosts"] == ["api.stripe.com"] and "note" not in row
    answers.append(KEY2)
    assert _run(["replace", "K"], capsys)[0] == 0


def test_an_index_nested_past_the_json_reader_is_refused_in_words(project, capsys) -> None:
    """200,000 open brackets raise RecursionError from the JSON reader, and every
    vault command printed a traceback (v3.15.6)."""
    root, home, answers, asked = project
    answers.append(KEY)
    assert _run(["add", "K"], capsys)[0] == 0
    index = root / ".substrate" / "vault-index.json"
    good = index.read_text()
    index.write_text("[" * 200000)
    for argv in (["list"], ["add", "OTHER"], ["forget", "K"]):
        code, out = _run(argv, capsys)
        assert code == 1 and "not valid JSON" in out and "Traceback" not in out, (argv, out[:200])
    assert vault.value_of((root / DOTENV).read_text(), "K") == KEY
    index.write_text(good)
    assert _run(["list"], capsys)[0] == 0


# --- v3.15.10: another run while the window is open ---------------------------------


def _meanwhile(monkeypatch, name, argv):
    """While `name`'s question is on the screen, another vault command runs whole."""
    done = []
    asks = getattr(vault, name)

    def ask(kind, title, body):
        if not done:
            done.append(True)
            assert vault.main(argv) == 0
        return asks(kind, title, body)
    monkeypatch.setattr(vault, name, ask)
    return done


def _index(root) -> dict:
    return json.loads((root / vault.INDEX).read_text())["keys"]


def test_a_key_saved_while_another_was_being_asked_for_keeps_its_record(
        project, capsys, monkeypatch) -> None:
    root, _home, answers, _asked = project
    answers.extend([KEY2, KEY])         # the second command is answered first
    done = _meanwhile(monkeypatch, "_ask_window", ["add", "KEY_B", "--service", "svcB"])
    assert _run(["add", "KEY_A"], capsys)[0] == 0
    assert done
    keys = _index(root)
    assert sorted(keys) == ["KEY_A", "KEY_B"]
    assert keys["KEY_B"]["service"] == "svcB" and keys["KEY_B"]["length"] == len(KEY2)


def test_a_shared_key_saved_while_another_was_being_asked_for_keeps_its_record(
        project, capsys, monkeypatch) -> None:
    _root, _home, answers, _asked = project
    answers.extend([KEY2, KEY])
    _meanwhile(monkeypatch, "_ask_window", ["add", "KEY_B", "--shared"])
    assert _run(["add", "KEY_A", "--shared"], capsys)[0] == 0
    shared = json.loads(vault.shared_index().read_text())["keys"]
    assert sorted(shared) == ["KEY_A", "KEY_B"] and shared["KEY_B"]["linked"]


@pytest.mark.parametrize("command", [["forget", "KEY_A"], ["use", "KEY_S"]])
def test_a_key_saved_while_a_yes_was_awaited_keeps_its_record(
        project, capsys, monkeypatch, command) -> None:
    root, _home, answers, _asked = project
    answers.extend([KEY, KEY, KEY2])
    assert _run(["add", "KEY_A"], capsys)[0] == 0
    assert _run(["add", "KEY_S", "--shared"], capsys)[0] == 0
    _meanwhile(monkeypatch, "_confirm_window", ["add", "KEY_B"])
    assert _run(command, capsys)[0] == 0
    assert "KEY_B" in _index(root)


@pytest.mark.parametrize("command,window", [(["replace", "KEY_A"], "_ask_window"),
                                            (["forget", "KEY_A"], "_confirm_window")])
def test_an_answer_about_a_record_that_changed_meanwhile_changes_nothing(
        project, capsys, monkeypatch, command, window) -> None:
    root, _home, answers, _asked = project
    answers.append(KEY)
    assert _run(["add", "KEY_A"], capsys)[0] == 0
    before = (root / vault.DEFAULT_FILE).read_text()
    answers.append(KEY2)
    _meanwhile(monkeypatch, window, ["link", "KEY_A", "--service", "changed"])
    code, out = _run(command, capsys)
    assert code == 1 and "changed by another vault command while the window was open" in out
    assert (root / vault.DEFAULT_FILE).read_text() == before
    assert _index(root)["KEY_A"]["service"] == "changed"


@pytest.mark.parametrize("meanwhile", [["replace", "K"], ["forget", "K", "--shared"]])
def test_use_does_not_hand_out_a_value_replaced_while_the_window_was_open(
        project, capsys, monkeypatch, tmp_path, meanwhile) -> None:
    """`use` had read the old key before it asked, wrote that, and recorded the
    project as up to date."""
    root, _home, answers, _asked = project
    answers.extend([KEY, KEY2])
    assert _run(["add", "K", "--shared"], capsys)[0] == 0
    other = _second_project(tmp_path, "other")
    _serve(monkeypatch, other)
    asks, done = vault._confirm_window, []

    def ask(kind, title, body):
        if not done:                    # the first project's command runs whole
            done.append(True)
            _serve(monkeypatch, root)
            assert vault.main(meanwhile) == 0
            _serve(monkeypatch, other)
        return asks(kind, title, body)
    monkeypatch.setattr(vault, "_confirm_window", ask)
    code, out = _run(["use", "K"], capsys)
    assert done and code == 1 and "while the window was open" in out, out
    assert not (other / DOTENV).exists()
    if meanwhile[0] == "replace":
        assert _run(["use", "K"], capsys)[0] == 0
        assert vault.value_of((other / DOTENV).read_text(), "K") == KEY2


def test_a_command_that_waits_for_a_person_saves_one_record_and_not_the_index_it_read() -> None:
    """The class, not the instance: `_save_index` writes back everything it was
    given, so no function that waits may call it."""
    import ast
    import inspect
    waits = []
    for fn in ast.parse(inspect.getsource(vault)).body:
        if isinstance(fn, ast.FunctionDef):
            calls = {n.func.id for n in ast.walk(fn)
                     if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
            if calls & {"ask_value", "ask_confirm"}:
                waits.append(fn.name)
                assert "_save_index" not in calls, fn.name
    assert {"cmd_add", "cmd_use", "cmd_forget"} <= set(waits)


def test_a_key_saved_without_its_record_is_not_reported_as_unchanged(
        project, capsys, monkeypatch, tmp_path) -> None:
    root, _home, answers, _asked = project
    answers.append(KEY)
    asks = vault._ask_window

    def ask(kind, title, body):         # the index becomes a link while the person types
        (tmp_path / "elsewhere.json").write_text('{"keys": {}}')
        (root / vault.INDEX).symlink_to(tmp_path / "elsewhere.json")
        return asks(kind, title, body)
    monkeypatch.setattr(vault, "_ask_window", ask)
    real = vault._load_index
    monkeypatch.setattr(vault, "_load_index", lambda p: {"keys": {}} if p.is_symlink() else real(p))
    code, out = _run(["add", "KEY_A", "--service", "svcA"], capsys)
    assert code == vault.PARTIAL, out
    assert "KEY_A is saved in" in out and "its record was not" in out
    assert "nothing was changed" not in out
    assert "KEY_A" in (root / vault.DEFAULT_FILE).read_text()
    # What it says to run does make the record: `link` never wrote these fields.
    assert "./manage.sh vault replace KEY_A --service svcA --terminal" in out, out
    (root / vault.INDEX).unlink()
    monkeypatch.setattr(vault, "_ask_window", asks)
    answers.append(KEY)
    assert _run(["replace", "KEY_A", "--service", "svcA"], capsys)[0] == 0
    entry = _index(root)["KEY_A"]
    assert (entry["length"], entry["service"]) == (len(KEY), "svcA")
    assert entry["file"] == vault.DEFAULT_FILE
