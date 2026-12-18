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
        "${HOME}",
        'it\'s $x "q"',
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
    planted = _second_project(tmp_path, "planted")
    (planted / DOTENV).write_text("K=x\n")
    index = home / ".agent-substrate" / "vault-index.json"
    data = json.loads(index.read_text())
    data["keys"]["K"]["linked"].append(str(planted))
    index.write_text(json.dumps(data))
    answers.append(KEY2)
    assert _run(["replace", "K"], capsys)[0] == 0
    assert str(planted) in asked[-1][2] and str(root) in asked[-1][2]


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
    assert _run(["forget", "K"], capsys)[0] == 0
    assert "K" not in vault.names_in((root / DOTENV).read_text())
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
    assert vault.names_in(text) == ["A", "C"]
    assert vault.value_of(text, "C") == "3"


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
        other = _second_project(tmp_path, f"p{n}")
        (other / DOTENV).write_text("K=x\n")
        data["keys"]["K"]["linked"].append(str(other))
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
