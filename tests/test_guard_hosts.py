"""The shell guard gives one verdict whichever host, tool or spelling brings the
command (v3.15.10)."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / "scripts").is_dir() and (p / "manage.sh").is_file())
sys.path.insert(0, str(ROOT / "scripts"))
DOTENV = "." + "env"
PY_BODY = f"print(open('{DOTENV}').read())"
JS_BODY = f"require('fs').readFileSync('{DOTENV}','utf8')"


@pytest.fixture()
def folder(tmp_path):
    (tmp_path / DOTENV).write_text("K=v\n")
    (tmp_path / "sub").mkdir()
    return tmp_path


def hook(script: str, folder: Path, payload, raw: str | None = None) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SUBSTRATE_", "CLAUDE_"))}
    env.update(SUBSTRATE_PROJECT_DIR=str(folder), SUBSTRATE_USAGE_LOG="0")
    return subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / script)], cwd=folder, env=env,
                          input=json.dumps(payload) if raw is None else raw,
                          capture_output=True, text=True, timeout=60)


def claude(folder: Path, command: str, tool="Bash") -> int:
    return hook("check_exfil_guard.py", folder, {"tool_name": tool, "cwd": str(folder),
                                                 "tool_input": {"command": command}}).returncode


def copilot(folder: Path, payload, raw: str | None = None) -> str:
    r = hook("copilot_hook_adapter.py", folder, payload, raw)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)["permissionDecision"]


# --- one inline read, however the interpreter is spelled ---------------------------------


@pytest.mark.parametrize("command", [
    *(f'{py} "{PY_BODY}"' for py in (
        "python -c", "python3 -c", "python3.12 -c", "python3 -u -c", "python3 -B -c", "python3 -I -c",
        "python3 -X utf8 -c", "python -W ignore -c", "python3 -Ic", ".venv/bin/python3.12 -c",
        "python3 -bb -W error::BytesWarning -c", "python3 --check-hash-based-pycs always -c",
        "pipenv run python3.12 -c", "/usr/bin/python3 -c", "pypy3 -c")),
    *(f'{js} "{JS_BODY}"' for js in (
        "node -e", "node --eval", "node -pe", "node -p", "node --print", "node --no-warnings -e", "bun -e",
        "node -r ./setup.js -e", "node --require dotenv/config -p")),
    f"ruby -e \"puts File.read('{DOTENV}')\"",
    f"ruby -I lib -r json -e \"puts File.read('{DOTENV}')\"",
    f"php -d memory_limit=1G -r \"readfile('{DOTENV}');\"",
    f"perl -ne print {DOTENV}",
    f"php -r \"readfile('{DOTENV}');\"",
])
def test_an_inline_script_that_names_the_file_is_refused(command) -> None:
    import command_policy as cp
    assert cp.looks_dangerous_command(command, "standard"), command


@pytest.mark.parametrize("command", [
    "python3.12 -c 'print(1)'",
    f"python3 -m pytest -c pytest.ini && echo {DOTENV}.example",
    "node -e 'console.log(1)'", "node server.js", "python3 tools/build.py -c release", "php -v", "ruby -v",
    # -m names a module: the flags after it are the module's, and `ls` reads no file.
    f"python3 -m http.server && ls -la {DOTENV}",
    f"python3 -m pytest -c setup.cfg && test -f {DOTENV}",
    f"python3 -um pytest -c setup.cfg && test -f {DOTENV}",
    # and after a script's name they are the script's.
    f"python3 -u manage.py -c {DOTENV}", f"node -i server.js -e {DOTENV}",
])
def test_an_ordinary_interpreter_command_is_allowed(command) -> None:
    import command_policy as cp
    assert not cp.looks_dangerous_command(command, "standard"), command


def test_the_flag_search_is_linear() -> None:
    import command_policy as cp
    for unit in ("python3 -u x ", "-u ", "python3 ", "node -a=b,c ", "python3 -W x --y z ", "-W", "--a/"):
        started = time.monotonic()
        cp._READ_VERBS.search(unit * (16000 // len(unit)))
        assert time.monotonic() - started < 1.0, unit


# --- every tool that runs a command line ---------------------------------------------------------


@pytest.mark.parametrize("tool", ["Bash", "Monitor", "PowerShell", None, ["Bash"]])
def test_every_tool_that_runs_a_command_is_guarded(folder, tool) -> None:
    assert claude(folder, f"cat {DOTENV}", tool) == 2
    assert claude(folder, "ls", tool) == 0


def test_a_tool_that_runs_no_command_is_left_alone(folder) -> None:
    assert claude(folder, f"cat {DOTENV}", "Edit") == 0


@pytest.mark.parametrize("rel", ["templates/claude/settings.json.template", ".claude/settings.json"])
def test_the_settings_send_the_guard_each_of_those_tools(rel) -> None:
    import check_exfil_guard as guard
    import substrate_doctor as doctor
    if not (ROOT / rel).is_file():
        pytest.skip(f"no {rel} here")
    groups = json.loads((ROOT / rel).read_text())["hooks"]["PreToolUse"]
    matcher = next(g["matcher"] for g in groups if "check_exfil_guard" in json.dumps(g))
    assert matcher.split("|") == list(guard.SHELL_TOOLS)
    assert ("Bash", *doctor.ALSO_SHELLS) == guard.SHELL_TOOLS


# --- a payload of another shape --------------------------------------------------------------------------


@pytest.mark.parametrize("raw", ["[]", "null", '"x"', "5"])
def test_a_payload_that_is_no_object_is_malformed_and_not_a_crash(folder, raw) -> None:
    r = hook("check_exfil_guard.py", folder, None, raw)
    assert (r.returncode, r.stderr) == (0, "")
    (folder / ".substrate").mkdir()
    (folder / ".substrate/required_sandbox").write_text("1\n")
    r = hook("check_exfil_guard.py", folder, None, raw)
    assert r.returncode == 2 and "hook input was not an object" in r.stderr


@pytest.mark.parametrize("deep", [1200, 3000, 200_000])
def test_a_payload_nested_past_the_reader_is_refused_and_not_malformed(folder, deep) -> None:
    """Python's JSON reader gives up on deep nesting: 3.11 at about a thousand levels, later
    versions at more. That error was taken for a malformed payload, which is let through."""
    nest = "[" * deep + "]" * deep
    args = f'{{"command": "cat {DOTENV}", "x": {nest}}}'
    r = hook("check_exfil_guard.py", folder, None, f'{{"tool_name": "Bash", "tool_input": {args}}}')
    assert r.returncode == 2, r.stderr
    assert copilot(folder, None, raw=f'{{"toolName": "bash", "toolArgs": {args}}}') == "deny"
    assert copilot(folder, None, raw=json.dumps({"toolName": "bash", "toolArgs": args})) == "deny"


# --- Copilot ----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("command", [
    f"cat {DOTENV[:2]}*", "cat ./.[e]nv", "grep -r foo .", "find . -type f -exec cat {} +"])
def test_copilot_and_claude_agree_on_a_command_the_folder_decides(folder, command) -> None:
    payload = {"toolName": "bash", "toolArgs": json.dumps({"command": command}), "cwd": str(folder)}
    assert claude(folder, command) == 2 and copilot(folder, payload) == "deny"
    assert copilot(folder, {k: v for k, v in payload.items() if k != "cwd"}) == "deny", "its own folder"
    # The folder the payload names, and not the one this process stands in.
    assert copilot(folder / "sub", payload) == "deny"
    # In a folder with no such file there is nothing to read.
    assert copilot(folder / "sub", {**payload, "cwd": str(folder / "sub")}) == "allow"


@pytest.mark.parametrize("name", ["run_in_terminal", "runInTerminal", "run-in-terminal", "powershell",
                                  "execute", "a_tool_nobody_told_us_about"])
@pytest.mark.parametrize("args", [{"command": f"cat {DOTENV}"}, {"command": ["cat", DOTENV]},
                                  {"commands": f"cat {DOTENV}"}])
def test_copilot_judges_a_command_under_any_name_and_shape(folder, name, args) -> None:
    assert copilot(folder, {"toolName": name, "toolArgs": json.dumps(args)}) == "deny"
    assert copilot(folder, {"toolName": name, "toolArgs": json.dumps({"command": "ls"})}) == "allow"


def test_copilot_still_allows_a_tool_with_no_command(folder) -> None:
    assert copilot(folder, {"toolName": "view", "toolArgs": json.dumps({"path": DOTENV})}) == "allow"


def test_copilot_denies_a_payload_that_ends_the_hook(folder) -> None:
    deep = '{"tool":' * 3000 + "{}" + "}" * 3000
    assert copilot(folder, None, raw='{"toolName": "bash", "x": 1, "tool": ' + deep + "}") == "deny"
