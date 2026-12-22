"""The vault's dotenv text against the programs that read it.

`tests/test_vault.py` checks the vault's writer against the vault's reader,
which says the two agree with each other. Whether a value comes back
unchanged is decided by the reader a project runs: python-dotenv, Node's own
(`--env-file`, `util.parseEnv`), the dotenv package for Node. They differ
where their documentation does not say so, and an audit of v3.15.0 found a
value the kit read back as written that python-dotenv expanded.

This file runs the real readers. Every value over a small alphabet of the
characters they treat specially is written by the vault and read back by each
reader, with a quoted line before it and after it that must come through
unchanged. Every short text after `NAME=` is given to the vault's scanner:
where it accepts the text, each reader must read what the vault reads.

In the kit's own CI python-dotenv (a dev dependency) and Node (on the runner)
must both be there: a missing reader fails. python-dotenv is run by whichever
Python has it, the one running the tests or the project's `.venv`: the weekly
audit runs the suite from `.substrate/venv`, which has the kit's tools only, and
its first run with these tests failed (2026-12-21). The dotenv package for Node is
used where `node` can load it (`NODE_PATH`), and is not installed by CI.
Kit-only: a project's install does not carry this file.
"""

from __future__ import annotations

import importlib.util
import itertools
import json
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

KIT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("vault", KIT / "scripts" / "vault.py")
vault = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vault)

IN_KIT_CI = os.environ.get("GITHUB_ACTIONS") == "true" and (KIT / "package_release.sh").exists()
# The lines around the value under test. Each holds a quote character: a
# value that leaves a quote open takes its neighbours with it.
BEFORE, AFTER = "BEFORE='b q'\n", "AFTER='a q'\nLAST=\"d q\"\n"
AROUND = {"BEFORE": "b q", "AFTER": "a q", "LAST": "d q"}
# What the readers treat specially, and one plain character. The second set
# of each pair holds what a review found the first left out: a carriage
# return alone, tabs, and the white space each reader strips its own way.
WRITTEN = ["a", "'", '"', "\\", "#", "$", "{", "}", " ", "`", "=", "n"]
WRITTEN_SPACES = ["a", "'", '"', "\\", "#", " ", "\xa0", "\u3000", "\ufeff", "\t"]
RAW = ["a", "'", '"', "\\", "#", "$", "{", "}", " ", "`", "\n", "K=v"]
RAW_SPACES = ["a", "'", '"', "#", " ", "\n", "K=v", "\r", "\t", "\x0c", "\xa0", "\ufeff", "\x1f"]
# What can stand before the `=`.
LINES = ["export", " ", "\t", "K", "=", "v", "#", "'", "A=1", ":", "\xa0", "-"]

_NODE = """
const fs = require('fs'); const util = require('node:util');
let dotenv = null; try { dotenv = require('dotenv'); } catch (e) {}
const cases = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
const out = {node: {}, npm: dotenv ? {} : null};
for (const [k, text] of Object.entries(cases)) {
  try { out.node[k] = util.parseEnv(text); } catch (e) { out.node[k] = {__error: String(e)}; }
  if (dotenv) {
    try { out.npm[k] = dotenv.parse(text); } catch (e) { out.npm[k] = {__error: String(e)}; }
  }
}
fs.writeFileSync(process.argv[2], JSON.stringify(out));
"""


def _missing(what: str) -> None:
    if IN_KIT_CI:
        pytest.fail(f"{what} is not here: the kit's CI must run the real readers")
    pytest.skip(f"{what} is not installed")


_DOTENV = """
import io, json, sys
from dotenv import dotenv_values
cases = json.load(open(sys.argv[1], encoding="utf-8"))
out = {}
for key, text in cases.items():
    try:
        # As a program gets it from a file: read with universal newlines.
        out[key] = dict(dotenv_values(stream=io.StringIO(text, newline=None)))
    except Exception as e:  # a reader that raises has not agreed
        out[key] = {"__error": str(e)}
json.dump(out, open(sys.argv[2], "w", encoding="utf-8"))
"""


def _python_with_dotenv(root: Path = KIT, here: str = sys.executable) -> str | None:
    """The first Python that can load python-dotenv: this one, or the project's."""
    for python in (here, str(root / ".venv" / "bin" / "python")):
        try:
            if subprocess.run([python, "-c", "import dotenv"], capture_output=True,
                              timeout=60).returncode == 0:
                return python
        except OSError:
            continue
    return None


def _python_dotenv(cases: dict, tmp_path: Path) -> dict:
    python = _python_with_dotenv()
    if python is None:
        _missing("python-dotenv")
    src, dst = tmp_path / "py-cases.json", tmp_path / "py-read.json"
    src.write_text(json.dumps(cases), encoding="utf-8")
    subprocess.run([python, "-c", _DOTENV, str(src), str(dst)], check=True, timeout=300)
    return json.loads(dst.read_text(encoding="utf-8"))


def _node_readers(cases: dict, tmp_path: Path) -> dict:
    node = shutil.which("node")
    if node is None:
        _missing("node")
    has = subprocess.run([node, "-e", "process.exit(typeof require('node:util').parseEnv === "
                          "'function' ? 0 : 3)"], capture_output=True, timeout=60)
    if has.returncode != 0:
        _missing("a node with util.parseEnv (20.12 or newer)")
    src, dst = tmp_path / "cases.json", tmp_path / "read.json"
    src.write_text(json.dumps(cases), encoding="utf-8")
    subprocess.run([node, "-e", _NODE, str(src), str(dst)], check=True, timeout=300)
    got = json.loads(dst.read_text(encoding="utf-8"))
    return {k: v for k, v in (("node", got["node"]), ("the dotenv package", got["npm"])) if v}


def _readers(cases: dict, tmp_path: Path, monkeypatch) -> dict:
    # A name a value may reference: a reader that expands `${a}` shows itself.
    monkeypatch.setenv("a", "EXPANDED")
    return {"python-dotenv": _python_dotenv(cases, tmp_path), **_node_readers(cases, tmp_path)}


def _texts(alphabet: list[str], upto: int, longer: int):
    for size in range(1, upto + 1):
        for parts in itertools.product(alphabet, repeat=size):
            yield "".join(parts)
    rnd = random.Random(7)
    for _ in range(longer):
        yield "".join(rnd.choice(alphabet) for _ in range(rnd.randint(upto + 1, upto + 9)))


def _report(problems: list[str], accepted: int) -> None:
    assert accepted > 1000, f"only {accepted} cases reached the readers"
    assert not problems, f"{len(problems)} disagreement(s), the first:\n" + "\n".join(problems[:12])


def test_the_reader_is_found_in_the_projects_environment_too(tmp_path) -> None:
    """The weekly audit runs this suite from `.substrate/venv`, where python-dotenv
    is not installed. The project's `.venv` has it, and is asked next."""
    def fake(path: Path, code: int) -> str:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"#!/bin/sh\nexit {code}\n", encoding="utf-8")
        path.chmod(0o755)
        return str(path)

    without = fake(tmp_path / "tools" / "python", 1)
    assert _python_with_dotenv(tmp_path, without) is None, "no environment has it"
    project = fake(tmp_path / ".venv" / "bin" / "python", 0)
    assert _python_with_dotenv(tmp_path, without) == project
    has = fake(tmp_path / "has" / "python", 0)
    assert _python_with_dotenv(tmp_path, has) == has, "the one running the tests comes first"


def test_what_the_vault_writes_every_reader_reads_back(tmp_path, monkeypatch) -> None:
    """A value the vault saves comes back unchanged from each reader, and the
    lines around it are not touched. A value it cannot write that way it
    refuses: none is saved in a form one reader misreads."""
    cases, want = {}, {}
    values = itertools.chain(_texts(WRITTEN, 3, 1500), _texts(WRITTEN_SPACES, 3, 500))
    for n, value in enumerate(values):
        if value != value.strip() or not value:
            continue  # the vault strips a value's ends before saving it
        try:
            enc = vault._quote(value)
        except vault.VaultError:
            continue
        text = BEFORE + f"NAME={enc}\n" + AFTER
        assert vault.value_of(text, "NAME") == value
        assert vault.with_value(BEFORE + "NAME=old\n" + AFTER, "NAME", value) == text
        cases[str(n)], want[str(n)] = text, value
    problems = []
    for reader, got in _readers(cases, tmp_path, monkeypatch).items():
        for key, text in cases.items():
            read = got[key]
            if {x: read.get(x) for x in AROUND} != AROUND:
                problems.append(f"{reader} lost a line around {text!r}: {read}")
            elif read.get("NAME") != want[key]:
                problems.append(f"{reader} read {read.get('NAME')!r} from {text!r}, "
                                f"want {want[key]!r}")
    _report(problems, len(cases))


def test_what_the_vault_reads_every_reader_reads_the_same(tmp_path, monkeypatch) -> None:
    """A text the scanner accepts is one the readers agree on: each sees the
    records the vault sees, and where the vault gives a value for NAME, each
    gives that value. A text it refuses carries no such claim."""
    cases, want = {}, {}
    for n, raw in enumerate(itertools.chain(_texts(RAW, 3, 1500), _texts(RAW_SPACES, 3, 500))):
        text = BEFORE + "NAME=" + raw + "\n" + AFTER
        try:
            records = vault._records(text)
        except vault.VaultError:
            continue
        assert "".join("".join(lines) for _, lines, _ in records) == text
        try:
            value = vault.value_of(text, "NAME")
        except vault.VaultError:
            value = None  # the records are agreed on; this value's reading is not
        cases[str(n)], want[str(n)] = text, value
    problems = []
    for reader, got in _readers(cases, tmp_path, monkeypatch).items():
        for key, text in cases.items():
            read = got[key]
            # A name the vault could manage. Node reads an indented comment
            # after an empty value as a key named `#K`, which is no such name.
            names = {x for x in read if vault.NAME.fullmatch(x)}
            if "__error" in read or {x: read.get(x) for x in AROUND} != AROUND:
                problems.append(f"{reader} lost a line around {text!r}: {read}")
            elif want[key] is not None and read.get("NAME") != want[key]:
                problems.append(f"{reader} read {read.get('NAME')!r} from {text!r}, "
                                f"the vault reads {want[key]!r}")
            elif names - set(vault.names_in(text)):
                problems.append(f"{reader} sees {sorted(names)} in {text!r}, "
                                f"the vault sees {vault.names_in(text)}")
    _report(problems, len(cases))


def test_a_line_the_vault_reads_every_reader_reads_the_same(tmp_path, monkeypatch) -> None:
    """What stands before the `=`: the `export` prefix, indentation, comments.
    `export<TAB>K=v` and `export K=` are a key named `export K` to Node, and
    `export =v` is a key to Node and none to python-dotenv."""
    cases, want = {}, {}
    for n, line in enumerate(_texts(LINES, 4, 0)):
        text = BEFORE + line + "\n" + AFTER
        try:
            names = vault.names_in(text)
        except vault.VaultError:
            continue
        values = {}
        for name in names:
            try:
                values[name] = vault.value_of(text, name)
            except vault.VaultError:
                values[name] = None
        cases[str(n)], want[str(n)] = text, values
    problems = []
    for reader, got in _readers(cases, tmp_path, monkeypatch).items():
        for key, text in cases.items():
            read = got[key]
            seen = {x: v for x, v in read.items()
                    if vault._LINE.match(x + "=") and v is not None}
            if "__error" in read or set(seen) != set(want[key]):
                problems.append(f"{reader} sees {sorted(seen)} in {text!r}, "
                                f"the vault sees {sorted(want[key])}")
                continue
            for name, value in want[key].items():
                if value is not None and seen[name] != value:
                    problems.append(f"{reader} read {name}={seen[name]!r} from {text!r}, "
                                    f"the vault reads {value!r}")
    _report(problems, len(cases))


def test_the_audits_file_reads_the_same_before_and_after_an_edit(tmp_path, monkeypatch) -> None:
    """A note that spans lines, one of them starting with the name of a real
    key below it. After the vault replaces that key every reader must see the
    note unchanged and the key's new value: the edit used to rewrite the line
    inside the note and delete the real assignment."""
    before = 'NOTE="first line\nK=inside the note\nlast line"\nK=real\nOTHER=1\n'
    after = vault.with_value(before, "K", "new-value")
    for reader, got in _readers({"before": before, "after": after}, tmp_path, monkeypatch).items():
        note = "first line\nK=inside the note\nlast line"
        assert got["before"] == {"NOTE": note, "K": "real", "OTHER": "1"}, reader
        assert got["after"] == {"NOTE": note, "K": "new-value", "OTHER": "1"}, reader


def test_the_readers_are_the_ones_the_docs_name() -> None:
    """The knowledge doc names the readers this file holds the vault to."""
    doc = (KIT / "docs" / "knowledge" / "13_vault.md").read_text(encoding="utf-8")
    for reader in ("python-dotenv", "util.parseEnv", "tests/test_vault_readers.py"):
        assert reader in doc, reader
    assert sys.version_info >= (3, 11)
