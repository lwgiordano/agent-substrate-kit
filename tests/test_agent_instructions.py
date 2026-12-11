"""Instruction upkeep: an install takes the kit's current instruction text with
one command, and the project's own section is never touched.
Self-contained so copied consumer tests can run."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / "scripts").is_dir() and (p / "manage.sh").is_file())
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
ai = pytest.importorskip("agent_instructions")

HEADING = "## Project-specific instructions"
OLD_KIT = "# Rules\n\nOld kit line one.\nA line the project added up here.\n\n"
NEW_KIT = "# Rules\n\nNew kit line.\n\n"
# Trailing spaces and a tab: the project's section must survive byte for byte.
PROJECT = HEADING + "\n\nOur stack: Rust.  \n\tKeep this tab.\n"
KIT_PROJECT = HEADING + "\n\nAdd what an agent cannot infer.\n"


def _repo(tmp_path: Path, agents: str | None = OLD_KIT + PROJECT,
          kit: str | None = NEW_KIT + KIT_PROJECT) -> Path:
    root = tmp_path / "repo"
    (root / ".substrate").mkdir(parents=True)
    if agents is not None:
        (root / "AGENTS.md").write_text(agents, encoding="utf-8")
    if kit is not None:
        (root / ".substrate" / "AGENTS.md.kit").write_text(kit, encoding="utf-8")
    return root


def _run(root: Path, *args: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("SUBSTRATE_")}
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "agent_instructions.py"), "--root", str(root), *args],
        capture_output=True, text=True, env=env, timeout=30)


def _agents(root: Path) -> str:
    return (root / "AGENTS.md").read_bytes().decode("utf-8")


def _previous(root: Path) -> Path:
    return root / ".substrate" / "AGENTS.md.previous"


def test_the_plan_shows_what_would_change_and_writes_nothing(tmp_path) -> None:
    root = _repo(tmp_path)
    r = _run(root, "--plan")
    assert r.returncode == 0, r.stderr
    assert "-Old kit line one." in r.stdout and "+New kit line." in r.stdout, r.stdout
    # A line the project added above its own section is about to be lost: the
    # plan has to show it, since nothing else will.
    assert "-A line the project added up here." in r.stdout, r.stdout
    assert _agents(root) == OLD_KIT + PROJECT
    assert not _previous(root).exists()


def test_no_argument_is_a_plan(tmp_path) -> None:
    root = _repo(tmp_path)
    r = _run(root)
    assert r.returncode == 0 and "+New kit line." in r.stdout, r.stdout + r.stderr
    assert _agents(root) == OLD_KIT + PROJECT


def test_write_takes_the_kit_text_and_keeps_the_project_section_exactly(tmp_path) -> None:
    root = _repo(tmp_path)
    r = _run(root, "--write")
    assert r.returncode == 0, r.stderr
    assert _agents(root) == NEW_KIT + PROJECT
    # The kit copy's own project section is a placeholder and must not arrive.
    assert "Add what an agent cannot infer." not in _agents(root)


def test_write_keeps_the_file_it_replaced(tmp_path) -> None:
    root = _repo(tmp_path)
    assert _run(root, "--write").returncode == 0
    assert _previous(root).read_text(encoding="utf-8") == OLD_KIT + PROJECT


def test_a_second_write_changes_nothing_and_keeps_the_first_backup(tmp_path) -> None:
    root = _repo(tmp_path)
    assert _run(root, "--write").returncode == 0
    r = _run(root, "--write")
    assert r.returncode == 0 and "current" in r.stdout, r.stdout + r.stderr
    assert _agents(root) == NEW_KIT + PROJECT
    # Still the text from before the first write, not a copy of the new file.
    assert _previous(root).read_text(encoding="utf-8") == OLD_KIT + PROJECT


def _newer_kit(root: Path, line: str) -> None:
    """A later upgrade leaves a newer copy of the kit's text."""
    (root / ".substrate" / "AGENTS.md.kit").write_text(
        f"# Rules\n\n{line}\n\n" + KIT_PROJECT, encoding="utf-8")


def test_a_second_update_keeps_the_first_backup(tmp_path) -> None:
    """Every update wrote the outgoing file over the one backup, so the second
    update destroyed the only copy of what the first had replaced: the line the
    project had written above the heading."""
    root = _repo(tmp_path)
    assert _run(root, "--write").returncode == 0
    _newer_kit(root, "Newer kit line.")
    r = _run(root, "--write")
    assert r.returncode == 0 and "AGENTS.md.previous.2" in r.stdout, r.stdout + r.stderr
    assert _previous(root).read_text(encoding="utf-8") == OLD_KIT + PROJECT
    second = root / ".substrate" / "AGENTS.md.previous.2"
    assert second.read_text(encoding="utf-8") == NEW_KIT + PROJECT
    _newer_kit(root, "Newest kit line.")
    assert _run(root, "--write").returncode == 0
    assert _previous(root).read_text(encoding="utf-8") == OLD_KIT + PROJECT
    assert second.read_text(encoding="utf-8") == NEW_KIT + PROJECT
    third = root / ".substrate" / "AGENTS.md.previous.3"
    assert "Newer kit line." in third.read_text(encoding="utf-8")


def test_a_backup_that_already_holds_the_same_text_is_used_again(tmp_path) -> None:
    root = _repo(tmp_path)
    assert _run(root, "--write").returncode == 0
    # The project restores its old file, then takes the kit's text again.
    (root / "AGENTS.md").write_text(OLD_KIT + PROJECT, encoding="utf-8")
    r = _run(root, "--write")
    assert r.returncode == 0 and "Old file: .substrate/AGENTS.md.previous\n" in r.stdout, r.stdout
    assert not (root / ".substrate" / "AGENTS.md.previous.2").exists()


def test_a_slot_that_holds_something_unreadable_is_left_alone(tmp_path) -> None:
    """A file with a second hard link, or a folder, cannot be read as a plain
    backup, and may still be someone's data: the next slot is used."""
    root = _repo(tmp_path)
    _previous(root).write_text("kept under two names\n", encoding="utf-8")
    os.link(_previous(root), tmp_path / "other-name.md")
    (root / ".substrate" / "AGENTS.md.previous.2").mkdir()
    r = _run(root, "--write")
    assert r.returncode == 0 and "AGENTS.md.previous.3" in r.stdout, r.stdout + r.stderr
    assert _previous(root).read_text(encoding="utf-8") == "kept under two names\n"
    assert (root / ".substrate" / "AGENTS.md.previous.2").is_dir()
    third = root / ".substrate" / "AGENTS.md.previous.3"
    assert third.read_text(encoding="utf-8") == OLD_KIT + PROJECT
    assert _agents(root) == NEW_KIT + PROJECT


def test_when_every_backup_slot_is_taken_nothing_is_written(tmp_path) -> None:
    root = _repo(tmp_path)
    slots = [_previous(root)] + [root / ".substrate" / f"AGENTS.md.previous.{n}"
                                 for n in range(2, ai.MAX_BACKUPS + 1)]
    for n, slot in enumerate(slots):
        slot.write_text(f"an earlier backup, number {n}\n", encoding="utf-8")
    r = _run(root, "--write")
    assert r.returncode == 2 and "AGENTS.md.previous" in r.stderr, r.stdout + r.stderr
    assert _agents(root) == OLD_KIT + PROJECT
    assert [s.read_text(encoding="utf-8") for s in slots] == [
        f"an earlier backup, number {n}\n" for n in range(len(slots))]
    assert not (root / ".substrate" / f"AGENTS.md.previous.{ai.MAX_BACKUPS + 1}").exists()


def test_check_says_behind_until_the_text_is_taken(tmp_path) -> None:
    root = _repo(tmp_path)
    behind = _run(root, "--check")
    assert behind.returncode == 1, behind.stdout + behind.stderr
    assert "instructions --plan" in behind.stdout, behind.stdout
    assert _run(root, "--write").returncode == 0
    assert _run(root, "--check").returncode == 0


def test_a_change_in_the_project_section_alone_is_not_behind(tmp_path) -> None:
    root = _repo(tmp_path, agents=NEW_KIT + PROJECT)
    assert ai.status(root) == "current"
    assert _run(root, "--check").returncode == 0


def test_a_file_with_no_project_heading_is_left_alone(tmp_path) -> None:
    text = "# Our own rules\n\nNo kit text here.\n"
    root = _repo(tmp_path, agents=text)
    assert ai.status(root) == "no-heading"
    r = _run(root, "--write")
    assert r.returncode == 2, r.stdout + r.stderr
    assert HEADING in r.stderr, r.stderr
    assert _agents(root) == text and not _previous(root).exists()


def test_a_kit_copy_with_no_project_heading_is_not_used(tmp_path) -> None:
    root = _repo(tmp_path, kit="# Rules\n\nTruncated kit copy.\n")
    r = _run(root, "--write")
    assert r.returncode == 2, r.stdout + r.stderr
    assert _agents(root) == OLD_KIT + PROJECT


def test_no_kit_copy_says_how_to_get_one(tmp_path) -> None:
    root = _repo(tmp_path, kit=None)
    assert ai.status(root) == "no-kit-copy"
    for flag in ("--plan", "--write", "--check"):
        r = _run(root, flag)
        assert r.returncode == 2, (flag, r.stdout, r.stderr)
        assert "upgrade" in r.stderr, (flag, r.stderr)
    assert _agents(root) == OLD_KIT + PROJECT


def test_a_linked_instruction_file_is_refused_and_its_target_untouched(tmp_path) -> None:
    root = _repo(tmp_path, agents=None)
    outside = tmp_path / "outside.md"
    outside.write_text(OLD_KIT + PROJECT, encoding="utf-8")
    (root / "AGENTS.md").symlink_to(outside)
    r = _run(root, "--write")
    assert r.returncode == 2, r.stdout + r.stderr
    assert outside.read_text(encoding="utf-8") == OLD_KIT + PROJECT
    assert (root / "AGENTS.md").is_symlink()


def test_the_heading_must_be_a_line_of_its_own(tmp_path) -> None:
    # A sentence that mentions the heading is not the boundary.
    quoted = "# Rules\n\nSee `" + HEADING + "` below.\n\n"
    kit, project = ai.split(quoted + PROJECT)
    assert kit == quoted and project == PROJECT
    assert ai.split("no heading here\n") is None
    # With the heading twice, the first one is the boundary: more stays the project's.
    kit, project = ai.split(NEW_KIT + PROJECT + PROJECT)
    assert kit == NEW_KIT and project == PROJECT + PROJECT


@pytest.mark.parametrize("agents,kit,state", [
    ("# Our own rules\n", NEW_KIT + KIT_PROJECT, "no-heading"),
    (OLD_KIT + PROJECT, "# Rules\n\nTruncated kit copy.\n", "bad-kit-copy"),
])
def test_check_cannot_tell_exits_two(tmp_path, agents, kit, state) -> None:
    root = _repo(tmp_path, agents=agents, kit=kit)
    assert ai.status(root) == state
    r = _run(root, "--check")
    assert r.returncode == 2, r.stdout + r.stderr


def test_a_file_with_windows_line_endings_keeps_them(tmp_path) -> None:
    crlf = (OLD_KIT + PROJECT).replace("\n", "\r\n")
    root = _repo(tmp_path, agents=None)
    (root / "AGENTS.md").write_bytes(crlf.encode("utf-8"))
    assert _run(root, "--write").returncode == 0
    got = (root / "AGENTS.md").read_bytes()
    assert got == (NEW_KIT + PROJECT).replace("\n", "\r\n").encode("utf-8")
    # And the next check agrees it is current, so the doctor does not nag forever.
    assert _run(root, "--check").returncode == 0


def test_bytes_that_are_not_utf8_stop_the_write(tmp_path) -> None:
    # Decoding with replacement would rewrite the project's own bytes on the way out.
    root = _repo(tmp_path, agents=None)
    raw = OLD_KIT.encode("utf-8") + HEADING.encode("utf-8") + b"\n\nCaf\xe9 notes.\n"
    (root / "AGENTS.md").write_bytes(raw)
    r = _run(root, "--write")
    assert r.returncode == 2 and "UTF-8" in r.stderr, r.stdout + r.stderr
    assert (root / "AGENTS.md").read_bytes() == raw


def test_a_linked_backup_slot_is_replaced_not_written_through(tmp_path) -> None:
    root = _repo(tmp_path)
    outside = tmp_path / "outside.md"
    outside.write_text("someone else's file\n", encoding="utf-8")
    _previous(root).symlink_to(outside)
    assert _run(root, "--write").returncode == 0
    assert outside.read_text(encoding="utf-8") == "someone else's file\n"
    assert not _previous(root).is_symlink()
    assert _previous(root).read_text(encoding="utf-8") == OLD_KIT + PROJECT


def test_write_says_how_many_lines_went_and_came(tmp_path) -> None:
    # The kit copy is a file an agent can edit. The count is what shows in the
    # transcript when a write removes more than the operator expected.
    root = _repo(tmp_path)
    r = _run(root, "--write")
    assert r.returncode == 0 and "2 lines removed, 1 added" in r.stdout, r.stdout
