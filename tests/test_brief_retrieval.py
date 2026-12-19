"""What the task brief shows of the kit's own knowledge, at the default budget.

Kit-only: the questions are about this repository's chapters.

Each question names a file and expects one knowledge chapter. A question passes when
the brief prints at least 200 bytes of that chapter's own text, a passage of that
chapter is the first passage printed, and the whole brief fits its budget. A strip
placeholder is not text: the outside audit of 2026-12-17 scored the chapter's file
name and counted 8 of 8 at twice the budget, where every passage printed was the
placeholder. No model is run here, so this does not score whether an answer built
on the brief would be right.

AUDIT is that audit's eight questions. The change in v3.15.5 was tuned on these.

HOLDOUT and TRAPS were written before any change to the brief and run once after
the text was shown and the order changed: 13 of 17 and 1 of 4. A trap is a question
whose words pull towards another chapter (named last), and that run led with the
other chapter on three of them. The brief then began to prefer a chapter that covers
the named file. HOLDOUT's expected chapters come from the same coverage map, so it
cannot judge that preference; HOLDOUT2 was written before it, with files that two or
three chapters cover and the expected chapter set from the chapters' text.

When a chapter is reorganised and a question moves, change the question's expected
chapter in the same commit: a failure here means a reader asking that question no
longer gets that chapter.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

BUDGET = 800

AUDIT = [
    ("Replace a shared key stored in .env.local", "scripts/vault.py", "13_vault"),
    ("Upgrade a consumer with custom project files", "scripts/substrate_upgrade.py",
     "02_upgrade"),
    ("Verify a signed release artifact", "package_release.sh", "06_release"),
    ("Recover a previous session after compaction", "scripts/session_handoff.py", "03_memory"),
    ("Explain a stale task receipt", "scripts/task_receipt.py", "11_receipts"),
    ("Check the shell guard for dotenv files", "scripts/command_policy.py", "12_shell"),
    ("Refresh an expired agent bus claim", "scripts/bus_claims.py", "07_agent"),
    ("Confirm lessons with test evidence", "scripts/check_lessons.py", "10_lessons"),
]

HOLDOUT = [
    ("Turn on the host sandbox in strict mode", "scripts/host_sandbox.py", "01_install"),
    ("Build the release archive from tracked files only", "scripts/release_inventory.py",
     "06_release"),
    ("Push the memory anchor note to the remote", "scripts/memory_log.py", "08_memory"),
    ("A doc drift gate blocked a commit that changed a covered script",
     "scripts/check_doc_drift.py", "07_agent"),
    ("Run the behavioral evals and read the block rate", "scripts/run_substrate_evals.py",
     "05_evals"),
    ("Prove that removing a guard makes its test fail", "scripts/prove_guards.py", "05_evals"),
    ("Show the status of all projects that use the kit", "scripts/project_status.py",
     "11_receipts"),
    ("The leak scanner flags a file with a credential", "scripts/check_leaks.py",
     "09_deterministic"),
    ("Check which hooks the doctor expects to be wired", "scripts/substrate_doctor.py",
     "01_install"),
    ("Report how many tokens are always loaded into context", "scripts/context_report.py",
     "07_agent"),
    ("Record a rejected approach so it is not proposed again", "scripts/append_rejected.py",
     "03_memory"),
    ("Find the knowledge section that answers a question", "scripts/recall.py", "10_lessons"),
    ("Detect that the session runs in a cloud container", "scripts/remote_detect.py",
     "04_policy"),
    ("Refuse a package younger than the cooldown", "scripts/check_dep_cooldown.py", "04_policy"),
    ("Set up branch protection on the main branch", "scripts/setup_branch_protection.sh",
     "04_policy"),
    ("Keep a multi-line value intact when the vault edits a dotenv file", "scripts/vault.py",
     "13_vault"),
    ("Limit how long a function may get before the shape check fails", "scripts/code_shape.py",
     "09_deterministic"),
]

HOLDOUT2 = [
    ("Record a verified self-audit run in the memory log", "scripts/memory_log.py", "03_memory"),
    ("A merge damaged HISTORY entries and they need repair", "scripts/check_history_sha.py",
     "09_deterministic"),
    ("Which files does the install record track so an upgrade can tell drift",
     "scripts/write_install_json.py", "02_upgrade"),
    ("The shell guard needs proof that the sandbox is strict before it relaxes",
     "scripts/check_exfil_guard.py", "04_policy"),
    ("What the release gate requires before the anchor is pushed", "scripts/release_gate.sh",
     "08_memory"),
    ("Lessons injected at session start are limited to committed ones",
     "scripts/session_handoff.py", "10_lessons"),
]

TRAPS = [
    ("Does the shell guard stop a program that reads the vault's shared store",
     "scripts/command_policy.py", "12_shell", "13_vault"),
    ("Which release does the upgrade refuse to install", "scripts/substrate_upgrade.py",
     "02_upgrade", "06_release"),
    ("A receipt for a task whose evals were not run", "scripts/task_receipt.py", "11_receipts",
     "05_evals"),
    ("Sign the memory anchor during a release", "scripts/memory_log.py", "08_memory",
     "06_release"),
]

PROSE = ("knowledge", "decision")


def _printed(task, path):
    import task_brief
    report = task_brief.build(ROOT, task, [path], BUDGET)
    text = task_brief.render_text(report) + "\n"
    shown = [x for x in report["evidence"] if task_brief._render_item(x) in text]
    return text, [x for x in shown if x["kind"] in PROSE]


def _own_text(item):
    from _task_evidence import STRIPPED_PASSAGE
    from session_handoff import _STRIPPED_HISTORY
    body = item["body"]
    return len(body.encode()) >= 200 and not body.startswith("[REDACTED") \
        and body not in (STRIPPED_PASSAGE, _STRIPPED_HISTORY)


@pytest.mark.parametrize("case", AUDIT + HOLDOUT + HOLDOUT2 + TRAPS, ids=lambda c: c[0][:48])
def test_brief_prints_the_chapter_for_the_named_file(case):
    task, path, chapter = case[:3]
    text, passages = _printed(task, path)
    assert len(text.encode()) <= BUDGET * 4
    assert passages, "no passage was printed"
    wanted = f"docs/knowledge/{chapter}"
    assert wanted in passages[0]["path"], (
        f"the first passage is {passages[0]['path']}, not {chapter}")
    assert any(wanted in x["path"] and _own_text(x) for x in passages), (
        f"no text of {chapter} was printed")
    if len(case) > 3:
        other = [i for i, x in enumerate(passages) if f"docs/knowledge/{case[3]}" in x["path"]]
        assert not other or other[0] > 0, f"{case[3]} came first"


def test_most_of_the_kit_s_sections_print_as_text():
    """86 of 106 printed as the strip placeholder before v3.15.5. The count is kept
    here because nothing else failed when the brief stopped showing text."""
    import recall
    from _task_evidence import STRIPPED_PASSAGE, safe_prose
    corpus, _ = recall.collect_with_diagnostics(ROOT)
    sections = [x for x in corpus if x["path"].startswith(("docs/knowledge/", "docs/decisions/"))]
    withheld = [f"{x['path']}:{x['line']}" for x in sections
                if safe_prose(x["body"][:48002], 24001) == STRIPPED_PASSAGE]
    assert len(sections) >= 100
    assert len(withheld) * 20 <= len(sections), withheld
