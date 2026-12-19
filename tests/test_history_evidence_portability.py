"""Missing cross-clone proof is not invalid proof or permission for a new claim.

Keep this fixture self-contained: consumer installs omit kit-only test helpers.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest


def _record_repo(tmp_path):
    root = tmp_path / "history repo"
    scripts = root / "scripts"
    scripts.mkdir(parents=True)
    source = Path(__file__).resolve().parents[1] / "scripts"
    for name in ("_doc_common.py", "_substrate_root.py", "_text_safety.py",
                 "memory_log.py", "append_history.py", "append_rejected.py",
                 "check_history_sha.py"):
        (scripts / name).write_bytes((source / name).read_bytes())
    (root / "docs").mkdir()
    (root / ".substrate").mkdir()
    # GITHUB_* and SUBSTRATE_HISTORY_BASE choose the HISTORY base; a test that wants
    # CI behaviour sets them itself, so the suite behaves the same under Actions.
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("GIT_", "GITHUB_"))
           and k not in ("CLAUDE_PROJECT_DIR", "SUBSTRATE_HISTORY_BASE")}
    env["SUBSTRATE_PROJECT_DIR"] = str(root)

    def git(*args):
        return subprocess.run(["git", *args], cwd=root, env=env,
                              capture_output=True, text=True, timeout=20)

    def run(script, *args):
        return subprocess.run([sys.executable, "-I", str(scripts / script), *args],
                              cwd=root, env=env, capture_output=True, text=True, timeout=60)

    for args in (("init", "-q"), ("config", "user.email", "test@example.invalid"),
                 ("config", "user.name", "Test"), ("config", "commit.gpgsign", "false"),
                 ("add", "scripts"), ("commit", "-qm", "init")):
        result = git(*args)
        assert result.returncode == 0, result.stderr
    return root, git, lambda *args: run("memory_log.py", *args), run


def _events_path(root):
    return root / ".substrate" / "memory" / "events.jsonl"


def _hist_args(sha, outcome):
    return ["--commit-hash", sha, "--summary", "a summary long enough", "--files", "f",
            "--intent", "an intent long enough", "--knowledge", "knowledge long enough",
            "--outcome", outcome]


def _entry(sha, token="IMPORT", summary="imported release"):
    return (f"## 2099-01-01T00:00:00Z — {token} — {sha}\n"
            f"**Summary:** {summary}\n**Outcome:** shipped-green\n\n")


def _imported(tmp_path, proof=None):
    root, git, memory, run = _record_repo(tmp_path)
    sha = git("rev-parse", "HEAD").stdout.strip()
    if proof is not None:
        assert memory("release-pass", "--commit", sha,
                      "--clean-start", proof).returncode == 0
    text = "# HISTORY\n\n" + _entry(sha)
    path = root / "docs" / "HISTORY.md"
    path.write_text(text, encoding="utf-8")
    assert git("add", "docs/HISTORY.md").returncode == 0
    assert git("commit", "-qm", "imported history").returncode == 0
    return root, git, memory, run, path, text, sha


@pytest.mark.parametrize("local_note", [False, True])
def test_imported_history_survives_an_unrelated_local_chain(tmp_path, local_note):
    _, _, memory, run, _, _, _ = _imported(tmp_path)
    if local_note:
        assert memory("append", "--type", "note", "--message", "local session").returncode == 0
        assert memory("verify").returncode == 0
    result = run("check_history_sha.py")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "NOT verifiable in this checkout" in result.stdout
    assert "0 locally-verified" in result.stdout


@pytest.mark.parametrize("mutation", ["edit", "duplicate", "new"])
@pytest.mark.parametrize("local_note", [False, True])
def test_new_or_changed_claim_cannot_borrow_imported_provenance(tmp_path, mutation, local_note):
    _, _, memory, run, path, original, sha = _imported(tmp_path)
    if local_note:
        assert memory("append", "--type", "note", "--message", "local session").returncode == 0
    if mutation == "edit":
        text = original.replace("imported release", "a different release assertion")
    elif mutation == "duplicate":
        text = original + _entry(sha)
    else:
        text = original + _entry(sha, "NEW")
    path.write_text(text, encoding="utf-8")
    result = run("check_history_sha.py")
    assert result.returncode == 1, result.stdout + result.stderr
    assert "new or modified" in result.stderr


@pytest.mark.parametrize("damage", ["broken", "linked", "directory", "bad-bytes"])
def test_imported_claim_does_not_hide_invalid_chain(tmp_path, damage):
    root, _, memory, run, _, _, _ = _imported(tmp_path)
    assert memory("append", "--type", "note", "--message", "local session").returncode == 0
    chain = _events_path(root)
    if damage == "broken":
        chain.write_text('{"seq": 1, "hash": "wrong"}\n', encoding="utf-8")
    elif damage == "bad-bytes":
        chain.write_bytes(b"\xff\xfe")
    else:
        chain.unlink()
        if damage == "linked":
            outside = tmp_path / "outside.jsonl"
            outside.write_text("", encoding="utf-8")
            chain.symlink_to(outside)
        else:
            chain.mkdir()
    result = run("check_history_sha.py")
    assert result.returncode == 1, result.stdout + result.stderr
    assert "memory chain" in result.stderr


@pytest.mark.parametrize("proof, expected", [("no", 1), ("yes", 0)])
def test_matching_release_pass_remains_authoritative(tmp_path, proof, expected):
    _, _, _, run, _, _, _ = _imported(tmp_path, proof)
    result = run("check_history_sha.py")
    assert result.returncode == expected, result.stdout + result.stderr
    if proof == "no":
        assert "DIRTY tree" in result.stderr
    else:
        assert "1 locally-verified" in result.stdout


def test_missing_evidence_is_still_refused_by_writer(tmp_path):
    _, _, _, run, _, _, sha = _imported(tmp_path)
    result = run("append_history.py", *_hist_args(sha, "shipped-green"))
    assert result.returncode == 1 and "release-gate evidence" in result.stderr


def test_other_commits_clean_pass_cannot_verify_this_claim(tmp_path):
    _, git, memory, run, _, _, sha = _imported(tmp_path)
    other = git("rev-parse", "HEAD").stdout.strip()
    assert other != sha
    assert memory("release-pass", "--commit", other, "--clean-start", "yes").returncode == 0
    result = run("check_history_sha.py")
    assert result.returncode == 0 and "0 locally-verified" in result.stdout
    assert "1 imported-unverified" in result.stdout
    result = run("append_history.py", *_hist_args(sha, "shipped-green"))
    assert result.returncode == 1 and "no release-pass event" in result.stderr


def test_union_merge_uses_both_parents_without_double_counting(tmp_path):
    root, git, _, run, path, original, sha = _imported(tmp_path)
    (root / ".gitattributes").write_text("docs/HISTORY.md merge=union\n", encoding="utf-8")
    assert git("add", ".gitattributes").returncode == 0
    assert git("commit", "-qm", "union history").returncode == 0
    assert git("checkout", "-qb", "side").returncode == 0
    path.write_text(original + _entry(sha, "SIDE"), encoding="utf-8")
    assert git("commit", "-qam", "side import").returncode == 0
    assert git("checkout", "-qb", "local", "HEAD~1").returncode == 0
    path.write_text(original + _entry(sha, "LOCAL"), encoding="utf-8")
    assert git("commit", "-qam", "local import").returncode == 0
    assert git("merge", "--no-commit", "--no-ff", "side").returncode == 0
    # Resolve the union as complete entries. Git's line-based union coalesces these
    # deliberately identical bodies, and the gate fails on it (see the union-merge
    # tests below); this test is about counting, so it starts from whole entries.
    path.write_text(original + _entry(sha, "LOCAL") + _entry(sha, "SIDE"), encoding="utf-8")
    result = run("check_history_sha.py")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "3 imported-unverified" in result.stdout
    # The common parent's entry occurs in BOTH parents, but was only present once.
    path.write_text(path.read_text(encoding="utf-8") + _entry(sha), encoding="utf-8")
    result = run("check_history_sha.py")
    assert result.returncode == 1 and "new or modified" in result.stderr


@pytest.mark.parametrize("failure", ["malformed-parent", "missing-parent", "missing-blob"])
def test_baseline_git_failure_is_not_import_permission(tmp_path, failure):
    root, git, _, run, _, _, _ = _imported(tmp_path)
    # Keep HEAD and all commits readable; a malformed merge head must not be
    # silently treated as 'no merge', permitting an incomplete provenance read.
    if failure == "missing-blob":
        oid = git("rev-parse", "HEAD:docs/HISTORY.md").stdout.strip()
        (root / ".git" / "objects" / oid[:2] / oid[2:]).unlink()
    else:
        ref = "not-a-commit" if failure == "malformed-parent" else "f" * 40
        (root / ".git" / "MERGE_HEAD").write_text(ref + "\n", encoding="utf-8")
    result = run("check_history_sha.py")
    assert result.returncode == 2, result.stdout + result.stderr
    assert "committed HISTORY" in result.stderr


def _branch_with_forged_claim(tmp_path, local_chain):
    """origin/main carries one imported entry; a branch then commits a forged
    shipped-green entry with no release pass, as `git commit --no-verify` would."""
    root, git, memory, run, path, original, sha = _imported(tmp_path)
    assert git("update-ref", "refs/remotes/origin/main", "HEAD").returncode == 0
    assert git("checkout", "-qb", "feature").returncode == 0
    path.write_text(original + _entry(sha, "FORGED", "a release that never ran"), encoding="utf-8")
    assert git("commit", "-qam", "forged claim").returncode == 0
    if local_chain:
        assert memory("append", "--type", "note", "--message", "local session").returncode == 0
    return root, git, run


def test_a_committed_claim_not_on_the_base_needs_local_proof(tmp_path):
    """v3.10.5: imported meant "committed at HEAD", so a forged entry committed with
    --no-verify read as imported-unverified forever."""
    _, _, run = _branch_with_forged_claim(tmp_path, local_chain=True)
    result = run("check_history_sha.py")
    assert result.returncode == 1 and "new or modified" in result.stderr
    assert "1 imported" not in result.stdout


def _feature_behind_the_base(tmp_path):
    """A feature branch with a chain of its own. origin/main has moved on and holds a
    release entry written in another clone; a side branch holds one main never had."""
    root, git, memory, run, path, original, sha = _imported(tmp_path)
    fork = git("rev-parse", "HEAD").stdout.strip()
    for branch, token in (("upstream", "RELEASE"), ("side", "FORGED")):
        assert git("checkout", "-qb", branch, fork).returncode == 0
        path.write_text(original + _entry(sha, token, f"a {token} entry"), encoding="utf-8")
        assert git("commit", "-qam", branch).returncode == 0
    assert git("update-ref", "refs/remotes/origin/main", "upstream").returncode == 0
    assert git("checkout", "-qb", "feature", fork).returncode == 0
    (root / "work.txt").write_text("feature work\n", encoding="utf-8")
    assert git("add", "work.txt").returncode == 0
    assert git("commit", "-qm", "feature work").returncode == 0
    assert memory("append", "--type", "note", "--message", "local session").returncode == 0
    return git, run


def test_merging_the_base_branch_imports_the_entries_the_base_already_has(tmp_path):
    """The parent of a merge in progress was measured against the fork point, which
    added nothing: the base's own newer entry read as a new claim and the merge of
    the base into a pull request's branch could not be committed."""
    git, run = _feature_behind_the_base(tmp_path)
    merged = git("merge", "--no-commit", "--no-ff", "refs/remotes/origin/main")
    assert merged.returncode == 0, merged.stdout + merged.stderr
    result = run("check_history_sha.py")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "2 imported-unverified" in result.stdout


def test_merging_a_branch_the_base_never_had_imports_nothing_from_it(tmp_path):
    git, run = _feature_behind_the_base(tmp_path)
    merged = git("merge", "--no-commit", "--no-ff", "side")
    assert merged.returncode == 0, merged.stdout + merged.stderr
    result = run("check_history_sha.py")
    assert result.returncode == 1, result.stdout + result.stderr
    assert "new or modified" in result.stderr and "2 imported" not in result.stdout


def _clean_env(root, **extra):
    """The caller's GitHub variables never leak in: run under Actions, an inherited
    GITHUB_ACTIONS turned these fixtures into CI runs."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("GIT_", "GITHUB_")) and k != "SUBSTRATE_HISTORY_BASE"}
    return {**env, "SUBSTRATE_PROJECT_DIR": str(root), **extra}


@pytest.mark.parametrize("actions", [False, True])
def test_without_a_chain_a_new_claim_is_named_for_review_not_imported(tmp_path, actions):
    """CI has no memory chain, so a release PR's own entry cannot be proven there;
    it passes, but is named as new and unverified instead of counted as imported."""
    root, _, run = _branch_with_forged_claim(tmp_path, local_chain=False)
    extra = {"GITHUB_ACTIONS": "true", "GITHUB_BASE_REF": "main"} if actions else {}
    result = subprocess.run([sys.executable, "-I", str(root / "scripts" / "check_history_sha.py")],
                            cwd=root, capture_output=True, text=True, timeout=60,
                            env=_clean_env(root, **extra))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "1 imported-unverified" in result.stdout and "1 new-unverified" in result.stdout
    # v3.15.4: both entries carry a label. Counted at the end of the loop, the
    # ones that leave it early (imported, or new and awaiting review) were left
    # out: this run reported "0 outcome-labelled", and the kit's own history
    # reported 6 of its 32.
    assert "2 outcome-labelled" in result.stdout, result.stdout
    marker = "::warning title=Unverified shipped-green::" if actions else "WARNING"
    assert marker in result.stdout and "not on refs/remotes/origin/main" in result.stdout


def test_history_text_cannot_start_a_workflow_command(tmp_path):
    root, git, _, run, path, original, sha = _imported(tmp_path)
    path.write_text(original + "## ::add-mask::x \u2014 T \u2014 " + sha
                    + "\n**Summary:** s\n**Outcome:** shipped-green\n**Outcome:** wip\n\n",
                    encoding="utf-8")
    result = run("check_history_sha.py")
    assert result.returncode == 1
    assert "::add-mask::" not in result.stderr and "::" not in result.stderr


def test_a_release_pass_on_a_dirty_tree_cannot_claim_a_clean_start(tmp_path):
    """v3.10.5: `memory release-pass --clean-start yes` took the caller's word; run by
    hand on a dirty tree it minted the evidence shipped-green needs."""
    root, git, memory, run = _record_repo(tmp_path)
    sha = git("rev-parse", "HEAD").stdout.strip()
    (root / "scripts" / "memory_log.py").write_text(
        (root / "scripts" / "memory_log.py").read_text(encoding="utf-8") + "\n# dirty\n",
        encoding="utf-8")
    assert memory("release-pass", "--commit", sha, "--clean-start", "yes").returncode == 0
    result = run("append_history.py", *_hist_args(sha, "shipped-green"))
    assert result.returncode == 1 and "DIRTY tree" in result.stderr


def test_a_verified_self_audit_cannot_be_appended_by_hand(tmp_path):
    """v3.10.5 audit: `memory append --type skill-run` wrote a verified self-audit
    and silenced the completion nudge."""
    root, git, memory, run = _record_repo(tmp_path)
    result = memory("append", "--type", "skill-run", "--message", "audited")
    assert result.returncode != 0 and "reserved" in (result.stdout + result.stderr).lower()


def test_an_unrelated_or_missing_base_is_an_error_not_an_import(tmp_path, monkeypatch):
    """v3.10.5 audit: a merge-base failure, or no base in CI, fell back to "everything
    committed at HEAD is imported"."""
    root, git, memory, run, path, original, sha = _imported(tmp_path)
    branch = git("rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
    assert git("checkout", "-q", "--orphan", "other").returncode == 0
    assert git("commit", "-qm", "unrelated root").returncode == 0
    assert git("update-ref", "refs/remotes/origin/main", "HEAD").returncode == 0
    assert git("checkout", "-q", branch).returncode == 0
    result = run("check_history_sha.py")
    assert result.returncode == 2 and "shares no history" in result.stderr
    assert git("update-ref", "-d", "refs/remotes/origin/main").returncode == 0
    result = subprocess.run([sys.executable, "-I", str(root / "scripts" / "check_history_sha.py")],
                            cwd=root, capture_output=True, text=True, timeout=60,
                            env=_clean_env(root, GITHUB_ACTIONS="true"))
    assert result.returncode == 2 and "SUBSTRATE_HISTORY_BASE" in result.stderr


def test_editing_an_entry_already_on_the_base_is_a_finding_even_without_a_chain(tmp_path):
    """v3.10.5 audit: an edited OLD shipped-green entry only drew a new-unverified
    warning in CI; HISTORY is append-only."""
    root, git, memory, run, path, original, sha = _imported(tmp_path)
    assert git("update-ref", "refs/remotes/origin/main", "HEAD").returncode == 0
    path.write_text(original.replace("imported release", "a rewritten release"), encoding="utf-8")
    assert git("commit", "-qam", "edit an old entry").returncode == 0
    result = run("check_history_sha.py")
    assert result.returncode == 1 and "never edited" in result.stderr


# --- A union merge keeps each entry whole, or the gate fails -------------------
# Git's union driver merges line by line. When both sides end with the same lines
# it keeps one copy, so the first side's last entry loses them: observed merging
# main at d225d94 into a branch, where an entry lost its `**Outcome:**` line and
# check_history_sha only warned.

_UNION = "docs/HISTORY.md merge=union\ndocs/REJECTED.md merge=union\nAGENT_BUS.md merge=union\n"


def _old_layout(sha, token, summary):
    """An entry as append_history wrote it before the fields were reordered, and
    as every entry already in a HISTORY reads: its last line is `**Outcome:**`."""
    return (f"## 2099-01-01T00:00:00Z — {token} — {sha}\n**Summary:** {summary}\n"
            "**Files:** docs/HISTORY.md\n**Intent:** an intent long enough\n"
            f"**Knowledge:** what {summary} taught\n**Outcome:** unverified\n\n")


def _forked_history(tmp_path):
    """A base commit with one entry, then branches `side` and `local` that each
    append an old-layout entry. `local` is checked out."""
    root, git, memory, run = _record_repo(tmp_path)
    sha = git("rev-parse", "HEAD").stdout.strip()
    path = root / "docs" / "HISTORY.md"
    (root / ".gitattributes").write_text(_UNION, encoding="utf-8")
    path.write_text("# HISTORY\n\n" + _old_layout(sha, "BASE", "the base"), encoding="utf-8")
    assert git("add", ".gitattributes", "docs/HISTORY.md").returncode == 0
    assert git("commit", "-qm", "base").returncode == 0
    fork = git("rev-parse", "HEAD").stdout.strip()
    entries = {}
    for branch in ("side", "local"):
        assert git("checkout", "-qb", branch, fork).returncode == 0
        entries[branch] = _old_layout(sha, branch.upper(), f"the {branch} change")
        path.write_text(path.read_text(encoding="utf-8") + entries[branch], encoding="utf-8")
        assert git("commit", "-qam", f"{branch} entry").returncode == 0
    return root, git, run, path, entries


@pytest.mark.parametrize("how", ["merge", "merge-in-progress", "rebase"])
def test_a_union_merge_that_damages_an_entry_fails_and_repair_restores_it(tmp_path, how):
    root, git, run, path, entries = _forked_history(tmp_path)
    if how == "merge":
        assert git("merge", "-q", "--no-edit", "side").returncode == 0
        where = "commit " + git("rev-parse", "HEAD").stdout.strip()[:12] + ", a merge"
    elif how == "merge-in-progress":
        assert git("merge", "-q", "--no-commit", "--no-ff", "side").returncode == 0
        where = "the merge in progress"
    else:
        # A rebase replays each commit through the same driver; here the upstream
        # entry is the first side, and the damage lands in an ordinary commit.
        assert git("rebase", "-q", "side").returncode == 0
        where = "commit " + git("rev-parse", "HEAD").stdout.strip()[:12] + "\n"
    text = path.read_text(encoding="utf-8")
    # What git produces: the first side's entry lost its last lines, and the
    # next entry's header follows its Knowledge line directly.
    first = entries["side" if how == "rebase" else "local"]
    assert first not in text
    assert first.split("**Outcome:**")[0] + "## 2099" in text
    result = run("check_history_sha.py")
    assert result.returncode == 1, result.stdout + result.stderr
    assert first.split("\n", 1)[0][3:] + "' was lost or changed by " + where in result.stderr
    assert "--repair" in result.stderr

    result = run("check_history_sha.py", "--repair")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "put back 1 committed entry, removed 1 damaged copy and 0 second copies" in result.stdout
    text = path.read_text(encoding="utf-8")
    assert entries["local"] in text and entries["side"] in text
    # A later commit may carry the repair: only the working file must be whole.
    assert git("commit", "-qam", "put the HISTORY entry back").returncode == 0
    result = run("check_history_sha.py")
    assert result.returncode == 0, result.stdout + result.stderr


def test_restoring_an_entry_but_keeping_its_damaged_copy_still_fails(tmp_path):
    root, git, run, path, entries = _forked_history(tmp_path)
    assert git("merge", "-q", "--no-edit", "side").returncode == 0
    path.write_text(path.read_text(encoding="utf-8") + entries["local"], encoding="utf-8")
    result = run("check_history_sha.py")
    assert result.returncode == 1, result.stdout + result.stderr
    assert "damaged copy, made by commit" in result.stderr
    result = run("check_history_sha.py", "--repair")
    assert result.returncode == 0, result.stdout + result.stderr
    assert path.read_text(encoding="utf-8").count("## 2099-01-01T00:00:00Z — LOCAL") == 1


def test_an_uncommitted_edit_of_any_entry_fails_not_only_a_success_claim(tmp_path):
    root, git, run, path, entries = _forked_history(tmp_path)
    path.write_text(path.read_text(encoding="utf-8").replace("the local change", "another"),
                    encoding="utf-8")
    result = run("check_history_sha.py")
    assert result.returncode == 1 and "lost or changed by the working file" in result.stderr


def test_entries_append_history_writes_survive_a_union_merge_whole(tmp_path):
    """The fields are ordered so an entry ends with its own Knowledge text: two
    branches' entries share no last line even with the same files, intent and
    outcome. One side appends two entries, the other one."""
    root, git, _, run = _record_repo(tmp_path)
    (root / ".gitattributes").write_text(_UNION, encoding="utf-8")
    assert git("add", ".gitattributes").returncode == 0
    assert git("commit", "-qm", "union").returncode == 0
    fork = git("rev-parse", "HEAD").stdout.strip()
    path = root / "docs" / "HISTORY.md"
    for branch, n in (("side", 1), ("local", 2)):
        assert git("checkout", "-qb", branch, fork).returncode == 0
        for i in range(n):
            (root / f"{branch}{i}.txt").write_text("change\n", encoding="utf-8")
            assert git("add", f"{branch}{i}.txt").returncode == 0
            assert git("commit", "-qm", f"{branch} change {i}").returncode == 0
            sha = git("rev-parse", "--short", "HEAD").stdout.strip()
            result = run("append_history.py", "--commit-hash", sha,
                         "--summary", f"the {branch} change number {i}",
                         "--files", "docs/HISTORY.md", "--intent", "the same intent on both sides",
                         "--knowledge", f"what the {branch} change number {i} taught")
            assert result.returncode == 0, result.stderr
            assert git("add", "docs/HISTORY.md").returncode == 0
            assert git("commit", "-qm", f"HISTORY for {sha}").returncode == 0
    parents = [git("show", f"{b}:docs/HISTORY.md").stdout for b in ("local", "side")]
    assert all(p.rstrip("\n").splitlines()[-1].startswith("**Knowledge:** what") for p in parents)
    assert git("merge", "-q", "--no-edit", "side").returncode == 0
    merged = path.read_text(encoding="utf-8")
    for parent in parents:
        for entry in parent.split("\n\n")[1:]:
            if entry.strip():
                assert entry.strip() + "\n" in merged, entry
    result = run("check_history_sha.py")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "3 outcome-labelled" in result.stdout


def test_a_union_merge_keeps_one_line_rejected_and_bus_entries_whole(tmp_path):
    """REJECTED and AGENT_BUS entries are one line each. A line-based merge never
    splits a line; it keeps one copy only of a line both sides added, which is the
    same entry. So no gate reads these files, and none is needed for this."""
    root, git, _, run = _record_repo(tmp_path)
    (root / ".gitattributes").write_text(_UNION, encoding="utf-8")
    (root / "AGENT_BUS.md").write_text("# Bus\n\n", encoding="utf-8")
    assert git("add", ".gitattributes", "AGENT_BUS.md").returncode == 0
    assert git("commit", "-qm", "union").returncode == 0
    fork = git("rev-parse", "HEAD").stdout.strip()
    added = {}
    for branch in ("side", "local"):
        assert git("checkout", "-qb", branch, fork).returncode == 0
        for i in range(2):
            result = run("append_rejected.py", "--what", f"the {branch} approach {i}",
                         "--why", "it fails the same way on every branch")
            assert result.returncode == 0, result.stderr
        bus = f"- [2099-01-01T00:00:00Z] **{branch}**: RELEASE v9.9.9 — the same words\n\n"
        (root / "AGENT_BUS.md").write_text(
            (root / "AGENT_BUS.md").read_text(encoding="utf-8") + bus, encoding="utf-8")
        assert git("add", "docs/REJECTED.md", "AGENT_BUS.md").returncode == 0
        assert git("commit", "-qm", f"{branch} entries").returncode == 0
        added[branch] = [ln for ln in (root / "docs" / "REJECTED.md").read_text(
            encoding="utf-8").splitlines() if ln.startswith("- [")] + [bus.strip()]
    assert git("merge", "-q", "--no-edit", "side").returncode == 0
    lines = ((root / "docs" / "REJECTED.md").read_text(encoding="utf-8").splitlines()
             + (root / "AGENT_BUS.md").read_text(encoding="utf-8").splitlines())
    for entry in added["side"] + added["local"]:
        assert lines.count(entry) == 1, entry


def test_a_lost_history_object_is_an_error_not_an_empty_file(tmp_path):
    """`cat-file --batch-check` says "missing" for a lost object as for an absent
    path. Read as "no HISTORY at HEAD", the working file's entries would all look
    new and nothing could be found lost."""
    root, git, run, path, entries = _forked_history(tmp_path)
    oid = git("rev-parse", "HEAD:docs/HISTORY.md").stdout.strip()
    (root / ".git" / "objects" / oid[:2] / oid[2:]).unlink()
    result = run("check_history_sha.py")
    assert result.returncode == 2, result.stdout + result.stderr
    assert "committed HISTORY blob" in result.stderr


def test_entries_that_share_four_lines_in_a_row_still_fail_loudly(tmp_path):
    """Git folds a run of up to three lines both sides share back into the
    conflict, so entries stay whole; four or more in a row it keeps once, and the
    two entries interleave. The field order cannot prevent that; the gate fails."""
    root, git, _, run = _record_repo(tmp_path)
    (root / ".gitattributes").write_text(_UNION, encoding="utf-8")
    assert git("add", ".gitattributes").returncode == 0
    assert git("commit", "-qm", "union").returncode == 0
    fork = git("rev-parse", "HEAD").stdout.strip()
    for branch in ("side", "local"):
        assert git("checkout", "-qb", branch, fork).returncode == 0
        # Each entry documents its own commit, so the headers differ even when both
        # entries are written in the same second.
        (root / f"{branch}.txt").write_text("change\n", encoding="utf-8")
        assert git("add", f"{branch}.txt").returncode == 0
        assert git("commit", "-qm", f"{branch} change").returncode == 0
        sha = git("rev-parse", "--short", "HEAD").stdout.strip()
        result = run("append_history.py", "--commit-hash", sha, "--summary", "the same summary",
                     "--files", "docs/HISTORY.md", "--intent", "the same intent on both sides",
                     "--knowledge", f"what the {branch} change taught")
        assert result.returncode == 0, result.stderr
        assert git("add", "docs/HISTORY.md").returncode == 0
        assert git("commit", "-qm", f"{branch} entry").returncode == 0
    assert git("merge", "-q", "--no-edit", "side").returncode == 0
    assert "**Knowledge:** what the local change taught\n**Knowledge:** what the side" in (
        root / "docs" / "HISTORY.md").read_text(encoding="utf-8")
    result = run("check_history_sha.py")
    assert result.returncode == 1 and result.stderr.count("was lost or changed by commit") == 2
    result = run("check_history_sha.py", "--repair")
    assert result.returncode == 0, result.stdout + result.stderr
    assert ("put back 2 committed entries, removed 2 damaged copies and 0 second copies"
            in result.stdout)


@pytest.mark.parametrize("missing", ["no-base-in-ci", "unrelated-base"])
def test_no_usable_base_is_an_error_even_with_no_success_claim(tmp_path, missing):
    """The commits compared are those not on the base branch. Without a base in
    CI, or with one HEAD shares no history with, a narrower window would be a
    weaker check that still exits 0."""
    root, git, run, path, entries = _forked_history(tmp_path)
    extra = {}
    if missing == "no-base-in-ci":
        extra = {"GITHUB_ACTIONS": "true"}
        expected = "SUBSTRATE_HISTORY_BASE"
    else:
        assert git("checkout", "-q", "--orphan", "other").returncode == 0
        assert git("commit", "-qm", "unrelated root").returncode == 0
        assert git("update-ref", "refs/remotes/origin/main", "HEAD").returncode == 0
        assert git("checkout", "-qf", "local").returncode == 0
        expected = "shares no history"
    result = subprocess.run([sys.executable, "-I", str(root / "scripts" / "check_history_sha.py")],
                            cwd=root, capture_output=True, text=True, timeout=60,
                            env=_clean_env(root, **extra))
    assert result.returncode == 2, result.stdout + result.stderr
    assert expected in result.stderr


# --- v3.15.1: the review of the check itself -----------------------------------

def _new_layout(sha, token, summary):
    """An entry as append_history writes it now: it ends with its own Knowledge text."""
    return (f"## 2099-01-01T00:00:00Z — {token} — {sha}\n**Summary:** {summary}\n"
            "**Files:** docs/HISTORY.md\n**Intent:** an intent long enough\n"
            f"**Outcome:** unverified\n**Knowledge:** what {summary} taught\n\n")


def _squashed_and_used_again(tmp_path):
    """Main squash-merges `feat`, so `feat`'s entry is on both sides with no shared
    commit. `feat` is then used again and merges main: the union driver writes
    that entry a second time. Every entry here is in the new layout."""
    root, git, _, run = _record_repo(tmp_path)
    sha = git("rev-parse", "HEAD").stdout.strip()
    path = root / "docs" / "HISTORY.md"
    (root / ".gitattributes").write_text(_UNION, encoding="utf-8")
    path.write_text("# HISTORY\n\n" + _new_layout(sha, "BASE", "the base"), encoding="utf-8")
    assert git("add", ".gitattributes", "docs/HISTORY.md").returncode == 0
    assert git("commit", "-qm", "base").returncode == 0
    assert git("branch", "-M", "main").returncode == 0

    def add(token):
        path.write_text(path.read_text(encoding="utf-8")
                        + _new_layout(sha, token, f"the {token.lower()} change"), encoding="utf-8")
        assert git("commit", "-qam", f"{token} entry").returncode == 0

    assert git("checkout", "-qb", "other").returncode == 0
    add("OTHER")
    assert git("checkout", "-q", "main").returncode == 0
    add("MAIN")
    assert git("checkout", "-qb", "feat").returncode == 0
    add("FEAT")
    assert git("checkout", "-q", "main").returncode == 0
    assert git("merge", "-q", "--no-ff", "--no-edit", "other").returncode == 0
    assert git("merge", "-q", "--squash", "feat").returncode == 0
    assert git("commit", "-qm", "feat, squash-merged").returncode == 0
    assert git("update-ref", "refs/remotes/origin/main", "main").returncode == 0
    assert git("checkout", "-q", "feat").returncode == 0
    assert git("merge", "-q", "--no-edit", "main").returncode == 0
    return root, git, run, path


@pytest.mark.parametrize("remedy", ["repair", "by hand"])
def test_an_entry_a_merge_wrote_twice_is_named_and_can_be_put_right(tmp_path, remedy):
    """The check used to require the second copy, because one commit held it
    twice. A labelled duplicate fails the provenance check, so the merge left no
    state that passed: keeping the copy failed there, removing it failed here."""
    root, git, run, path = _squashed_and_used_again(tmp_path)
    text = path.read_text(encoding="utf-8")
    assert text.count("— FEAT — ") == 2, text  # what git produces
    result = run("check_history_sha.py")
    assert result.returncode == 1, result.stdout + result.stderr
    assert "is in the file more than once" in result.stderr and "wrote it again" in result.stderr
    assert "--repair" in result.stderr
    if remedy == "repair":
        result = run("check_history_sha.py", "--repair")
        assert result.returncode == 0, result.stdout + result.stderr
        assert "0 damaged copies and 1 second copy" in result.stdout
    else:
        kept, seen = [], set()
        head, *entries = text.split("## ")
        for entry in entries:
            if entry.strip() not in seen:
                seen.add(entry.strip())
                kept.append(entry)
        path.write_text("## ".join([head, *kept]), encoding="utf-8")
    text = path.read_text(encoding="utf-8")
    assert text.count("— FEAT — ") == 1 and text.count("## 2099") == 4, text
    assert git("commit", "-qam", "one copy of the entry").returncode == 0
    result = run("check_history_sha.py")
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("how", ["merge", "merge in progress"])
def test_a_branch_is_not_held_to_text_the_base_has_since_changed(tmp_path, how):
    """The base branch's record is its own. Here an entry lost its last line on
    the base after `local` forked (damage that landed there, or a repair). The
    check read the entry at the fork point as well as at the base's tip, wanted
    both texts, and failed a branch that had only merged the base."""
    root, git, run, path, entries = _forked_history(tmp_path)
    fork = git("merge-base", "side", "local").stdout.strip()
    assert git("checkout", "-qb", "main-line", fork).returncode == 0
    whole = path.read_text(encoding="utf-8")
    changed = whole.replace("**Outcome:** unverified\n", "", 1)
    assert changed != whole
    path.write_text(changed, encoding="utf-8")
    assert git("commit", "-qam", "the base changes its own entry").returncode == 0
    assert git("update-ref", "refs/remotes/origin/main", "HEAD").returncode == 0
    assert git("checkout", "-q", "local").returncode == 0
    flags = ["--no-edit"] if how == "merge" else ["--no-commit", "--no-ff"]
    assert git("merge", "-q", *flags, "refs/remotes/origin/main").returncode == 0
    merged = path.read_text(encoding="utf-8")
    assert "what the base taught\n\n## " in merged or "what the base taught\n## " in merged, merged
    assert entries["local"] in merged
    result = run("check_history_sha.py")
    assert result.returncode == 0, result.stdout + result.stderr
    result = run("check_history_sha.py", "--repair")
    assert result.returncode == 0 and path.read_text(encoding="utf-8") == merged, result.stdout


@pytest.mark.parametrize("payload, code", [
    ('{"repository": {"default_branch": "trunk"}}', 0),
    ('{"repository": {"default_branch": "--upload-pack=x"}}', 2),
    ('{"repository": {"default_branch": ["trunk"]}}', 2),
    ('{"repository": {}}', 2),
    ("not json", 2),
])
def test_ci_finds_a_default_branch_that_is_not_called_main(tmp_path, payload, code):
    """A push run has no GITHUB_BASE_REF and actions/checkout sets no origin/HEAD,
    so a project whose default branch is `trunk` had no base in CI and every push
    stopped with exit 2. The event payload names the branch; a name from it is
    held to the same rules as the other two."""
    root, git, run, path, entries = _forked_history(tmp_path)
    fork = git("merge-base", "side", "local").stdout.strip()
    assert git("update-ref", "refs/remotes/origin/trunk", fork).returncode == 0
    event = tmp_path / "event.json"
    event.write_text(payload, encoding="utf-8")
    result = subprocess.run([sys.executable, "-I", str(root / "scripts" / "check_history_sha.py")],
                            cwd=root, capture_output=True, text=True, timeout=60,
                            env=_clean_env(root, GITHUB_ACTIONS="true",
                                           GITHUB_EVENT_PATH=str(event)))
    assert result.returncode == code, result.stdout + result.stderr
    if code:
        assert "SUBSTRATE_HISTORY_BASE" in result.stderr


def test_a_branch_with_no_commit_yet_has_no_entry_to_lose(tmp_path):
    """An orphan branch, or a clone fetched before its first commit, has refs but
    an unborn HEAD. That stopped the check with exit 2, and with it the branch's
    first commit. A HEAD that names a commit Git cannot read is still an error."""
    root, git, run, path, entries = _forked_history(tmp_path)
    assert git("checkout", "-q", "--orphan", "fresh").returncode == 0
    result = run("check_history_sha.py")
    assert result.returncode == 0, result.stdout + result.stderr
    (root / ".git" / "HEAD").write_text("0" * 39 + "1\n", encoding="utf-8")
    result = run("check_history_sha.py")
    assert result.returncode == 2 and "HEAD does not resolve" in result.stderr, result.stderr


def test_nothing_is_appended_to_a_file_a_merge_damaged(tmp_path):
    """An entry appended to a damaged file went into the memory chain together
    with the damaged copy. `--repair` then took that copy out, and the chain
    reported a record mismatch that nothing could clear."""
    root, git, run, path, entries = _forked_history(tmp_path)
    assert git("merge", "-q", "--no-edit", "side").returncode == 0
    sha = git("rev-parse", "--short", "HEAD").stdout.strip()
    damaged = path.read_text(encoding="utf-8")
    result = run("append_history.py", *_hist_args(sha, "unverified"))
    assert result.returncode == 1, result.stdout + result.stderr
    assert "nothing was recorded" in result.stderr and "--repair" in result.stderr
    assert path.read_text(encoding="utf-8") == damaged
    assert not _events_path(root).exists()
    assert run("check_history_sha.py", "--repair").returncode == 0
    assert git("commit", "-qam", "put the HISTORY entry back").returncode == 0
    sha = git("rev-parse", "--short", "HEAD").stdout.strip()
    result = run("append_history.py", *_hist_args(sha, "unverified"))
    assert result.returncode == 0, result.stdout + result.stderr
    assert run("memory_log.py", "verify").returncode == 0


# --- v3.15.2: the second review of the check -----------------------------------

def test_a_branch_whose_commit_is_gone_is_an_error_not_a_new_branch(tmp_path):
    """`git show-ref --verify` ends with 1 for a ref that does not exist and with
    another code for a ref whose commit object is gone. Both read as "no commit
    yet", so a broken repository skipped the whole comparison."""
    root, git, run, path, entries = _forked_history(tmp_path)
    head = git("rev-parse", "HEAD").stdout.strip()
    obj = root / ".git" / "objects" / head[:2] / head[2:]
    assert obj.is_file()
    obj.rename(tmp_path / "the-commit-object")
    path.write_text("# HISTORY\n\n", encoding="utf-8")
    result = run("check_history_sha.py")
    assert result.returncode == 2, result.stdout + result.stderr


def test_an_event_payload_nested_too_deep_is_one_more_unreadable_payload(tmp_path):
    root, git, run, path, entries = _forked_history(tmp_path)
    event = tmp_path / "event.json"
    event.write_text("[" * 200000, encoding="utf-8")
    result = subprocess.run([sys.executable, "-I", str(root / "scripts" / "check_history_sha.py")],
                            cwd=root, capture_output=True, text=True, timeout=60,
                            env=_clean_env(root, GITHUB_ACTIONS="true",
                                           GITHUB_EVENT_PATH=str(event)))
    assert result.returncode == 2, result.stdout + result.stderr
    assert "Traceback" not in result.stderr and "SUBSTRATE_HISTORY_BASE" in result.stderr


def test_a_fork_can_name_the_upstream_branch_as_its_base(tmp_path):
    """In a fork, `origin/main` is the fork's own copy and can be behind. Upstream's
    commits then counted as this branch's, and an entry upstream changed in its own
    record failed here. SUBSTRATE_HISTORY_BASE may name another remote's branch;
    the names CI supplies may not."""
    root, git, run, path, entries = _forked_history(tmp_path)
    fork = git("merge-base", "side", "local").stdout.strip()
    assert git("update-ref", "refs/remotes/origin/main", fork).returncode == 0
    assert git("checkout", "-qb", "upstream-line", fork).returncode == 0
    whole = path.read_text(encoding="utf-8")
    path.write_text(whole.replace("**Outcome:** unverified\n", "", 1), encoding="utf-8")
    assert git("commit", "-qam", "upstream changes its own entry").returncode == 0
    assert git("update-ref", "refs/remotes/upstream/main", "HEAD").returncode == 0
    assert git("checkout", "-q", "local").returncode == 0
    assert git("merge", "-q", "--no-edit", "refs/remotes/upstream/main").returncode == 0

    def check(**extra):
        return subprocess.run(
            [sys.executable, "-I", str(root / "scripts" / "check_history_sha.py")],
            cwd=root, capture_output=True, text=True, timeout=60, env=_clean_env(root, **extra))

    assert check().returncode == 1  # against the fork's stale copy
    result = check(SUBSTRATE_HISTORY_BASE="upstream/main")
    assert result.returncode == 0, result.stdout + result.stderr
    assert check(GITHUB_ACTIONS="true", GITHUB_BASE_REF="upstream/main").returncode != 0


def test_an_unrelated_base_says_what_to_set(tmp_path):
    root, git, run, path, entries = _forked_history(tmp_path)
    assert git("checkout", "-q", "--orphan", "other").returncode == 0
    assert git("commit", "-qm", "unrelated root").returncode == 0
    assert git("update-ref", "refs/remotes/origin/main", "HEAD").returncode == 0
    assert git("checkout", "-qf", "local").returncode == 0
    result = run("check_history_sha.py")
    assert result.returncode == 2 and "SUBSTRATE_HISTORY_BASE" in result.stderr, result.stderr


def test_a_success_claim_on_a_branch_with_no_commit_is_judged_not_an_error(tmp_path):
    """Reading what the branch has committed stopped the check with exit 2 where
    the branch had committed nothing. Nothing committed means nothing imported:
    the claim is new, and a new claim without proof is a finding."""
    root, git, memory, run, path, text, sha = _imported(tmp_path)
    assert git("checkout", "-q", "--orphan", "fresh").returncode == 0
    result = run("check_history_sha.py")
    assert result.returncode == 1, result.stdout + result.stderr
    assert "cannot read committed HISTORY" not in result.stderr


def test_repair_keeps_the_copies_the_base_holds_where_they_stand(tmp_path):
    """The base holds an entry twice, and that is its record. A merge that writes
    a third copy is repaired by removing the last one: removing the second moved
    an entry in a file nobody on this branch may edit."""
    root, git, _, run = _record_repo(tmp_path)
    sha = git("rev-parse", "HEAD").stdout.strip()
    path = root / "docs" / "HISTORY.md"
    (root / ".gitattributes").write_text(_UNION, encoding="utf-8")
    twice = _new_layout(sha, "TWICE", "the entry held twice")
    path.write_text("# HISTORY\n\n" + _new_layout(sha, "BASE", "the base") + twice + twice,
                    encoding="utf-8")
    assert git("add", ".gitattributes", "docs/HISTORY.md").returncode == 0
    assert git("commit", "-qm", "base").returncode == 0
    assert git("branch", "-M", "main").returncode == 0
    assert git("update-ref", "refs/remotes/origin/main", "main").returncode == 0
    assert git("checkout", "-qb", "feat").returncode == 0
    feat = _new_layout(sha, "FEAT", "the feat change")
    path.write_text(path.read_text(encoding="utf-8") + feat, encoding="utf-8")
    assert git("commit", "-qam", "FEAT entry").returncode == 0
    path.write_text(path.read_text(encoding="utf-8") + twice, encoding="utf-8")
    assert git("commit", "-qam", "a third copy").returncode == 0

    def order():
        return [line.split(" — ")[1] for line in path.read_text(encoding="utf-8").splitlines()
                if line.startswith("## ")]

    assert order() == ["BASE", "TWICE", "TWICE", "FEAT", "TWICE"]
    assert run("check_history_sha.py").returncode == 1
    result = run("check_history_sha.py", "--repair")
    assert result.returncode == 0, result.stdout + result.stderr
    assert order() == ["BASE", "TWICE", "TWICE", "FEAT"]


def test_an_append_goes_ahead_where_the_comparison_cannot_be_made(tmp_path):
    """Only damage that was found refuses an append. Under CI a scratch repository
    has no base branch, the comparison stops with exit 2, and refusing on that
    stopped every append there: two older tests failed in CI and nowhere else."""
    root, git, run, path, entries = _forked_history(tmp_path)
    sha = git("rev-parse", "--short", "HEAD").stdout.strip()
    env = _clean_env(root, GITHUB_ACTIONS="true")
    check = subprocess.run([sys.executable, "-I", str(root / "scripts" / "check_history_sha.py")],
                           cwd=root, capture_output=True, text=True, timeout=60, env=env)
    assert check.returncode == 2, check.stdout + check.stderr
    result = subprocess.run(
        [sys.executable, "-I", str(root / "scripts" / "append_history.py"),
         *_hist_args(sha, "unverified")],
        cwd=root, capture_output=True, text=True, timeout=60, env=env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert path.read_text(encoding="utf-8").count("## ") == 3
