"""Doc-consistency guard for the KIT SOURCE tree.

Stale docs become bad agent context. This test runs against the kit
source (where this test file lives) and fails on the drift classes an
external audit caught: old product names, dead manage.sh commands,
and version-string mismatches. It locates the kit root by walking up
to the dir containing bootstrap.sh, so it works from source root and
is skipped (no bootstrap.sh) inside an installed repo.
"""
from __future__ import annotations

import re
from datetime import date
from pathlib import Path

import pytest


def _kit_root() -> Path | None:
    here = Path(__file__).resolve()
    for parent in [here.parent, *here.parents]:
        if (parent / "bootstrap.sh").exists() and (parent / "templates").is_dir():
            return parent
    return None


KIT = _kit_root()
pytestmark = pytest.mark.skipif(KIT is None, reason="not in kit source tree")

KNOWLEDGE_DOCS = {
    "00_substrate.md": "Entry point for current substrate contracts and functional knowledge.",
    "01_install_adoption.md": "Installation and adoption across new and existing repositories.",
    "02_upgrade_integrity.md": "Upgrade provenance, authority floors, transactions, and postconditions.",
    "03_memory_sessions.md": "Tamper-evident memory, session restore, completion, and append-only logs.",
    "04_policy_governance.md": "Command policy, hooks, sandboxing, and local or remote governance.",
    "05_evals_assurance.md": "Behavioral evals, the malicious and benign corpus, and assurance limits.",
    "06_release_distribution.md": "Release packaging, signing, manifests, and artifact verification.",
    "07_agent_context_governance.md": "Agent context inventory, harness scanning, budgets, and doc drift.",
    "08_memory_anchor.md": "The memory trust anchor — monotonic advance, remote confirmation, and limits.",
    "09_deterministic_validators.md": "Deterministic validator layers, pinned copies, and append-only gates.",
    "10_lessons_recall.md": "Lessons with evidence, the record the chain attests, outcome labels, and recall.",
    "11_receipts_projects.md": "Work receipts and read-only multi-project status.",
    "12_shell_guard.md": "What the shell guard refuses and cannot see, and the control that holds for a shell read.",
    "13_vault.md": "The vault, which saves keys from the person to a dotenv file without the agent seeing them.",
    "14_kit_update.md": "The kit-update command, which updates the kit's own copy and every project it is "
                        "installed in.",
}

KNOWLEDGE_ASSERTS = {
    "kit-update.sh::KIT_UPDATE_TERMINAL",
    "scripts/kit_update.py::def _at_a_terminal",
    "scripts/kit_update.py::def read(where: Path, *args: str) -> str:",
    "scripts/kit_update.py::--no-overwrite-ignore",
    "scripts/kit_update.py::def _account_home",
    "scripts/kit_update.py::def notice(project: Path, home: Path | None = None) -> str:",
    "scripts/kit_update.py::CHECK_EVERY = 24 * 3600",
    "scripts/session_handoff.py::def _newer_kit",
    "scripts/write_install_json.py::def valid_project_files",
    "scripts/substrate_upgrade.py::def _project_files",
    'scripts/check_exfil_guard.py::SHELL_TOOLS = ("Bash", "Monitor", "PowerShell")',
    "scripts/prove_guards.py::def _forget_bytecode",
    "bootstrap.sh::_beside(){",
    "scripts/vault.py::def _save_entry",
    "scripts/host_sandbox.py::def opted_out(root: Path) -> bool:",
    "scripts/host_sandbox.py::def auto_hold(root: Path, home: Path | None = None) -> str:",
    "scripts/command_policy.py::def _loop_reads_walk(cmd: str, start: int, end: int) -> bool:",
    "scripts/command_policy.py::def _shell_built_variants(cmd: str) -> list:",
    "scripts/vault.py::def ask_value(name: str, facts: dict, dest, terminal: bool, removed=None, forced=None) -> str | None:",
    "scripts/vault.py::def _records(text: str) -> list[tuple]:",
    "scripts/vault.py::def _preflight(name: str, sentry: dict, root: Path, old_shared: str | None) -> tuple[list, list]:",
    "scripts/vault.py::PARTIAL = 4",
    "scripts/vault.py::def _uses(entry: dict | None, sentry: dict | None, folder: Path) -> bool:",
    "scripts/vault.py::def value_file(root: Path, name: str | None) -> Path:",
    "scripts/vault.py::def _refuse_run(cmd: list[str]) -> str | None:",
    "scripts/vault.py::def shared_values() -> Path:",
    'scripts/sandbox_detect.py::VAULT_STORE = "~/.agent-substrate/vault"',
    "templates/claude/settings.json.template::Read(~/.agent-substrate/vault/**)",
    "bootstrap.sh::_safe_mkdir_p",
    "scripts/_doc_common.py::history_outcome_problem",
    "scripts/_doc_common.py::release_evidence_status",
    "scripts/task_brief.py::build",
    "scripts/task_brief.py::_covering",
    "scripts/_task_evidence.py::safe_prose",
    "scripts/_task_evidence.py::git_facts",
    "scripts/_task_evidence.py::def trusted_executable",
    "scripts/task_receipt.py::state-changed-during-check",
    "scripts/task_receipt.py::digest-only",
    "scripts/task_receipt.py::result-without-start",
    "scripts/task_receipt.py::harness_changed",
    "scripts/task_receipt.py::_CHECK_SELECTION_ENV = frozenset",
    "scripts/project_status.py::profile-below-lock",
    "scripts/task_receipt.py::chained-record-missing",
    "scripts/task_receipt.py::receipt-deleted",
    "scripts/memory_log.py::def chained_receipts",
    "scripts/append_history.py::def _withheld_at_session_start",
    "scripts/append_history.py::def _no_commit_yet",
    "scripts/append_history.py::def _damage_refusal",
    "scripts/memory_log.py::def _no_commit_branch",
    "scripts/_doc_common.py::def knowledge_prose_bytes",
    "scripts/check_doc_drift.py::def _worktree_stale",
    "scripts/check_doc_drift.py::owned_file_sha256",
    "scripts/check_doc_drift.py::def _heaviest_section",
    "scripts/context_report.py::_knowledge_prose_bytes(path, root)",
    "scripts/edit_presence.py::def after(hook)",
    "scripts/edit_presence.py::SUBSTRATE_EDIT_PRESENCE_MINUTES",
    "templates/claude/settings.json.template::edit_presence.py",
    "scripts/check_exfil_guard.py::_first(\"allowUnsandboxedCommands\") is False",
    "scripts/check_exfil_guard.py::_first(\"failIfUnavailable\") is True",
    "bootstrap.sh::AGENTS.md.kit",
    "scripts/agent_instructions.py::KIT_COPY",
    "scripts/agent_instructions.py::TOKEN_BUDGET",
    "scripts/host_sandbox.py::settings.local.json",
    "scripts/project_status.py::not checked",
    "scripts/project_status.py::inspection-failed",
    "scripts/check_substrate_config.py::def parse_config_text",
    "scripts/check_substrate_config.py::def config_text_problem",
    "scripts/lang_gate.sh::run_gate(){",
    "scripts/substrate_audit.py::SUBSTRATE_AUDIT_PYTEST_TIMEOUT",
    "scripts/substrate_audit.py::'TIMEOUT'",
    "scripts/substrate_audit.py::_redact(out)",
    "scripts/session_handoff.py::(?<!\\w-)",
    "workflows/release-keyless.yml.template::operator-verified",
    "scripts/release_inventory.py::def never_ships(path: str) -> str:",
    "package_release.sh::release_inventory.py\" verify",
    "scripts/substrate_upgrade.py::NEVER_OVERWRITTEN",
    "workflows/scheduled-audit.yml.template::issues: write",
    "scripts/check_lessons.py::evidence_exists",
    "scripts/confirm_lessons.py::run_evidence",
    "scripts/prove_guards.py::broken_removals",
    "scripts/prove_guards.py::unexplained",
    "scripts/memory_log.py::record_units",
    "scripts/memory_log.py::release_pass",
    "bootstrap.sh::wappend",
    "scripts/_doc_common.py::locked_atomic_append",
    "scripts/command_policy.py::looks_dangerous_command",
    "scripts/memory_log.py::_raw_tracked_hash",
    "scripts/memory_log.py::_write_tree_oid",
    "scripts/run_python_gate.sh::_ruff_args",
    "scripts/session_handoff.py::_rejected_block",
    "scripts/session_handoff.py::_safe_history_line",
    "scripts/substrate_upgrade.py::_apply_capability_floor",
    "scripts/substrate_upgrade.py::_exec_module_from_source",
    # The shell guard: a read-denied path is refused by name, and what stays open is listed.
    "scripts/command_policy.py::def _dumps_environment(full: str, cmd: str) -> str:",
    "scripts/command_policy.py::def _env_word_dumps(full: str) -> bool:",
    "scripts/command_policy.py::def _destroys_project(cmd: str, cwd: str | None) -> bool:",
    "scripts/command_policy.py::def _walk_gives_secret_to_reader(cmd: str, cwd: str) -> bool | None:",
    "scripts/command_policy.py::def _command_text(text: str) -> tuple[str, list]:",
    "scripts/command_policy.py::POLICY_SECONDS = 5.0",
    "scripts/sandbox_detect.py::def secret_env_files(root: Path) -> dict:",
    "templates/claude/settings.json.template::Read(!.env.example)",
    "templates/claude/settings.json.template::Read(./**/.env.*)",
    "scripts/run_substrate_evals.py::KNOWN_NOT_BLOCKED = {",
    "scripts/host_sandbox.py::def read_denied(deny: list, rel: str) -> bool:",
    "scripts/substrate_doctor.py::def _env_exposure():",
}

ROOT_ENTRYPOINTS = {"bootstrap.sh", "manage.sh", "package_release.sh", "agentsync.sh"}
KNOWLEDGE_TOKEN_BUDGET = 3000


def _front_matter(path: Path) -> dict:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "_knowledge_doc_common", KIT / "scripts" / "_doc_common.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    front_matter, _ = module.parse_front_matter(path)
    return front_matter


# Generated toolchain/cache state that is NOT kit source. A leftover .venv
# (e.g. from a prior `manage.sh setup` at the source root) must not be
# scanned — it contains third-party files with old Python pins, stray
# attack-looking strings, etc. that would false-fail these guards.
_SKIP_DIR_PARTS = {
    ".claude", ".agents", "__pycache__", ".substrate",
    ".git", ".venv", "venv", "dist", "build", "node_modules",
    ".pytest_cache", ".ruff_cache", ".mypy_cache",
}


def _is_generated(p: Path) -> bool:
    # Only consider parts BELOW the kit root — the kit itself may live under a
    # path like /tmp/build/... and we must not skip the whole tree on "build".
    try:
        parts = p.relative_to(KIT).parts
    except ValueError:
        parts = p.parts
    return any(d in parts for d in _SKIP_DIR_PARTS)


def _docs() -> list[Path]:
    skip = {"CHANGES_V3.md"}  # legitimately discusses v2->v3 history
    return [
        p for p in KIT.rglob("*.md")
        if p.name not in skip and not _is_generated(p)
    ]


def _scannable() -> list[Path]:
    """All agent-facing text: docs + scripts + templates. Stale strings
    in any of these become bad agent context or broken config."""
    # CHANGES_V3.md = changelog (cites old versions); BENCHMARK.md = generated result
    # report (records the host's runtime Python, which may legitimately be 3.13+).
    # _stale_text.py names the stale strings these scans look for, as this file does.
    skip = {"CHANGES_V3.md", "test_doc_consistency.py", "BENCHMARK.md", "_stale_text.py"}
    out = []
    for ext in ("*.md", "*.py", "*.sh", "*.template", "*.toml.template"):
        for p in KIT.rglob(ext):
            if p.name in skip:
                continue
            if _is_generated(p):
                continue
            out.append(p)
    return out


def test_source_knowledge_is_functionally_partitioned() -> None:
    knowledge = KIT / "docs" / "knowledge"
    docs = {
        path.name: path
        for path in knowledge.glob("*.md")
        if not path.name.startswith("_")
    }
    assert set(docs) == set(KNOWLEDGE_DOCS)

    # The budget is on a doc's prose, by the helper the drift gate and
    # context-report use. Sizing the whole file here priced covers: and asserts:
    # lines, so a kit doc near the line could take a new guard only by losing text.
    import sys
    sys.path.insert(0, str(KIT / "scripts"))
    from _doc_common import knowledge_prose_bytes

    assertion_counts: dict[str, int] = {}
    covers: set[str] = set()
    purposes: set[str] = set()
    for name, path in docs.items():
        front_matter = _front_matter(path)
        assert front_matter.get("purpose") == KNOWLEDGE_DOCS[name]
        # v3.8.33: a VALID review date on/after the split, not a pinned one —
        # last_human_reviewed exists precisely to be bumped at each review, so
        # equality with a frozen date made every legitimate review a test failure.
        reviewed = date.fromisoformat(str(front_matter.get("last_human_reviewed")))
        assert reviewed >= date(2026, 8, 9), (name, reviewed)
        purposes.add(str(front_matter.get("purpose")))
        covers.update(str(item) for item in front_matter.get("covers", []))
        for assertion in front_matter.get("asserts", []):
            key = str(assertion)
            assertion_counts[key] = assertion_counts.get(key, 0) + 1
        prose = knowledge_prose_bytes(path, KIT)
        assert prose is not None, f"{name} could not be read safely"
        assert round(prose / 4) <= KNOWLEDGE_TOKEN_BUDGET, name

    assert len(purposes) == len(KNOWLEDGE_DOCS)
    assert set(assertion_counts) == KNOWLEDGE_ASSERTS
    assert all(count == 1 for count in assertion_counts.values())
    assert ROOT_ENTRYPOINTS <= covers

    entry = docs["00_substrate.md"].read_text(encoding="utf-8")
    for sibling in sorted(set(KNOWLEDGE_DOCS) - {"00_substrate.md"}):
        assert f"]({sibling})" in entry
    assert "](../../CHANGES_V3.md)" in entry
    assert "](../HISTORY.md)" in entry
    for name, path in docs.items():
        if name != "00_substrate.md":
            assert "](00_substrate.md)" in path.read_text(encoding="utf-8")


def test_source_knowledge_covers_every_discovered_module(monkeypatch) -> None:
    import importlib.util

    # Do not depend on test_hook_scripts being collected first to expose the
    # helper's sibling imports when this module is run on its own.
    monkeypatch.syspath_prepend(str(KIT / "scripts"))

    spec = importlib.util.spec_from_file_location(
        "_knowledge_doc_common", KIT / "scripts" / "_doc_common.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    covered = {
        str(item)
        for path in (KIT / "docs" / "knowledge").glob("[0-9][0-9]_*.md")
        for item in _front_matter(path).get("covers", [])
    }
    discovered = {path.as_posix() for path in module.iter_code_modules(KIT)}
    assert discovered <= covered


def test_superpowers_execution_docs_are_governed_context() -> None:
    """Plans/specs drive agent execution and need scanning plus ownership."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "_substrate_surfaces", KIT / "scripts" / "_substrate_surfaces.py"
    )
    inventory = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(inventory)
    assert "docs/superpowers/**/*.md" in inventory.CONTEXT_GLOBS
    assert "docs/knowledge" in inventory.GOVERNED_DIRS
    assert "docs/knowledge" not in inventory.OWNED_DIRS
    assert "docs/superpowers" in inventory.GOVERNED_OPTIONAL_DIRS
    assert "docs/superpowers" not in inventory.OPTIONAL_DIRS
    assert {"docs/knowledge/00_substrate.md", "docs/knowledge/_template.md"} <= set(
        inventory.OWNED_FILES
    )


def _stale():
    """scripts/_stale_text.py: the scans this suite and the record writers share."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "_stale_text", KIT / "scripts" / "_stale_text.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _stale_lines(key: str, paths) -> list[str]:
    """Every line under `paths` that trips the shared scan `key`."""
    stale, offenders = _stale(), []
    for p in paths:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if stale.is_stale(key, line):
                offenders.append(f"{p.relative_to(KIT)}: {line.strip()[:80]}")
    return offenders


def test_no_old_product_names() -> None:
    offenders = _stale_lines("old-product-name", _scannable())
    assert not offenders, "stale product names:\n" + "\n".join(offenders)


def test_no_deprecated_codex_flag() -> None:
    # `codex_hooks` is the deprecated alias; canonical is `hooks`.
    # Allowed only when the line explicitly documents the deprecation.
    offenders = _stale_lines("deprecated-codex-flag", _scannable())
    assert not offenders, "deprecated codex_hooks flag:\n" + "\n".join(offenders)


def test_no_stale_python_version() -> None:
    """The substrate targets 3.11+. A pinned 3.13 in templates is stale.

    v3.11.3: the append-only records are not read. A HISTORY or bus entry states
    which interpreter a release gate ran on, a fact about that run and not a pin,
    the same reason BENCHMARK.md is left out. Releasing v3.11.2 from a host on that
    interpreter, the entry saying so failed this scan after it was recorded, could
    not be reworded, and was abandoned along with the gate run behind it."""
    records = {KIT / rel for rel in _stale().RUN_RECORDS}
    offenders = _stale_lines("python-pin", [p for p in _scannable() if p not in records])
    assert not offenders, "stale Python 3.13 pin:\n" + "\n".join(offenders)


def test_readme_current_status_matches_version() -> None:
    """README '## Current status (vX.Y.Z)' must equal VERSION. The v3.3.5 audit
    found the README frozen at v3.3.2 (and falsely claiming 'No trace/eval
    harness') while VERSION had moved on — stale agent-facing context that no
    gate caught. This makes the staleness a deterministic failure, not a
    discipline (the substrate's own thesis applied to its own docs)."""
    readme = KIT / "README.md"
    version = (KIT / "VERSION").read_text(encoding="utf-8").strip()
    if not readme.exists():
        return
    m = re.search(r"^##\s+Current status\s+\(v([\d.]+)\)", readme.read_text(encoding="utf-8"), re.MULTILINE)
    assert m, "README has no '## Current status (vX.Y.Z)' header"
    assert m.group(1) == version, (
        f"README 'Current status (v{m.group(1)})' != VERSION ({version}) — "
        "update the README status header on every release")


def test_agent_facing_command_lists_include_evals() -> None:
    """`./manage.sh evals` must appear in EVERY fenced command block that
    documents the check+release pair — not merely somewhere in the file. The
    v3.3.9 audit found the file-level check too coarse: a secondary
    `### Build and test commands` block listed only check+release while the test
    passed because evals appeared elsewhere. Block-aware enforcement matches the
    docstring's claim (v3.3.10)."""
    for rel in ("AGENTS.md", "templates/AGENTS.md", "README.md"):
        p = KIT / rel
        if not p.exists():
            continue
        for block in re.findall(r"```(?:bash|sh)?\n(.*?)```", p.read_text(encoding="utf-8"), re.S):
            if "./manage.sh check" in block and "./manage.sh release" in block:
                assert "./manage.sh evals" in block, (
                    f"{rel} has a check+release command block without ./manage.sh evals:\n{block}")


def test_referenced_github_paths_are_generated() -> None:
    # copilot-instructions.md references .github/instructions/; bootstrap
    # must actually generate it (the v3.1 path-mismatch finding).
    bootstrap = (KIT / "bootstrap.sh").read_text(encoding="utf-8")
    copilot = (KIT / "templates" / "copilot-instructions.md").read_text(encoding="utf-8")
    if ".github/instructions" in copilot:
        assert ".github/instructions" in bootstrap, (
            "copilot-instructions.md references .github/instructions/ but bootstrap.sh never creates it"
        )
    if ".github/hooks" in copilot:
        assert ".github/hooks" in bootstrap, (
            "copilot-instructions.md references .github/hooks/ but bootstrap.sh never creates it"
        )


def test_no_references_to_removed_scripts() -> None:
    # A mention is stale only if it's NOT in a removal/changelog context.
    offenders = _stale_lines("removed-script", _docs())
    assert not offenders, "live references to removed scripts:\n" + "\n".join(offenders)


def test_documented_manage_commands_exist() -> None:
    manage = (KIT / "templates" / "manage.sh.template").read_text(encoding="utf-8")
    # Commands the README/quickstart tell operators to run.
    for cmd in ("setup", "doctor", "check", "audit", "release", "handoff"):
        # case patterns may be piped, e.g. `release|release-gate)`.
        assert re.search(rf"\b{cmd}[)|]", manage), f"manage.sh missing '{cmd}' command"
    # A removed command must not be advertised as usable (changelog
    # mentions of its removal are fine).
    offenders = _stale_lines("removed-manage-command", _docs())
    assert not offenders, "advertises removed 'manage.sh tools':\n" + "\n".join(offenders)


def test_docs_do_not_recommend_sourcing_substrate_config() -> None:
    """No agent-facing doc/script should recommend `. .substrate/config`
    or `source .substrate/config` (re-introduces the config-as-shell P0).
    Changelog history is exempt (it documents the fix)."""
    offenders = _stale_lines("sources-config", _scannable())
    assert not offenders, "docs recommend sourcing .substrate/config:\n" + "\n".join(offenders)


def test_pyproject_template_version_current() -> None:
    pp = (KIT / "templates" / "pyproject.toml.template").read_text(encoding="utf-8")
    assert "Kit v2" not in pp and "kit_v2" not in pp


def test_governance_consumers_derive_from_inventory() -> None:
    """CODEOWNERS coverage (doctor), harness scan, and the agent-config
    audit trigger must all reference the canonical surface inventory, so
    a new governed surface propagates to all three (no drift)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "_substrate_surfaces", str(KIT / "scripts" / "_substrate_surfaces.py"))
    inv = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(inv)
    # The auditor-reference + architecture surfaces the reviews kept finding
    # must be in the inventory's owned set.
    owned = set(inv.OWNED_DIRS) | set(inv.OWNED_FILES)
    for surf in ("docs/blind-spot-checklists", "docs/templates", "docs/ARCHITECTURE.md",
                 "docs/INTENT.md", "manage.sh", "docs/HISTORY.md"):
        assert surf in owned, f"{surf} missing from canonical OWNED inventory"
    # The agent-config-audit workflow runs on ALL PRs (no path filter) to
    # avoid trigger-drift; the harness derives the scanned set from the
    # inventory at runtime.
    wf = (KIT / "workflows" / "agent-config-audit.yml.template").read_text(encoding="utf-8")
    assert not re.search(r"(?m)^\s+paths:", wf), "workflow should not have a drift-prone path filter"
    assert "_substrate_surfaces" in (KIT / "scripts" / "check_agent_harness.py").read_text(encoding="utf-8")
    # doctor + harness import the inventory (not their own hardcoded lists).
    doctor = (KIT / "scripts" / "substrate_doctor.py").read_text(encoding="utf-8")
    harness = (KIT / "scripts" / "check_agent_harness.py").read_text(encoding="utf-8")
    assert "_substrate_surfaces" in doctor
    assert "_substrate_surfaces" in harness


# --- v3.2.15: the kit source tree must be self-governed with CURRENT rules ---

def test_source_root_manage_matches_template() -> None:
    """The kit's own root manage.sh must carry the same validator wiring as
    templates/manage.sh.template (the v3.2.14 finding: generated repos were
    wired but the shipped source root was stale)."""
    template = (KIT / "templates" / "manage.sh.template").read_text(encoding="utf-8")
    root_manage = KIT / "manage.sh"
    required = ("scripts/check_python_syntax.py", "scripts/check_harness_patterns.py",
                "scripts/check_policy_code_integrity.py", "scripts/check_raw_file_io.py",
                "scripts/check_harness_smoke.py",
                "scripts/check_hook_smoke.py", "scripts/check_agent_harness.py",
                "scripts/check_substrate_config.py")
    for r in required:
        assert r in template, f"template missing {r}"
    if root_manage.exists():
        rm = root_manage.read_text(encoding="utf-8")
        for r in required:
            assert r in rm, f"source-root manage.sh stale — missing {r}"


def test_every_kit_validator_reaches_consumers(tmp_path) -> None:
    """v3.8.45 (round-28 P1): the hand-maintained list above is the same shape
    as the defect this whole series is about — it documents parity instead of
    MECHANIZING it. check_raw_file_io.py was added to the kit's own check and
    pre-commit in v3.8.43 and to neither template, so every install since then
    carried the gate as an inert file. A reviewer had to notice; nobody did.

    So derive the expectation instead of restating it: every validator the
    KIT's own `check` runs must also be wired into the template a consumer
    gets, in both manage.sh and pre-commit. A new validator now fails this test
    until it ships to consumers too.
    """
    root_manage = KIT / "manage.sh"
    template = KIT / "templates" / "manage.sh.template"
    if not (root_manage.exists() and template.exists()):
        return
    import re as _re

    def _check_block(text: str) -> str:
        # The `check)` case arm — from its label to the next top-level arm.
        m = _re.search(r"\n\s*check\)(.*?)\n\s*[a-z-]+\)", text, _re.S)
        return m.group(1) if m else ""

    def _validators(text: str) -> set[str]:
        return set(_re.findall(r"run_py (scripts/check_[a-z_]+\.py)", _check_block(text)))

    kit_validators = _validators(root_manage.read_text(encoding="utf-8"))
    assert kit_validators, "could not parse the kit's own check block"
    tmpl_validators = _validators(template.read_text(encoding="utf-8"))
    missing = sorted(kit_validators - tmpl_validators)
    assert not missing, (
        "validators run by the kit but NOT wired into templates/manage.sh.template — "
        f"consumers would receive them as inert files: {missing}")

    pc_tmpl = KIT / "templates" / "pre-commit-config.yaml.template"
    if pc_tmpl.exists():
        pc_text = pc_tmpl.read_text(encoding="utf-8")
        # Smoke/behavioral validators are deliberately check-only in some
        # profiles; require pre-commit coverage for the static ones the kit's
        # own pre-commit runs.
        kit_pc = KIT / ".pre-commit-config.yaml"
        if kit_pc.exists():
            kit_pc_text = kit_pc.read_text(encoding="utf-8")
            for v in sorted(kit_validators):
                if v in kit_pc_text:
                    assert v in pc_text, (
                        f"{v} runs in the kit's pre-commit but is absent from "
                        "templates/pre-commit-config.yaml.template")


def test_source_root_precommit_has_core_validators() -> None:
    pc = KIT / ".pre-commit-config.yaml"
    if not pc.exists():
        return
    text = pc.read_text(encoding="utf-8")
    for hook_id in ("check-python-syntax", "check-harness-patterns",
                    "check-policy-code-integrity", "check-raw-file-io",
                    "check-harness-smoke",
                    "check-hook-smoke", "check-substrate-config", "check-agent-harness"):
        assert hook_id in text, f"source-root .pre-commit-config.yaml stale — missing {hook_id}"


def test_source_root_agent_config_audit_matches_template() -> None:
    """The kit's own .github/workflows/agent-config-audit.yml must run the full
    policy chain like the template (v3.2.18: it was stale, harness-only)."""
    root_wf = KIT / ".github" / "workflows" / "agent-config-audit.yml"
    if not root_wf.exists():
        return
    text = root_wf.read_text(encoding="utf-8")
    for token in ("check_python_syntax.py", "check_harness_patterns.py",
                  "check_policy_code_integrity.py", "check_harness_smoke.py",
                  "check_hook_smoke.py", "check_agent_harness.py",
                  "check_substrate_config.py"):
        assert token in text, f"source-root agent-config-audit.yml stale — missing {token}"


def test_source_root_manifest_is_current() -> None:
    """docs/manifest.json must be current in the shipped source tree, else
    source-root `manage.sh check` fails before the policy chain (v3.2.18)."""
    import subprocess, sys
    upd = KIT / "scripts" / "update_manifest.py"
    if not upd.exists():
        return
    p = subprocess.run([sys.executable, str(upd), "--check"], cwd=str(KIT),
                       capture_output=True, text=True, timeout=30)
    assert p.returncode == 0, "manifest stale: " + (p.stdout + p.stderr)


def test_doc_consistency_skips_generated_venv(tmp_path) -> None:
    """A leftover .venv at the source root must not be scanned (it holds
    third-party files with old Python pins / stray strings)."""
    # _is_generated must treat a path under .venv/ as generated.
    fake = KIT / ".venv" / "lib" / "python3.13" / "site-packages" / "foo.py"
    assert _is_generated(fake)
    assert _is_generated(KIT / "dist" / "x.zip")
    assert not _is_generated(KIT / "scripts" / "check_exfil_guard.py")


def test_full_suite_watchdog_has_measured_runtime_margin(monkeypatch) -> None:
    """The session watchdog must not kill a healthy full suite at its measured runtime.

    The whole check, the suite included, took 1424 seconds on 2026-12-22. Require two
    complete measured runs of margin while keeping a finite fail-closed deadline. The
    number was 603 until then, and the bound it allowed ended a healthy run at 78%.
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "_substrate_test_conftest", KIT / "tests" / "conftest.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    scheduled = {}

    monkeypatch.setattr(module.faulthandler, "enable", lambda: None)
    monkeypatch.setattr(
        module.faulthandler,
        "dump_traceback_later",
        lambda seconds, **kwargs: scheduled.update(seconds=seconds, **kwargs),
    )
    monkeypatch.delenv("SUBSTRATE_SUITE_WATCHDOG_SECONDS", raising=False)
    module.pytest_configure(None)

    assert scheduled["seconds"] >= 2 * 1424
    assert scheduled["exit"] is True

    # v3.15.4: a host that runs the suite slower names its own bound, and the
    # bound stays finite whatever it is given.
    for given, want in (("3000", 3000), ("5", 600), ("999999", 7200), ("soon", 3000), ("", 3000)):
        monkeypatch.setenv("SUBSTRATE_SUITE_WATCHDOG_SECONDS", given)
        module.pytest_configure(None)
        assert scheduled["seconds"] == want and scheduled["exit"] is True, given


def test_the_mac_job_gives_the_suite_twice_its_measured_time() -> None:
    """GitHub's macOS runners take about 18 minutes for the suite (three runs
    on 2026-12-18: 1,080 seconds at most). Under the default 30-minute bound a
    slow runner was killed with nothing failed. The job sets its own bound, at
    least two measured runs, and its own limit is above that bound, so the
    watchdog is what stops a hung run and says where it was."""
    import re

    wf = KIT / ".github" / "workflows" / "macos.yml"
    if not wf.exists():
        pytest.skip("kit-self workflow")
    text = wf.read_text(encoding="utf-8")
    bound = int(re.search(r'SUBSTRATE_SUITE_WATCHDOG_SECONDS: "(\d+)"', text).group(1))
    limit = int(re.search(r"timeout-minutes: (\d+)", text).group(1))
    assert bound >= 2 * 1080
    assert limit * 60 > bound + 300, "the job would be cut off before the suite's own bound"
    assert "watchdog-dump.txt" in text and "if: failure()" in text


def test_consumer_workflow_templates_pin_the_same_action_versions_as_the_kit() -> None:
    """Dependabot bumps the actions in the kit's own .github/workflows and
    cannot see workflows/*.template, so after checkout v4->v7, setup-go v5->v6 and
    setup-node v4->v6 the workflows the kit installs in consumers were left on the old
    majors. Every action that both use must be pinned to the same ref in both, so the
    next bump fails here and names the template to update with it."""
    import re

    pin = re.compile(r"uses:\s*([\w.-]+/[\w./-]+)@([^\s#]+)")

    def pins(paths):
        found: dict[str, dict[str, set[str]]] = {}
        for path in paths:
            text = path.read_text(encoding="utf-8")
            for action, ref in pin.findall(text):
                found.setdefault(action, {}).setdefault(ref, set()).add(path.name)
        return found

    kit = pins(sorted((KIT / ".github" / "workflows").glob("*.yml")))
    shipped = pins(sorted((KIT / "workflows").glob("*.template")))
    assert kit and shipped, "expected workflows on both sides"
    drift = []
    for action in sorted(set(kit) & set(shipped)):
        if len(kit[action]) != 1:
            drift.append(f"{action}: the kit's own workflows disagree: {sorted(kit[action])}")
            continue
        (want,) = kit[action]
        for ref, files in sorted(shipped[action].items()):
            if ref != want:
                drift.append(f"{action}@{ref} in {sorted(files)}; the kit uses @{want}")
    assert not drift, ("consumer workflow templates drifted from the kit "
                       "(run ./manage.sh sync-pins):\n" + "\n".join(drift))


def test_scheduled_audit_can_open_its_failure_issue() -> None:
    """v3.10.2: every failing scheduled audit then tried to open an issue and got HTTP
    403 ('issues=write'), because the workflow declared no permissions and the label it
    applied did not exist, so audit failures were silent. In the kit's workflow and the
    template consumers receive, the only write scope sits in a job that runs no
    repository code and fires whenever the audit does not succeed (cancelled included);
    the audit job can only read, keeps no credentials, and outlasts its longest pytest
    limit; the manual timeout input reaches the audit through env, not the shell."""
    import yaml

    limit = re.search(r"PYTEST_TIMEOUT_RANGE=\((\d+),(\d+)\)",
                      (KIT / "scripts" / "substrate_audit.py").read_text(encoding="utf-8"))
    assert limit, "substrate_audit.py no longer declares PYTEST_TIMEOUT_RANGE"
    for path in (KIT / ".github" / "workflows" / "scheduled-audit.yml",
                 KIT / "workflows" / "scheduled-audit.yml.template"):
        jobs = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]
        audit_job, alert_job = jobs["scheduled-audit"], jobs["alert-on-failure"]
        assert audit_job.get("permissions") == {"contents": "read"}, path.name
        assert audit_job["timeout-minutes"] * 60 >= int(limit.group(2)) + 600, \
            f"{path.name}: the job can be cancelled before the audit reports TIMEOUT"
        steps = {s.get("name") or s.get("uses"): s for s in audit_job["steps"]}
        checkout = next(s for s in audit_job["steps"] if "checkout" in s.get("uses", ""))
        assert checkout["with"].get("persist-credentials") is False, path.name
        audit = steps["Write substrate audit report"]
        assert "${{" not in audit["run"], f"{path.name}: input interpolated into the shell"
        assert audit["env"]["SUBSTRATE_AUDIT_PYTEST_TIMEOUT"] == \
            "${{ github.event.inputs.pytest_timeout }}", path.name
        assert alert_job.get("permissions") == {"issues": "write"}, path.name
        assert alert_job.get("needs") == "scheduled-audit", path.name
        # Exact, not substrings: `&& result != 'cancelled'` appended to a correct
        # condition survived the substring checks (v3.10.5 review).
        assert alert_job["if"] == "${{ always() && needs.scheduled-audit.result != 'success' }}", \
            path.name
        assert "continue-on-error" not in audit_job and not any(
            "continue-on-error" in s for s in audit_job["steps"]), \
            f"{path.name}: a failing audit step must fail the job, or the alert never fires"
        dispatch = yaml.safe_load(path.read_text(encoding="utf-8"))[True]["workflow_dispatch"]
        described = dispatch["inputs"]["pytest_timeout"]["description"]
        default = re.search(r"PYTEST_TIMEOUT_DEFAULT=(\d+)",
                            (KIT / "scripts" / "substrate_audit.py").read_text(encoding="utf-8"))
        assert f"({limit.group(1)}-{limit.group(2)}; empty = default {default.group(1)})" \
            in described, f"{path.name}: the input description disagrees with substrate_audit.py"
        assert not any("checkout" in s.get("uses", "") or "run" in s
                       for s in alert_job["steps"]), f"{path.name}: alert job runs code"
        script = alert_job["steps"][0]["with"]["script"]
        for call in ("getLabel", "createLabel", "issues.create(", "createComment",
                     "pull_request", "github-actions[bot]"):
            assert call in script, f"{path.name}: alert step lacks {call}"
        # Whole statements, so a flipped comparison or a dropped label is caught.
        for statement in ("if (e.status !== 404) throw e;",
                          "i => !i.pull_request && i.user &&",
                          "i.user.login === 'github-actions[bot]'",
                          "body, labels: [label] });",
                          "PASS, BLOCK, TIMEOUT or NOT-RUN"):
            assert statement in script, f"{path.name}: alert step lacks {statement!r}"


def test_workflow_actions_are_pinned_to_commit_shas() -> None:
    """v3.10.4: a tag such as `@v7` can be moved to different code by whoever controls
    the action's repository. Every action the kit runs, and every action it installs in
    consumers, is pinned to a full commit SHA with the version kept as a comment so
    Dependabot can still propose updates. The one exception never runs in the kit, so
    its SHA cannot be checked here, so the operator checked it against the upstream
    tag (v3.10.8) and this test holds it to that commit."""
    uses = re.compile(r"^[\s-]*uses:\s*(.*)$")
    pinned = re.compile(r"""(["']?)[\w.-]+/[\w./-]+@[0-9a-f]{40}\1[ \t]+#[ \t]*v\d\S*""")
    loose = []
    paths = sorted([*(KIT / ".github" / "workflows").glob("*.yml"),
                    *(KIT / ".github" / "workflows").glob("*.yaml"),
                    *(KIT / "workflows").glob("*.template")])
    assert len(paths) >= 10
    seen = 0
    for path in paths:
        for line in path.read_text(encoding="utf-8").splitlines():
            m = uses.match(line)
            if not m:
                continue
            seen += 1
            value = m.group(1).strip()
            if not pinned.fullmatch(value):
                loose.append(f"{path.name}: {value}")
    assert seen >= 30
    # The parsed YAML too: a flow-style `- {uses: actions/checkout@v4}` step has no
    # `uses:` at the start of its line (v3.10.5 review).
    import yaml
    for path in paths:
        jobs = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("jobs") or {}
        for job in jobs.values():
            for step in job.get("steps") or []:
                ref = step.get("uses")
                if ref:
                    assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref), \
                        f"{path.name}: {ref}"
    assert not loose, "actions not pinned to a commit SHA with a version comment:\n" + \
        "\n".join(loose)
    keyless = (KIT / "workflows" / "release-keyless.yml.template").read_text(encoding="utf-8")
    # cosign-installer never runs in the kit: its pin is the commit the operator found
    # the floating v3 tag on (2026-10-29), and a change has to repeat that check.
    assert "uses: sigstore/cosign-installer@398d4b0eeef1380460a10c8013a76f728fb906ac # v3.9.1" in keyless and "operator-verified" in keyless


def test_knowledge_doc_counts_in_prose_match_the_directory() -> None:
    """The entry doc and the install doc state how many knowledge docs the source kit
    has; adding 11_receipts_projects.md left both one short (v3.10.5)."""
    words = {10: "ten", 11: "eleven", 12: "twelve", 13: "thirteen", 14: "fourteen",
             15: "fifteen", 16: "sixteen"}
    docs = sorted(p.name for p in (KIT / "docs" / "knowledge").glob("[0-9][0-9]_*.md"))
    assert set(docs) == set(KNOWLEDGE_DOCS)
    total, siblings = words[len(docs)], words[len(docs) - 1]
    entry = (KIT / "docs/knowledge/00_substrate.md").read_text(encoding="utf-8")
    install = (KIT / "docs/knowledge/01_install_adoption.md").read_text(encoding="utf-8")
    assert f"{total} documents belong to the source kit" in entry
    assert f"The {siblings} source siblings" in entry
    assert f"holds {total} functional knowledge documents" in install
    assert f"the {siblings} source-only documents" in install


def test_consumer_ci_runs_the_same_supported_node_as_the_kit() -> None:
    """v3.10.4 moved consumer CI off end-of-life Node 20; nothing pinned it, so a
    revert to "20" left every test green (v3.10.5 review)."""
    import yaml

    def node_versions(path):
        found = []
        for job in yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"].values():
            for step in job.get("steps") or []:
                if "setup-node" in (step.get("uses") or ""):
                    found.append(str(step["with"]["node-version"]))
        return found

    kit = node_versions(KIT / ".github" / "workflows" / "ci.yml")
    consumer = node_versions(KIT / "workflows" / "ci.yml.template")
    assert kit and kit == consumer
    assert all(int(v) >= 22 for v in kit), kit


def test_workflows_that_run_repository_code_hold_a_read_only_token() -> None:
    """v3.10.5: CI and agent-config-audit ran PR code with the default token and kept
    checkout credentials in .git/config."""
    import yaml
    for path in (KIT / ".github/workflows/ci.yml", KIT / "workflows/ci.yml.template",
                 KIT / ".github/workflows/agent-config-audit.yml",
                 KIT / "workflows/agent-config-audit.yml.template",
                 KIT / ".github/workflows/release-matrix.yml"):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert doc.get("permissions") == {"contents": "read"}, path.name
        for name, job in doc["jobs"].items():
            for step in job.get("steps") or []:
                if "actions/checkout" in (step.get("uses") or ""):
                    assert (step.get("with") or {}).get("persist-credentials") is False, \
                        f"{path.name}:{name}"
    for path in (KIT / "workflows").glob("*.template"):
        for job in (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("jobs", {}).values():
            for step in job.get("steps") or []:
                assert "${{" not in (step.get("run") or "").replace("${{ matrix.", ""), \
                    f"{path.name}: an expression is interpolated into a run script; use env"


def _sync_pins(root, *args):
    import subprocess
    import sys as _sys
    return subprocess.run([_sys.executable, "-I", str(KIT / "scripts" / "sync_action_pins.py"),
                           "--root", str(root), *args], capture_output=True, text=True, timeout=60)


def test_sync_pins_copies_the_kit_pins_into_the_templates(tmp_path) -> None:
    """v3.10.6: Dependabot bumps .github/workflows only, so every bump arrived red on
    the template parity test. `./manage.sh sync-pins` copies the kit's exact pins."""
    new, old = "a" * 40, "b" * 40
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / "workflows").mkdir()
    (tmp_path / ".github/workflows/ci.yml").write_text(
        f"jobs:\n  x:\n    steps:\n      - uses: actions/setup-go@{new} # v7.0.0\n"
        f"        uses: actions/upload-artifact@{new} # v7.0.2\n", encoding="utf-8")
    template = (f"jobs:\n  x:\n    steps:\n      - uses: actions/setup-go@{old} # v6\n"
                f"        with: {{go-version: stable}}\n"
                f"      - uses: actions/upload-artifact@{old} # v4\n"
                f"      - uses: sigstore/cosign-installer@v3\n")
    (tmp_path / "workflows/ci.yml.template").write_text(template, encoding="utf-8")
    r = _sync_pins(tmp_path, "--check")
    assert r.returncode == 1 and "sync-pins" in r.stderr, r.stdout + r.stderr
    assert (tmp_path / "workflows/ci.yml.template").read_text(encoding="utf-8") == template
    r = _sync_pins(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    synced = (tmp_path / "workflows/ci.yml.template").read_text(encoding="utf-8")
    assert synced == template.replace(f"setup-go@{old} # v6", f"setup-go@{new} # v7.0.0") \
        .replace(f"upload-artifact@{old} # v4", f"upload-artifact@{new} # v7.0.2")
    assert _sync_pins(tmp_path, "--check").returncode == 0


def test_sync_pins_refuses_when_the_kit_disagrees_with_itself(tmp_path) -> None:
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / "workflows").mkdir()
    for name, sha in (("a.yml", "a" * 40), ("b.yml", "c" * 40)):
        (tmp_path / ".github/workflows" / name).write_text(
            f"      - uses: actions/checkout@{sha} # v7\n", encoding="utf-8")
    (tmp_path / "workflows/ci.yml.template").write_text(
        "      - uses: actions/checkout@" + "b" * 40 + " # v7\n", encoding="utf-8")
    r = _sync_pins(tmp_path)
    assert r.returncode == 2 and "2 ways" in r.stderr, r.stdout + r.stderr


def test_sync_pins_refuses_when_the_kit_pins_nothing(tmp_path) -> None:
    """v3.10.6 audit: with no kit pin to compare a template with, --check said
    "in sync" and exited 0."""
    (tmp_path / "workflows").mkdir()
    (tmp_path / "workflows/ci.yml.template").write_text(
        "      - uses: actions/checkout@" + "b" * 40 + " # v7\n", encoding="utf-8")
    for args in ((), ("--check",)):
        r = _sync_pins(tmp_path, *args)
        assert r.returncode == 2 and "pin no action" in r.stderr, r.stdout + r.stderr


def test_sync_pins_is_a_no_op_in_a_consumer_install(tmp_path) -> None:
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    r = _sync_pins(tmp_path)
    assert r.returncode == 0 and "nothing to do" in r.stdout


def test_dependabot_groups_action_bumps_into_one_pull_request() -> None:
    """v3.10.6: one PR per action meant one red PR per action each week; grouped,
    one `./manage.sh sync-pins` covers the week's bumps."""
    import yaml
    for text in ((KIT / ".github" / "dependabot.yml").read_text(encoding="utf-8"),):
        updates = yaml.safe_load(text)["updates"]
        actions = next(u for u in updates if u["package-ecosystem"] == "github-actions")
        assert actions.get("groups", {}).get("actions", {}).get("patterns") == ["*"]
    boot = (KIT / "bootstrap.sh").read_text(encoding="utf-8")
    assert 'echo "    groups:"; echo "      actions:"; echo "        patterns: [\\"*\\"]"' in boot
    # The tool pins, cryptography (which signs releases) among them, in one weekly
    # PR, and never for a version published less than a week ago. One pip entry: the
    # root one finds scripts/substrate-requirements.txt too, and a second entry for
    # /scripts opened every bump twice, once without the cooldown.
    updates = yaml.safe_load((KIT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))["updates"]
    pips = [u for u in updates if u["package-ecosystem"] == "pip"]
    assert [u["directory"] for u in pips] == ["/"]
    assert pips[0]["groups"]["python"]["patterns"] == ["*"]
    assert pips[0].get("cooldown", {}).get("default-days", 0) >= 7



def test_consumer_dependabot_never_scans_substrate_scripts(tmp_path) -> None:
    """v3.10.7: a consumer's pip entry at / also found scripts/substrate-requirements.txt,
    so Dependabot proposed bumps to a substrate-owned file. The strict trusted-base
    audit refuses such a PR, and once one is merged upgrade refuses the drifted file.
    Bootstrap writes dependabot.yml once, so doctor names the fix for older installs."""
    import os
    import subprocess
    import sys as _sys

    import yaml
    env = {k: v for k, v in os.environ.items()
           if k not in ("SUBSTRATE_PROJECT_DIR", "CLAUDE_PROJECT_DIR") and not k.startswith("GIT_")}
    repo = tmp_path / "consumer"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, env=env)
    r = subprocess.run(["bash", str(KIT / "bootstrap.sh"), "--target", str(repo), "--profile",
                        "standard", "--lang", "python", "--no-doctor"], capture_output=True,
                       text=True, timeout=180, env=env)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    assert (repo / "scripts" / "substrate-requirements.txt").is_file()
    path = repo / ".github" / "dependabot.yml"
    pip = next(u for u in yaml.safe_load(path.read_text(encoding="utf-8"))["updates"]
               if u["package-ecosystem"] == "pip")
    assert pip["directory"] == "/" and pip["exclude-paths"] == ["scripts/**"]

    def doctor() -> str:
        d = subprocess.run([_sys.executable, "-I", "scripts/substrate_doctor.py", "--operational"],
                           cwd=repo, capture_output=True, text=True, timeout=120, env=env)
        return d.stdout + d.stderr

    assert "the pip entry scans scripts/" not in doctor()
    text = path.read_text(encoding="utf-8")
    older = text.replace('    exclude-paths:\n      - "scripts/**"\n', "")
    assert older != text
    path.write_text(older, encoding="utf-8")
    assert 'the pip entry scans scripts/' in doctor() and 'exclude-paths: ["scripts/**"]' in doctor()
    for fixed in (older.replace('    labels: ["dependencies", "python"]\n',
                                '    labels: ["dependencies", "python"]\n    exclude-paths: ["./scripts/"]\n'),
                  text):
        path.write_text(fixed, encoding="utf-8")
        assert "the pip entry scans scripts/" not in doctor()


def _substrate_pins() -> dict[str, str]:
    pins = {}
    for line in (KIT / "scripts" / "substrate-requirements.txt").read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            name, _, version = line.partition("==")
            assert re.fullmatch(r"[A-Za-z0-9._-]+", name) and re.fullmatch(r"\d[\w.]*", version), line
            pins[name.lower()] = version
    return pins


def test_setup_refuses_without_the_pin_file(tmp_path) -> None:
    """v3.10.6 audit: a missing pin file only warned, then installed whatever was
    published last."""
    import shutil
    import subprocess
    (tmp_path / "scripts").mkdir()
    shutil.copy(KIT / "manage.sh", tmp_path / "manage.sh")
    shutil.copy(KIT / "scripts" / "_substrate_config.sh", tmp_path / "scripts")
    r = subprocess.run(["bash", "manage.sh", "setup"], cwd=tmp_path, capture_output=True,
                       text=True, timeout=120)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "refusing to install unpinned tool versions" in r.stderr
    assert not (tmp_path / ".substrate" / "venv").exists()


def test_setup_and_ci_install_only_pinned_tools() -> None:
    """v3.10.6: `./manage.sh setup` and CI installed the newest pre-commit, pytest,
    cryptography and uv on every run. Every install goes through the pin file, and
    names only tools it pins, so an unpinned tool cannot be added quietly."""
    pins = _substrate_pins()
    word = re.compile(r"[A-Za-z][A-Za-z0-9._-]*")
    for rel in ("manage.sh", "templates/manage.sh.template"):
        text = (KIT / rel).read_text(encoding="utf-8")
        installs = [c.split(";")[0] for c in re.findall(r'"\$SUBPY" -m pip install ([^\n]*)', text)]
        assert len(installs) >= 4, rel
        for cmd in installs:
            assert '${pin[@]+"${pin[@]}"}' in cmd, f"{rel}: unpinned install: {cmd}"
            names = [w for w in cmd.split() if word.fullmatch(w)]
            assert names and all(n.lower() in pins for n in names), f"{rel}: {cmd}"
    # Every workflow, so a Dependabot bump of the pin file cannot leave an inline
    # `==` pin (the release templates' cryptography) on the old version.
    seen = set()
    for path in [*(KIT / ".github" / "workflows").glob("*.yml"), *(KIT / "workflows").glob("*.template")]:
        text = path.read_text(encoding="utf-8")
        assert "pipx install" not in text, path.name
        for line in text.splitlines():
            if line.strip().startswith("#") or "pip install" not in line:
                continue
            tokens = line.split("pip install", 1)[1].split(" #", 1)[0].split()
            assert "-c" in tokens and tokens[tokens.index("-c") + 1] == "scripts/substrate-requirements.txt", \
                f"{path.name}: unpinned install: {line.strip()}"
            names = [w for w in tokens if word.fullmatch(w)]
            assert names and all(n.lower() in pins for n in names), f"{path.name}: {line.strip()}"
            seen.add(path.name)
    assert {"ci.yml", "scheduled-audit.yml", "ci.yml.template", "scheduled-audit.yml.template",
            "release-keyless.yml.template", "release-ci-minisign.yml.template",
            "auto-upgrade.yml.template"} <= seen, seen


# --- v3.11.3: the stale-text scans are shared with the record writers ----------

_STALE_SAMPLES = {
    # key: (lines that are stale, lines that are not)
    "old-product-name": (
        ["see META_SYSTEM_KIT for the layout", "read META_SYSTEM_SPEC first",
         "the Kit v2 layout", "unzip agent_substrate_kit_v2.zip"],
        ["the Kit v20 layout", "a toolKit v2", "META_SYSTEM_OTHER"]),
    "deprecated-codex-flag": (
        ["set codex_hooks = true"],
        ["codex_hooks is the deprecated alias for hooks", "_codex_hooks_use_x = 1"]),
    "python-pin": (
        ["FROM python:3.13-slim", "needs Python 3.13", "run python3.13 -m venv",
         "actions/python-3.13"],
        ["needs Python 3.11 or newer", "cpython 3.12", "python 3.1 then 13 items"]),
    "sources-config": (
        ["run `. .substrate/config` first", "source .substrate/config"],
        ["do not source .substrate/config", "cat docs/.substrate/config",
         "v3.2.10 stopped the `. .substrate/config` idiom"]),
    "removed-script": (
        ["then run snapshot_session.py"],
        ["snapshot_session.py was removed in v3"]),
    "removed-manage-command": (
        ["run ./manage.sh tools to list them"],
        ["./manage.sh tools is no longer available"]),
}


def test_shared_stale_scans_catch_exactly_what_they_name() -> None:
    """The six whole-tree scans moved into scripts/_stale_text.py so the record
    writers can apply them. Every scan keeps what it caught and what it let through."""
    stale = _stale()
    assert set(stale.SCANS) == set(_STALE_SAMPLES)
    for key, (bad, good) in _STALE_SAMPLES.items():
        for line in bad:
            assert stale.is_stale(key, line), f"{key} no longer catches: {line}"
        for line in good:
            assert not stale.is_stale(key, line), f"{key} now catches: {line}"


def test_a_run_record_may_state_the_interpreter_and_nothing_else_stale() -> None:
    """A record of what ran states which interpreter it ran on. Every other stale
    string is as stale in a record as anywhere, and is named so it can be reworded."""
    stale = _stale()
    assert stale.RUN_RECORDS == ("docs/HISTORY.md", "docs/REJECTED.md", "AGENT_BUS.md")
    assert stale.record_findings("The gate ran on Python 3.13.\nSecond line.") == []
    for key, (bad, _good) in _STALE_SAMPLES.items():
        expected = [] if key == "python-pin" else [key]
        assert stale.record_findings("a clean line\n" + bad[0]) == expected
    both = stale.record_findings(_STALE_SAMPLES["removed-script"][0][0] + "\n"
                                 + _STALE_SAMPLES["old-product-name"][0][0])
    assert both == ["old-product-name", "removed-script"]


def test_a_refusal_names_each_scan_and_says_which_can_be_excused(tmp_path) -> None:
    """The message is all the writer's caller has to reword the entry with."""
    stale = _stale()
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_doc_consistency.py").write_text("", encoding="utf-8")
    assert stale.refusal("a clean entry\nwith two lines", tmp_path) is None
    text = stale.refusal(_STALE_SAMPLES["removed-script"][0][0] + "\n"
                         + _STALE_SAMPLES["old-product-name"][0][0], tmp_path)
    assert "an old product name; and a reference to a removed script" in text
    # Only a scan that has an excuse offers it: an old product name has none.
    excuse = "(a line that says it was removed or deprecated passes)"
    assert text.count(excuse) == 1 and "a reference to a removed script " + excuse in text
    assert "never edited" in text


def test_the_pin_scan_reads_templates_but_not_run_records(tmp_path, monkeypatch) -> None:
    """The scan itself, on a planted tree: the same sentence is a stale pin in a
    template and a fact in HISTORY, REJECTED and the bus."""
    import shutil
    import sys
    records = _stale().RUN_RECORDS
    (tmp_path / "scripts").mkdir()
    shutil.copy(KIT / "scripts" / "_stale_text.py", tmp_path / "scripts" / "_stale_text.py")
    for rel in (*records, "templates/ci.yml.template", "docs/notes.md"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("the gate ran on Python 3.13\n", encoding="utf-8")
    monkeypatch.setattr(sys.modules[__name__], "KIT", tmp_path)
    with pytest.raises(AssertionError) as caught:
        test_no_stale_python_version()
    report = str(caught.value)
    assert "templates/ci.yml.template" in report and "docs/notes.md" in report
    assert not any(rel in report for rel in records)


def _record_fixture(tmp_path, suite: bool = True):
    """A git repository holding the kit's scripts, with or without this suite."""
    import shutil
    import subprocess
    root = tmp_path / "records"
    shutil.copytree(KIT / "scripts", root / "scripts",
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(KIT / "agentsync.sh", root / "agentsync.sh")
    (root / "AGENT_BUS.md").write_text("# bus\n", encoding="utf-8")
    (root / ".gitignore").write_text("__pycache__/\n", encoding="utf-8")  # as the kit has
    if suite:
        (root / "tests").mkdir()
        (root / "tests" / "test_doc_consistency.py").write_text("", encoding="utf-8")

    def git(*args):
        return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True,
                              text=True, timeout=30).stdout.strip()

    git("init", "-q")
    git("config", "user.email", "fixture@example.invalid")
    git("config", "user.name", "Fixture")
    git("config", "commit.gpgsign", "false")
    git("add", "-A")
    git("commit", "-qm", "fixture")
    return root, git("rev-parse", "--short", "HEAD")


def _history(root, sha, knowledge):
    import subprocess
    import sys
    return subprocess.run(
        [sys.executable, "-I", str(root / "scripts" / "append_history.py"),
         "--summary", "A release whose entry is long enough to count",
         "--files", "a.py", "--intent", "Why this was done in the fixture",
         "--knowledge", knowledge, "--commit-hash", sha],
        cwd=root, capture_output=True, text=True, timeout=60)


def test_history_refuses_a_stale_entry_before_it_is_recorded(tmp_path) -> None:
    """Releasing v3.11.2: an entry failed a doc scan once it was in HISTORY, could
    not be reworded, and cost the gate run behind it. The writer now asks first."""
    root, sha = _record_fixture(tmp_path)
    history = root / "docs" / "HISTORY.md"
    stale = "The fixture is clean. " + _STALE_SAMPLES["deprecated-codex-flag"][0][0] + "."
    r = _history(root, sha, stale)
    assert r.returncode == 1 and "nothing was recorded" in r.stderr, r.stdout + r.stderr
    assert "deprecated codex_hooks flag" in r.stderr and not history.exists()
    # The interpreter a gate ran on is a fact about that run, so it is recorded.
    r = _history(root, sha, "The gate needed two runs. It ran on Python 3.13 on the Mac.")
    assert r.returncode in (0, 2), r.stdout + r.stderr  # 2: recorded, no memory chain here
    assert "Python 3.13" in history.read_text(encoding="utf-8")


def test_a_repository_without_the_suite_records_the_entry(tmp_path) -> None:
    """A consumer install strips this suite, so nothing there would fail on the entry
    afterwards. Refusing it would be friction with no check behind it."""
    root, sha = _record_fixture(tmp_path, suite=False)
    stale = "The fixture is clean. " + _STALE_SAMPLES["deprecated-codex-flag"][0][0] + "."
    r = _history(root, sha, stale)
    assert r.returncode in (0, 2), r.stdout + r.stderr
    assert "codex_hooks" in (root / "docs" / "HISTORY.md").read_text(encoding="utf-8")


def test_rejected_and_the_bus_refuse_a_stale_entry_before_it_is_recorded(tmp_path) -> None:
    import os
    import subprocess
    import sys
    root, _sha = _record_fixture(tmp_path)
    stale = _STALE_SAMPLES["removed-script"][0][0]
    r = subprocess.run([sys.executable, "-I", str(root / "scripts" / "append_rejected.py"),
                        "--what", "Wire it into the session hook: " + stale,
                        "--why", "It would run on every session start"],
                       cwd=root, capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "nothing was recorded" in r.stderr, r.stdout + r.stderr
    assert not (root / "docs" / "REJECTED.md").exists()
    # A clean entry, and one that only states an interpreter, are recorded.
    r = subprocess.run([sys.executable, "-I", str(root / "scripts" / "append_rejected.py"),
                        "--what", "Run the release gate on Python 3.13 only",
                        "--why", "The kit supports every interpreter from 3.11 up"],
                       cwd=root, capture_output=True, text=True, timeout=60)
    assert r.returncode in (0, 2), r.stdout + r.stderr  # 2: recorded, no memory chain here
    assert "Python 3.13" in (root / "docs" / "REJECTED.md").read_text(encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=root, check=True, timeout=30)
    subprocess.run(["git", "commit", "-qm", "rejected"], cwd=root, check=True, timeout=30)
    bus = root / "AGENT_BUS.md"
    r = subprocess.run(["bash", "agentsync.sh", "msg", "CLAIM: " + stale], cwd=root,
                       env={**os.environ, "AGENT_NAME": "claude"},
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 2 and "nothing was written" in r.stderr, r.stdout + r.stderr
    assert bus.read_text(encoding="utf-8") == "# bus\n"
    # The agent name is written on the same line, so it is scanned with the message.
    r = subprocess.run(["bash", "agentsync.sh", "msg", "CLAIM: a clean message"], cwd=root,
                       env={**os.environ, "AGENT_NAME": stale.split()[-1]},
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 2 and "nothing was written" in r.stderr, r.stdout + r.stderr
    assert bus.read_text(encoding="utf-8") == "# bus\n"
    status = subprocess.run(["git", "status", "--porcelain"], cwd=root, capture_output=True,
                            text=True, timeout=30).stdout
    assert status == "", "a refused entry must leave nothing staged or written: " + status


# --- facts an instruction file states about the code ---------------------------
# An agent acts on what a skill or an install prompt says. These pin the
# statements that had drifted from the code they describe.

def test_the_session_recovery_skill_states_the_limits_the_code_has() -> None:
    """The skill quoted 4,000 and 1,500 characters after the code had moved to
    1,900 and 1,100. It now points at the constants, and the one number it
    still states is read from the code here. The constant is read as text: an
    import would fix the module's root at whatever directory the suite ran in."""
    code = (KIT / "scripts" / "session_handoff.py").read_text(encoding="utf-8")
    [days] = re.findall(r"(?m)^MAX_AGE_DAYS = ([0-9]+)$", code)
    for base in ("skills", ".claude/skills", ".agents/skills"):
        text = (KIT / base / "session-recovery" / "SKILL.md").read_text(encoding="utf-8")
        assert f"older than {days} days" in text, base
        assert "scripts/session_handoff.py" in text, base
        quoted = re.findall(r"[0-9][0-9,]{2,}[- ]?(?:chars?|characters)\b", text)
        assert not quoted, f"{base}: a character budget is quoted again: {quoted}"


def test_the_install_prompts_name_only_what_the_kit_ships() -> None:
    """One prompt listed a Gemini file the installer never writes; the other told
    the operator to require two CI checks no workflow defines."""
    setup = (KIT / "SETUP_PROMPT.md").read_text(encoding="utf-8")
    installer = (KIT / "bootstrap.sh").read_text(encoding="utf-8")
    [installs] = re.findall(r"(?s)## What it installs\n\n- (.*?)\n- Profiles", setup)
    listed = re.findall(r"`([^`]+)`", installs)
    assert {"AGENTS.md", ".claude/", ".codex/"} <= set(listed), listed
    missing = [name for name in listed if name not in installer]
    assert not missing, f"SETUP_PROMPT.md lists what bootstrap.sh never names: {missing}"

    ci = (KIT / "workflows" / "ci.yml.template").read_text(encoding="utf-8")
    jobs = set(re.findall(r"(?m)^  ([A-Za-z0-9_-]+):[ \t]*$", ci.split("\njobs:", 1)[1]))
    builder = (KIT / "AI_BUILDER_PROMPT.md").read_text(encoding="utf-8")
    named = re.search(r"Require (?:the )?status checks?: ([^\n]+?)\.\n", builder)
    assert named, "the branch-protection step no longer names its check"
    assert {n.strip() for n in named.group(1).split(",")} <= jobs, (named.group(1), jobs)
