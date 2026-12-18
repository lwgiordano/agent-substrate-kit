---
date: 2026-12-11
severity: medium
caught_by: self-audit
related_commits:
  - ecb6584 (host_sandbox.py converts the loader's TypeError; the loader is left alone)
  - 190a130 (v3.13.0: the loader checks the type; the config check and sandbox_exec.sh refuse a detector that fails)
  - WORKING (pull request 56's sweep test and wider config-check cases carried onto main)
gates_added:
  - tests/test_hook_scripts.py::test_sandbox_detect_refuses_a_value_of_the_wrong_type
  - tests/test_hook_scripts.py::test_sandbox_detect_turns_any_failure_into_a_refusal
  - tests/test_hook_scripts.py::test_sandbox_detect_answers_whatever_a_policy_key_holds
  - tests/test_hook_scripts.py::test_config_check_reads_a_detector_crash_as_an_invalid_policy
  - tests/test_hook_scripts.py::test_config_check_passes_only_the_detector_exits_it_knows
  - tests/test_hook_scripts.py::test_sandbox_exec_refuses_when_the_environment_policy_cannot_be_read
---

# Detector crash read as a pass

Two sessions found this on the same day. One fixed it on main in v3.13.0
(`190a130`); the other wrote this analysis in pull request 56, which also
fixed it. The code on main is v3.13.0's. This file is pull request 56's
postmortem, with the gates renamed to the tests main has, and its sweep test
and wider config-check cases carried over.

## What happened

`scripts/sandbox_detect.py` validates `.substrate/sandbox.json` by looking each
name up in a set: `cfg["backend"] not in _BACKENDS`, and the same for `network`,
`write_scope` and `env.mode`. A list or an object in one of those places is
unhashable, so the lookup raised TypeError. `main()` turned ValueError into exit
2 and nothing else, so `{"network": {}}` ended the detector with a traceback and
exit 1.

Two callers read that exit wrongly. `scripts/check_substrate_config.py` blocked
on exit 2, and on exit 3 when containment is required, and fell through on
anything else: with any of the four shapes it printed
`check-substrate-config: ok`. That gate has claimed since v3.5.1 that a
malformed sandbox policy fails it. `scripts/sandbox_exec.sh` asked the detector
for the variable names with `... --emit-env-names 2>/dev/null || echo
"__INHERIT__"`, so a failed call was read as the policy asking for the caller's
whole environment.

No command ran uncontained because of the four shapes. `sandbox_exec.sh` asks
for the backend first, that call crashed the same way, and the wrapper refuses
on any non-zero exit there (exit 3). The `inherit` fallback was reachable only
when the second call failed and the first had not.

## Why it happened

Two causes, one in the loader and one in its callers.

The loader's check on a value was a membership test, and a membership test in a
set is only defined for hashable values. A number or a wrong string was refused;
a list or an object never reached the comparison.

The callers named the failures they knew and passed everything else. This is the
class of the [2026-10-21 postmortem](2026-10-21-failure-read-as-success.md): a
success condition that is the absence of a known failure. That review fixed the
shapes it searched for (`returncode != 0`, `! cmd`, `|| skip`, `|| true`). These
two have other shapes: `if rc == 2: block` with a fall-through, and
`$(cmd || echo DEFAULT)` where the default is the permissive answer.

## Why our tooling didn't catch it

`test_sandbox_detect_fails_closed_on_invalid_policy` tried two wrong strings and
no wrong type. `test_sandbox_policy_validated_by_config_gate` used a wrong
string too, which takes the exit 2 path. Nothing ran the config check against a
detector that crashed, and nothing ran `sandbox_exec.sh` with a detector that
failed on its second call. Lesson L52 states the rule, but its triggers did not
name `check_substrate_config.py`, `sandbox_exec.sh` or `sandbox_detect.py`, so
it was not shown to a session working on them. Pull request 55 met the
TypeError in `host_sandbox.py`, converted it there, and left the loader and its
other callers for later.

## Preventative gate added

- The loader checks `isinstance(value, str)` before each of the four lookups,
  and `main()` turns any exception into the refusal's exit 2.
  `test_sandbox_detect_refuses_a_value_of_the_wrong_type` runs the four shapes
  and three more through the command line and requires exit 2, the refusal's
  own text and no traceback; `test_sandbox_detect_turns_any_failure_into_a_refusal`
  covers a failure outside the policy.
- `test_sandbox_detect_answers_whatever_a_policy_key_holds` puts thirteen kinds
  of JSON value in every key the loader knows, read from the loader, so a key
  added later is covered without a new test.
- The config check blocks on any detector exit other than 0 and 3.
  `test_config_check_reads_a_detector_crash_as_an_invalid_policy` gives it a
  detector that raises; `test_config_check_passes_only_the_detector_exits_it_knows`
  gives it one that exits 1 without a word, exits 70 and is killed, with exits
  0 and 3 as the controls that must still pass.
- `sandbox_exec.sh` refuses (exit 3) when the names call fails:
  `test_sandbox_exec_refuses_when_the_environment_policy_cannot_be_read`.
- The guards are in `tests/guards.json` and proven by `./manage.sh prove`.
- L52's triggers now name the three files.

## Carry-forward rule

A caller that reads a check's exit code lists the exits it accepts and refuses
every other one. Before committing a caller of another script, grep the diff for
`returncode == `, `-eq [1-9]` and `|| echo`, and give each hit a test where the
called script raises.

A value from parsed JSON or YAML is checked with `isinstance` before it is
looked up in a set or used as a dictionary key.
