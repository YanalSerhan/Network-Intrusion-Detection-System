"""
What the security workflow promises to audit, checked against what it runs.

The dependency-audit job ran `pip-audit` and nothing else for its whole
existence, so the dashboard's npm tree was never audited at all: it shipped a
react-router advisory and carried a prototype-pollution RCE in the test runner
that executes on every push, and every build was green throughout. Nothing was
broken -- the job simply only ever looked at one of the two ecosystems this
project depends on.

These assert the steps exist and stay strict, because the failure mode is not
a step that breaks. It is a step that gets deleted, or quietly relaxed to
`--audit-level=critical`, in a job whose name still says it audits
dependencies.
"""

from typing import Any

import pytest
import yaml

from network_defender.shared.paths import PROJECT_ROOT

WORKFLOW = PROJECT_ROOT / ".github" / "workflows" / "security.yml"

#: Audit levels that are stricter than, or equal to, the one named. npm takes
#: the lowest severity that should fail, so a gate may tighten but not loosen.
_AT_LEAST_AS_STRICT = {
    "moderate": {"low", "moderate"},
    "high": {"low", "moderate", "high"},
}


def _steps() -> list[dict[str, Any]]:
    """
    Return every step of the dependency-audit job.

    Returns:
        The job's steps, in order.
    """
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    return list(workflow["jobs"]["dependency-audit"]["steps"])


def _commands() -> list[str]:
    """
    Return the shell each step runs, skipping `uses:` steps.

    Returns:
        One string per step that runs a command.
    """
    return [str(step["run"]) for step in _steps() if "run" in step]


# --------------------------------------------------------------------------
# Both ecosystems, not just the one the job started with
# --------------------------------------------------------------------------


def test_python_dependencies_are_audited() -> None:
    assert any("pip-audit" in command for command in _commands())


def test_the_dashboard_tree_is_audited() -> None:
    """The gap this file was written for: npm was not audited anywhere."""
    assert any("npm audit" in command for command in _commands())


def test_the_dashboard_dependencies_are_installed_before_being_audited() -> None:
    """`npm audit` on a tree that was never installed reports nothing to fix."""
    commands = _commands()
    installs = [i for i, command in enumerate(commands) if "npm ci" in command]
    audits = [i for i, command in enumerate(commands) if "npm audit" in command]

    assert installs, "no npm ci step"
    assert audits, "no npm audit step"
    assert min(installs) < min(audits), "the tree is audited before it is installed"


# --------------------------------------------------------------------------
# And strictly
# --------------------------------------------------------------------------


def test_python_audit_stays_strict() -> None:
    """Without --strict, pip-audit exits 0 when it cannot resolve a package."""
    assert any("pip-audit" in c and "--strict" in c for c in _commands())


def test_python_audit_excludes_the_project_itself() -> None:
    """
    The export must drop this package, or --strict fails on it.

    `uv export` emits `-e .` for the project, and `pip-audit --strict` then
    errors trying to find `network-defender` on PyPI, where an unpublished
    project never is. --no-emit-project is what makes the job audit the
    dependencies rather than die on our own code.
    """
    audit = next(c for c in _commands() if "pip-audit" in c)

    assert "--no-emit-project" in audit


@pytest.mark.parametrize(
    ("scope", "level"),
    [
        ("--omit=dev", "moderate"),
        ("", "high"),
    ],
)
def test_npm_audit_gates_are_no_weaker_than_agreed(scope: str, level: str) -> None:
    """
    Shipped code is gated at moderate, the dev tree at high.

    A gate may be tightened. Relaxing one is the change this catches.
    """
    audits = [c for c in _commands() if "npm audit" in c]
    matching = [c for c in audits if (scope in c if scope else "--omit=dev" not in c)]
    assert matching, f"no npm audit step for scope {scope or 'the whole tree'!r}"

    for command in matching:
        found = [lvl for lvl in _AT_LEAST_AS_STRICT if f"--audit-level={lvl}" in command]
        assert found, f"no --audit-level in {command!r}"
        assert found[0] in _AT_LEAST_AS_STRICT[level], (
            f"{command!r} is weaker than --audit-level={level}"
        )


def test_no_audit_step_swallows_its_own_failure() -> None:
    """`|| true` and `continue-on-error` turn a gate into a notification."""
    for step in _steps():
        command = str(step.get("run", ""))
        if "audit" not in command:
            continue
        assert "|| true" not in command, f"{step.get('name')!r} ignores its exit status"
        assert step.get("continue-on-error") is not True, (
            f"{step.get('name')!r} is continue-on-error"
        )


def test_the_lockfile_the_audit_reads_is_committed() -> None:
    """`npm ci` fails without it, and the audit would never run."""
    assert (PROJECT_ROOT / "frontend" / "package-lock.json").is_file()
