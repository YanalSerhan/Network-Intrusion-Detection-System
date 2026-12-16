"""
Tests for `scripts/ci/assert_stack_health.py`.

The point of the first test is not the script: it is that the key path the
script reads still exists in a payload the real API produced. The inline
version of this check asserted `components.database.dialect`, which never
existed, and nothing failed until a deployment test ran in CI.
"""

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.fixtures.ci_scripts import load_ci_script

HEALTH = "/api/v1/health"

assert_stack_health = load_ci_script("assert_stack_health")


# --------------------------------------------------------------------------
# The payload shape the script depends on
# --------------------------------------------------------------------------


def test_it_passes_against_a_payload_the_real_api_produced(client: TestClient) -> None:
    """Guards the key path, so renaming a health field fails here, not in CI."""
    health = client.get(HEALTH).json()
    dialect = health["components"]["database"]["detail"]["dialect"]

    assert assert_stack_health.check(health, dialect) == 0


def test_the_dialect_is_nested_under_detail(client: TestClient) -> None:
    """The mistake this script was extracted to prevent, stated directly."""
    database = client.get(HEALTH).json()["components"]["database"]

    assert "dialect" in database["detail"]
    assert "dialect" not in database


# --------------------------------------------------------------------------
# What it rejects
# --------------------------------------------------------------------------


def _payload(**database: Any) -> dict[str, Any]:
    """
    Build a minimal healthy payload, overriding the database detail.

    Args:
        database: Fields merged into the database component's detail.

    Returns:
        A payload shaped like the real one.
    """
    detail: dict[str, Any] = {"dialect": "postgresql", "schema_revision": "abc123"}
    detail.update(database)
    return {
        "status": "ok",
        "version": "0.1.0",
        "components": {"database": {"status": "ok", "detail": detail}},
    }


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        ({"status": "degraded", "components": {}}, "overall status"),
        ({"status": "ok", "components": {}}, "a missing database component"),
        (
            {"status": "ok", "components": {"database": {"status": "error", "detail": {}}}},
            "an unhealthy database",
        ),
        (_payload(dialect="sqlite"), "the wrong backend"),
        (_payload(schema_revision=None), "an unmigrated database"),
    ],
)
def test_it_fails_on(payload: dict[str, Any], reason: str) -> None:
    assert assert_stack_health.check(payload, "postgresql") == 1, reason


def test_a_sqlite_fallback_does_not_pass_as_postgresql() -> None:
    """The failure the whole script exists for: a silent fallback looks healthy."""
    fallback = _payload(dialect="sqlite")

    assert fallback["status"] == "ok"
    assert assert_stack_health.check(fallback, "postgresql") == 1


# --------------------------------------------------------------------------
# The command-line wrapper
# --------------------------------------------------------------------------


def test_main_reads_the_file_the_workflow_writes(tmp_path: Path) -> None:
    report = tmp_path / "health.json"
    report.write_text(json.dumps(_payload()), encoding="utf-8")

    assert assert_stack_health.main(["prog", str(report), "postgresql"]) == 0


@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        (["prog"], "no arguments"),
        (["prog", "health.json"], "no dialect"),
        (["prog", "missing.json", "postgresql"], "a missing file"),
    ],
)
def test_main_fails_on(arguments: list[str], reason: str) -> None:
    assert assert_stack_health.main(arguments) == 1, reason


@pytest.mark.parametrize("body", ["not json at all", '"a string"'])
def test_main_rejects_a_payload_that_is_not_an_object(tmp_path: Path, body: str) -> None:
    report = tmp_path / "health.json"
    report.write_text(body, encoding="utf-8")

    assert assert_stack_health.main(["prog", str(report), "postgresql"]) == 1
