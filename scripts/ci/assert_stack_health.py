"""
Fail if the running stack is not healthy and on the expected backend.

Data Setup:  A health payload saved by `curl /api/v1/health`.
Data Input:  Its path, then the dialect the stack is expected to report.
Data Output: Exit status, and a GitHub Actions error annotation on failure.

Usage:
    uv run python scripts/ci/assert_stack_health.py /tmp/health.json postgresql

Why this exists
---------------
`docker compose up --wait` only proves the containers' own healthchecks
passed. It does not prove the API reached the database, that migrations ran,
or that it is talking to PostgreSQL rather than silently falling back to the
bundled SQLite file -- which is exactly the failure a deployment test exists
to catch, because the stack looks fine right up until someone needs the data.

This lives in a file rather than inline in the workflow so a test can run it
against a payload the real API produced. The first version of this check was
written inline, read `components.database.dialect` instead of
`components.database.detail.dialect`, and failed with `KeyError: 'dialect'`
on a stack that was in fact perfectly healthy: an assertion no test ever
executes is an assertion about a payload shape someone remembered.
"""

import json
import sys
from pathlib import Path
from typing import Any

#: argv[0], the payload path, and the expected dialect.
EXPECTED_ARGUMENTS = 3

#: Components that must report "ok". `detection` and `threat_intel` are
#: deliberately absent: an API-only container runs no detectors and may have
#: no intel providers configured, so both report "degraded" by design.
REQUIRED_COMPONENTS = ("database",)


def _fail(message: str) -> int:
    """
    Print a GitHub Actions error annotation.

    Args:
        message: The text to show against the failing step.

    Returns:
        1, so callers can `return _fail(...)`.
    """
    print(f"::error::{message}")
    return 1


def check(health: dict[str, Any], expected_dialect: str) -> int:
    """
    Assert the payload describes a healthy, migrated stack.

    Args:
        health: The decoded `/api/v1/health` body.
        expected_dialect: The SQLAlchemy dialect the database must report.

    Returns:
        0 when every check passes, 1 otherwise.
    """
    if health.get("status") != "ok":
        return _fail(f"overall status is {health.get('status')!r}: {health}")

    components = health.get("components") or {}
    for name in REQUIRED_COMPONENTS:
        component = components.get(name)
        if component is None:
            return _fail(f"no {name!r} component in the payload: {sorted(components)}")
        if component.get("status") != "ok":
            return _fail(f"{name} is {component.get('status')!r}: {component}")

    detail = components["database"].get("detail") or {}
    dialect = detail.get("dialect")
    if dialect != expected_dialect:
        return _fail(f"database dialect is {dialect!r}, expected {expected_dialect!r}: {detail}")

    revision = detail.get("schema_revision")
    if not revision:
        return _fail(f"the database reports no schema revision -- did migrations run? {detail}")

    print(f"stack healthy: {dialect} at revision {revision}")
    return 0


def main(argv: list[str]) -> int:
    """
    Load the payload and check it.

    Args:
        argv: Command-line arguments; argv[1] is the path, argv[2] the dialect.

    Returns:
        0 when the stack is healthy, 1 otherwise.
    """
    if len(argv) < EXPECTED_ARGUMENTS:
        return _fail("usage: assert_stack_health.py <health.json> <dialect>")

    payload = Path(argv[1])
    if not payload.is_file():
        return _fail(f"no health payload at {payload}")

    try:
        health = json.loads(payload.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        return _fail(f"{payload} is not JSON: {error}")

    if not isinstance(health, dict):
        return _fail(f"{payload} is not a JSON object: {health!r}")

    return check(health, argv[2])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
