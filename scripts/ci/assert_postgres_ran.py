"""
Fail if the PostgreSQL tests did not really run.

Data Setup:  A JUnit XML report written by pytest.
Data Input:  Its path, as the single argument.
Data Output: Exit status, and a GitHub Actions error annotation on failure.

Usage:
    uv run python scripts/ci/assert_postgres_ran.py reports/junit.xml

Why this exists
---------------
These tests skip themselves when `ND_TEST_POSTGRES_URL` is unset, which is
right for a contributor with no server and wrong for CI: a typo'd service
name, a missing driver or a dropped environment variable would quietly return
the suite to SQLite-only, and the build would stay green. A skipped test is a
green test, and the backend production runs on would be exercised for the
first time on the day someone deploys.
"""

import sys
from pathlib import Path
from xml.etree import ElementTree

#: argv[0] plus the report path.
EXPECTED_ARGUMENTS = 2

#: Test classes that must have run. Matched as a prefix, so splitting a module
#: does not silently drop it from the check.
REQUIRED_PREFIX = "tests.integration.test_postgres"


def main(argv: list[str]) -> int:
    """
    Check the report.

    Args:
        argv: Command-line arguments; argv[1] is the report path.

    Returns:
        0 when the tests ran, 1 otherwise.
    """
    if len(argv) < EXPECTED_ARGUMENTS:
        print("::error::usage: assert_postgres_ran.py <junit.xml>")
        return 1

    report = Path(argv[1])
    if not report.is_file():
        print(f"::error::no JUnit report at {report}")
        return 1

    cases = [
        case
        for case in ElementTree.parse(report).iter("testcase")
        if (case.get("classname") or "").startswith(REQUIRED_PREFIX)
    ]
    if not cases:
        print(f"::error::no tests matching {REQUIRED_PREFIX} were collected")
        return 1

    skipped = [case for case in cases if case.find("skipped") is not None]
    if skipped:
        names = ", ".join(case.get("name") or "?" for case in skipped[:5])
        print(
            f"::error::{len(skipped)} of {len(cases)} PostgreSQL tests were "
            f"skipped ({names}). Is ND_TEST_POSTGRES_URL set and the service "
            f"reachable?"
        )
        return 1

    print(f"{len(cases)} PostgreSQL tests ran against a real server.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
