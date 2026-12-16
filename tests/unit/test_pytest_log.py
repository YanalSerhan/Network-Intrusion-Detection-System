"""Tests for the pytest report-file plugin that writes ``reports/pytest.log``."""

from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from tests.fixtures.pytest_log import _PytestLogPlugin, _RunRecorder, _strip_ansi


def test_strip_ansi_removes_color_sequences() -> None:
    colored = "\x1b[32mINFO\x1b[0m message"
    assert _strip_ansi(colored) == "INFO message"


def test_passing_run_writes_summary_to_report_file(tmp_path: Path) -> None:
    report_path = tmp_path / "reports" / "pytest.log"
    plugin = _PytestLogPlugin(report_path)

    plugin.pytest_runtest_logreport(
        cast(
            pytest.TestReport,
            SimpleNamespace(
                failed=False,
                passed=True,
                skipped=False,
                when="call",
                nodeid="tests/unit/test_ok.py::test_pass",
            ),
        )
    )
    session = cast(
        pytest.Session,
        SimpleNamespace(config=SimpleNamespace(option=SimpleNamespace(collectonly=False))),
    )
    plugin.pytest_sessionfinish(session, exitstatus=0)

    text = report_path.read_text(encoding="utf-8")
    assert "Exit code: 0 | 0 failed, 0 errors, 1 passed, 0 skipped" in text
    assert "All tests passed." in text


def test_failing_run_writes_summary_traceback_and_captured_sections(tmp_path: Path) -> None:
    report_path = tmp_path / "reports" / "pytest.log"
    plugin = _PytestLogPlugin(report_path)
    plugin._recorder = _RunRecorder()

    def _report(**kwargs: Any) -> pytest.TestReport:
        return cast(pytest.TestReport, SimpleNamespace(**kwargs))

    plugin.pytest_runtest_logreport(
        _report(
            failed=True,
            passed=False,
            skipped=False,
            when="call",
            nodeid="tests/unit/test_fail.py::test_boom",
            longreprtext="\x1b[31mAssertionError: boom\x1b[0m",
            sections=[
                ("Captured stdout call", "line 1\n"),
                ("Captured log call", "\x1b[32mINFO\x1b[0m"),
            ],
        )
    )
    plugin.pytest_runtest_logreport(
        _report(
            failed=True,
            passed=False,
            skipped=False,
            when="setup",
            nodeid="tests/unit/test_err.py::test_setup_err",
            longreprtext="RuntimeError: fixture failed",
            sections=[("Captured stderr setup", "stderr line\n")],
        )
    )
    session = cast(
        pytest.Session,
        SimpleNamespace(config=SimpleNamespace(option=SimpleNamespace(collectonly=False))),
    )
    plugin.pytest_sessionfinish(session, exitstatus=1)

    text = report_path.read_text(encoding="utf-8")
    assert "Exit code: 1 | 1 failed, 1 errors, 0 passed, 0 skipped" in text
    assert "=== SHORT TEST SUMMARY ===" in text
    assert "FAILED tests/unit/test_fail.py::test_boom (call)" in text
    assert "ERROR tests/unit/test_err.py::test_setup_err (setup)" in text
    assert "AssertionError: boom" in text
    assert "\x1b[" not in text
    assert "--- Captured stdout call ---\nline 1" in text
    assert "--- Captured log call ---\nINFO" in text
    assert "--- Captured stderr setup ---\nstderr line" in text


def test_collect_only_does_not_overwrite_report(tmp_path: Path) -> None:
    report_path = tmp_path / "reports" / "pytest.log"
    report_path.parent.mkdir(parents=True)
    report_path.write_text("previous run\n", encoding="utf-8")

    plugin = _PytestLogPlugin(report_path)
    session = cast(
        pytest.Session,
        SimpleNamespace(config=SimpleNamespace(option=SimpleNamespace(collectonly=True))),
    )
    plugin.pytest_sessionfinish(session, exitstatus=0)

    assert report_path.read_text(encoding="utf-8") == "previous run\n"
