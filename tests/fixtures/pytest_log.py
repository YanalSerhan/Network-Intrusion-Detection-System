"""
Pytest plugin that writes test errors and captured logs to ``reports/pytest.log``.

Every pytest run overwrites ``reports/pytest.log`` with a plain-text summary of
the run, a short failure/error index, and the full tracebacks plus captured
log, stdout, and stderr sections for every failing or errored test.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import pytest

_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_REPORT_PATH = Path("reports/pytest.log")


@dataclass
class _FailureRecord:
    kind: str
    nodeid: str
    when: str
    traceback: str
    sections: list[tuple[str, str]]


@dataclass
class _RunRecorder:
    started_at: datetime = field(default_factory=lambda: datetime.now().astimezone())
    started_mono: float = field(default_factory=time.monotonic)
    passed: int = 0
    failed: int = 0
    errors: int = 0
    skipped: int = 0
    failures: list[_FailureRecord] = field(default_factory=list)


class _PytestLogPlugin:
    def __init__(self, report_path: Path) -> None:
        self._report_path = report_path
        self._recorder = _RunRecorder()

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.failed:
            kind = "FAILED" if report.when == "call" else "ERROR"
            if kind == "FAILED":
                self._recorder.failed += 1
            else:
                self._recorder.errors += 1
            self._recorder.failures.append(
                _FailureRecord(
                    kind=kind,
                    nodeid=report.nodeid,
                    when=report.when,
                    traceback=_strip_ansi(report.longreprtext),
                    sections=[
                        (name, _strip_ansi(content)) for name, content in report.sections
                    ],
                )
            )
            return

        if report.skipped and report.when in ("setup", "call"):
            self._recorder.skipped += 1
        elif report.passed and report.when == "call":
            self._recorder.passed += 1

    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        if getattr(session.config.option, "collectonly", False):
            return
        self._report_path.parent.mkdir(parents=True, exist_ok=True)
        self._report_path.write_text(
            _format_report(self._recorder, exitstatus),
            encoding="utf-8",
        )


def _strip_ansi(text: str) -> str:
    return _ANSI_ESCAPE.sub("", text)


def _format_report(recorder: _RunRecorder, exitstatus: int) -> str:
    elapsed = time.monotonic() - recorder.started_mono
    timestamp = recorder.started_at.isoformat(timespec="seconds")
    header = (
        f"Run: {timestamp} | Exit code: {exitstatus} | "
        f"{recorder.failed} failed, {recorder.errors} errors, "
        f"{recorder.passed} passed, {recorder.skipped} skipped in {elapsed:.2f}s"
    )
    lines = [header, ""]

    if not recorder.failures:
        lines.append("All tests passed.")
        return "\n".join(lines) + "\n"

    lines.append("=== SHORT TEST SUMMARY ===")
    for item in recorder.failures:
        lines.append(f"{item.kind} {item.nodeid} ({item.when})")

    for item in recorder.failures:
        lines.append("")
        lines.append(f"=== {item.kind} {item.nodeid} ({item.when}) ===")
        if item.traceback:
            lines.append(item.traceback.rstrip())
        for name, content in item.sections:
            lines.append(f"--- {name} ---")
            lines.append(content.rstrip())

    return "\n".join(lines) + "\n"


def pytest_configure(config: pytest.Config) -> None:
    """Register the report-file plugin for this pytest session."""
    if not config.pluginmanager.has_plugin("nd_pytest_log"):
        report_path = config.rootpath / _REPORT_PATH
        config.pluginmanager.register(_PytestLogPlugin(report_path), name="nd_pytest_log")
