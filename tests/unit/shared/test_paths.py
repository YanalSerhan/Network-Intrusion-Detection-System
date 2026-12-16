"""
Where the system reads from, and where it writes to.

These were one question for most of this project's life, because in a checkout
the answer is the same directory. They are not the same question, and the
difference only shows up once the package is installed somewhere: configuration
is read from the installation, and data must not be written into it.
"""

import os
from pathlib import Path

import pytest

from network_defender.shared import paths


def _reload(monkeypatch: pytest.MonkeyPatch, **environ: str) -> object:
    """Re-import paths with a given environment, since the roots are module-level."""
    import importlib

    for name in (paths.PROJECT_ROOT_ENV_VAR, paths.DATA_DIR_ENV_VAR):
        monkeypatch.delenv(name, raising=False)
    for name, value in environ.items():
        monkeypatch.setenv(name, value)
    return importlib.reload(paths)


@pytest.fixture(autouse=True)
def _restore() -> object:
    """Leave the module as it was found; everything else imports it."""
    import importlib

    yield
    for name in (paths.PROJECT_ROOT_ENV_VAR, paths.DATA_DIR_ENV_VAR):
        os.environ.pop(name, None)
    importlib.reload(paths)


def test_a_checkout_reads_and_writes_in_the_same_place(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unchanged behaviour, and what .gitignore already expects."""
    reloaded = _reload(monkeypatch)

    assert reloaded.DATA_DIR == reloaded.PROJECT_ROOT  # type: ignore[attr-defined]
    assert (reloaded.PROJECT_ROOT / "config").is_dir()  # type: ignore[attr-defined]


def test_an_explicit_data_directory_wins(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    reloaded = _reload(monkeypatch, ND_DATA_DIR=str(tmp_path))

    assert tmp_path.resolve() == reloaded.DATA_DIR  # type: ignore[attr-defined]
    assert reloaded.resolve_data_path("alerts.db") == (  # type: ignore[attr-defined]
        tmp_path / "alerts.db"
    ).resolve()


def test_the_two_roots_are_independent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    An operator keeps configuration in one place and data in another.

    /etc/network-defender for what is read, /var/lib for what is written, which
    is the shape every other service on the host already has.
    """
    config_root = tmp_path / "etc"
    (config_root / "config").mkdir(parents=True)
    data_root = tmp_path / "var"
    data_root.mkdir()

    reloaded = _reload(
        monkeypatch, ND_PROJECT_ROOT=str(config_root), ND_DATA_DIR=str(data_root)
    )

    assert reloaded.resolve_project_path("rules") == (  # type: ignore[attr-defined]
        config_root / "rules"
    ).resolve()
    assert reloaded.resolve_data_path("nd.db") == (  # type: ignore[attr-defined]
        data_root / "nd.db"
    ).resolve()


def test_an_absolute_path_is_left_alone(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """
    Both resolvers; an operator who wrote an absolute path meant it.

    Built from `tmp_path` rather than written as `/srv/nd/alerts.db`, which is
    not absolute on Windows: with no drive letter the resolvers correctly
    anchor it, and the literal asserted a POSIX assumption instead of the
    behaviour under test.
    """
    reloaded = _reload(monkeypatch, ND_DATA_DIR=str(tmp_path))

    absolute = tmp_path.parent / "elsewhere" / "alerts.db"
    assert absolute.is_absolute(), "the fixture must give an absolute path"
    assert reloaded.resolve_data_path(absolute) == absolute  # type: ignore[attr-defined]
    assert reloaded.resolve_project_path(absolute) == absolute  # type: ignore[attr-defined]
