"""
Project path resolution.

Data Setup:  Derives the project root from this file's location, or from the
             data bundled into an installed wheel.
Data Input:  Relative or absolute path strings from configuration.
Data Output: Absolute Path objects.

Why this exists
---------------
Config values such as `rules_dir: "rules/"` are relative. Resolving them
against the current working directory means the application behaves
differently depending on where it was launched from: run from anywhere but
the repository root and the rule loader silently creates an empty `rules/`
directory and loads zero rules. Every relative config path is therefore
anchored to the project root instead, matching how config/ is already located.

Which root, though
------------------
Four levels up from this file is the repository root when running from a
checkout, and `site-packages/../..` — the interpreter's `lib/python3.13` — when
installed from a wheel. The installed case was not handled at all: `pip
install network-defender` then `network-defender replay` looked for
`.venv/lib/python3.13/config/detectors.json`, announced it would use defaults,
and then died trying to run migrations from a `migrations/` directory that
also did not exist. Every test passed throughout, because the suite runs from
the checkout where the guess happens to be right.

So the root is now chosen rather than assumed, in three steps:

1. `ND_PROJECT_ROOT`, for an operator who keeps configuration outside the
   installation — `/etc/network-defender`, a mounted volume, a config
   management checkout.
2. The repository root, when this file is inside one. This is the developer
   and the editable install, and it must keep winning there or a checkout
   would silently read the bundled defaults instead of its own edited files.
3. The copy bundled into the package, which is what an installed wheel uses.
"""

import os
from pathlib import Path

#: Environment variable naming an explicit root. Checked first.
PROJECT_ROOT_ENV_VAR = "ND_PROJECT_ROOT"

#: Environment variable naming where the application writes what it creates.
DATA_DIR_ENV_VAR = "ND_DATA_DIR"

#: Data shipped inside the wheel: config/, rules/, migrations/, alembic.ini.
#: Populated by the build's force-include; absent in a checkout, where the
#: real directories are found at the repository root instead.
BUNDLED_ROOT = Path(__file__).resolve().parent.parent / "_bundled"

#: src/network_defender/shared/paths.py -> up four levels.
_CHECKOUT_ROOT = Path(__file__).resolve().parent.parent.parent.parent


def _resolve_root() -> Path:
    """Return the directory that relative configuration paths anchor to."""
    override = os.environ.get(PROJECT_ROOT_ENV_VAR)
    if override:
        return Path(override).expanduser().resolve()
    if (_CHECKOUT_ROOT / "config").is_dir():
        return _CHECKOUT_ROOT
    if BUNDLED_ROOT.is_dir():
        return BUNDLED_ROOT
    # Neither: a partial installation. Returning the checkout guess keeps the
    # failure message pointing somewhere a person can reason about.
    return _CHECKOUT_ROOT


#: Repository root, an operator's override, or the bundled data directory.
PROJECT_ROOT = _resolve_root()


def _resolve_data_root() -> Path:
    """
    Return the directory the application writes its own data into.

    Deliberately not PROJECT_ROOT. Relative paths for the SQLite file, the
    PCAP output directory and the log files were all anchored there, which is
    correct in a checkout and wrong everywhere else: in an installed package
    PROJECT_ROOT is the bundled data inside site-packages, so
    `sqlite:///./network_defender.db` resolved to a database *inside the
    installation*. That is root-owned in the container and read-only under the
    production overlay, so it fails; and where it does not fail it is worse,
    because `pip install --upgrade` then silently discards the alert history.

    Three steps, matching `_resolve_root`:

    1. `ND_DATA_DIR`, for an operator who wants it somewhere specific.
    2. The repository root, when running from a checkout — unchanged
       behaviour, and what .gitignore already expects.
    3. The current working directory, which is what an installed command
       should use and what the container's WORKDIR is set to.
    """
    override = os.environ.get(DATA_DIR_ENV_VAR)
    if override:
        return Path(override).expanduser().resolve()
    if (_CHECKOUT_ROOT / "config").is_dir():
        return _CHECKOUT_ROOT
    return Path.cwd()


#: Where databases, captures and log files go.
DATA_DIR = _resolve_data_root()

#: Directory holding setup.json, detectors.json, rate_limits.json, logging_config.json.
CONFIG_DIR = PROJECT_ROOT / "config"


def resolve_project_path(path: str | Path) -> Path:
    """
    Resolve a configured path to something the application *reads*.

    Absolute paths are returned unchanged; relative paths are anchored to the
    project root rather than the current working directory.

    Args:
        path: Path from configuration (e.g. "rules/", "/etc/nd/rules").

    Returns:
        An absolute Path.
    """
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    return (PROJECT_ROOT / candidate).resolve()


def resolve_data_path(path: str | Path) -> Path:
    """
    Resolve a configured path to something the application *writes*.

    The same contract as `resolve_project_path`, against `DATA_DIR`. Separate
    because an installed package must not write into its own installation, and
    because reading configuration and writing a database are different
    questions that happened to have the same answer in a checkout.

    Args:
        path: Path from configuration (e.g. "captures/", "./alerts.db").

    Returns:
        An absolute Path.
    """
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    return (DATA_DIR / candidate).resolve()
