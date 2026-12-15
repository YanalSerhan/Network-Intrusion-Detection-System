"""
Which database to connect to, and where a file-backed one lives.

Data Setup:  DatabaseConfig, and the environment variable it names.
Data Input:  A configured or operator-supplied URL.
Data Output: A URL SQLAlchemy can open, with the driver made explicit.

Separate from `engine` because it answers a different question. This decides
*which* database; the engine decides how to talk to one. Keeping them apart is
what let the Alembic path be given a URL and then connect somewhere else --
two callers resolving a URL slightly differently, which is the bug this module
exists to make impossible.
"""


from pathlib import Path

from network_defender.shared.config_models import DatabaseConfig
from network_defender.shared.paths import resolve_project_path
from network_defender.shared.secrets import get_secret

SQLITE_PREFIX = "sqlite:///"
MEMORY_URL = "sqlite://"

#: SQLAlchemy maps a bare `postgresql://` to psycopg2, which this project does
#: not depend on, so an operator who copies the URL their managed database
#: displays gets ModuleNotFoundError at startup. That spelling is what every
#: provider shows and every tutorial writes; accepting it is one line against
#: documenting a URL format nobody expects.
POSTGRES_PREFIX = "postgresql://"
POSTGRES_DRIVER_PREFIX = "postgresql+psycopg://"


def normalise_driver(url: str) -> str:
    """
    Point a bare `postgresql://` URL at the driver this project installs.

    Its own function because two paths reach a URL: configuration, and the one
    Alembic is handed. Normalising in only the first is how a migration came
    to import psycopg2 while the application imported psycopg.

    Args:
        url: A SQLAlchemy connection URL.

    Returns:
        The same URL, with the PostgreSQL driver made explicit.
    """
    if url.startswith(POSTGRES_PREFIX):
        return POSTGRES_DRIVER_PREFIX + url[len(POSTGRES_PREFIX) :]
    return url


def resolve_database_url(config: DatabaseConfig) -> str:
    """
    Return the database URL, preferring the configured environment variable.

    Relative SQLite paths are anchored to the project root so the database
    lands in the same place regardless of the working directory, and a bare
    `postgresql://` is pointed at the driver this project actually installs.

    Args:
        config: Validated database configuration.

    Returns:
        A SQLAlchemy connection URL.
    """
    url = normalise_driver(get_secret(config.url_env_var) or config.default_url)

    if url.startswith(SQLITE_PREFIX):
        raw_path = url[len(SQLITE_PREFIX) :]
        if raw_path and not raw_path.startswith("/"):
            return f"{SQLITE_PREFIX}{resolve_project_path(raw_path)}"
    return url


def ensure_parent_directory(url: str) -> None:
    """Create the directory holding a file-backed SQLite database."""
    if url in (MEMORY_URL, f"{SQLITE_PREFIX}:memory:"):
        return
    path = Path(url[len(SQLITE_PREFIX) :])
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
