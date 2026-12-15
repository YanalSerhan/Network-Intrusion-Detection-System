"""
Finding the dashboard's files on disk, safely.

Data Setup:  A directory, from `dashboard.static_dir` or the package.
Data Input:  Untrusted paths from browser requests.
Data Output: A resolved file inside that directory, or nothing.

Separate from the router because it answers a different question. The router
decides what to serve for a given URL; this decides whether a path names a
real file at all and whether that file is somewhere the server is willing to
read from.

**Where the files come from.** Vite writes its build into `api/static/`, which
is inside the package and excluded by `.gitignore` — so it was absent from
every wheel ever built, and an installed `network-defender api` served the
"not built" 503 forever while telling the operator to run npm in a `frontend/`
directory an installed package does not have. Build output does not belong in
a wheel, so the fix is not to force it in: `dashboard.static_dir` names the
directory instead, defaulting to the in-package path a checkout uses. A
container builds the dashboard in its own stage and points the setting there.
"""

from pathlib import Path

from fastapi.responses import JSONResponse

#: Where a checkout's `npm run build` puts the dashboard.
PACKAGED_STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

#: One year, the maximum meaningful value; safe only because filenames are
#: content-hashed by the bundler.
ASSET_CACHE_CONTROL = "public, max-age=31536000, immutable"
INDEX_CACHE_CONTROL = "no-cache, no-store, must-revalidate"

def resolve_static_dir(configured: str | None = None) -> Path:
    """
    Return the directory the dashboard is served from.

    Args:
        configured: `dashboard.static_dir`, or None to use the packaged path.

    Returns:
        The configured directory, or the one inside the package.
    """
    return Path(configured).expanduser().resolve() if configured else PACKAGED_STATIC_DIR


def dashboard_is_built(static_dir: Path | None = None) -> bool:
    """
    Return True if a built dashboard is present on disk.

    Args:
        static_dir: Directory to look in; the packaged path when omitted.
    """
    return ((static_dir or PACKAGED_STATIC_DIR) / "index.html").is_file()


def _not_built(static_dir: Path) -> JSONResponse:
    """Explain how to get a dashboard instead of returning a bare 404."""
    return JSONResponse(
        status_code=503,
        content={
            "error": {
                "code": "dashboard_not_built",
                "message": "The dashboard has not been built.",
                "detail": (
                    f"No index.html in {static_dir}. From a checkout, run "
                    f"`npm install && npm run build` in frontend/. From an "
                    f"installed package, build it elsewhere and set "
                    f"ND__DASHBOARD__STATIC_DIR to that directory."
                ),
            }
        },
    )



def contained_file(root: Path, relative: str) -> Path | None:
    """
    Resolve a path inside a directory, or None if it escapes or is not a file.

    One containment check for both routes. Without it, `..%2f..%2fetc/passwd`
    walks out of the served directory and returns arbitrary files off the
    host; having written it twice is how one copy comes to differ.

    Args:
        root:     Directory the path must stay inside.
        relative: Untrusted path from the request.

    Returns:
        The file, or None.
    """
    if not relative:
        return None
    candidate = (root / relative).resolve()
    resolved_root = root.resolve()
    if candidate.is_file() and resolved_root in candidate.parents:
        return candidate
    return None
