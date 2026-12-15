"""
Dashboard static file serving.

Data Setup:  Serves the Vite build output from `api/static/`.
Data Input:  Browser requests for the SPA and its assets.
Data Output: index.html, hashed asset bundles.

Two things this has to get right:

  * **History fallback.** The dashboard is a single-page app using client-side
    routing, so a browser reload on `/dashboard/alerts/<uuid>` asks the server
    for a path that has no file. Without a catch-all returning index.html,
    every deep link and refresh 404s — the classic SPA deployment bug.

    The catch-all has to check for a real file first, though. Without that,
    everything the bundler copies from `public/` — the favicon, the icon
    sprite, the pre-paint theme script — is answered with index.html at status
    200, and the browser refuses to execute or render HTML it asked for as
    JavaScript or SVG. That is the second half of the same deployment bug and
    it fails more quietly than a 404.

  * **Cache headers.** Vite fingerprints asset filenames, so bundles are safe
    to cache forever, but `index.html` must never be cached: it is the file
    that points at the current bundle hashes, and a stale copy pins browsers
    to a deleted build.

The dashboard is unauthenticated because it ships no data — every byte it
displays comes from `/api/v1`, which enforces the API key itself.

**Where the files come from.** Vite writes its build into `api/static/`, which
is inside the package and excluded by `.gitignore` — so it was absent from
every wheel ever built, and an installed `network-defender api` served the
"not built" 503 forever while telling the operator to run npm in a `frontend/`
directory an installed package does not have. Build output does not belong in
a wheel, so the fix is not to force it in: `dashboard.static_dir` names the
directory instead, defaulting to the in-package path a checkout uses. A
container builds the dashboard in its own stage and points the setting at the
result.
"""

from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import FileResponse, JSONResponse
from starlette.responses import Response

from network_defender.api.routers.dashboard_files import (
    PACKAGED_STATIC_DIR,
    _not_built,
    contained_file,
)

#: One year, the maximum meaningful value; safe only because filenames are
#: content-hashed by the bundler.
ASSET_CACHE_CONTROL = "public, max-age=31536000, immutable"
INDEX_CACHE_CONTROL = "no-cache, no-store, must-revalidate"


def build_router(static_dir: Path | None = None) -> APIRouter:
    """
    Build the dashboard router, serving from a given directory.

    A factory rather than a module-level router because the directory is a
    deployment setting now: `create_app` resolves it once from configuration
    and the routes close over the result, instead of every request re-reading
    a path or a constant pinning it to one layout.

    Args:
        static_dir: Where the built dashboard lives; the packaged path when
                    omitted.

    Returns:
        A router mounted at /dashboard.
    """
    root = static_dir or PACKAGED_STATIC_DIR
    assets = root / "assets"
    index = root / "index.html"
    router = APIRouter(prefix="/dashboard", tags=["dashboard"])

    @router.get("/assets/{asset_path:path}", include_in_schema=False)
    def get_asset(asset_path: str) -> Response:
        """
        Serve a hashed asset bundle.

        Args:
            asset_path: Path of the asset relative to the assets directory.

        Returns:
            The asset with a long-lived cache header, or a 404 body.
        """
        candidate = contained_file(assets, asset_path)
        if candidate is None:
            return JSONResponse(
                status_code=404,
                content={"error": {"code": "not_found", "message": "Asset not found."}},
            )
        return FileResponse(candidate, headers={"Cache-Control": ASSET_CACHE_CONTROL})

    @router.get("", include_in_schema=False)
    @router.get("/{spa_path:path}", include_in_schema=False)
    def serve_dashboard(spa_path: str = "") -> Response:
        """
        Serve a real static file if the path names one, else the SPA shell.

        Client-side routes have no corresponding file, so every unmatched path
        returns index.html and lets the router resolve it in the browser.
        Paths that *do* name a file — the favicon, the icon sprite, the theme
        script — must not, because a browser will not execute a script served
        as HTML.

        Args:
            spa_path: The requested path, relative to /dashboard.

        Returns:
            The named file, index.html, or a 503 explaining that the
            dashboard is not built.
        """
        if not index.is_file():
            return _not_built(root)
        named = contained_file(root, spa_path)
        return FileResponse(
            named if named is not None else index,
            headers={"Cache-Control": INDEX_CACHE_CONTROL},
        )

    return router
