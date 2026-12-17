"""
Self-hosted Swagger UI and ReDoc, served under the strict CSP.

FastAPI's built-in `/docs` loads Swagger UI from a CDN and bootstraps it with
an inline `<script>`. The security headers set `default-src 'self'` with no
CDN and no `unsafe-inline` (see `security_headers.py`), so the built-in page
renders blank: the browser blocks both the CDN fetch and the inline script.

Rather than weaken the policy, the assets are vendored into `docs_assets/` and
served from this origin, and the Swagger bootstrap lives in an external file
(`swagger-init.js`) so no inline script is needed. ReDoc self-initialises from
its `<redoc>` element, so it needs only its own script. The CSP stays exactly
as strict as before; the docs just stop depending on the public internet.
"""

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from network_defender.api.security_headers import REDOC_CONTENT_SECURITY_POLICY

#: The vendored assets, shipped inside the package (see pyproject artifacts).
DOCS_ASSETS_DIR = Path(__file__).resolve().parent / "docs_assets"

#: Where those assets are served, same-origin so `default-src 'self'` allows them.
DOCS_ASSETS_PATH = "/docs-assets"

_SWAGGER_HTML = f"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Network Defender API - Swagger UI</title>
    <link rel="stylesheet" href="{DOCS_ASSETS_PATH}/swagger-ui.css">
  </head>
  <body>
    <div id="swagger-ui"></div>
    <script src="{DOCS_ASSETS_PATH}/swagger-ui-bundle.js"></script>
    <script src="{DOCS_ASSETS_PATH}/swagger-init.js"></script>
  </body>
</html>"""

_REDOC_HTML = f"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Network Defender API - ReDoc</title>
  </head>
  <body>
    <redoc spec-url="/openapi.json"></redoc>
    <script src="{DOCS_ASSETS_PATH}/redoc.standalone.js"></script>
  </body>
</html>"""


def mount_self_hosted_docs(app: FastAPI) -> None:
    """
    Serve the vendored docs assets and the two documentation pages.

    The app must be created with ``docs_url=None`` and ``redoc_url=None`` so
    these routes replace the built-in ones; ``openapi_url`` stays enabled,
    because both pages fetch the schema from it.

    Args:
        app: The FastAPI application to attach the docs to.
    """
    app.mount(
        DOCS_ASSETS_PATH,
        StaticFiles(directory=DOCS_ASSETS_DIR),
        name="docs-assets",
    )

    @app.get("/docs", include_in_schema=False)
    def swagger_ui() -> HTMLResponse:
        """Swagger UI, from vendored assets and an external bootstrap script."""
        return HTMLResponse(_SWAGGER_HTML)

    @app.get("/redoc", include_in_schema=False)
    def redoc() -> HTMLResponse:
        """
        ReDoc, from a vendored bundle, under a /redoc-scoped CSP.

        The response carries its own CSP (worker + badge allowances ReDoc
        needs); the security middleware sets its header only by `setdefault`,
        so this one is left in place and the global policy is untouched.
        """
        return HTMLResponse(
            _REDOC_HTML,
            headers={"Content-Security-Policy": REDOC_CONTENT_SECURITY_POLICY},
        )
