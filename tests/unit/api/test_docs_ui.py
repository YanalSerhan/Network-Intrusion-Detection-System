"""
The API docs must render under the strict CSP, from this origin only.

FastAPI's built-in /docs loads Swagger UI from a CDN with an inline bootstrap
script, both of which the security policy blocks -- so the page was blank. The
self-hosted replacement has to keep three properties, and a regression in any
of them puts the blank page back: no CDN, no inline script, and the assets
actually served from this origin. A browser-level render check lives in the
integration suite; these assert the contract without a browser.
"""

from fastapi.testclient import TestClient

from network_defender.api.security_headers import CONTENT_SECURITY_POLICY

VENDORED_ASSETS = [
    "/docs-assets/swagger-ui.css",
    "/docs-assets/swagger-ui-bundle.js",
    "/docs-assets/swagger-init.js",
    "/docs-assets/redoc.standalone.js",
]


def _inline_script_with_code(html: str) -> bool:
    """
    Return whether the HTML has a `<script>` with code in its body.

    A tag with a `src` and an empty body is fine; one with code between the
    tags is exactly what the CSP forbids.

    Args:
        html: The page body.

    Returns:
        True if any inline script carries code.
    """
    for fragment in html.split("<script")[1:]:
        opening, _, rest = fragment.partition(">")
        if "src=" in opening:
            continue
        if rest.split("</script>")[0].strip():
            return True
    return False


def test_swagger_page_is_self_hosted(client: TestClient) -> None:
    body = client.get("/docs").text

    assert "jsdelivr" not in body and "cdn." not in body and "unpkg" not in body
    assert "/docs-assets/" in body
    assert not _inline_script_with_code(body)


def test_redoc_page_is_self_hosted(client: TestClient) -> None:
    body = client.get("/redoc").text

    assert "/docs-assets/redoc.standalone.js" in body
    assert not _inline_script_with_code(body)


def test_every_vendored_asset_is_served(client: TestClient) -> None:
    """A referenced asset that 404s is a blank page in a browser."""
    for asset in VENDORED_ASSETS:
        response = client.get(asset)
        assert response.status_code == 200, asset
        assert response.content, f"{asset} is empty"


def test_swagger_keeps_the_pristine_global_csp(client: TestClient) -> None:
    """Swagger needs no exception; /docs must carry the unmodified policy."""
    assert client.get("/docs").headers["content-security-policy"] == CONTENT_SECURITY_POLICY


def test_redoc_exception_is_scoped_to_redoc(client: TestClient) -> None:
    """
    /redoc may widen the policy for its worker and badge, but only there.

    The widening must not leak onto another route, or the application's own
    hardening is quietly loosened.
    """
    redoc_csp = client.get("/redoc").headers["content-security-policy"]
    assert "worker-src 'self' blob:" in redoc_csp
    assert "cdn.redoc.ly" in redoc_csp

    # A data route keeps the strict policy.
    assert (
        client.get("/api/v1/health").headers["content-security-policy"] == CONTENT_SECURITY_POLICY
    )


def test_openapi_schema_still_served(client: TestClient) -> None:
    """Both pages fetch /openapi.json; disabling the built-in docs must not disable it."""
    schema = client.get("/openapi.json").json()

    assert schema["info"]["title"]
    assert "/api/v1/health" in schema["paths"]
