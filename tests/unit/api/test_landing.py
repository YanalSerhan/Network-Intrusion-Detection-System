"""
The root path serves a human landing page, not the API's JSON 404.

A browser pointed at the host used to get `{"error": ...}`; now it gets a page
that names the service and links into it. These pin that it is served, links to
the three places worth opening, and stays within the strict CSP (no inline
script, no external asset).
"""

from fastapi.testclient import TestClient

from network_defender.api.security_headers import CONTENT_SECURITY_POLICY


def test_root_serves_html_not_the_api_404(client: TestClient) -> None:
    response = client.get("/")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Network Defender" in response.text


def test_the_landing_links_into_the_app(client: TestClient) -> None:
    body = client.get("/").text

    for destination in ('href="/dashboard"', 'href="/docs"', 'href="/api/v1/health"'):
        assert destination in body, destination


def test_the_landing_needs_no_inline_script_or_external_asset(client: TestClient) -> None:
    """It must render under the same CSP as everything else, so no exceptions."""
    body = client.get("/").text

    assert "<script" not in body
    assert "http://" not in body and "https://" not in body
    assert client.get("/").headers["content-security-policy"] == CONTENT_SECURITY_POLICY
