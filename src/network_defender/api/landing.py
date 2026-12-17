"""
A landing page at ``/``.

The root path mapped to nothing, so a browser pointed at the host got the
API's JSON 404 -- correct for an API client, unwelcoming for a person. This
serves a small page that says what the service is and links to the parts of it
worth opening: the dashboard, the API docs, the health endpoint.

Static HTML with an inline ``<style>`` only -- allowed by the CSP's
``style-src 'unsafe-inline'`` -- and no inline script and no external asset, so
it renders under the same strict policy as everything else, offline, with
nothing to fetch.
"""

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from network_defender.constants import PROJECT_VERSION

_LINKS = (
    ("Dashboard", "/dashboard", "Live alerts, counters and the SOC view."),
    ("API docs", "/docs", "Swagger UI — explore and call the REST API."),
    ("Health", "/api/v1/health", "Component status and the database revision."),
)

_CARDS = "".join(
    f'<a class="card" href="{href}"><h2>{title}</h2><p>{blurb}</p></a>'
    for title, href, blurb in _LINKS
)

_LANDING_HTML = f"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Network Defender</title>
    <style>
      :root {{ color-scheme: dark; }}
      * {{ box-sizing: border-box; }}
      body {{
        margin: 0; min-height: 100vh;
        display: flex; flex-direction: column; align-items: center; justify-content: center;
        gap: 2rem; padding: 2rem 16px;
        font: 16px/1.5 system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
        background: radial-gradient(1200px 600px at 50% -10%, #15233b 0%, #0b1120 60%);
        color: #e5e9f0;
      }}
      header {{ text-align: center; max-width: 42rem; }}
      .mark {{
        display: inline-block; font-size: .8rem; letter-spacing: .18em; text-transform: uppercase;
        color: #7dd3fc; border: 1px solid #1e3a5f; border-radius: 999px; padding: .3rem .8rem;
      }}
      h1 {{ margin: 1rem 0 .5rem; font-size: clamp(2rem, 6vw, 3rem); }}
      header p {{ margin: 0; color: #9fb0c9; }}
      .cards {{
        display: grid; gap: 1rem; width: 100%; max-width: 54rem;
        grid-template-columns: repeat(auto-fit, minmax(15rem, 1fr));
      }}
      .card {{
        display: block; text-decoration: none; color: inherit;
        background: #111a2e; border: 1px solid #1e2b45; border-radius: 14px; padding: 1.25rem;
        transition: border-color .15s, transform .15s, background .15s;
      }}
      .card:hover {{ border-color: #38bdf8; background: #15213a; transform: translateY(-2px); }}
      .card h2 {{ margin: 0 0 .35rem; font-size: 1.15rem; color: #7dd3fc; }}
      .card p {{ margin: 0; color: #9fb0c9; font-size: .95rem; }}
      footer {{ color: #5c6b85; font-size: .85rem; }}
      a.quiet {{ color: #7dd3fc; text-decoration: none; }}
    </style>
  </head>
  <body>
    <header>
      <span class="mark">Network Intrusion Detection</span>
      <h1>Network Defender</h1>
      <p>Passive packet capture, thirteen behavioural detectors and a signature
         engine, threat-intelligence enrichment, and a live dashboard.</p>
    </header>
    <main class="cards">{_CARDS}</main>
    <footer>v{PROJECT_VERSION} · <a class="quiet" href="/docs">REST API</a></footer>
  </body>
</html>"""


def mount_landing(app: FastAPI) -> None:
    """
    Serve the landing page at ``/``.

    Args:
        app: The FastAPI application to attach the route to.
    """

    @app.get("/", include_in_schema=False)
    def landing() -> HTMLResponse:
        """A human-facing front page, linking to the dashboard, docs and health."""
        return HTMLResponse(_LANDING_HTML)
