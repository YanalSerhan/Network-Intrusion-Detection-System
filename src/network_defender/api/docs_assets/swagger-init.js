// Bootstraps Swagger UI from an external file rather than an inline <script>,
// so the page needs no 'unsafe-inline' in the Content-Security-Policy. Uses
// only the apis preset and BaseLayout, which live in swagger-ui-bundle.js, so
// no standalone-preset file is required.
window.addEventListener("load", function () {
  window.ui = SwaggerUIBundle({
    url: "/openapi.json",
    dom_id: "#swagger-ui",
    presets: [SwaggerUIBundle.presets.apis],
    layout: "BaseLayout",
    deepLinking: true,
  });
});
