/**
 * Vite build configuration.
 *
 * Exported as a function rather than an object so the build can see its mode:
 * `vite build` runs in production mode and drops source maps, while a
 * development build keeps them.
 *
 * The bundle is emitted into the FastAPI package so the API serves the SPA
 * directly. That keeps the deployment to a single container with no CORS
 * configuration and no second port to expose.
 *
 * `base` matters: assets are requested from /dashboard/assets/..., so the
 * built index.html must reference them with that prefix or every asset 404s
 * once the app is served from a sub-path rather than the dev-server root.
 */
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const API_TARGET = "http://127.0.0.1:8000";

export default defineConfig(({ mode }) => ({
  plugins: [react()],
  base: "/dashboard/",
  build: {
    outDir: "../src/network_defender/api/static",
    emptyOutDir: true,
    // Not in production. A source map is the TypeScript source, and these
    // came to 3.4 MB against 630 kB of actual bundle — served to anyone who
    // opens the console of a security tool, and five times the deploy size
    // for it. Debugging happens against `vite dev`, which has maps whatever
    // this says.
    sourcemap: mode !== "production",
    // Vite emits the module-preload polyfill as an *inline* script, which the
    // API's Content-Security-Policy refuses to execute — script-src has no
    // 'unsafe-inline' on purpose. Every browser this dashboard targets
    // supports modulepreload natively, so the polyfill is dropped rather than
    // the header being weakened.
    modulePreload: { polyfill: false },
    rollupOptions: {
      output: {
        // Charting is by far the largest dependency and is only needed on the
        // overview page. Splitting it keeps the entry bundle small and lets
        // the chart chunk stay cached across deploys that only touch app code.
        manualChunks: {
          charts: ["recharts"],
          react: ["react", "react-dom", "react-router-dom"],
        },
      },
    },
  },
  server: {
    // In dev, Vite serves the SPA and forwards data calls to the running API,
    // so the frontend behaves exactly as it will in production (same origin).
    proxy: {
      "/api": { target: API_TARGET, changeOrigin: true },
      "/ws": { target: API_TARGET, ws: true, changeOrigin: true },
    },
  },
}));
