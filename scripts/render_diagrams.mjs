/**
 * Render the documentation's diagrams, and check that every one of them parses.
 *
 * Usage:  node scripts/render_diagrams.mjs [--check]
 *
 * Two jobs, because they are the same job:
 *
 *   1. Each `docs/diagrams/*.mmd` is rendered to `docs/images/<name>.svg`,
 *      which is what the README and the architecture document embed. The SVG
 *      is generated — edit the `.mmd`.
 *   2. Every fenced ```mermaid block in README.md and docs/*.md is rendered
 *      too, into a scratch directory nobody keeps. Nothing wants those files;
 *      the point is that mermaid refuses to render a diagram it cannot parse,
 *      so rendering them is the check. ARCHITECTURE.md has claimed since it
 *      was written that its diagrams are checked with mermaid-cli. Until this
 *      script it was checked by someone remembering to.
 *
 * A failed parse is an error box on GitHub, and nobody reads the source of a
 * document to find out whether the picture arrived.
 *
 * `--check` renders everything to a scratch directory and writes nothing into
 * the repository, which is what CI runs. It deliberately does not compare the
 * result against the committed SVG: text metrics differ between machines, so
 * two correct renders of the same source are not the same bytes. Staleness is
 * caught instead by the digest the renderer stamps into each SVG, which
 * `tests/unit/architecture/test_diagrams.py` checks without a browser.
 *
 * Environment:
 *   MMDC    path to mermaid-cli's cli.js. Default: fetched with `npx`.
 *   CHROME  path to a Chromium-family browser. Default: puppeteer's own.
 */
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SOURCES = join(ROOT, "docs", "diagrams");
const IMAGES = join(ROOT, "docs", "images");

/** Theme and layout, held here so a render does not depend on the machine. */
const CONFIG = join(SOURCES, "mermaid.json");

/** Pinned: a diagram that renders here must render the same way in CI. */
const CLI_PACKAGE = "@mermaid-js/mermaid-cli@12.2.0";

/** Markdown whose fenced mermaid blocks are parse-checked. */
const CHECKED_MARKDOWN = ["README.md", "docs"];

const CHECK_ONLY = process.argv.includes("--check");

const scratch = mkdtempSync(join(tmpdir(), "nd-diagrams-"));

/** Return the argv that runs mermaid-cli, however it was made available. */
function renderer() {
  const local = process.env.MMDC;
  if (local) return ["node", [local]];
  return ["npx", ["--yes", CLI_PACKAGE]];
}

/** Return the puppeteer arguments, honouring an externally supplied browser. */
function browserArgs() {
  const args = ["--no-sandbox", "--disable-dev-shm-usage"];
  const config = { args };
  if (process.env.CHROME) config.executablePath = process.env.CHROME;
  const path = join(scratch, "puppeteer.json");
  writeFileSync(path, JSON.stringify(config));
  return ["-p", path];
}

/** Run mermaid-cli once, letting its own output through on failure. */
function render(input, output) {
  const [command, prefix] = renderer();
  const args = ["-i", input, "-o", output, "-c", CONFIG, "--no-font-embed", "-q", ...BROWSER];
  execFileSync(command, [...prefix, ...args], {
    cwd: ROOT,
    stdio: ["ignore", "inherit", "inherit"],
    shell: process.platform === "win32",
  });
}

/** Return every markdown file whose mermaid blocks should parse. */
function markdownFiles() {
  const files = [];
  for (const entry of CHECKED_MARKDOWN) {
    const path = join(ROOT, entry);
    if (entry.endsWith(".md")) files.push(path);
    else files.push(...readdirSync(path).filter((n) => n.endsWith(".md")).map((n) => join(path, n)));
  }
  return files.filter((path) => readFileSync(path, "utf8").includes("```mermaid"));
}

/**
 * Stamp the source's digest into the rendered SVG.
 *
 * Without it, "is this picture the current one?" needs a browser to answer,
 * so nothing in the test suite could ask. With it, a test that never renders
 * anything still catches an edited diagram whose SVG was not regenerated.
 */
function stamp(source, svg) {
  // Newlines are normalised first. The repository checks out LF
  // (.gitattributes), but an editor or a script on Windows can leave CRLF in
  // the working tree, and hashing raw bytes then stamps a digest that only
  // that machine reproduces — green locally, red in CI, for no real change.
  const text = readFileSync(source, "utf8").replace(/\r\n/g, "\n");
  const digest = createHash("sha256").update(text, "utf8").digest("hex");
  const body = readFileSync(svg, "utf8").replace(/\n<!-- source-sha256: [0-9a-f]{64} -->\n?$/, "");
  writeFileSync(svg, `${body}\n<!-- source-sha256: ${digest} -->\n`);
  return digest;
}

const BROWSER = browserArgs();

try {
  mkdirSync(IMAGES, { recursive: true });
  const diagrams = readdirSync(SOURCES).filter((name) => name.endsWith(".mmd")).sort();
  for (const name of diagrams) {
    const source = join(SOURCES, name);
    const stem = name.slice(0, -4);
    if (CHECK_ONLY) {
      render(source, join(scratch, `${stem}.svg`));
      console.log(`checked   docs/diagrams/${name}`);
      continue;
    }
    const svg = join(IMAGES, `${stem}.svg`);
    render(source, svg);
    console.log(`rendered  docs/images/${stem}.svg  (${stamp(source, svg).slice(0, 12)})`);
  }

  for (const path of markdownFiles()) {
    const name = path.slice(ROOT.length + 1).replace(/[\\/]/g, "-");
    render(path, join(scratch, name));
    console.log(`checked   ${path.slice(ROOT.length + 1)}`);
  }
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
