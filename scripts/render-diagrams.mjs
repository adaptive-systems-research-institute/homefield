// Export each SVG in docs/diagrams to light and dark PNGs at twice its size.
// Needs Node.js with Playwright and its Chromium: node scripts/render-diagrams.mjs
import { createRequire } from "node:module";
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
const { chromium } = createRequire(import.meta.url)("playwright");

const dir = resolve(process.argv[2] ?? "docs/diagrams");
const browser = await chromium.launch();
for (const colorScheme of ["light", "dark"]) {
  const page = await browser.newPage({ colorScheme, deviceScaleFactor: 2 });
  for (const file of readdirSync(dir).filter((name) => name.endsWith(".svg"))) {
    const svg = readFileSync(join(dir, file), "utf8");
    await page.setContent(`<style>body{margin:0}svg{display:block}</style>${svg}`);
    const path = join(dir, file.replace(/\.svg$/, `-${colorScheme}.png`));
    await page.locator("svg").screenshot({ path });
  }
}
await browser.close();
