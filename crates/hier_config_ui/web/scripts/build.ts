import { mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const webDir = resolve(import.meta.dir, "..");
const distDir = resolve(webDir, "../assets/dist");
const entryPath = resolve(webDir, "src/main.ts");
const cssSrcPath = resolve(webDir, "src/studio.css");
const jsOutPath = resolve(distDir, "studio.js");
const cssOutPath = resolve(distDir, "studio.css");

mkdirSync(distDir, { recursive: true });

const t0 = performance.now();
const result = await Bun.build({
  entrypoints: [entryPath],
  outdir: distDir,
  naming: "studio.js",
  target: "browser",
  format: "iife",
  minify: true,
  sourcemap: "none",
  define: {
    "process.env.NODE_ENV": '"production"',
  },
});

if (!result.success) {
  for (const msg of result.logs) {
    console.error(msg);
  }
  process.exit(1);
}

// Keep bundled JS safe for inline <script> embedding in SSR HTML.
const tsRuntime = readFileSync(jsOutPath, "utf8");
const safeJs = tsRuntime.replaceAll("</script", "<\\/script");
writeFileSync(jsOutPath, safeJs, "utf8");

// Strip CSS block comments and blank lines while preserving declaration spacing.
const cssClean = readFileSync(cssSrcPath, "utf8")
  .replace(/\/\*[\s\S]*?\*\//g, "")
  .split("\n")
  .map((line) => line.trim())
  .filter((line) => line.length > 0)
  .join("");
writeFileSync(cssOutPath, cssClean, "utf8");

const dt = (performance.now() - t0).toFixed(1);
const jsBytes = statSync(jsOutPath).size;
const cssBytes = statSync(cssOutPath).size;
console.log(
  `Built studio.js (${(jsBytes / 1024).toFixed(1)} KB) + studio.css (${(cssBytes / 1024).toFixed(1)} KB) in ${dt} ms`,
);
