// SPDX-License-Identifier: AGPL-3.0-only
// Post-tsc build step (node, no dependencies):
//  1. Bundles the renderer modules (build/renderer/main.js and its imports)
//     into ONE classic script, inlines it with palette.css + renderer.css into the srcdoc
//     document, computes the CSP sha256 hashes and writes them, with the
//     document, to build/renderer-bundle.js (imported by the shell).
//  2. Writes build/index-app.html (the page the service worker serves for
//     "/"): one external module script, no inline script.
//  3. Copies the shell's runtime helpers (web/verify.mjs, web/lock.mjs, the vendored
//     noble-ed25519 and the vendored LAME encoder voice-worklet.js imports) and writes
//     palette.css + shell.css as shell.css next to shell.js.
// The renderer "bundler" accepts only what our sources use: named imports of
// relative modules and `export` on declarations. Anything else fails the build.
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const UI = dirname(fileURLToPath(import.meta.url));
const BUILD = join(UI, "build");
const SRC = join(UI, "src");
const WEB = join(UI, "..", "web");

const IMPORT_RE = /^import\s*\{([^}]*)\}\s*from\s*"(\.{1,2}\/[^"]+\.js)";\s*$/;
const EXPORT_DECL_RE = /^export\s+((?:async\s+)?function\*?|class|const|let|var)\s+([A-Za-z_$][\w$]*)/;

/** Bundle an ES module graph (our restricted subset) into one classic script. */
export function bundle(entryPath, { call } = {}) {
  const order = [];
  const ids = new Map();
  const visit = (path, stack) => {
    if (ids.has(path)) return;
    if (stack.includes(path)) throw new Error(`import cycle: ${[...stack, path].join(" -> ")}`);
    const src = readFileSync(path, "utf8");
    const deps = [];
    const out = [];
    const exportsList = [];
    for (const line of src.split("\n")) {
      const im = line.match(IMPORT_RE);
      if (im) {
        const dep = resolve(dirname(path), im[2]);
        deps.push(dep);
        const names = im[1].split(",").map((s) => s.trim()).filter(Boolean).map((s) => {
          const m = s.match(/^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$/);
          if (!m) throw new Error(`${path}: unsupported import specifier ${JSON.stringify(s)}`);
          return m[2] ? `${m[1]}: ${m[2]}` : m[1];
        });
        out.push({ dep, names });
        continue;
      }
      const ex = line.match(EXPORT_DECL_RE);
      if (ex) {
        exportsList.push(ex[2]);
        out.push(line.replace(/^export\s+/, ""));
        continue;
      }
      if (/^\s*(import|export)\b/.test(line)) throw new Error(`${path}: unsupported module syntax: ${line}`);
      out.push(line);
    }
    if (/\bimport\s*\(|\bimport\.meta\b/.test(src)) throw new Error(`${path}: dynamic import / import.meta not allowed`);
    for (const d of deps) visit(d, [...stack, path]);
    ids.set(path, `__m${ids.size}`);
    order.push({ path, out, exportsList });
  };
  visit(resolve(entryPath), []);
  const parts = ['"use strict";', "(() => {"];
  for (const { path, out, exportsList } of order) {
    parts.push(`// ${relative(BUILD, path)}`);
    parts.push(`const ${ids.get(path)} = (() => {`);
    for (const l of out) {
      if (typeof l === "string") parts.push(l);
      else parts.push(`const { ${l.names.join(", ")} } = ${ids.get(l.dep)};`);
    }
    parts.push(`return { ${exportsList.join(", ")} };`);
    parts.push("})();");
  }
  if (call) parts.push(`${ids.get(resolve(entryPath))}.${call};`);
  parts.push("})();");
  return parts.join("\n") + "\n";
}

export const sha256Source = (s) => "'sha256-" + createHash("sha256").update(s, "utf8").digest("base64") + "'";

/** The renderer document. CSP meta first; style in head; the script last in body. */
export function rendererDocument(script, style) {
  if (/<\/script|<!--|<script/i.test(script)) throw new Error("renderer script contains an HTML-significant sequence");
  if (/<\/style/i.test(style)) throw new Error("renderer style contains </style");
  const scriptHash = sha256Source(script);
  const styleHash = sha256Source(style);
  const csp = [
    "default-src 'none'",
    `script-src ${scriptHash}`,
    `style-src ${styleHash}`,
    "img-src blob:",
    // Received audio plays from a blob: URL of bytes the renderer already holds (voice notes).
    "media-src blob:",
    "connect-src 'none'",
    "form-action 'none'",
    "base-uri 'none'",
    "require-trusted-types-for 'script'",
    "trusted-types 'none'",
    "webrtc 'block'",
  ].join("; ");
  const doc = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
    `<meta http-equiv="Content-Security-Policy" content="${csp}">` +
    "<meta http-equiv=\"x-dns-prefetch-control\" content=\"off\">" +
    "<meta name=\"referrer\" content=\"no-referrer\">" +
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">" +
    `<style>${style}</style></head><body><script>${script}</script></body></html>`;
  return { doc, scriptHash, styleHash, csp };
}

/**
 * The palette as served: src/palette.css as written (the one source: dark on plain
 * `:root`, light under `:root[data-theme="light"]`). Nothing is generated: documents
 * without data-theme are dark from the first frame, and no system preference is read.
 * Throws if the default block is not dark or the file reads `prefers-color-scheme`.
 */
export function servedPalette(src) {
  if (!/(^|\})\s*:root\s*\{\s*color-scheme:\s*dark;/.test(src.replace(/\/\*[\s\S]*?\*\//g, ""))) {
    throw new Error("palette.css: the default :root block must be dark");
  }
  if (/prefers-color-scheme/.test(src)) throw new Error("palette.css: prefers-color-scheme is not read");
  return src;
}

export const INDEX_APP = `<!doctype html>
<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover, interactive-widget=resizes-content">
  <meta name="referrer" content="no-referrer">
  <meta name="theme-color" content="#121417">
  <title>signal-web</title>
  <link rel="manifest" href="/manifest.webmanifest">
  <link rel="stylesheet" href="./shell.css">
  <script type="module" src="./shell.js"></script>
</head>
<body></body>
</html>
`;

function main() {
  const entry = join(BUILD, "renderer", "main.js");
  if (!existsSync(entry)) throw new Error("run tsc first (build/renderer/main.js missing)");
  const script = bundle(entry, { call: "startRenderer(window, document)" });
  // One palette (dark by default, light by attribute) for both documents.
  const palette = servedPalette(readFileSync(join(SRC, "palette.css"), "utf8"));
  // The loading indicators' rules are shared too (src/loading.ts builds them in both documents).
  const loading = readFileSync(join(SRC, "loading.css"), "utf8");
  const style = palette + loading + readFileSync(join(SRC, "renderer", "renderer.css"), "utf8");
  const { doc, scriptHash, styleHash } = rendererDocument(script, style);
  writeFileSync(join(BUILD, "renderer-bundle.js"),
    "// SPDX-License-Identifier: AGPL-3.0-only\n// GENERATED by ui/build.mjs — do not edit.\n" +
    `export const RENDERER_SRCDOC = ${JSON.stringify(doc)};\n` +
    `export const RENDERER_SCRIPT_HASH = ${JSON.stringify(scriptHash)};\n` +
    `export const RENDERER_STYLE_HASH = ${JSON.stringify(styleHash)};\n`);
  // For the bundle step (Task 16): srcdoc documents inherit the shell's CSP,
  // so the shell's script-src/style-src must also allow these hashes.
  writeFileSync(join(BUILD, "renderer-csp.json"),
    JSON.stringify({ scriptHash, styleHash, trustedTypesPolicy: "signal-web-srcdoc" }, null, 2) + "\n");
  writeFileSync(join(BUILD, "index-app.html"), INDEX_APP);
  writeFileSync(join(BUILD, "shell.css"), palette + loading + readFileSync(join(SRC, "shell.css"), "utf8"));
  copyFileSync(join(WEB, "verify.mjs"), join(BUILD, "verify.mjs"));
  copyFileSync(join(WEB, "lock.mjs"), join(BUILD, "lock.mjs"));
  mkdirSync(join(BUILD, "vendor"), { recursive: true });
  for (const f of ["noble-ed25519.js", "LICENSE-noble-ed25519"]) {
    copyFileSync(join(WEB, "vendor", f), join(BUILD, "vendor", f));
  }
  // Desktop's @signalapp/lame, unmodified (web/vendor/README.md): build/voice-worklet.js imports it.
  mkdirSync(join(BUILD, "vendor", "lame"), { recursive: true });
  for (const f of ["index.mjs", "wrapper.mjs", "LICENSE", "acknowledgments.md"]) {
    copyFileSync(join(WEB, "vendor", "lame", f), join(BUILD, "vendor", "lame", f));
  }
  console.log(`renderer: script ${script.length} B ${scriptHash}, style ${style.length} B ${styleHash}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
