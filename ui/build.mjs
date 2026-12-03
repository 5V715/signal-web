// SPDX-License-Identifier: AGPL-3.0-only
// Post-tsc build step (node, no dependencies):
//  1. Bundles the renderer modules (build/renderer/main.js and its imports)
//     into ONE classic script, inlines it with palette.css + renderer.css into the srcdoc
//     document, computes the CSP sha256 hashes and writes them, with the
//     document, to build/renderer-bundle.js (imported by the shell).
//  2. Writes build/index-app.html (the page the service worker serves for
//     "/"): one external module script, no inline script.
//  3. Copies the shell's runtime helpers (web/verify.mjs, web/lock.mjs and the
//     vendored noble-ed25519) and writes palette.css + shell.css as shell.css next to shell.js.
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
 * The palette as served: src/palette.css (the one source: light `:root`, dark
 * `:root[data-theme="dark"]`) plus a generated copy of the dark block for documents
 * without a theme yet (the renderer before the shell's first "theme" update), so the
 * system's dark preference applies from the first frame. An explicit
 * data-theme="light" opts out. Throws if the dark block is missing.
 */
export function servedPalette(src) {
  const m = /:root\[data-theme="dark"\]\s*\{([^}]*)\}/.exec(src);
  if (!m) throw new Error("palette.css: no :root[data-theme=\"dark\"] block");
  return src + "/* GENERATED by ui/build.mjs from the dark block above: system dark before a theme is set. */\n" +
    `@media (prefers-color-scheme: dark) {\n  :root:not([data-theme="light"]) {${m[1]}}\n}\n`;
}

export const INDEX_APP = `<!doctype html>
<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <title>signal-web</title>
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
  // One palette (light and dark custom properties) for both documents.
  const palette = servedPalette(readFileSync(join(SRC, "palette.css"), "utf8"));
  const style = palette + readFileSync(join(SRC, "renderer", "renderer.css"), "utf8");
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
  writeFileSync(join(BUILD, "shell.css"), palette + readFileSync(join(SRC, "shell.css"), "utf8"));
  copyFileSync(join(WEB, "verify.mjs"), join(BUILD, "verify.mjs"));
  copyFileSync(join(WEB, "lock.mjs"), join(BUILD, "lock.mjs"));
  mkdirSync(join(BUILD, "vendor"), { recursive: true });
  for (const f of ["noble-ed25519.js", "LICENSE-noble-ed25519"]) {
    copyFileSync(join(WEB, "vendor", f), join(BUILD, "vendor", f));
  }
  console.log(`renderer: script ${script.length} B ${scriptHash}, style ${style.length} B ${styleHash}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
