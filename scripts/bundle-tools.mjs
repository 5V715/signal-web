// SPDX-License-Identifier: AGPL-3.0-only
// Helpers for scripts/bundle.sh (node, no dependencies):
//   node scripts/bundle-tools.mjs headers <ui/build/renderer-csp.json> <out/.headers.json>
//   node scripts/bundle-tools.mjs inject-key <out/sw.js> <keys/release.pub>
//   node scripts/bundle-tools.mjs check-imports <out-dir>
import { readFileSync, readdirSync, statSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** Trusted Types policy names created by the shipped code. */
export const TT_SRCDOC_POLICY = "signal-web-srcdoc"; // ui/src/renderer-frame.ts (renderer srcdoc)
export const TT_SCRIPT_URL_POLICY = "signal-web-script-url"; // ui/src/script-url.ts (Worker, worklet), web/bootstrap.js (register)

const HASH_SOURCE = /^'sha256-[A-Za-z0-9+/]{43}='$/;

/**
 * The signed response headers of the whole app (served by the service worker
 * from the manifest, and by the relay on first load / for sw.js).
 * `csp` is ui/build/renderer-csp.json: the renderer srcdoc document inherits
 * this policy, so its inline script and style hashes must be allowed here.
 */
export function buildHeaders(csp) {
  const { scriptHash, styleHash, trustedTypesPolicy } = csp ?? {};
  if (!HASH_SOURCE.test(scriptHash ?? "")) throw new Error(`bad renderer scriptHash ${JSON.stringify(scriptHash)}`);
  if (!HASH_SOURCE.test(styleHash ?? "")) throw new Error(`bad renderer styleHash ${JSON.stringify(styleHash)}`);
  if (trustedTypesPolicy !== TT_SRCDOC_POLICY) {
    throw new Error(`unexpected Trusted Types policy ${JSON.stringify(trustedTypesPolicy)}`);
  }
  const contentSecurityPolicy = [
    "default-src 'none'",
    `script-src 'self' 'wasm-unsafe-eval' ${scriptHash}`,
    `style-src 'self' ${styleHash}`,
    "img-src 'self' blob:",
    // Audio plays from blob: URLs only: the shell's voice-note preview, and the renderer's
    // player (a srcdoc document, so it is bound by this policy as well as its own).
    "media-src blob:",
    // The installable app's manifest (a signed bundle file, /manifest.webmanifest).
    "manifest-src 'self'",
    // 'self' also matches ws:/wss: to the same host (CSP Level 3): the relay tunnel.
    "connect-src 'self'",
    "worker-src 'self'",
    "frame-src 'none'",
    "child-src 'none'",
    "form-action 'none'",
    "base-uri 'none'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "require-trusted-types-for 'script'",
    `trusted-types ${TT_SRCDOC_POLICY} ${TT_SCRIPT_URL_POLICY}`,
    "webrtc 'block'",
  ].join("; ");
  const permissionsPolicy = [
    "accelerometer", "ambient-light-sensor", "attribution-reporting", "autoplay", "bluetooth",
    "browsing-topics", "camera", "display-capture", "encrypted-media", "geolocation", "gyroscope", "hid",
    "identity-credentials-get", "idle-detection", "interest-cohort", "local-fonts", "magnetometer",
    "microphone", "midi", "otp-credentials", "payment", "picture-in-picture", "publickey-credentials-create",
    "publickey-credentials-get", "screen-wake-lock", "serial", "storage-access", "usb", "window-management",
    "xr-spatial-tracking",
  // Only the microphone, and only for the top document (the shell records voice notes; the
  // renderer iframe also has allow="microphone 'none'"). Everything else stays off.
  ].map((f) => (f === "microphone" ? `${f}=(self)` : `${f}=()`)).join(", ");
  return {
    "Content-Security-Policy": contentSecurityPolicy,
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": permissionsPolicy,
    "Referrer-Policy": "no-referrer",
    // The relay ignores this one (it always sets it itself); the service worker serves it.
    "X-Content-Type-Options": "nosniff",
  };
}

const KEY_LINE = /^const RELEASE_PUBLIC_KEY_B64 = "([^"\n]*)";$/gm;
export const PLACEHOLDER = "__RELEASE_PUBLIC_KEY__";

/** Replace only the pinned-key line of the generated sw.js. */
export function injectKey(swSource, pubBytes) {
  if (!(pubBytes instanceof Uint8Array) || pubBytes.length !== 32) {
    throw new Error(`release public key must be exactly 32 bytes (got ${pubBytes?.length})`);
  }
  const hits = [...swSource.matchAll(KEY_LINE)];
  if (hits.length !== 1) throw new Error(`expected exactly one RELEASE_PUBLIC_KEY_B64 line in sw.js, found ${hits.length}`);
  if (hits[0][1] !== PLACEHOLDER) throw new Error("sw.js key line does not hold the placeholder (already injected?)");
  const b64 = Buffer.from(pubBytes).toString("base64");
  const out = swSource.replace(KEY_LINE, `const RELEASE_PUBLIC_KEY_B64 = "${b64}";`);
  const after = [...out.matchAll(KEY_LINE)];
  if (after.length !== 1 || after[0][1] !== b64) throw new Error("key injection failed");
  return out;
}

const IMPORT_RES = [
  /^\s*(?:import|export)\b[^"'\n]*?\bfrom\s*["']([^"']+)["']/gm,
  /^\s*\}\s*from\s*["']([^"']+)["']/gm,
  /^\s*import\s*["']([^"']+)["']/gm,
  /new URL\(\s*["']([^"']+)["']\s*,\s*import\.meta\.url\s*\)/g,
];

/**
 * Every static import and `new URL(x, import.meta.url)` in the shipped scripts
 * must be relative and resolve to a file inside the bundle. Returns problems.
 */
export function checkImports(root) {
  const files = [];
  const walk = (d) => {
    for (const f of readdirSync(d)) {
      const p = join(d, f);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.m?js$/.test(f)) files.push(p);
    }
  };
  walk(root);
  const problems = [];
  for (const f of files) {
    const rel = relative(root, f);
    if (rel === "sw.js") continue; // classic script, no imports (web/test checks it)
    // Block comments are dropped first (noble's JSDoc shows an npm import).
    const src = readFileSync(f, "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
    for (const re of IMPORT_RES) {
      for (const m of src.matchAll(re)) {
        const spec = m[1];
        if (/^[a-z][a-z0-9+.-]*:/i.test(spec)) { problems.push(`${rel}: absolute URL ${spec}`); continue; }
        const target = spec.startsWith("/") ? join(root, spec) : resolve(dirname(f), spec);
        if (!target.startsWith(resolve(root) + "/")) { problems.push(`${rel}: ${spec} leaves the bundle`); continue; }
        if (!spec.startsWith("./") && !spec.startsWith("../") && !spec.startsWith("/") && !re.source.startsWith("new URL")) {
          problems.push(`${rel}: bare specifier ${spec}`);
          continue;
        }
        if (!existsSync(target)) problems.push(`${rel}: ${spec} -> missing ${relative(root, target)}`);
      }
    }
  }
  return problems;
}

function main(argv) {
  const [cmd, a, b] = argv;
  if (cmd === "headers" && a && b) {
    const headers = buildHeaders(JSON.parse(readFileSync(a, "utf8")));
    writeFileSync(b, JSON.stringify(headers, null, 2) + "\n");
  } else if (cmd === "inject-key" && a && b) {
    writeFileSync(a, injectKey(readFileSync(a, "utf8"), new Uint8Array(readFileSync(b))));
  } else if (cmd === "check-imports" && a) {
    const problems = checkImports(a);
    if (problems.length) throw new Error("unresolved imports in bundle:\n  " + problems.join("\n  "));
  } else {
    throw new Error("usage: bundle-tools.mjs headers <renderer-csp.json> <out> | inject-key <sw.js> <pub> | check-imports <dir>");
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main(process.argv.slice(2));
  } catch (e) {
    console.error(`bundle-tools: ${e.message}`);
    process.exit(1);
  }
}
