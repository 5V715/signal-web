// SPDX-License-Identifier: AGPL-3.0-only
// Smoke test of a running signal-web relay in its published configuration
// (CI job image-smoke runs it against the container; it works against any
// relay started with RELAY_ALLOWED_ORIGINS=<origin>):
//
//   node scripts/image-smoke.mjs --base http://127.0.0.1:8080 --dist dist \
//        --pub keys/release.pub --origin https://signal.example [--channel ci-ephemeral]
//
// It checks, over HTTP, what a browser and a vault app get:
//  - the page and the signed headers (CSP, COOP/COEP, nosniff, ...),
//  - every file of the signed manifest, byte for byte, and the manifest's
//    signature, verified with the service worker's own code (web/verify.mjs)
//    against the key pinned in the served sw.js,
//  - the installable app's manifest and icons, signed and with their content types,
//  - br / gzip / identity representations (decoded, each equals the signed
//    file), ETag + 304, Vary, and no sibling served under its own name,
//  - no dotfiles or traversal, GET/HEAD only,
//  - the relay: /healthz, the Origin allowlist on /tunnel and /mailbox (a
//    foreign or missing Origin is refused, the SSRF guard refuses an unlisted
//    destination without dialling it) and a real two-party /mailbox exchange
//    between a browser (listed Origin) and a native vault (no Origin).
// Nothing is printed but check names and status codes; exit status 1 on failure.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { brotliDecompressSync, gunzipSync } from "node:zlib";
import net from "node:net";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { checkFile, parseManifest, verifyManifest } from "../web/verify.mjs";

const { values: a } = parseArgs({
  options: {
    base: { type: "string" },
    dist: { type: "string" },
    pub: { type: "string" },
    origin: { type: "string" },
    foreign: { type: "string", default: "https://evil.example" },
    channel: { type: "string", default: "release" },
  },
});
for (const k of ["base", "dist", "pub", "origin"]) if (!a[k]) throw new Error(`--${k} is required`);
const base = new URL(a.base);
const dist = a.dist;
const pub = new Uint8Array(readFileSync(a.pub));
const signedHeaders = JSON.parse(readFileSync(join(dist, ".headers.json"), "utf8"));

let failed = 0;
async function check(name, fn) {
  try {
    await fn();
    console.log(`ok   ${name}`);
  } catch (e) {
    failed++;
    console.log(`FAIL ${name}: ${e.message}`);
  }
}
const eq = (got, want, what) => {
  if (got !== want) throw new Error(`${what}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
};
const get = (path, init) => fetch(new URL(path, base), { redirect: "manual", ...init });
const bytes = async (r) => new Uint8Array(await r.arrayBuffer());

// --- raw HTTP / WebSocket (fetch cannot set Origin or send odd paths) -----------
function rawRequest(lines) {
  return new Promise((resolve, reject) => {
    const s = net.connect(Number(base.port), base.hostname);
    s.setTimeout(5000, () => reject(new Error("timeout")));
    let buf = Buffer.alloc(0);
    const on = (d) => {
      buf = Buffer.concat([buf, d]);
      const end = buf.indexOf("\r\n\r\n");
      if (end < 0) return;
      s.off("data", on);
      s.setTimeout(0);
      resolve({ status: Number(buf.toString("latin1", 9, 12)), socket: s, rest: buf.subarray(end + 4) });
    };
    s.on("data", on);
    s.on("error", reject);
    s.write(lines.join("\r\n") + "\r\n\r\n");
  });
}
async function upgrade(path, origin) {
  return rawRequest([
    `GET ${path} HTTP/1.1`,
    `Host: ${base.host}`,
    "Connection: Upgrade",
    "Upgrade: websocket",
    "Sec-WebSocket-Version: 13",
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
    ...(origin ? [`Origin: ${origin}`] : []),
  ]);
}
function sendBinary(socket, payload) {
  const mask = Buffer.from([1, 2, 3, 4]);
  const body = Buffer.from(payload).map((b, i) => b ^ mask[i % 4]);
  socket.write(Buffer.concat([Buffer.from([0x82, 0x80 | payload.length]), mask, body]));
}
function readBinary(socket, first) {
  return new Promise((resolve, reject) => {
    let buf = first;
    const t = setTimeout(() => reject(new Error("no frame within 5 s")), 5000);
    const take = () => {
      if (buf.length >= 2 && buf.length >= 2 + (buf[1] & 0x7f)) {
        clearTimeout(t);
        socket.off("data", on);
        eq(buf[0], 0x82, "frame header (binary, FIN)");
        resolve(buf.subarray(2, 2 + (buf[1] & 0x7f)));
      }
    };
    const on = (d) => {
      buf = Buffer.concat([buf, d]);
      take();
    };
    socket.on("data", on);
    take();
  });
}

// --- the page -------------------------------------------------------------------
await check("GET / is the signed index.html with the signed headers", async () => {
  const r = await get("/");
  eq(r.status, 200, "status");
  eq(r.headers.get("content-type"), "text/html; charset=utf-8", "content-type");
  eq(Buffer.from(await bytes(r)).equals(readFileSync(join(dist, "index.html"))), true, "body equals dist/index.html");
  for (const [k, v] of Object.entries(signedHeaders)) {
    if (["content-type", "content-length", "cache-control", "x-content-type-options"].includes(k.toLowerCase())) continue;
    eq(r.headers.get(k), v, `header ${k}`);
  }
  eq(r.headers.get("x-content-type-options"), "nosniff", "x-content-type-options");
  eq(r.headers.get("cache-control"), "no-cache", "cache-control");
  eq(r.headers.get("referrer-policy"), "no-referrer", "referrer-policy");
  const csp = r.headers.get("content-security-policy");
  for (const d of ["default-src 'none'", "frame-ancestors 'none'", "connect-src 'self'", "require-trusted-types-for 'script'"]) {
    if (!csp.split("; ").includes(d)) throw new Error(`CSP lacks ${d}`);
  }
  eq(r.headers.get("cross-origin-opener-policy"), "same-origin", "COOP");
  eq(r.headers.get("cross-origin-embedder-policy"), "require-corp", "COEP");
});

let manifest;
await check("manifest.sig verifies over manifest.json with the key pinned in sw.js", async () => {
  const mj = await bytes(await get("/manifest.json"));
  const sig = await bytes(await get("/manifest.sig"));
  eq(await verifyManifest(mj, sig, pub), true, "signature");
  manifest = parseManifest(mj);
  eq(manifest.channel, a.channel, "manifest channel");
  eq(manifest.signer, createHash("sha256").update(pub).digest("hex"), "manifest signer fingerprint");
  eq(manifest.version === 0, a.channel === "ci-ephemeral", "version 0 only on the CI channel");
  const sw = new TextDecoder().decode(await bytes(await get("/sw.js")));
  const m = /^const RELEASE_PUBLIC_KEY_B64 = "([^"\n]*)";$/m.exec(sw);
  eq(m?.[1], Buffer.from(pub).toString("base64"), "sw.js pinned key");
  eq(JSON.stringify(manifest.headers), JSON.stringify(signedHeaders), "manifest headers equal .headers.json");
});

await check("every manifest file is served byte for byte", async () => {
  const paths = Object.keys(manifest.files);
  if (paths.length < 10) throw new Error(`only ${paths.length} files in the manifest`);
  for (const p of paths) {
    const r = await get(`/${p}`);
    eq(r.status, 200, `status of /${p}`);
    eq(await checkFile(p, await bytes(r), manifest), true, `hash of /${p}`);
    if (p.endsWith(".wasm")) eq(r.headers.get("content-type"), "application/wasm", `content-type of /${p}`);
    if (p.endsWith(".js")) eq(r.headers.get("content-type"), "text/javascript; charset=utf-8", `content-type of /${p}`);
  }
});

await check("pwa_files_have_their_content_types", async () => {
  for (const [p, want] of [["manifest.webmanifest", "application/manifest+json"], ["icons/icon-192.png", "image/png"],
    ["icons/icon-512.png", "image/png"], ["icons/icon-maskable-512.png", "image/png"]]) {
    if (!Object.hasOwn(manifest.files, p)) throw new Error(`/${p} is not a signed bundle file`);
    const r = await get(`/${p}`);
    eq(r.status, 200, `status of /${p}`);
    eq(r.headers.get("content-type"), want, `content-type of /${p}`);
    eq(await checkFile(p, await bytes(r), manifest), true, `hash of /${p}`);
  }
});

// One request on its own connection, read to the end: (status, lowercase headers, body).
function rawFull(path, headers = []) {
  return new Promise((resolve, reject) => {
    const s = net.connect(Number(base.port), base.hostname);
    s.setTimeout(30000, () => { s.destroy(); reject(new Error("timeout")); });
    const chunks = [];
    s.on("data", (d) => chunks.push(d));
    s.on("error", reject);
    s.on("end", () => {
      const buf = Buffer.concat(chunks);
      const end = buf.indexOf("\r\n\r\n");
      if (end < 0) return reject(new Error("no header end"));
      const lines = buf.toString("latin1", 0, end).split("\r\n");
      const h = {};
      for (const l of lines.slice(1)) {
        const i = l.indexOf(":");
        h[l.slice(0, i).trim().toLowerCase()] = l.slice(i + 1).trim();
      }
      resolve({ status: Number(lines[0].slice(9, 12)), headers: h, body: buf.subarray(end + 4) });
    });
    s.write([`GET ${path} HTTP/1.1`, `Host: ${base.host}`, "Connection: close", ...headers].join("\r\n") + "\r\n\r\n");
  });
}

await check("br, gzip and identity each decode to the signed file; ETag, 304 and Vary", async () => {
  for (const p of ["core/signal_web_core_bg.wasm", "shell.js"]) {
    const want = readFileSync(join(dist, p));
    const tags = new Set();
    for (const [ae, enc, decode] of [
      ["br", "br", brotliDecompressSync],
      ["gzip", "gzip", gunzipSync],
      [null, undefined, (b) => b],
      ["identity", undefined, (b) => b],
    ]) {
      const r = await rawFull(`/${p}`, ae ? [`Accept-Encoding: ${ae}`] : []);
      eq(r.status, 200, `status of /${p} (${ae})`);
      eq(r.headers["content-encoding"], enc, `content-encoding of /${p} (${ae})`);
      eq(r.headers["vary"], "accept-encoding", `vary of /${p} (${ae})`);
      eq(Number(r.headers["content-length"]), r.body.length, `content-length of /${p} (${ae})`);
      eq(decode(r.body).equals(want), true, `decoded /${p} (${ae}) equals dist/${p}`);
      eq(await checkFile(p, new Uint8Array(decode(r.body)), manifest), true, `manifest hash of decoded /${p} (${ae})`);
      const tag = r.headers["etag"];
      if (!/^"[0-9a-f]{64}"$/.test(tag ?? "")) throw new Error(`strong etag on /${p}: ${tag}`);
      tags.add(`${enc}:${tag}`);
      const nm = await rawFull(`/${p}`, [...(ae ? [`Accept-Encoding: ${ae}`] : []), `If-None-Match: ${tag}`]);
      eq(nm.status, 304, `If-None-Match on /${p} (${ae})`);
      eq(nm.body.length, 0, `304 body of /${p}`);
      eq(nm.headers["etag"], tag, `304 etag of /${p}`);
    }
    eq(new Set([...tags].map((t) => t.split(":")[1])).size, 3, `one etag per representation of /${p}`);
  }
  for (const p of ["/core/signal_web_core_bg.wasm.br", "/core/signal_web_core_bg.wasm.gz"]) {
    eq((await rawFull(p, ["Accept-Encoding: br, gzip"])).status, 404, p);
  }
  const h = await rawFull("/healthz", ["Accept-Encoding: br, gzip"]);
  eq(h.headers["content-encoding"], undefined, "/healthz is never compressed");
});

await check("no dotfiles, traversal or writes", async () => {
  eq((await get("/.headers.json")).status, 404, "/.headers.json");
  eq((await get("/nope.js")).status, 404, "/nope.js");
  eq((await get("/", { method: "POST", body: "x" })).status, 405, "POST /");
  const t = await rawRequest(["GET /../etc/passwd HTTP/1.1", `Host: ${base.host}`, "Connection: close"]);
  eq(t.status, 400, "GET /../etc/passwd");
  t.socket.destroy();
});

// --- the relay ------------------------------------------------------------------
await check("/healthz", async () => {
  const r = await get("/healthz");
  eq(r.status, 200, "status");
  eq(await r.text(), "ok", "body");
});

const ID = "0123456789abcdef0123456789abcdef";
await check("/tunnel and /mailbox refuse a foreign or missing Origin", async () => {
  eq((await get("/tunnel")).status, 400, "plain GET /tunnel");
  for (const origin of [a.foreign, undefined]) {
    const t = await upgrade("/tunnel?host=chat.signal.org&port=443", origin);
    eq(t.status, 403, `tunnel upgrade with Origin ${origin}`);
    t.socket.destroy();
  }
  const m = await upgrade(`/mailbox/${ID}`, a.foreign);
  eq(m.status, 403, "mailbox upgrade with a foreign Origin");
  m.socket.destroy();
});

await check("the listed Origin may not tunnel to an unlisted host (nothing is dialled)", async () => {
  const t = await upgrade("/tunnel?host=example.org&port=443", a.origin);
  eq(t.status, 403, "status");
  t.socket.destroy();
});

await check("a browser (listed Origin) and a vault (no Origin) exchange frames over /mailbox", async () => {
  const browser = await upgrade(`/mailbox/${ID}`, a.origin);
  eq(browser.status, 101, "browser upgrade");
  const vault = await upgrade(`/mailbox/${ID}`);
  eq(vault.status, 101, "vault upgrade");
  const ping = Buffer.from("browser to vault");
  const pong = Buffer.from("vault to browser");
  sendBinary(browser.socket, ping);
  eq((await readBinary(vault.socket, vault.rest)).equals(ping), true, "browser -> vault");
  sendBinary(vault.socket, pong);
  eq((await readBinary(browser.socket, browser.rest)).equals(pong), true, "vault -> browser");
  browser.socket.destroy();
  vault.socket.destroy();
});

if (failed) {
  console.log(`${failed} check(s) failed`);
  process.exit(1);
}
console.log("all checks passed");
