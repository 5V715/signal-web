// SPDX-License-Identifier: AGPL-3.0-only
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { installDom, elements } from "./dom.mjs";
import { XSS_PAYLOADS } from "./xss-corpus.mjs";

let T, R, B, M;
before(async () => {
  installDom();
  M = await import("../build/renderer/main.js");
  T = await import("../build/renderer/text.js");
  R = await import("../build/renderer/render.js");
  B = await import("../build/renderer-bundle.js");
});

const ALLOWED = new Set(["SPAN", "BUTTON"]);
const assertInert = (els, label) => {
  for (const e of els) {
    for (const a of e.getAttributeNames()) {
      assert.ok(!/^on/i.test(a), `${label}: event handler attribute ${a}`);
      assert.ok(!["href", "src", "srcdoc", "action", "style", "formaction", "data"].includes(a.toLowerCase()),
        `${label}: attribute ${a}`);
    }
  }
};

test("script_payloads_render_as_text", () => {
  assert.equal(XSS_PAYLOADS.length, 30);
  for (const p of XSS_PAYLOADS) {
    const nodes = [T.safeText(p), ...T.linkify(p, () => {})];
    for (const n of nodes) {
      const els = elements(n);
      const bad = els.filter((e) => !ALLOWED.has(e.tagName));
      assert.deepEqual(bad.map((e) => e.tagName), [], `payload ${p}`);
      assertInert(els, p);
    }
    assert.equal(T.safeText(p).textContent, p, "rendered verbatim as text");
    // full message bubble: only the renderer's own div/span/button scaffolding
    const bubble = R.renderMessage(
      { id: "a.1", convId: "c", sender: "a", ts: 1, body: p, outgoing: false, status: "received" }, () => {});
    const els = elements(bubble);
    assert.deepEqual(els.filter((e) => !["DIV", "SPAN", "BUTTON"].includes(e.tagName)).map((e) => e.tagName), [], p);
    assertInert(els, p);
    assert.ok(bubble.textContent.includes(p));
  }
});

test("message_is_isolated_with_dir_auto", () => {
  const bubble = R.renderMessage(
    { id: "a.1", convId: "c", sender: "a", ts: 1, body: "שלום", outgoing: true, status: "read" }, () => {});
  const body = elements(bubble).find((e) => e.getAttribute("dir") === "auto");
  assert.ok(body, "body element with dir=auto");
  assert.equal(body.textContent, "שלום");
});

test("conversation_titles_are_text", () => {
  const p = "<img src=x onerror=alert(1)>‮abc";
  const row = R.renderConversationRow({ id: "c", kind: "direct", title: p, lastTs: 1, unread: 3 }, false, () => {});
  const els = elements(row);
  assert.deepEqual(els.filter((e) => !["DIV", "SPAN", "BUTTON"].includes(e.tagName)).map((e) => e.tagName), []);
  assertInert(els, "row");
  assert.ok(row.textContent.includes("<img src=x onerror=alert(1)>⟨U+202E⟩abc"));
});

test("qr_is_drawn_with_divs", () => {
  const modules = Array.from({ length: 21 }, (_, r) => Array.from({ length: 21 }, (_, c) => (r + c) % 2 === 0));
  const grid = R.renderQr(modules);
  const cells = elements(grid).slice(1);
  assert.equal(cells.length, 21 * 21);
  assert.ok(cells.every((e) => e.tagName === "DIV"));
  assert.equal(cells.filter((e) => e.className === "q1").length, 221);
});

const sha = (s) => "'sha256-" + createHash("sha256").update(s, "utf8").digest("base64") + "'";

function cspOf(srcdoc) {
  const m = srcdoc.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/);
  assert.ok(m, "CSP meta present");
  return Object.fromEntries(m[1].split(";").map((d) => d.trim()).filter(Boolean).map((d) => {
    const [k, ...v] = d.split(/\s+/);
    return [k, v.join(" ")];
  }));
}

test("renderer_csp_has_connect_none", () => {
  const doc = B.RENDERER_SRCDOC;
  const csp = cspOf(doc);
  assert.equal(csp["connect-src"], "'none'");
  assert.equal(csp["default-src"], "'none'");
  assert.equal(csp["img-src"], "blob:");
  assert.equal(csp["form-action"], "'none'");
  assert.equal(csp["base-uri"], "'none'");
  assert.equal(csp["require-trusted-types-for"], "'script'");
  assert.equal(csp["trusted-types"], "'none'");
  assert.equal(csp["webrtc"], "'block'");
  assert.ok(doc.includes('<meta http-equiv="x-dns-prefetch-control" content="off">'), "dns prefetch off");
  // hashes match the inlined code exactly, and are the only sources
  const script = doc.match(/<script>([\s\S]*)<\/script>/)[1];
  const style = doc.match(/<style>([\s\S]*)<\/style>/)[1];
  assert.equal(csp["script-src"], sha(script));
  assert.equal(csp["style-src"], sha(style));
  assert.equal(B.RENDERER_SCRIPT_HASH, sha(script));
  assert.equal(B.RENDERER_STYLE_HASH, sha(style));
  // CSP meta comes before any script/style
  assert.ok(doc.indexOf("Content-Security-Policy") < doc.indexOf("<style>"));
  assert.ok(doc.indexOf("<style>") < doc.indexOf("<script>"));
  // exactly one script, no external loads
  assert.equal(doc.match(/<script/g).length, 1);
  assert.ok(!/\bsrc=|\bhref=/.test(doc.replace(script, "").replace(style, "")));
  assert.ok(!/<\/script/i.test(script) && !/<\/style/i.test(style));
});

function renderer() {
  const { document, window } = installDom();
  const h = M.startRenderer({ parent: {}, addEventListener() {} }, document);
  return { h, document, click: (e) => e.dispatchEvent(new window.Event("click")) };
}

const UNLINKED = "This device was removed from your Signal account; local data was wiped.";

test("unlinked_notice_is_shown_on_the_create_screen", () => {
  const { h, document } = renderer();
  h.apply({ t: "screen", screen: "create" });
  assert.ok(!document.body.textContent.includes(UNLINKED));
  h.apply({ t: "notice", notice: "unlinked" });
  assert.ok(document.body.textContent.includes(UNLINKED));
  assert.ok(document.body.textContent.includes("Create a passphrase"), "create form still there");
  h.apply({ t: "screen", screen: "unlock" });
  assert.ok(!document.body.textContent.includes(UNLINKED), "notice belongs to that screen only");
});

test("group_conversation_has_no_composer_in_m1", () => {
  const { h, document, click } = renderer();
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [
    { id: "g:abc", kind: "group", title: "Team", lastTs: 2, unread: 0 },
    { id: "aci:1", kind: "direct", title: "Lena", lastTs: 1, unread: 0 },
  ] });
  const rowFor = (title) => elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(title));
  click(rowFor("Team"));
  const els = () => elements(document.body);
  assert.ok(!els().some((e) => e.tagName === "TEXTAREA"), "no composer for a group");
  assert.ok(!els().some((e) => e.className === "send"), "no send button for a group");
  assert.ok(document.body.textContent.includes("Sending to groups arrives in a later version"));
  click(rowFor("Lena"));
  assert.ok(els().some((e) => e.tagName === "TEXTAREA"), "direct chats keep the composer");
  assert.ok(!document.body.textContent.includes("Sending to groups arrives in a later version"));
});
