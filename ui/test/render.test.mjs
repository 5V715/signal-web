// SPDX-License-Identifier: AGPL-3.0-only
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { installDom, elements } from "./dom.mjs";
import { XSS_PAYLOADS } from "./xss-corpus.mjs";

let T, R, B, M, P, Y;
before(async () => {
  installDom();
  M = await import("../build/renderer/main.js");
  T = await import("../build/renderer/text.js");
  R = await import("../build/renderer/render.js");
  Y = await import("../build/bytes.js");
  B = await import("../build/renderer-bundle.js");
  P = await import("../build/protocol.js");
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
      { id: "a.1", convId: "c", sender: "a", ts: 1, body: p, outgoing: false, status: "received", attachments: [] }, () => {});
    const els = elements(bubble);
    assert.deepEqual(els.filter((e) => !["DIV", "SPAN", "BUTTON"].includes(e.tagName)).map((e) => e.tagName), [], p);
    assertInert(els, p);
    assert.ok(bubble.textContent.includes(p));
  }
});

test("message_is_isolated_with_dir_auto", () => {
  const bubble = R.renderMessage(
    { id: "a.1", convId: "c", sender: "a", ts: 1, body: "שלום", outgoing: true, status: "read", attachments: [] }, () => {});
  const body = elements(bubble).find((e) => e.getAttribute("dir") === "auto");
  assert.ok(body, "body element with dir=auto");
  assert.equal(body.textContent, "שלום");
});

test("conversation_titles_are_text", () => {
  const p = "<img src=x onerror=alert(1)>‮abc";
  const row = R.renderConversationRow({ id: "c", kind: "direct", title: p, lastTs: 1, unread: 3, autoKeep: false }, false, () => {});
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

test("qr_cells_are_whole_device_pixels", () => {
  for (const [n, dpr] of [[21, 1], [57, 1], [57, 1.25], [57, 1.5], [57, 2], [77, 1.25], [177, 1]]) {
    const cell = R.qrCellPx(n, dpr);
    const device = cell * dpr;
    assert.ok(Math.abs(device - Math.round(device)) < 1e-9, `n=${n} dpr=${dpr}: ${device} device px`);
    assert.ok(device >= 1);
    assert.ok(cell * n <= R.QR_AREA_PX + 1e-9, `n=${n} dpr=${dpr} fits`);
    assert.ok((device + 1) / dpr * n > R.QR_AREA_PX, `n=${n} dpr=${dpr} is the largest fit`);
  }
  assert.equal(R.qrCellPx(57, Number.NaN), 4);
  assert.equal(R.qrCellPx(57, 0), 4);
});

test("qr_grid_sets_module_size", () => {
  const modules = Array.from({ length: 57 }, () => Array.from({ length: 57 }, () => false));
  const grid = R.renderQr(modules);
  assert.equal(grid.style.getPropertyValue("--n"), "57");
  assert.match(grid.style.getPropertyValue("--cell"), /^\d+(\.\d+)?px$/);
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

const B_SRCDOC = () => B.RENDERER_SRCDOC;

function renderer() {
  const { document, window } = installDom();
  const h = M.startRenderer({ parent: {}, addEventListener() {} }, document);
  return { h, document, click: (e) => e.dispatchEvent(new window.Event("click")) };
}

/** A renderer wired to a fake port: `sent` collects its RendererActions. */
function rendererWithPort() {
  const { document, window } = installDom();
  const parent = {};
  let onMsg = null;
  const h = M.startRenderer({ parent, addEventListener: (_t, fn) => { onMsg = fn; } }, document);
  const sent = [];
  onMsg({ source: parent, ports: [{ postMessage: (a) => sent.push(a) }] });
  return { h, document, sent, click: (e) => e.dispatchEvent(new window.Event("click")) };
}

const button = (document, label) =>
  elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent === label);

test("compare_screen_has_confirm_and_cancel", () => {
  const { h, document, sent, click } = rendererWithPort();
  h.apply({ t: "screen", screen: "pair" });
  h.apply({ t: "pairState", state: "pairing" });
  assert.equal(button(document, "Codes match"), undefined, "no confirm before a code");
  h.apply({ t: "pairSas", sas: "012345" });
  h.apply({ t: "pairState", state: "awaitingApproval" });
  assert.match(text(document), /Compare code/);
  assert.match(text(document), /Only confirm if your phone shows exactly this code/);
  const ok = button(document, "Codes match");
  const cancel = button(document, "Cancel");
  assert.ok(ok && cancel, "both buttons on the compare screen");
  assert.equal(ok.getAttribute("type"), "button");
  assert.equal(cancel.getAttribute("type"), "button");
  click(ok);
  click(ok); // double click: one confirmation
  assert.deepEqual(sent, [{ t: "confirmSas" }]);
  assert.equal(button(document, "Codes match"), undefined, "confirm is gone once confirmed");
  assert.match(text(document), /Waiting for approval/);
  // Cancel stays available until the session is active.
  click(button(document, "Cancel"));
  assert.deepEqual(sent, [{ t: "confirmSas" }, { t: "cancelPairing" }]);
});

test("cancel_on_compare_screen_sends_cancel_only", () => {
  const { h, document, sent, click } = rendererWithPort();
  h.apply({ t: "screen", screen: "pair" });
  h.apply({ t: "pairSas", sas: "999000" });
  click(button(document, "Cancel"));
  assert.deepEqual(sent, [{ t: "cancelPairing" }]);
  h.apply({ t: "pairState", state: "closed", reason: "denied" });
  assert.equal(button(document, "Codes match"), undefined);
  assert.equal(button(document, "Cancel"), undefined);
  assert.match(text(document), /cancelled/);
});

const UNLINKED = "This device was removed from your Signal account.";

const QR = { t: "pairOffer", size: 21, modules: Array.from({ length: 21 }, (_, y) => Array.from({ length: 21 }, (_, x) => x === y)) };
const text = (document) => document.body.textContent;

test("unlinked_notice_is_shown_on_the_pair_screen", () => {
  const { h, document } = renderer();
  h.apply({ t: "screen", screen: "pair" });
  assert.ok(!text(document).includes(UNLINKED));
  h.apply({ t: "notice", notice: "unlinked" });
  assert.ok(text(document).includes(UNLINKED));
  h.apply({ t: "pairState", state: "closed", reason: "locked" });
  assert.ok(text(document).includes(UNLINKED), "notice survives the stage change");
  assert.ok(text(document).includes("Vault disconnected"));
  h.apply({ t: "screen", screen: "link" });
  assert.ok(!text(document).includes(UNLINKED), "notice belongs to that screen only");
});

test("ci_build_is_labelled_unmistakably_and_never_called_a_signed_release", () => {
  const rel = renderer();
  rel.h.apply({ t: "screen", screen: "pair" });
  rel.h.apply({ t: "release", version: 3, channel: "release", signer: SIG });
  assert.match(text(rel.document), /Signed release v3 · verified/);
  assert.doesNotMatch(text(rel.document), /CI build|throwaway/);

  const ci = renderer();
  ci.h.apply({ t: "screen", screen: "pair" });
  ci.h.apply({ t: "release", version: 0, channel: "ci-ephemeral", signer: SIG });
  const t = text(ci.document);
  assert.match(t, /UNRELEASED CI BUILD v0 · throwaway key, not an owner release/);
  assert.match(t, /Unreleased CI build: signed with a throwaway key, not by the owner/);
  assert.doesNotMatch(t, /Signed release/);
  assert.doesNotMatch(t, /verified/);
  const banner = elements(ci.document.body).find((e) => e.className === "build-banner");
  assert.equal(banner.hidden, false);
  // The same on the chat screen, and when the release message comes first.
  ci.h.apply({ t: "screen", screen: "chats" });
  assert.match(text(ci.document), /UNRELEASED CI BUILD v0/);
  assert.doesNotMatch(text(ci.document), /Signed release/);
});

const SIG = "ab12cd34ef56" + "0".repeat(52);
const OTHER = "99aa88bb77cc" + "1".repeat(52);
const bannerOf = (document) => elements(document.body).find((e) => e.className === "build-banner");

test("footer_shows_the_installed_signer_and_channel", () => {
  const rel = renderer();
  rel.h.apply({ t: "screen", screen: "pair" });
  rel.h.apply({ t: "release", version: 3, channel: "release", signer: SIG });
  assert.match(text(rel.document), /Signed release v3 · verified · signer ab12cd34ef56/);
  const ci = renderer();
  ci.h.apply({ t: "screen", screen: "pair" });
  ci.h.apply({ t: "release", version: 0, channel: "ci-ephemeral", signer: SIG });
  assert.match(text(ci.document), /UNRELEASED CI BUILD v0 · throwaway key, not an owner release · signer ab12cd34ef56/);
});

test("release_install_signer_mismatch_warns_and_never_invites_clearing_site_data", () => {
  const { h, document } = renderer();
  h.apply({ t: "release", version: 1, channel: "release", signer: SIG });
  h.apply({ t: "screen", screen: "pair" });
  assert.equal(bannerOf(document).hidden, true);
  h.apply({ t: "buildRefused", kind: "mismatch", channel: "release", signer: OTHER });
  const b = bannerOf(document);
  assert.equal(b.hidden, false);
  assert.match(b.textContent, /signed by a different key/i);
  assert.match(b.textContent, /99aa88bb77cc/, "the offered signer is shown");
  assert.match(b.textContent, /ab12cd34ef56/, "the installed (expected) signer is shown");
  assert.match(b.textContent, /Do not clear this site's data unless you trust that signer/);
  assert.match(b.textContent, /DEPLOY\.md|published/, "says how to check the expected fingerprint");
  assert.doesNotMatch(b.textContent, /to switch/i);
  assert.doesNotMatch(b.textContent, /Clear this site's data to/);
});

test("ci_install_mismatch_keeps_the_clear_site_data_advice", () => {
  const { h, document } = renderer();
  h.apply({ t: "release", version: 0, channel: "ci-ephemeral", signer: SIG });
  h.apply({ t: "screen", screen: "pair" });
  h.apply({ t: "buildRefused", kind: "mismatch", channel: "ci-ephemeral", signer: OTHER });
  assert.match(bannerOf(document).textContent, /Another build of this site was offered and not installed; this tab keeps the build you installed\. Clear this site's data to switch\./);
});

test("a_plain_install_failure_is_not_called_a_mismatch_and_gives_no_clearing_advice", () => {
  for (const channel of ["release", "ci-ephemeral"]) {
    const { h, document } = renderer();
    h.apply({ t: "release", version: 1, channel, signer: SIG });
    h.apply({ t: "screen", screen: "pair" });
    h.apply({ t: "buildRefused", kind: "failed" });
    const t = bannerOf(document).textContent;
    assert.match(t, /could not be installed/);
    assert.match(t, /installed version keeps running/);
    assert.doesNotMatch(t, /another build|different key|offered/i);
    assert.doesNotMatch(t, /Clear this site's data to/);
    assert.equal(channel === "release" ? bannerOf(document).hidden : false, false);
  }
});

test("pair_flow_screens_in_order", () => {
  const { h, document } = renderer();
  h.apply({ t: "screen", screen: "pair" });
  assert.match(text(document), /Connect to your vault/);
  assert.match(text(document), /Open your vault app on your phone and scan/);
  assert.equal(elements(document.body).filter((e) => e.className === "qr-empty").length, 1, "placeholder until the offer arrives");
  h.apply({ t: "pairState", state: "pairing" });
  h.apply(QR);
  assert.equal(document.querySelectorAll(".qr > div").length, 441);
  assert.equal(document.querySelectorAll(".qr > .q1").length, 21);
  // The real core sends the SAS and awaitingApproval back-to-back: nothing is painted in between.
  h.apply({ t: "pairSas", sas: "012345" });
  h.apply({ t: "pairState", state: "awaitingApproval" });
  assert.match(text(document), /Compare code/);
  assert.match(text(document), /Confirm on your phone/);
  assert.match(text(document), /Waiting for approval/);
  assert.ok(text(document).includes("012345"), "SAS stays visible while waiting");
  assert.equal(document.querySelectorAll(".qr").length, 0, "QR gone once the code is compared");
  h.apply({ t: "screen", screen: "chats" });
  assert.ok(!text(document).includes("Waiting for approval"));
  assert.ok(!text(document).includes("012345"));
});

test("awaiting_approval_before_the_sas_keeps_waiting_text", () => {
  const { h, document } = renderer();
  h.apply({ t: "screen", screen: "pair" });
  h.apply({ t: "pairState", state: "awaitingApproval" });
  assert.match(text(document), /Waiting for approval/);
  assert.ok(!/Compare code|Confirm on your phone/.test(text(document)), "no code yet: waiting only");
  assert.equal(document.querySelectorAll(".sas").length, 0);
  h.apply({ t: "pairSas", sas: "999000" });
  assert.match(text(document), /Compare code/);
  assert.match(text(document), /Confirm on your phone/);
  assert.match(text(document), /Waiting for approval/);
  assert.ok(text(document).includes("999000"));
});

test("sas_rendered_as_text_only", () => {
  const { h, document } = renderer();
  h.apply({ t: "screen", screen: "pair" });
  h.apply({ t: "pairSas", sas: "123456" });
  const sas = document.querySelector(".sas");
  assert.equal(sas.textContent, "123456");
  assert.equal(sas.children.length, 0, "a text node only, no elements");
  assert.equal(sas.childNodes.length, 1);
  // Anything that is not exactly six ASCII digits never reaches the renderer's state.
  for (const bad of ["<img src=x onerror=1>", "12345", "1234567", "12345a", "１２３４５６", "123456\n"]) {
    assert.equal(P.parseViewUpdate({ t: "pairSas", sas: bad }), null, JSON.stringify(bad));
  }
  assert.ok(!/<(?:img|script)/i.test(document.body.innerHTML.replace(/<style[\s\S]*?<\/style>/g, "")));
});

test("disconnect_returns_to_pair_screen_and_clears_state", () => {
  const { h, document, click } = renderer();
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [{ id: "aci:1", kind: "direct", title: "Lena", lastTs: 1, unread: 0, autoKeep: false }] });
  click(elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lena")));
  h.apply({ t: "messages", convId: "aci:1", append: true, items: [
    { id: "m1", convId: "aci:1", sender: "a", ts: 1, body: "secret message", outgoing: false, status: "received", attachments: [] }] });
  const ta = document.querySelector(".composer textarea");
  ta.value = "unsent draft";
  assert.ok(text(document).includes("secret message"));
  // the vault ends the session
  h.apply({ t: "screen", screen: "pair" });
  h.apply({ t: "pairState", state: "closed", reason: "failed" });
  assert.match(text(document), /Vault disconnected/);
  for (const gone of ["secret message", "Lena", "unsent draft"]) assert.ok(!text(document).includes(gone), gone);
  assert.equal(document.querySelectorAll("textarea").length, 0);
  // retry asks the shell for a new pairing and shows the connect screen again
  click(elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent === "Connect again"));
  assert.match(text(document), /Connect to your vault/);
  h.apply(QR);
  assert.equal(document.querySelectorAll(".qr").length, 1, "new QR");
  // and nothing of the old chats comes back when a later session starts
  h.apply({ t: "screen", screen: "chats" });
  assert.ok(!text(document).includes("Lena"));
  assert.ok(!text(document).includes("secret message"));
});

test("session_terminated_shows_the_notice", () => {
  const { h, document } = renderer();
  h.apply({ t: "screen", screen: "pair" });
  h.apply({ t: "pairState", state: "closed", reason: "terminated" });
  assert.match(text(document), /Vault disconnected/);
  assert.match(text(document), /The vault ended this session/);
  h.apply({ t: "pairState", state: "closed", reason: "denied" });
  assert.match(text(document), /cancelled in this browser or not approved on your phone/);
  assert.ok(!/The vault ended this session/.test(text(document)));
});

test("pair_screen_copy_mentions_vault_app", () => {
  const { h, document } = renderer();
  h.apply({ t: "screen", screen: "pair" });
  assert.ok(text(document).includes("Open your vault app on your phone and scan"));
  for (const reason of ["terminated", "denied", "locked", "failed", "wrongApp"]) {
    h.apply({ t: "pairState", state: "closed", reason });
    assert.ok(!/Signal Vault/i.test(text(document)), reason);
  }
  assert.ok(!/Signal Vault/i.test(B_SRCDOC()), "no product name for the vault in the shipped renderer");
});

const WRONG_APP = "This vault belongs to a different app or address.";

test("wrong_app_notice_rendered_as_text", () => {
  const { h, document } = renderer();
  h.apply({ t: "screen", screen: "pair" });
  h.apply({ t: "pairSas", sas: "123456" });
  h.apply({ t: "pairState", state: "closed", reason: "wrongApp" });
  assert.match(text(document), /Vault disconnected/);
  const note = elements(document.body).find((e) => e.getAttribute("role") === "status" && e.tagName === "DIV" &&
    e.textContent === WRONG_APP);
  assert.ok(note, "fixed notice text");
  assert.equal(note.className, "note err");
  assert.equal(note.children.length, 0, "a text node only, no elements");
  assert.equal(note.childNodes.length, 1);
  assert.equal(button(document, "Codes match"), undefined);
  assert.ok(!text(document).includes("123456"), "the code is gone");
  // Only the validated reason reaches the renderer; core text never does.
  assert.equal(P.parseViewUpdate({ t: "pairState", state: "closed", reason: "wrong app" }), null);
  assert.equal(P.parseViewUpdate({ t: "pairState", state: "closed", reason: "<b>wrongApp</b>" }), null);
});

test("closed_reasons_are_not_styled_as_success", () => {
  const { h, document } = renderer();
  const cls = (reason) => {
    h.apply({ t: "screen", screen: "pair" });
    h.apply({ t: "pairState", state: "closed", reason });
    return elements(document.body).find((e) => e.getAttribute("role") === "status" && /Vault|vault|phone|browser/.test(e.textContent) && e.tagName === "DIV").className;
  };
  assert.equal(cls("denied"), "note err");
  assert.equal(cls("failed"), "note err");
  assert.equal(cls("wrongApp"), "note err");
  assert.equal(cls("locked"), "note warn");
  assert.equal(cls("terminated"), "note warn");
});

test("no_passphrase_screen_exists", () => {
  const { h, document } = renderer();
  for (const screen of ["pair", "link", "chats"]) {
    h.apply({ t: "screen", screen });
    assert.equal(document.querySelectorAll("input[type=password]").length, 0, screen);
    assert.ok(!/passphrase|unlock/i.test(text(document)), screen);
  }
  for (const screen of ["unlock", "create"]) {
    assert.equal(P.parseViewUpdate({ t: "screen", screen }), null, screen);
  }
  for (const reason of ["terminated", "denied", "locked", "failed", "wrongApp"]) {
    h.apply({ t: "screen", screen: "pair" });
    h.apply({ t: "pairState", state: "closed", reason });
    assert.ok(!/passphrase|unlock/i.test(text(document)), reason);
  }
  assert.ok(!/passphrase|type="password"|submitPassphrase/i.test(B_SRCDOC()), "no passphrase code in the shipped renderer");
});

test("group_conversation_has_no_composer_in_m1", () => {
  const { h, document, click } = renderer();
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [
    { id: "g:abc", kind: "group", title: "Team", lastTs: 2, unread: 0, autoKeep: false },
    { id: "aci:1", kind: "direct", title: "Lena", lastTs: 1, unread: 0, autoKeep: false },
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

// ---- attachments (Task 10) -------------------------------------------------

const CONV = { id: "aci:1", kind: "direct", title: "Lena", lastTs: 1, unread: 0, autoKeep: false };
const CONV2 = { id: "aci:2", kind: "direct", title: "Max", lastTs: 2, unread: 0, autoKeep: false };
const HASH = "LEHV6nWB2yk8pyo0adR*.7kCMdnj";

const att = (over = {}) => ({
  index: 0, contentType: "image/jpeg", fileName: "photo.jpg", size: 123456, width: 640, height: 480,
  blurHash: HASH, caption: null, kept: false, ...over,
});
const msgWith = (attachments, id = "m1", convId = CONV.id) =>
  ({ id, convId, sender: "a", ts: 1, body: "", outgoing: false, status: "received", attachments });

/** Count blob URLs made and revoked by the renderer (URL.createObjectURL is global). */
function trackUrls() {
  const made = [];
  const revoked = [];
  const orig = { c: URL.createObjectURL, r: URL.revokeObjectURL };
  let n = 0;
  URL.createObjectURL = (blob) => { const u = `blob:null/${++n}`; made.push({ url: u, blob }); return u; };
  URL.revokeObjectURL = (u) => { revoked.push(u); };
  return { made, revoked, restore: () => { URL.createObjectURL = orig.c; URL.revokeObjectURL = orig.r; } };
}

/** A renderer on the chat screen with CONV (and CONV2) listed and CONV open. */
function chatWith(attachments, convs = [CONV, CONV2]) {
  const r = rendererWithPort();
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: convs });
  r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lena")));
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [msgWith(attachments)] });
  return r;
}

const bytes = () => new Uint8Array([1, 2, 3]).buffer;
const imgs = (document) => elements(document.body).filter((e) => e.tagName === "IMG");

test("attachment tiles render names and captions as text", () => {
  for (const p of [...XSS_PAYLOADS, "invoice‮gpj.exe"]) {
    const { document } = chatWith([att({ fileName: p, caption: p, contentType: "application/pdf" })]);
    const tile = document.querySelector(".tile");
    assert.ok(tile, "a tile");
    const els = elements(tile);
    assert.deepEqual(els.filter((e) => !["DIV", "SPAN", "BUTTON", "CANVAS"].includes(e.tagName)).map((e) => e.tagName), [], p);
    // The only style is the preview's computed aspect ratio (a number), never content.
    for (const e of els.filter((x) => x.hasAttribute("style"))) {
      assert.match(e.getAttribute("style"), /^--ar:\s*[0-9.]+;?$/, p);
      e.removeAttribute("style");
    }
    assertInert(els, p);
    const shown = p.replace("‮", "⟨U+202E⟩");
    assert.equal(tile.querySelector(".att-name").textContent, shown, "file name verbatim as text");
    assert.equal(tile.querySelector(".att-caption").textContent, shown, "caption verbatim as text");
    assert.ok(!/[‪-‮⁦-⁩‎‏؜]/u.test(tile.textContent), "no raw bidi controls");
  }
  // U+061C (Arabic letter mark) is neutralised as well.
  assert.equal(T.safeText("a؜b").textContent, "a⟨U+061C⟩b");
  // Dimensions and the size are shown.
  const { document } = chatWith([att({ size: 1536000, width: 640, height: 480 })]);
  const t = document.querySelector(".tile").textContent;
  assert.match(t, /640×480/);
  assert.match(t, /1\.5 MB/);
});

test("byte_labels_use_decimal_units_from_bytes", () => {
  assert.equal(Y.formatSize(0), "0 B");
  assert.equal(Y.formatSize(999), "999 B");
  assert.equal(Y.formatSize(1000), "1.0 kB");
  assert.equal(Y.formatSize(2048), "2.0 kB");
  assert.equal(Y.formatSize(1_536_000), "1.5 MB");
  assert.equal(Y.formatSize(2 * 1024 * 1024), "2.1 MB", "MiB-sized counts in decimal MB");
  assert.equal(Y.formatSize(999_949), "999.9 kB");
  assert.equal(Y.formatSize(999_950), "1.0 MB", "never 1000.0 kB");
  assert.equal(Y.formatSize(1024 ** 3), "1.1 GB");
  assert.equal(Y.formatSize(5e15), "5000.0 TB");
  for (const bad of [-1, Number.NaN, Infinity]) assert.equal(Y.formatSize(bad), "0 B");
  assert.equal(Y.formatSize(1500.9), "1.5 kB");
  // The same rule in the history download line and the kept-media cap.
  assert.equal(R.historyText({ t: "historyProgress", phase: "downloading", done: 2 * 1024 * 1024, total: 0, detail: null }),
    `Downloading history (${Y.formatSize(2 * 1024 * 1024)})`);
  assert.ok(R.ATTACHMENT_ERROR_TEXT.capReached.includes(`(${Y.formatSize(1024 ** 3)})`));
});

test("show creates one blob URL and close revokes it", () => {
  const u = trackUrls();
  try {
    const { h, document, sent, click } = chatWith([att({ contentType: "image/png" })]);
    click(button(document, "Show"));
    assert.deepEqual(sent.at(-1), { t: "openAttachment", msgId: "m1", index: 0 });
    assert.equal(u.made.length, 0, "no URL before the bytes arrive");
    // The blob type is the allowlisted type, not the raw content type string.
    h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "IMAGE/PNG; x=<script>", bytes: bytes() });
    assert.equal(u.made.length, 1);
    assert.equal(u.made[0].blob.type, "image/png");
    const img = imgs(document);
    assert.equal(img.length, 1);
    assert.equal(img[0].getAttribute("src"), u.made[0].url);
    assert.equal(img[0].getAttribute("alt"), "Image");
    // A second copy of the same bytes is not waited for: dropped, no URL.
    h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/png", bytes: bytes() });
    assert.equal(u.made.length, 1);
    click(button(document, "Close"));
    assert.deepEqual(u.revoked, [u.made[0].url]);
    assert.equal(imgs(document).length, 0);
    assert.ok(button(document, "Show"), "Show again after close");
    // Bytes nobody asked for (never shown) are dropped.
    h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/png", bytes: bytes() });
    assert.equal(u.made.length, 1);
  } finally { u.restore(); }
});

test("attachment blob URLs are revoked on close/switch/lock", () => {
  const u = trackUrls();
  try {
    const showBoth = () => {
      const r = chatWith([att(), att({ index: 1, contentType: "image/webp" })]);
      for (const b of elements(r.document.body).filter((e) => e.tagName === "BUTTON" && e.textContent === "Show")) r.click(b);
      r.h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/jpeg", bytes: bytes() });
      r.h.apply({ t: "attachment", msgId: "m1", index: 1, contentType: "image/webp", bytes: bytes() });
      assert.equal(imgs(r.document).length, 2);
      return r;
    };
    const allRevoked = (label) => {
      for (const m of u.made) assert.ok(u.revoked.includes(m.url), `${label}: ${m.url} revoked`);
    };
    // switching conversation
    let r = showBoth();
    r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Max")));
    allRevoked("switch");
    assert.equal(imgs(r.document).length, 0);
    // lock
    r = showBoth();
    r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lock")));
    allRevoked("lock");
    // any screen change
    r = showBoth();
    r.h.apply({ t: "screen", screen: "pair" });
    allRevoked("screen");
    r = showBoth();
    r.h.apply({ t: "screen", screen: "chats" });
    allRevoked("screen chats");
    // the message (or attachment) disappears from the view
    r = showBoth();
    r.h.apply({ t: "messages", convId: CONV.id, append: false, items: [msgWith([att()])] });
    assert.ok(u.revoked.includes(u.made.at(-1).url), "attachment 1 gone: its URL is revoked");
    assert.ok(!u.revoked.includes(u.made.at(-2).url), "attachment 0 still shown");
    assert.equal(imgs(r.document).length, 1);
    // no URL is ever left over
    r.h.apply({ t: "screen", screen: "pair" });
    allRevoked("end");
  } finally { u.restore(); }
});

test("late attachment for another conversation is dropped", () => {
  const u = trackUrls();
  try {
    const { h, document, click } = chatWith([att()]);
    click(button(document, "Show"));
    click(elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Max")));
    // The bytes for the old conversation arrive after the switch.
    h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/jpeg", bytes: bytes() });
    // ... and for a message id that is not in the open conversation at all.
    h.apply({ t: "attachment", msgId: "zz", index: 0, contentType: "image/jpeg", bytes: bytes() });
    assert.equal(u.made.length, 0);
    assert.equal(imgs(document).length, 0);
    // Coming back does not resurrect the request either.
    click(elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lena")));
    h.apply({ t: "messages", convId: CONV.id, append: true, items: [msgWith([att()])] });
    h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/jpeg", bytes: bytes() });
    assert.equal(u.made.length, 0);
  } finally { u.restore(); }
});

test("image tiles offer Show and Save", () => {
  for (const contentType of ["image/jpeg", "image/png", "image/gif", "image/webp"]) {
    const { document, sent, click } = chatWith([att({ contentType })]);
    assert.ok(button(document, "Show"), contentType);
    click(button(document, "Save"));
    assert.deepEqual(sent.at(-1), { t: "saveAttachment", msgId: "m1", index: 0 }, contentType);
  }
});

test("a broken image is revoked and shown as damaged", (t) => {
  const u = trackUrls();
  try {
    const { h, document, click } = chatWith([att()]);
    click(button(document, "Show"));
    h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/jpeg", bytes: bytes() });
    const [img] = imgs(document);
    img.dispatchEvent(new document.defaultView.Event("error"));
    assert.deepEqual(u.revoked, [u.made[0].url]);
    assert.equal(imgs(document).length, 0);
    assert.equal(document.querySelector(".att-error").textContent, "Damaged attachment");
    assert.equal(button(document, "Show"), undefined, "damaged is final");
    // A stale image of a closed view changes nothing.
    img.dispatchEvent(new document.defaultView.Event("error"));
    assert.equal(u.revoked.length, 1);
  } finally { u.restore(); }
});

test("a shown attachment that stops being an image is revoked", () => {
  const u = trackUrls();
  try {
    const { h, document, click } = chatWith([att({ contentType: "image/png" })]);
    click(button(document, "Show"));
    h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/png", bytes: bytes() });
    assert.equal(imgs(document).length, 1);
    h.apply({ t: "messages", convId: CONV.id, append: false, items: [msgWith([att({ contentType: "application/pdf" })])] });
    assert.deepEqual(u.revoked, [u.made[0].url]);
    assert.equal(imgs(document).length, 0);
    assert.equal(button(document, "Show"), undefined);
    assert.ok(button(document, "Save"));
  } finally { u.restore(); }
});

// ---- full-screen image viewer ------------------------------------------------

/** CONV open with one image shown (one blob URL made). */
function shownImage() {
  const r = chatWith([att()]);
  r.click(button(r.document, "Show"));
  r.h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/jpeg", bytes: bytes() });
  return r;
}
const viewerOf = (document) => document.querySelector(".viewer");
const appOf = (document) => document.querySelector(".app");
const tileImg = (document) => document.querySelector(".tile img");
/** A bubbling event (linkedom's Event does not bubble by default). */
const fire = (document, node, type, props = {}) => {
  const ev = new document.defaultView.Event(type, { bubbles: true });
  Object.assign(ev, props);
  node.dispatchEvent(ev);
};
/** Record HTMLElement.focus() calls (linkedom has no focus or activeElement). */
function trackFocus(document) {
  const proto = document.defaultView.HTMLElement.prototype;
  const had = Object.prototype.hasOwnProperty.call(proto, "focus");
  const orig = proto.focus;
  const t = { last: null, restore: () => { if (had) proto.focus = orig; else delete proto.focus; } };
  proto.focus = function () { t.last = this; };
  return t;
}

test("clicking a shown image opens the viewer with the same URL", () => {
  const u = trackUrls();
  try {
    const { document, click } = shownImage();
    assert.equal(viewerOf(document), null, "no viewer before a click");
    click(tileImg(document));
    const v = viewerOf(document);
    assert.ok(v, "viewer open");
    assert.equal(v.getAttribute("role"), "dialog");
    assert.equal(v.getAttribute("aria-modal"), "true");
    assert.equal(v.getAttribute("aria-label"), "Image viewer");
    assert.ok(!appOf(document).contains(v), "the viewer is outside the inert UI");
    assert.equal(appOf(document).inert, true, "the rest of the UI is inert");
    const vi = v.querySelector("img");
    assert.equal(vi.getAttribute("src"), u.made[0].url, "the tile's URL");
    assert.equal(vi.getAttribute("alt"), "Image");
    assert.equal(u.made.length, 1, "no second URL");
    const close = elements(v).find((e) => e.tagName === "BUTTON");
    assert.equal(close.getAttribute("aria-label"), "Close");
    assert.equal(close.getAttribute("type"), "button");
    assert.deepEqual(u.revoked, []);
  } finally { u.restore(); }
});

test("viewer closes on close button, Escape and backdrop click but not image click", () => {
  const u = trackUrls();
  try {
    for (const how of ["button", "escape", "backdrop"]) {
      const { document, click } = shownImage();
      click(tileImg(document));
      const v = viewerOf(document);
      // A click on the image (bubbling to the backdrop) keeps the viewer open.
      fire(document, v.querySelector("img"), "click");
      assert.ok(viewerOf(document), `${how}: image click keeps it open`);
      fire(document, v.querySelector("img"), "keydown", { key: "Enter" });
      assert.ok(viewerOf(document), `${how}: other keys keep it open`);
      if (how === "button") fire(document, v.querySelector("button"), "click");
      if (how === "escape") fire(document, v.querySelector("button"), "keydown", { key: "Escape" });
      if (how === "backdrop") fire(document, v, "click");
      assert.equal(viewerOf(document), null, how);
      assert.equal(appOf(document).inert, false, `${how}: UI usable again`);
      // Closing the viewer does not close the image.
      assert.equal(imgs(document).length, 1, how);
      assert.deepEqual(u.revoked, [], how);
    }
    assert.equal(u.made.length, 3, "one URL per shown image, none for the viewer");
  } finally { u.restore(); }
});

test("viewer closes when the tile's URL is revoked", () => {
  const u = trackUrls();
  try {
    const cases = {
      "close image": (r) => r.click(button(r.document, "Close")),
      "conversation switch": (r) => r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Max"))),
      lock: (r) => r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lock"))),
      "screen change": (r) => r.h.apply({ t: "screen", screen: "pair" }),
      "screen chats again": (r) => r.h.apply({ t: "screen", screen: "chats" }),
      "attachment leaves the view": (r) => r.h.apply({ t: "messages", convId: CONV.id, append: false, items: [{ ...msgWith([]), body: "edited" }] }),
      "not an image any more": (r) => r.h.apply({ t: "messages", convId: CONV.id, append: false, items: [msgWith([att({ contentType: "application/pdf" })])] }),
      "tile image error": (r) => r.tileImg.dispatchEvent(new r.document.defaultView.Event("error")),
      "viewer image error": (r) => viewerOf(r.document).querySelector("img").dispatchEvent(new r.document.defaultView.Event("error")),
    };
    for (const [label, act] of Object.entries(cases)) {
      const r = shownImage();
      const url = u.made.at(-1).url;
      r.tileImg = tileImg(r.document);
      r.click(r.tileImg);
      assert.ok(viewerOf(r.document), label);
      act(r);
      assert.ok(u.revoked.includes(url), `${label}: URL revoked`);
      assert.equal(viewerOf(r.document), null, `${label}: viewer closed`);
      const app = appOf(r.document);
      assert.notEqual(app?.inert, true, `${label}: UI not inert`);
    }
    // The viewer's broken image is shown as damaged on the tile, like the tile's own,
    // and focus goes to the surviving tile's first control (not left on body).
    const r = shownImage();
    const f = trackFocus(r.document);
    try {
      r.click(tileImg(r.document));
      viewerOf(r.document).querySelector("img").dispatchEvent(new r.document.defaultView.Event("error"));
      assert.equal(r.document.querySelector(".att-error").textContent, "Damaged attachment");
      const tile = r.document.querySelector(".tile");
      assert.equal(f.last, tile.querySelector("button"), "focus on the damaged tile's first control");
      assert.ok(r.document.body.contains(f.last));
    } finally { f.restore(); }
  } finally { u.restore(); }
});

test("viewer closed by prune restores focus to the pane", () => {
  const u = trackUrls();
  try {
    // The attachment leaves the view (message edited): the tile is gone, focus goes to
    // the message list (focusable by script only, not a tab stop).
    {
      const { h, document, click } = shownImage();
      const f = trackFocus(document);
      try {
        click(tileImg(document));
        assert.ok(viewerOf(document).contains(f.last), "focus in the viewer");
        h.apply({ t: "messages", convId: CONV.id, append: false, items: [{ ...msgWith([]), body: "edited" }] });
        assert.ok(viewerOf(document) === null);
        const list = document.querySelector(".messages");
        assert.ok(f.last === list, "focus on the message list");
        assert.equal(list.getAttribute("tabindex"), "-1", "not a tab stop");
        assert.ok(document.body.contains(f.last), "a live element");
      } finally { f.restore(); }
    }
    // Not an image any more: the tile survives (Save only), focus on its first button.
    {
      const { h, document, click } = shownImage();
      const f = trackFocus(document);
      try {
        click(tileImg(document));
        h.apply({ t: "messages", convId: CONV.id, append: false, items: [msgWith([att({ contentType: "application/pdf" })])] });
        assert.ok(viewerOf(document) === null);
        const tile = document.querySelector(".tile");
        assert.ok(f.last === tile.querySelector("button"), "the surviving tile's first button");
        assert.ok(document.body.contains(f.last), "a live element, not the pruned one");
      } finally { f.restore(); }
    }
    // Lock: no refocus (the screen goes), and no late refocus on a later update.
    {
      const { h, document, click } = shownImage();
      const f = trackFocus(document);
      try {
        click(tileImg(document));
        const inViewer = f.last;
        click(elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lock")));
        assert.ok(viewerOf(document) === null);
        assert.ok(f.last === inViewer, "no focus move on lock");
        h.apply({ t: "messages", convId: CONV.id, append: false, items: [msgWith([])] });
        assert.ok(f.last === inViewer, "nothing pending");
      } finally { f.restore(); }
    }
  } finally { u.restore(); }
});

test("tab stays inside the viewer", () => {
  const u = trackUrls();
  const { document, click } = shownImage();
  const f = trackFocus(document);
  // linkedom has no activeElement: the last focused element stands in for it.
  Object.defineProperty(document, "activeElement", { configurable: true, get: () => f.last ?? document.body });
  const tab = (node, shiftKey = false) => {
    const ev = new document.defaultView.Event("keydown", { bubbles: true, cancelable: true });
    Object.assign(ev, { key: "Tab", shiftKey });
    node.dispatchEvent(ev);
    return ev;
  };
  try {
    click(tileImg(document));
    const v = viewerOf(document);
    const close = v.querySelector("button");
    assert.ok(f.last === close);
    // One focusable element: Tab and Shift+Tab stay on it.
    for (const shift of [false, true]) {
      const ev = tab(close, shift);
      assert.equal(ev.defaultPrevented, true, `shift=${shift}: the browser does not move focus`);
      assert.ok(f.last === close, `shift=${shift}`);
    }
    // Anything else focusable in the viewer is part of the cycle, both ways.
    const extra = document.createElement("button");
    v.appendChild(extra);
    tab(close);
    assert.ok(f.last === extra, "Tab: next");
    tab(extra);
    assert.ok(f.last === close, "Tab from the last wraps to the first");
    tab(close, true);
    assert.ok(f.last === extra, "Shift+Tab from the first wraps to the last");
    tab(extra, true);
    assert.ok(f.last === close, "Shift+Tab: previous");
    // Focus outside the viewer (e.g. on body after a click): Tab brings it back in.
    f.last = null;
    tab(v);
    assert.ok(f.last === close);
    // Other keys are not handled; the viewer stays open throughout.
    const enter = tab(close);
    assert.ok(enter.defaultPrevented);
    assert.ok(viewerOf(document), "still open");
  } finally { delete document.activeElement; f.restore(); u.restore(); }
});

test("re-render keeps one viewer and one URL", () => {
  const u = trackUrls();
  try {
    const { h, document, click } = shownImage();
    click(tileImg(document));
    // Updates that re-render the tile, the message list and the pane.
    h.apply({ t: "messages", convId: CONV.id, append: false, items: [msgWith([att()])] });
    h.apply({ t: "conversations", items: [{ ...CONV, title: "Lena B" }, CONV2] });
    h.apply({ t: "attachmentError", msgId: "m1", index: 0, code: "network" });
    h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/jpeg", bytes: bytes() });
    assert.equal(document.querySelectorAll(".viewer").length, 1);
    // Opening again (from the re-rendered tile) replaces, never stacks.
    click(button(document, "Full screen"));
    click(tileImg(document));
    assert.equal(document.querySelectorAll(".viewer").length, 1);
    assert.equal(u.made.length, 1);
    assert.equal(viewerOf(document).querySelector("img").getAttribute("src"), u.made[0].url);
    assert.equal(tileImg(document).getAttribute("src"), u.made[0].url);
    assert.deepEqual(u.revoked, []);
    // Still tied to the tile after the re-renders: closing the image closes it.
    click(button(document, "Close"));
    assert.equal(viewerOf(document), null);
    assert.deepEqual(u.revoked, [u.made[0].url]);
  } finally { u.restore(); }
});

test("escape closes the viewer and restores focus", () => {
  const u = trackUrls();
  const { h, document, click } = shownImage();
  const f = trackFocus(document);
  try {
    click(button(document, "Full screen"));
    const v = viewerOf(document);
    assert.ok(f.last && v.contains(f.last), "focus moves into the viewer");
    // The tile is re-rendered while the viewer is open: focus goes to the live tile.
    h.apply({ t: "messages", convId: CONV.id, append: false, items: [msgWith([att()])] });
    fire(document, f.last, "keydown", { key: "Escape" });
    assert.equal(viewerOf(document), null);
    assert.equal(f.last, button(document, "Full screen"), "focus back on the tile");
    assert.ok(document.body.contains(f.last), "a live element");
  } finally { f.restore(); u.restore(); }
});

test("full screen button is keyboard reachable", () => {
  const u = trackUrls();
  try {
    const r = chatWith([att()]);
    assert.equal(button(r.document, "Full screen"), undefined, "only for a shown image");
    r.click(button(r.document, "Show"));
    assert.equal(button(r.document, "Full screen"), undefined, "not while loading");
    r.h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/jpeg", bytes: bytes() });
    const b = button(r.document, "Full screen");
    assert.ok(b, "a real button");
    assert.equal(b.getAttribute("type"), "button");
    assert.equal(b.disabled, false);
    assert.equal(b.getAttribute("tabindex"), null, "in the tab order");
    r.click(b);
    assert.ok(viewerOf(r.document));
    assert.equal(viewerOf(r.document).querySelector("img").getAttribute("src"), u.made[0].url);
  } finally { u.restore(); }
});

test("preview aspect ratio follows the attachment, clamped", () => {
  assert.equal(R.previewRatio(640, 480), 640 / 480);
  assert.equal(R.previewRatio(10000, 10), 4);
  assert.equal(R.previewRatio(10, 10000), 0.25);
  assert.equal(R.previewRatio(0, 480), null);
  assert.equal(R.previewRatio(640, 0), null);
  const ratioOf = (over) => {
    const { document } = chatWith([att(over)]);
    const p = document.querySelector(".tile .att-preview, .tile .att-box");
    return p.style.getPropertyValue("--ar");
  };
  assert.equal(ratioOf({ width: 400, height: 800 }), "0.5000");
  assert.equal(ratioOf({ width: 4000, height: 10, blurHash: null }), "4.0000");
  assert.equal(ratioOf({ width: 0, height: 0 }), "", "unknown size: the CSS default (4/3)");
});

test("non-image types offer Save only", () => {
  const u = trackUrls();
  try {
    const types = ["image/svg+xml", "image/heic", "image/heif", "application/pdf", "text/html", "video/mp4", "", "image/jpeg2"];
    for (const contentType of types) {
      const { h, document, sent, click } = chatWith([att({ contentType })]);
      assert.equal(button(document, "Show"), undefined, contentType);
      const save = button(document, "Save");
      assert.ok(save, contentType);
      assert.equal(save.getAttribute("type"), "button");
      click(save);
      click(save); // no acknowledgement awaited: the button stays usable
      assert.deepEqual(sent.slice(-2), [{ t: "saveAttachment", msgId: "m1", index: 0 },
        { t: "saveAttachment", msgId: "m1", index: 0 }], contentType);
      // Even bytes delivered for it never become a URL.
      h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/svg+xml", bytes: bytes() });
    }
    // An image tile whose bytes arrive with a non-image type: dropped.
    const { h, document, click } = chatWith([att()]);
    click(button(document, "Show"));
    h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/svg+xml", bytes: bytes() });
    assert.equal(u.made.length, 0);
    assert.equal(imgs(document).length, 0);
  } finally { u.restore(); }
});

const CODE_TEXT = {
  gone: "No longer available",
  network: "Couldn't load, retry",
  damaged: "Damaged attachment",
  tooLarge: "Too large to open here",
  capReached: "Kept media full (1.1 GB). Remove kept media to keep more.",
};

test("error codes show fixed text", () => {
  for (const [code, msg] of Object.entries(CODE_TEXT)) {
    const { h, document, click } = chatWith([att()]);
    click(button(document, "Show"));
    h.apply({ t: "attachmentError", msgId: "m1", index: 0, code });
    const note = document.querySelector(".tile .att-error");
    assert.ok(note, code);
    assert.equal(note.textContent, msg);
    assert.equal(note.getAttribute("role"), "status");
  }
  // Network errors can be retried.
  const { h, document, sent, click } = chatWith([att()]);
  click(button(document, "Show"));
  h.apply({ t: "attachmentError", msgId: "m1", index: 0, code: "network" });
  // Errors for other messages change nothing.
  h.apply({ t: "attachmentError", msgId: "other", index: 0, code: "gone" });
  assert.equal(document.querySelectorAll(".att-error").length, 1);
  assert.equal(document.querySelector(".att-error").textContent, CODE_TEXT.network);
  click(button(document, "Show"));
  assert.equal(sent.filter((a) => a.t === "openAttachment").length, 2);
  assert.equal(document.querySelectorAll(".att-error").length, 0, "retry clears the error");
  // After a final error there is nothing to show.
  h.apply({ t: "attachmentError", msgId: "m1", index: 0, code: "gone" });
  assert.equal(button(document, "Show"), undefined);
  assert.ok(button(document, "Keep"), "the tile and its preview stay");
  assert.ok(document.querySelector(".tile canvas"), "preview kept");
});

test("keep, kept and keep media automatically", () => {
  const { h, document, sent, click } = chatWith([att(), att({ index: 1, kept: true })]);
  click(button(document, "Keep"));
  assert.deepEqual(sent.at(-1), { t: "keepAttachment", msgId: "m1", index: 0 });
  click(button(document, "Kept ✓ (remove)"));
  assert.deepEqual(sent.at(-1), { t: "unkeepAttachment", msgId: "m1", index: 1 });
  const toggle = button(document, "Keep media automatically");
  assert.ok(toggle);
  assert.equal(toggle.getAttribute("type"), "button");
  assert.equal(toggle.getAttribute("aria-pressed"), "false");
  click(toggle);
  assert.deepEqual(sent.at(-1), { t: "setAutoKeep", convId: CONV.id, on: true });
  h.apply({ t: "conversations", items: [{ ...CONV, autoKeep: true }] });
  assert.equal(button(document, "Keep media automatically").getAttribute("aria-pressed"), "true");
  click(button(document, "Keep media automatically"));
  assert.deepEqual(sent.at(-1), { t: "setAutoKeep", convId: CONV.id, on: false });
  // The cap notice is shown once, however often it comes.
  h.apply({ t: "keepCapReached" });
  h.apply({ t: "keepCapReached" });
  const notes = () => elements(document.body).filter((e) => (e.getAttribute("class") ?? "").includes("note") && !e.hidden &&
    e.textContent.includes(CODE_TEXT.capReached));
  assert.equal(notes().length, 1);
  assert.equal(notes()[0].getAttribute("role"), "status");
  click(button(document, "Dismiss"));
  h.apply({ t: "keepCapReached" });
  assert.equal(notes().length, 0, "dismissed for the session");
  // Every button has an accessible name.
  for (const b of elements(document.body).filter((e) => e.tagName === "BUTTON")) {
    assert.ok(b.textContent.trim() || b.getAttribute("aria-label"), "button has a name");
    assert.equal(b.getAttribute("type"), "button");
  }
});

test("blurhash decodes known hash", async () => {
  const BH = await import("../build/renderer/blurhash.js");
  // Reference: woltapp/blurhash TypeScript `decode` (npm blurhash@2.0.5), README hash.
  const px = BH.decodeBlurhash(HASH, 32, 32);
  const at = (p, w, x, y) => Array.from(p.slice((y * w + x) * 4, (y * w + x) * 4 + 4));
  assert.equal(px.length, 32 * 32 * 4);
  assert.deepEqual(at(px, 32, 0, 0), [135, 164, 177, 255]);
  assert.deepEqual(at(px, 32, 31, 31), [133, 142, 147, 255]);
  assert.deepEqual(at(px, 32, 16, 10), [166, 148, 138, 255]);
  assert.deepEqual(at(px, 32, 5, 31), [144, 146, 143, 255]);
  assert.deepEqual(at(px, 32, 31, 0), [137, 166, 181, 255]);
  const px2 = BH.decodeBlurhash(HASH, 32, 20);
  assert.deepEqual(at(px2, 32, 19, 10), [155, 130, 114, 255]);
  assert.deepEqual(at(px2, 32, 31, 19), [132, 142, 147, 255]);
  // Bounded output size.
  assert.equal(BH.decodeBlurhash(HASH, 4096, 4096), null);
  assert.equal(BH.decodeBlurhash(HASH, 33, 32), null);
  assert.equal(BH.decodeBlurhash(HASH, 32, 33), null);
  assert.equal(BH.decodeBlurhash(HASH, 0, 32), null);
  // 9x9 components (size flag 80, the spec maximum) are accepted; worst case finishes with finite values.
  const D = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz#$%*+,-.:;=?@[]^_{|}~";
  const max9 = D[80] + "~" + "~~~~" + "~~".repeat(80);
  assert.equal(max9.length, 166);
  const t0 = Date.now();
  const big = BH.decodeBlurhash(max9, 32, 32);
  assert.ok(Date.now() - t0 < 1000, "bounded work");
  assert.equal(big.length, 32 * 32 * 4);
  assert.ok(big.every((v) => Number.isFinite(v) && v >= 0 && v <= 255));
  // A size flag over 80 (10 components on an axis) is rejected at any length.
  for (const f of [81, 82]) {
    for (const n of [100, 110, 166, 4 + 2 * 90]) assert.equal(BH.decodeBlurhash(D[f] + "0".repeat(n - 1), 32, 32), null, `${f}/${n}`);
  }
  assert.deepEqual(BH.previewSize(4000, 3000), [32, 24]);
  assert.deepEqual(BH.previewSize(10, 4000), [1, 32]);
  assert.deepEqual(BH.previewSize(0, 0), [32, 32]);
  // A tile with a valid hash draws a canvas.
  const { document } = chatWith([att()]);
  const c = document.querySelector(".tile canvas");
  assert.ok(c, "canvas preview");
  assert.equal(c.getAttribute("width"), "32");
  assert.equal(c.getAttribute("height"), "24");
});

test("invalid blurhash falls back", async () => {
  const BH = await import("../build/renderer/blurhash.js");
  for (const bad of ["", "L", "LEHV6nWB2yk8pyo0adR*.7kCMdn", HASH + "0", "LEHV6nWB2yk8pyo0adR*.7kCMd\"j",
    "LEHV6nWB2yk8pyo0adR*.7kCMdé", "<script>", "0".repeat(10_000)]) {
    assert.equal(BH.decodeBlurhash(bad, 32, 32), null, JSON.stringify(bad.slice(0, 40)));
  }
  for (const blurHash of [null, "not a hash", "<img src=x onerror=alert(1)>"]) {
    const { document } = chatWith([att({ blurHash })]);
    assert.equal(document.querySelectorAll(".tile canvas").length, 0, String(blurHash));
    assert.equal(document.querySelectorAll(".tile .att-box").length, 1, String(blurHash));
  }
});

/** The theme toggle: the one button labelled "Switch to …". */
const themeToggle = (document) =>
  elements(document.body).filter((e) => e.tagName === "BUTTON" && /^Switch to /.test(e.getAttribute("aria-label") ?? ""));

/** The icon a toggle draws: "sun" (a circle and rays) or "moon" (one path, no rays). */
function iconOf(btn) {
  const svgs = elements(btn).filter((e) => e.tagName.toLowerCase() === "svg");
  assert.equal(svgs.length, 1, "one inline svg");
  const svg = svgs[0];
  assert.equal(svg.namespaceURI, "http://www.w3.org/2000/svg", "built with createElementNS");
  assert.equal(svg.getAttribute("aria-hidden"), "true");
  assert.equal(svg.getAttribute("focusable"), "false");
  const parts = elements(svg).filter((e) => e !== svg);
  for (const e of [svg, ...parts]) {
    for (const attr of ["fill", "stroke"]) {
      const v = e.getAttribute(attr);
      assert.ok(v === null || v === "none" || v === "currentColor", `${attr}=${v}: currentColor only`);
    }
  }
  return svg.getAttribute("data-icon");
}

test("toggle shows sun in dark and moon in light", () => {
  const { h, document } = rendererWithPort();
  const root = document.documentElement;
  assert.equal(root.getAttribute("data-theme"), null, "the served palette is dark until the shell says otherwise");
  h.apply({ t: "screen", screen: "pair" });
  assert.deepEqual(themeToggle(document), [], "the toggle is on the chats screen only");

  h.apply({ t: "screen", screen: "chats" });
  let [t, ...rest] = themeToggle(document);
  assert.ok(t && rest.length === 0, "one toggle");
  assert.equal(t.getAttribute("type"), "button");
  assert.ok(t.closest(".side-head"), "in the chats header");
  assert.equal(t.getAttribute("aria-label"), "Switch to light", "dark by default");
  assert.equal(iconOf(t), "sun");
  assert.equal(t.textContent, "", "icon only: the name is the aria-label");
  assert.equal(t.getAttribute("aria-pressed"), null, "an action, not a pressed state");

  h.apply({ t: "theme", mode: "light" });
  assert.equal(root.getAttribute("data-theme"), "light");
  [t] = themeToggle(document);
  assert.equal(t.getAttribute("aria-label"), "Switch to dark");
  assert.equal(iconOf(t), "moon");
  h.apply({ t: "theme", mode: "dark" });
  assert.equal(root.getAttribute("data-theme"), "dark");
  [t] = themeToggle(document);
  assert.equal(t.getAttribute("aria-label"), "Switch to light");
  assert.equal(iconOf(t), "sun");

  // A screen change keeps the theme; a fresh chats screen shows the current one.
  h.apply({ t: "theme", mode: "light" });
  h.apply({ t: "screen", screen: "link" });
  assert.equal(root.getAttribute("data-theme"), "light");
  h.apply({ t: "screen", screen: "chats" });
  assert.equal(themeToggle(document)[0].getAttribute("aria-label"), "Switch to dark");
  assert.equal(iconOf(themeToggle(document)[0]), "moon");
  // No inline styles for the theme: only the attribute.
  assert.equal(root.getAttribute("style"), null);
});

test("toggle flips and persists the choice", () => {
  const { h, document, sent, click } = rendererWithPort();
  h.apply({ t: "screen", screen: "chats" });
  const setThemes = () => sent.filter((a) => a.t === "setTheme");
  click(themeToggle(document)[0]);
  assert.deepEqual(setThemes(), [{ t: "setTheme", mode: "light" }], "dark flips to light, saved via the shell");
  // Not optimistic: the shell applies it once the vault has stored it.
  assert.equal(themeToggle(document)[0].getAttribute("aria-label"), "Switch to light");
  assert.equal(document.documentElement.getAttribute("data-theme"), null);
  h.apply({ t: "theme", mode: "light" });
  click(themeToggle(document)[0]);
  assert.deepEqual(setThemes().at(-1), { t: "setTheme", mode: "dark" }, "light flips to dark");
  h.apply({ t: "theme", mode: "dark" });
  click(themeToggle(document)[0]);
  assert.deepEqual(setThemes().at(-1), { t: "setTheme", mode: "light" });
  assert.equal(setThemes().length, 3);
});

// ---- history import UI ----

const click = (document, el) => el.dispatchEvent(new document.defaultView.Event("click"));

const HP = (phase, done = 0, total = 0, detail = null) => ({ t: "historyProgress", phase, done, total, detail });
const historyBox = (document) => document.querySelector(".history");
const STOP = "Stop for now — continues next time you unlock";

function chatsOnly() {
  const r = rendererWithPort();
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [CONV] });
  return r;
}

test("history_texts_per_phase", () => {
  assert.equal(R.historyText(HP("waiting", 0, 3_600_000)), "Waiting for your phone to send your history… (up to 60 min)");
  assert.equal(R.historyText(HP("waiting", 0, 3_600_000), 30 * 60_000 + 1), "Waiting for your phone to send your history… (up to 30 min)");
  assert.equal(R.historyText(HP("waiting", 0, 3_600_000), 99 * 60_000), "Waiting for your phone to send your history… (up to 1 min)");
  assert.equal(R.historyText(HP("downloading", 0)), "Downloading history (0 B)");
  assert.equal(R.historyText(HP("downloading", 5_300_000)), "Downloading history (5.3 MB)");
  assert.equal(R.historyText(HP("downloading", 5 * 1024 * 1024 + 300 * 1024)), "Downloading history (5.6 MB)");
  assert.equal(R.historyText(HP("verifying")), "Checking history");
  assert.equal(R.historyText(HP("importing", 120, 130)), "Importing messages (120 / 130 so far)");
  assert.equal(R.historyText(HP("done", 1200, 1234)), "History imported: 1200 messages. 34 items not shown.");
  assert.equal(R.historyText(HP("done", 7, 7)), "History imported: 7 messages.");
  assert.equal(R.historyText(HP("failed", 0, 0, "no_history")), "Your phone sent no history.");
  assert.equal(R.historyText(HP("failed", 0, 0, "relink")), "Your phone asked to link again.");
  assert.equal(R.historyText(HP("failed", 0, 0, "expired")), "History is no longer available.");
  assert.equal(R.historyText(HP("failed", 0, 0, "unverified")), "History could not be verified and was not imported.");
  assert.equal(R.historyText(HP("failed", 0, 0, "too_large")), "History is too large for this browser.");
  assert.equal(R.historyText(HP("failed", 0, 0, "partial")), "History was imported only partly: the rest could not be read.");
  assert.equal(R.historyText(HP("failed")), "History import paused. It continues when you're online again.");
});

test("history_panel_shows_each_phase_with_the_right_button", () => {
  const { h, document } = chatsOnly();
  assert.ok(historyBox(document).hidden, "nothing to show yet");
  const cases = [
    [HP("waiting", 0, 3_600_000), "Waiting for your phone to send your history… (up to 60 min)", ["Skip history"]],
    [HP("downloading", 2_000_000), "Downloading history (2.0 MB)", [STOP]],
    [HP("verifying"), "Checking history", [STOP]],
    [HP("importing", 3, 4), "Importing messages (3 / 4 so far)", [STOP]],
    [HP("done", 3, 4), "History imported: 3 messages. 1 items not shown.", ["Dismiss"]],
    [HP("failed", 0, 0, "relink"), "Your phone asked to link again.", ["Dismiss"]],
    [HP("failed"), "History import paused. It continues when you're online again.", ["Dismiss"]],
  ];
  for (const [u, line, buttons] of cases) {
    h.apply(u);
    const box = historyBox(document);
    assert.ok(!box.hidden, u.phase);
    assert.equal(box.querySelector(".history-text").textContent, line);
    assert.deepEqual([...box.querySelectorAll("button")].map((b) => b.textContent), buttons, u.phase);
  }
  // Skip only while waiting; Stop only while downloading, checking or importing.
  click(document, button(document, "Dismiss"));
  assert.ok(historyBox(document).hidden);
});

test("skip_waits_for_the_answer_and_shows_a_failure", () => {
  const { h, document, sent } = chatsOnly();
  h.apply(HP("waiting", 0, 3_600_000));
  click(document, button(document, "Skip history"));
  assert.deepEqual(sent.at(-1), { t: "skipHistory" });
  const busy = button(document, "Skipping…");
  assert.ok(busy && busy.disabled, "no second skip while the first is pending");
  // The skip lost a race with a lock: the panel says so, nothing is assumed.
  h.apply({ t: "historyAction", action: "skip", ok: false });
  assert.ok(!historyBox(document).hidden);
  assert.equal(historyBox(document).querySelector(".history-note").textContent, "History could not be skipped. Try again.");
  assert.ok(!button(document, "Skip history").disabled);
  click(document, button(document, "Skip history"));
  h.apply({ t: "historyAction", action: "skip", ok: true });
  assert.ok(historyBox(document).hidden, "skipped: nothing more to show");
});

test("a_refused_skip_that_halted_the_transfer_leaves_no_stale_phase", () => {
  const { h, document, sent } = chatsOnly();
  h.apply(HP("waiting", 0, 3_600_000));
  click(document, button(document, "Skip history"));
  assert.deepEqual(sent.at(-1), { t: "skipHistory" });
  // The wait ended with the archive just before the skip: the download begins,
  // then the skip is refused and the transfer of this session is over.
  h.apply(HP("downloading", 0));
  h.apply({ t: "historyAction", action: "skip", ok: false });
  h.apply({ t: "historyHalted" });
  const box = historyBox(document);
  assert.ok(!box.hidden);
  assert.equal(box.querySelector(".history-text"), null, "no stale downloading line");
  assert.equal(box.querySelector(".history-note").textContent,
    "History could not be skipped: the download had already begun. It continues next time you unlock.");
  assert.deepEqual([...box.querySelectorAll("button")].map((b) => b.textContent), ["Dismiss"], "no Stop for a job that is gone");
  // Late progress of the ended job changes nothing.
  h.apply(HP("downloading", 5_000_000));
  assert.equal(historyBox(document).querySelector(".history-text"), null);
  click(document, button(document, "Dismiss"));
  assert.ok(historyBox(document).hidden);
});

test("stop_keeps_the_transfer_for_next_time", () => {
  const { h, document, sent } = chatsOnly();
  h.apply(HP("importing", 10, 20));
  click(document, button(document, STOP));
  assert.deepEqual(sent.at(-1), { t: "stopHistory" });
  assert.ok(button(document, STOP).disabled);
  h.apply({ t: "historyAction", action: "stop", ok: false });
  assert.equal(historyBox(document).querySelector(".history-note").textContent, "History could not be stopped. Try again.");
  click(document, button(document, STOP));
  h.apply({ t: "historyAction", action: "stop", ok: true });
  assert.equal(historyBox(document).textContent.includes("History import stopped. It continues next time you unlock."), true);
  assert.equal(button(document, STOP), undefined);
  click(document, button(document, "Dismiss"));
  assert.ok(historyBox(document).hidden);
  // An answer nobody waits for changes nothing.
  h.apply({ t: "historyAction", action: "skip", ok: false });
  assert.ok(historyBox(document).hidden);
});

test("link_screen_offers_history_transfer_checked_by_default", () => {
  const { h, document, sent } = rendererWithPort();
  h.apply({ t: "screen", screen: "link" });
  const box = document.querySelector("#with-history");
  assert.equal(box.getAttribute("type"), "checkbox");
  assert.equal(box.checked, true);
  assert.equal(document.querySelector("label[for=with-history]").textContent, "Transfer message history");
  // Right under the heading.
  assert.equal(document.querySelector("h1").nextElementSibling.querySelector("#with-history"), box);
  click(document, document.querySelector(".card button.secondary"));
  assert.equal(sent.at(-1).withHistory, true);
  h.apply({ t: "linkStatus", status: "error" });
  box.checked = false;
  click(document, document.querySelector(".card button.secondary"));
  assert.equal(sent.at(-1).withHistory, false);
});

// ---- names, removed messages, read, media ----

test("long_rtl_and_zero_width_names_render_escaped_and_bounded", () => {
  const evil = "‮evil" + "x".repeat(10_000) + "<img src=x onerror=alert(1)>";
  const zw = "​‍﻿⁠";
  const { h, document } = rendererWithPort();
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [{ ...CONV, title: evil }, { ...CONV2, title: zw }] });
  const names = [...document.querySelectorAll("button.conv .name")];
  const long = names.find((n) => n.textContent.includes("evil"));
  assert.ok(long.textContent.length <= R.MAX_TITLE_SHOWN + 20, `bounded: ${long.textContent.length}`);
  assert.ok(long.textContent.startsWith("⟨U+202E⟩"), "the override is shown, not applied");
  assert.ok(long.textContent.endsWith("…"));
  assert.equal(long.getAttribute("dir"), "auto");
  assert.ok(names.some((n) => n.textContent === "Unknown"), "an invisible-only name reads Unknown");
  for (const e of elements(document.querySelector("nav.list"))) {
    assert.ok(["BUTTON", "SPAN", "NAV", "P"].includes(e.tagName), e.tagName);
    assert.ok(!e.getAttributeNames().some((a) => /^on|^src$|^href$/i.test(a)), e.getAttributeNames().join());
  }
  // The open conversation's header too.
  click(document, long.closest("button"));
  const title = document.querySelector(".pane-head .title");
  assert.ok(title.textContent.length <= R.MAX_TITLE_SHOWN + 20);
  assert.ok(!document.querySelector(".pane-head img"));
  assert.equal(R.displayTitle("Ann​a"), "Anna");
});

test("display_title_treats_blank_characters_as_invisible", () => {
  for (const blank of ["\u{E0020}\u{E0041}\u{E007F}", "\u3164", "\u115F", "\uFFA0", "\u2800\u2800", " \u3164 \u2800 ",
    "\u{E0000}", "\u200B\u3164", "\u3164".repeat(500)]) {
    assert.equal(R.displayTitle(blank), "Unknown", JSON.stringify(blank));
  }
  // Next to visible text they stay (tag characters complete flag emoji).
  const scotland = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}";
  assert.equal(R.displayTitle(scotland), scotland);
  assert.equal(R.displayTitle("Lena\u2800"), "Lena\u2800");
  // Long blank-only or space-only titles are Unknown too, not a lone "…".
  assert.equal(R.displayTitle(" ".repeat(500)), "Unknown");
  assert.equal(R.displayTitle("a".repeat(300)), "a".repeat(R.MAX_TITLE_SHOWN) + "…");
});

test("removed_message_leaves_the_open_view", () => {
  const r = chatWith([]);
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [{ ...msgWith([], "m2"), body: "second" }] });
  assert.equal(r.document.querySelectorAll(".msg").length, 2);
  r.h.apply({ t: "messageRemoved", convId: CONV2.id, messageId: "m2" }); // another conversation: nothing
  assert.equal(r.document.querySelectorAll(".msg").length, 2);
  r.h.apply({ t: "messageRemoved", convId: CONV.id, messageId: "m2" });
  assert.equal(r.document.querySelectorAll(".msg").length, 1);
  assert.ok(!r.document.body.textContent.includes("second"));
});

test("an_open_visible_conversation_is_marked_read", () => {
  const r = rendererWithPort();
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [{ ...CONV, unread: 2 }, CONV2] });
  click(r.document, elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lena")));
  assert.deepEqual(r.sent.slice(-2), [{ t: "openConversation", id: CONV.id }, { t: "markRead", convId: CONV.id }]);
  const n = r.sent.length;
  // A new incoming message while visible: read.
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [msgWith([], "m9")] });
  assert.deepEqual(r.sent.slice(n), [{ t: "markRead", convId: CONV.id }]);
  // Our own message or an already read one: nothing to mark.
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [{ ...msgWith([], "m9"), status: "read" }] });
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [{ ...msgWith([], "me.1"), outgoing: true, status: "sent" }] });
  assert.equal(r.sent.length, n + 1);
  // A background tab does not read; showing it again does.
  Object.defineProperty(r.document, "visibilityState", { value: "hidden", configurable: true });
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [msgWith([], "m10")] });
  assert.equal(r.sent.length, n + 1);
  Object.defineProperty(r.document, "visibilityState", { value: "visible", configurable: true });
  r.document.dispatchEvent(new r.document.defaultView.Event("visibilitychange"));
  assert.deepEqual(r.sent.at(-1), { t: "markRead", convId: CONV.id });
});

test("media_missing_from_transferred_history_has_its_own_text", () => {
  const r = chatWith([att()]);
  click(r.document, button(r.document, "Show"));
  r.h.apply({ t: "attachmentError", msgId: "m1", index: 0, code: "unavailable" });
  assert.equal(r.document.querySelector(".att-error").textContent, "Not available in transferred history");
  assert.equal(button(r.document, "Show"), undefined, "final: no Show");
  const g = chatWith([att()]);
  click(g.document, button(g.document, "Show"));
  g.h.apply({ t: "attachmentError", msgId: "m1", index: 0, code: "gone" });
  assert.equal(g.document.querySelector(".att-error").textContent, "No longer available");
});

test("a_running_open_or_keep_can_be_cancelled", () => {
  const r = chatWith([att()]);
  assert.equal(button(r.document, "Cancel"), undefined, "nothing runs: no Cancel");
  click(r.document, button(r.document, "Show"));
  assert.ok(r.document.querySelector(".att-meta").textContent.includes("Loading…"));
  click(r.document, button(r.document, "Cancel"));
  assert.deepEqual(r.sent.at(-1), { t: "cancelAttachment", msgId: "m1", index: 0 });
  assert.ok(!r.document.querySelector(".att-meta").textContent.includes("Loading…"), "back to normal");
  assert.equal(button(r.document, "Cancel"), undefined);
  r.h.apply({ t: "attachmentError", msgId: "m1", index: 0, code: "cancelled" });
  assert.equal(r.document.querySelector(".att-error"), null, "no error line for a cancel");
  assert.ok(button(r.document, "Show"));
  // Late bytes after a cancel make no URL.
  const urls = trackUrls();
  try {
    r.h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/jpeg", bytes: bytes() });
    assert.equal(urls.made.length, 0);
  } finally {
    urls.restore();
  }

  click(r.document, button(r.document, "Keep"));
  assert.deepEqual(r.sent.at(-1), { t: "keepAttachment", msgId: "m1", index: 0 });
  assert.ok(r.document.querySelector(".att-meta").textContent.includes("Keeping…"));
  assert.equal(button(r.document, "Keep"), undefined);
  click(r.document, button(r.document, "Cancel"));
  assert.deepEqual(r.sent.at(-1), { t: "cancelAttachment", msgId: "m1", index: 0 });
  assert.ok(button(r.document, "Keep"), "back to normal");
  r.h.apply({ t: "attachmentError", msgId: "m1", index: 0, code: "cancelled" });
  assert.equal(r.document.querySelector(".att-error"), null);

  // A keep that completes leaves the Keeping state.
  click(r.document, button(r.document, "Keep"));
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [msgWith([att({ kept: true })])] });
  assert.equal(button(r.document, "Cancel"), undefined);
  assert.ok(button(r.document, "Kept ✓ (remove)"));
});

test("reset_button_asks_the_shell_and_reset_notices_have_fixed_text", () => {
  const { h, document, sent } = chatsOnly();
  click(document, document.querySelector("button[aria-label='Reset signal-web data']"));
  assert.deepEqual(sent.at(-1), { t: "resetData" });
  h.apply({ t: "screen", screen: "pair" });
  h.apply({ t: "notice", notice: "reset" });
  assert.ok(document.body.textContent.includes("signal-web data was deleted from your vault."));
  h.apply({ t: "notice", notice: "resetFailed" });
  assert.ok(document.body.textContent.includes("signal-web data could not be deleted."));
});

// ---- fix round 1 ----

test("a_progress_event_between_the_click_and_the_answer_keeps_the_stop_pending", () => {
  const { h, document, sent } = chatsOnly();
  h.apply(HP("downloading", 1024 * 1024));
  click(document, button(document, STOP));
  assert.deepEqual(sent.at(-1), { t: "stopHistory" });
  // A throttled byte count arrives before the answer.
  h.apply(HP("downloading", 2 * 1024 * 1024));
  assert.ok(button(document, STOP).disabled, "still waiting for the answer");
  h.apply({ t: "historyAction", action: "stop", ok: true });
  assert.ok(historyBox(document).textContent.includes("History import stopped. It continues next time you unlock."));
  assert.equal(button(document, STOP), undefined);
  // Stale progress of the stopped job changes nothing until the next session.
  h.apply(HP("downloading", 3 * 1024 * 1024));
  assert.ok(!historyBox(document).textContent.includes("Downloading"));

  // A failed stop is reported even after a progress event.
  const b = chatsOnly();
  b.h.apply(HP("importing", 1, 2));
  click(b.document, button(b.document, STOP));
  b.h.apply(HP("importing", 2, 3));
  b.h.apply({ t: "historyAction", action: "stop", ok: false });
  assert.equal(historyBox(b.document).querySelector(".history-note").textContent, "History could not be stopped. Try again.");
  assert.ok(!button(b.document, STOP).disabled);

  // Same for skip.
  const c = chatsOnly();
  c.h.apply(HP("waiting", 0, 3_600_000));
  click(c.document, button(c.document, "Skip history"));
  c.h.apply(HP("waiting", 0, 3_600_000));
  c.h.apply({ t: "historyAction", action: "skip", ok: false });
  assert.equal(historyBox(c.document).querySelector(".history-note").textContent, "History could not be skipped. Try again.");
});

test("a_late_cancelled_answer_does_not_clobber_a_new_request", () => {
  const r = chatWith([att()]);
  const urls = trackUrls();
  try {
    click(r.document, button(r.document, "Show"));
    click(r.document, button(r.document, "Cancel"));
    click(r.document, button(r.document, "Show")); // a new open
    r.h.apply({ t: "attachmentError", msgId: "m1", index: 0, code: "cancelled" }); // the old one's answer
    assert.ok(r.document.querySelector(".att-meta").textContent.includes("Loading…"), "the new open still loads");
    r.h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/jpeg", bytes: bytes() });
    assert.equal(urls.made.length, 1, "its bytes are shown");
  } finally {
    urls.restore();
  }
  click(r.document, button(r.document, "Close"));
  click(r.document, button(r.document, "Keep"));
  click(r.document, button(r.document, "Cancel"));
  click(r.document, button(r.document, "Keep")); // a new keep
  r.h.apply({ t: "attachmentError", msgId: "m1", index: 0, code: "cancelled" });
  assert.ok(r.document.querySelector(".att-meta").textContent.includes("Keeping…"), "the new keep still runs");
});
