// SPDX-License-Identifier: AGPL-3.0-only
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { installDom, elements } from "./dom.mjs";
import { XSS_PAYLOADS } from "./xss-corpus.mjs";

let T, R, B, M, P;
before(async () => {
  installDom();
  M = await import("../build/renderer/main.js");
  T = await import("../build/renderer/text.js");
  R = await import("../build/renderer/render.js");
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
