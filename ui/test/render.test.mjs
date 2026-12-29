// SPDX-License-Identifier: AGPL-3.0-only
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { installDom, elements } from "./dom.mjs";
import { XSS_PAYLOADS } from "./xss-corpus.mjs";

let T, R, B, M, P, Y, PB;
before(async () => {
  installDom();
  M = await import("../build/renderer/main.js");
  T = await import("../build/renderer/text.js");
  R = await import("../build/renderer/render.js");
  Y = await import("../build/bytes.js");
  B = await import("../build/renderer-bundle.js");
  P = await import("../build/protocol.js");
  PB = await import("../build/playback.js");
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

/** A sendText without its token (a fresh random one per send; checked in the Task 3 tests). */
const noToken = (a) => {
  assert.match(a.token, /^[0-9a-f]{32}$/);
  const { token: _t, ...rest } = a;
  return rest;
};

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
  // the_banner_text_is_unchanged_by_the_button: the text is refusalText's, byte for byte.
  assert.equal(b.querySelector(".build-text").textContent,
    "WARNING: this server is offering code signed by a different key (release build, signer 99aa88bb77cc) than the one this app was installed with (signer ab12cd34ef56). Your installed version keeps running. Do not clear this site's data unless you trust that signer: clearing it would install whatever this server serves. Compare the signer above with the fingerprint the owner published (docs/DEPLOY.md).");
});

test("ci_install_mismatch_keeps_the_clear_site_data_advice", () => {
  const { h, document } = renderer();
  h.apply({ t: "release", version: 0, channel: "ci-ephemeral", signer: SIG });
  h.apply({ t: "screen", screen: "pair" });
  h.apply({ t: "buildRefused", kind: "mismatch", channel: "ci-ephemeral", signer: OTHER });
  assert.match(bannerOf(document).textContent, /Another build of this site was offered and not installed; this tab keeps the build you installed\. Clear this site's data to switch\./);
  // Byte for byte: the CI mismatch text is unchanged by the button next to it.
  assert.equal(bannerOf(document).querySelector(".build-text").textContent,
    "Unreleased CI build: signed with a throwaway key, not by the owner. Do not use it for real accounts. Another build of this site was offered and not installed; this tab keeps the build you installed. Clear this site's data to switch.");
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
    // the_banner_text_is_unchanged_by_the_button
    const failed = "An update could not be installed (network, storage or verification problem). Your installed version keeps running. This message is no reason to clear this site's data.";
    assert.equal(bannerOf(document).querySelector(".build-text").textContent,
      channel === "ci-ephemeral" ? 'Unreleased CI build: signed with a throwaway key, not by the owner. Do not use it for real accounts.' + " " + failed : failed);
  }
});

test("ci_install_mismatch_offers_load_new_build_and_sends_only_the_fixed_action", () => {
  const { h, document, sent, click } = rendererWithPort();
  h.apply({ t: "release", version: 0, channel: "ci-ephemeral", signer: SIG });
  h.apply({ t: "screen", screen: "pair" });
  h.apply({ t: "buildRefused", kind: "mismatch", channel: "ci-ephemeral", signer: OTHER });
  for (const screen of ["pair", "chats"]) {
    if (screen === "chats") h.apply({ t: "screen", screen: "chats" });
    const b = bannerOf(document);
    const btn = button(document, "Load new build");
    assert.ok(btn, `${screen}: the button is shown`);
    assert.ok(b.contains(btn), `${screen}: inside the build banner`);
    assert.equal(btn.className, "build-load");
    assert.equal(btn.getAttribute("type"), "button");
    assert.match(b.textContent, /Clear this site's data to switch\./);
    sent.length = 0;
    click(btn);
    assert.deepEqual(sent, [{ t: "loadNewBuild" }], `${screen}: only the fixed action`);
  }
});

test("no_load_new_build_on_a_release_install_or_a_failed_refusal", () => {
  const cases = [
    ["a release install with a mismatch", "release", [{ t: "buildRefused", kind: "mismatch", channel: "ci-ephemeral", signer: OTHER }]],
    ["a CI install with a failed refusal", "ci-ephemeral", [{ t: "buildRefused", kind: "failed" }]],
    ["a CI install with no refusal", "ci-ephemeral", []],
    ["a CI mismatch, then a failed refusal", "ci-ephemeral", [
      { t: "buildRefused", kind: "mismatch", channel: "ci-ephemeral", signer: OTHER }, { t: "buildRefused", kind: "failed" }]],
  ];
  for (const [label, channel, updates] of cases) {
    const { h, document, sent } = rendererWithPort();
    h.apply({ t: "release", version: 0, channel, signer: SIG });
    h.apply({ t: "screen", screen: "pair" });
    for (const [i, u] of updates.entries()) {
      h.apply(u);
      // The mismatch-then-failed case: the button was there, and the failed refusal takes it away.
      if (i < updates.length - 1) assert.ok(button(document, "Load new build"), `${label}: shown for the mismatch first`);
    }
    assert.equal(button(document, "Load new build"), undefined, label);
    assert.equal(bannerOf(document).querySelector(".build-load"), null, label);
    assert.deepEqual(sent.filter((a) => a.t === "loadNewBuild"), [], label);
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

const C3_COPY = {
  "not-member": "You're not a member of this group.",
  "admins-only": "Only admins can send messages.",
  pending: "Accept the invite on your phone to send messages.",
  ended: "This group has ended.",
};

function groupChat(sendState) {
  const r = rendererWithPort();
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [
    { id: "g:abc", kind: "group", title: "Team", lastTs: 2, unread: 0, autoKeep: false, sendState },
    { id: "aci:1", kind: "direct", title: "Lena", lastTs: 1, unread: 0, autoKeep: false },
  ] });
  r.rowFor = (title) => elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(title));
  r.click(r.rowFor("Team"));
  r.els = () => elements(r.document.body);
  r.hasComposer = () => r.els().some((e) => e.tagName === "TEXTAREA") && r.els().some((e) => e.classList?.contains("send"));
  return r;
}

test("group_composer_only_when_send_state_is_ok", () => {
  const r = groupChat("ok");
  assert.ok(r.hasComposer(), "composer for an ok group");
  const ta = r.els().find((e) => e.tagName === "TEXTAREA");
  ta.value = "hello team";
  r.click(r.els().find((e) => e.classList?.contains("send")));
  assert.deepEqual(noToken(r.sent.at(-1)), { t: "sendText", convId: "g:abc", text: "hello team" });
  assert.ok(!r.document.body.textContent.includes("Sending to groups arrives in a later version"), "old hint gone");
});

test("group_composer_states_show_the_exact_copy", () => {
  for (const [state, copy] of Object.entries({ loading: "Loading group…", unavailable: "Can't load this group", ...C3_COPY })) {
    const r = groupChat(state);
    assert.ok(!r.hasComposer(), `no composer while ${state}`);
    const line = r.document.querySelector(".composer");
    assert.equal(line.getAttribute("role"), "status");
    assert.equal(line.querySelector("span").textContent, copy, state);
    assert.ok(!r.document.body.textContent.includes("Sending to groups arrives in a later version"));
    const retry = button(r.document, "Retry");
    if (state === "unavailable") {
      const before = r.sent.length;
      r.click(retry);
      assert.deepEqual(r.sent.slice(before), [{ t: "refreshGroup", convId: "g:abc" }]);
    } else {
      assert.equal(retry, undefined, `no Retry while ${state}`);
    }
  }
  // A group without a sendState (never from the worker) counts as loading.
  const r = groupChat(undefined);
  assert.ok(!r.hasComposer());
  assert.match(r.document.querySelector(".composer").textContent, /Loading group…/);
});

test("group_composer_follows_send_state_updates_and_direct_chats_are_unchanged", () => {
  const r = groupChat("loading");
  const conv = (sendState) => ({ t: "conversations", items: [
    { id: "g:abc", kind: "group", title: "Team", lastTs: 2, unread: 0, autoKeep: false, sendState }] });
  r.h.apply(conv("ok"));
  assert.ok(r.hasComposer(), "state arrived: composer");
  // A draft survives updates that keep the state.
  const ta = r.els().find((e) => e.tagName === "TEXTAREA");
  ta.value = "draft";
  r.h.apply(conv("ok"));
  assert.equal(r.els().find((e) => e.tagName === "TEXTAREA").value, "draft");
  r.h.apply(conv("not-member"));
  assert.ok(!r.hasComposer(), "removed: no composer");
  assert.match(r.document.body.textContent, /You're not a member of this group\./);
  r.h.apply(conv("ended"));
  assert.match(r.document.body.textContent, /This group has ended\./);
  r.click(r.rowFor("Lena"));
  assert.ok(r.hasComposer(), "direct chats keep the composer");
  assert.ok(!r.document.querySelector(".composer.state"));
});

test("send_refusal_errors_show_the_c3_copy", () => {
  const r = groupChat("ok");
  for (const [code, copy] of Object.entries(C3_COPY)) {
    r.h.apply({ t: "error", where: "send", code, message: "" });
    const notes = [...r.document.querySelectorAll(".note.err")];
    assert.equal(notes.at(-1).textContent, "Message not sent: " + copy);
  }
});

const ndMsg = (over = {}) => ({ id: "me.5", convId: "g:abc", sender: "me", ts: 5, body: "hi", outgoing: true,
  status: "sent", attachments: [], notDelivered: 2, notDeliveredNames: ["Bea", "Unknown member"], ...over });

test("not_delivered_status_names_and_retry", () => {
  const r = groupChat("ok");
  r.h.apply({ t: "messages", convId: "g:abc", append: false, items: [ndMsg(), ndMsg({ id: "me.6", ts: 6, notDelivered: undefined, notDeliveredNames: undefined })] });
  const statuses = () => r.els().filter((e) => e.tagName === "BUTTON" && /^Not delivered to /.test(e.textContent));
  assert.deepEqual(statuses().map((e) => e.textContent), ["Not delivered to 2"], "only the message with failures");
  assert.equal(statuses()[0].getAttribute("aria-expanded"), "false");
  assert.ok(!r.document.body.textContent.includes("Bea"), "names only once opened");
  r.click(statuses()[0]);
  assert.equal(statuses()[0].getAttribute("aria-expanded"), "true");
  const names = [...r.document.querySelectorAll(".nd-name")].map((e) => e.textContent);
  assert.deepEqual(names, ["Bea", "Unknown member"]);
  r.click(statuses()[0]);
  assert.equal(r.document.querySelectorAll(".nd-name").length, 0, "closed again");

  const retry = () => button(r.document, "Retry");
  r.click(retry());
  assert.deepEqual(r.sent.at(-1), { t: "retryGroupSend", convId: "g:abc", messageId: "me.5" });
  assert.equal(retry().disabled, true, "disabled while the retry runs");
  const n = r.sent.length;
  r.click(retry());
  assert.equal(r.sent.length, n, "no second retry while one runs");
  // Another conversation's answer changes nothing; this one's re-enables it.
  r.h.apply({ t: "retryDone", convId: "aci:1", messageId: "me.5" });
  assert.equal(retry().disabled, true);
  r.h.apply({ t: "retryDone", convId: "g:abc", messageId: "me.5" });
  assert.equal(retry().disabled, false);
  // Everybody got it now: the status goes.
  r.h.apply({ t: "messages", convId: "g:abc", append: true, items: [ndMsg({ notDelivered: undefined, notDeliveredNames: undefined })] });
  assert.equal(statuses().length, 0);
  assert.equal(retry(), undefined);
});

test("not_delivered_names_are_text_and_capped_with_a_count", () => {
  const r = groupChat("ok");
  const evil = "<img src=x onerror=alert(1)>";
  const names = [evil, ...Array.from({ length: 49 }, () => "Unknown member")];
  r.h.apply({ t: "messages", convId: "g:abc", append: false, items: [ndMsg({ status: "failed", notDelivered: 57, notDeliveredNames: names })] });
  const status = r.els().find((e) => e.tagName === "BUTTON" && e.textContent === "Not delivered to 57");
  assert.ok(status);
  // A bare "Not delivered" is replaced by the count.
  assert.ok(!/· Not delivered$/.test(r.document.querySelector(".meta").textContent));
  r.click(status);
  const items = [...r.document.querySelectorAll(".nd-name")].map((e) => e.textContent);
  assert.equal(items.length, 51);
  assert.equal(items[0], evil);
  assert.equal(items.at(-1), "and 7 more");
  assert.ok(!r.els().some((e) => e.tagName === "IMG"));
  assertInert(elements(r.document.querySelector(".not-delivered")), "names");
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
  r.h.apply({ t: "messages", convId: CONV.id, append: true, first: true, items: [msgWith(attachments)] });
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
    const save = v.querySelector(".viewer-save");
    assert.ok(f.last === close);
    // Two controls (✕ and Save, Task 7): Tab and Shift+Tab cycle between them.
    for (const shift of [false, true]) {
      const ev = tab(close, shift);
      assert.equal(ev.defaultPrevented, true, `shift=${shift}: the browser does not move focus`);
      assert.ok(f.last === save, `shift=${shift}`);
      tab(save, shift);
      assert.ok(f.last === close, `shift=${shift}: back`);
    }
    save.remove();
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
  assert.equal(R.historyText({ ...HP("done", 1200, 1234), older: 5000 }),
    "History imported: 1200 messages. 34 items not shown. 5000 older messages not imported.");
  assert.equal(R.historyText({ ...HP("done", 7, 7), older: 1 }), "History imported: 7 messages. 1 older message not imported.");
  assert.equal(R.historyText({ ...HP("done", 7, 7), older: 0 }), "History imported: 7 messages.");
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
    [HP("done", 3, 4), "History imported: 3 messages. 1 items not shown.", ["Load media from your history", "Dismiss"]],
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

test("link_screen_offers_the_history_window_with_45_days_by_default", () => {
  const { h, document, sent } = rendererWithPort();
  h.apply({ t: "screen", screen: "link" });
  const sel = document.querySelector("#history-days");
  assert.equal(sel.tagName, "SELECT");
  assert.equal(document.querySelector("label[for=history-days]").textContent, "History to import");
  const opts = [...sel.querySelectorAll("option")];
  assert.deepEqual(opts.map((o) => o.textContent), ["7 days", "45 days", "1 year", "Everything"]);
  assert.deepEqual(opts.map((o) => o.value), ["7", "45", "365", "all"]);
  assert.equal(sel.value, "45");
  const note = document.querySelector("#history-days-note");
  assert.equal(note.textContent, "To import more later you have to link again.");
  assert.equal(sel.getAttribute("aria-describedby"), "history-days-note");
  // Under the checkbox, before the steps.
  const check = document.querySelector("#with-history").parentElement;
  assert.ok(check.nextElementSibling.contains(sel));
  assert.equal(sel.disabled, false);
  click(document, document.querySelector(".card button.secondary"));
  assert.equal(sent.at(-1).historyDays, 45);
  assert.equal(sel.disabled, true, "fixed while a code is shown");
  h.apply({ t: "linkStatus", status: "error" });
  assert.equal(sel.disabled, false);
  for (const [v, days] of [["7", 7], ["365", 365], ["all", null]]) {
    sel.querySelector(`option[value="${v}"]`).selected = true;
    sel.dispatchEvent(new document.defaultView.Event("change"));
    click(document, document.querySelector(".card button.secondary"));
    assert.equal(sent.at(-1).historyDays, days, v);
    h.apply({ t: "linkStatus", status: "error" });
  }
  // Without history the window does not apply: disabled.
  const box = document.querySelector("#with-history");
  box.checked = false;
  box.dispatchEvent(new document.defaultView.Event("change"));
  assert.equal(sel.disabled, true);
  box.checked = true;
  box.dispatchEvent(new document.defaultView.Event("change"));
  assert.equal(sel.disabled, false);
});

test("done_line_shows_older_messages_not_imported", () => {
  const { h, document } = chatsOnly();
  h.apply({ t: "historyProgress", phase: "done", done: 7, total: 7, detail: null, older: 3 });
  assert.ok(historyBox(document).textContent.includes("History imported: 7 messages. 3 older messages not imported."));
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

test("an_update_for_a_message_that_is_not_loaded_is_not_shown", () => {
  const r = chatWith([]);
  const more = () => elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent === "Load older messages");
  const shown = () => r.document.querySelectorAll(".msg").length;
  assert.equal(shown(), 1);
  // An older message the page does not hold (an import changed it): dropped, not inserted at the top.
  r.h.apply({ t: "messages", convId: CONV.id, append: true, update: true, items: [{ ...msgWith([], "old"), ts: 0, body: "stray" }] });
  assert.equal(shown(), 1);
  assert.ok(!r.document.body.textContent.includes("stray"));
  // "Load older" still pages from the oldest loaded message, not from the dropped one.
  const n = r.sent.length;
  click(r.document, more());
  assert.deepEqual(r.sent.slice(n), [{ t: "loadMore", convId: CONV.id, before: 1 }]);
  // An update for a loaded id replaces it.
  r.h.apply({ t: "messages", convId: CONV.id, append: true, update: true, items: [{ ...msgWith([], "m1"), body: "edited text" }] });
  assert.equal(shown(), 1);
  assert.ok(r.document.body.textContent.includes("edited text"));
  // A mixed batch applies the loaded ones only; a receipt status for a loaded message applies.
  r.h.apply({ t: "messages", convId: CONV.id, append: true, update: true, items: [{ ...msgWith([], "m1"), body: "edited text", outgoing: true, status: "read" }, { ...msgWith([], "gone"), ts: 0, body: "stray2" }] });
  assert.equal(shown(), 1);
  assert.ok(!r.document.body.textContent.includes("stray2"));
  // An addition (and an older history page) still adds.
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [{ ...msgWith([], "m2"), ts: 2, body: "second" }] });
  r.h.apply({ t: "messages", convId: CONV.id, append: false, items: [{ ...msgWith([], "m0"), ts: 0, body: "older page" }] });
  assert.equal(shown(), 3);
  assert.ok(r.document.body.textContent.includes("older page"));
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
  // (The voice slot follows; it is checked in renderer_offers_the_slot_only_for_an_empty_composer.)
  assert.deepEqual(r.sent.filter((a) => a.t !== "pictures" && a.t !== "voiceSlot").slice(-2), [{ t: "openConversation", id: CONV.id }, { t: "markRead", convId: CONV.id }]);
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

// ---- phone and tablet layout: top bars and ⋮ menus ----

const overflowMenu = (document) => document.querySelector(".overflow-menu");
const listOverflow = (document) => document.querySelector(".side-actions .overflow");
const chatOverflow = (document) => document.querySelector(".pane-head .overflow");
/** The item of the open ⋮ menu with `label` (the hidden desktop buttons have the same texts). */
const menuItem = (document, label) => [...overflowMenu(document).querySelectorAll("button")].find((b) => b.textContent === label);
const menuLabels = (document) => [...overflowMenu(document).querySelectorAll("button")].map((b) => b.textContent);

test("desktop_chats_screen_is_unchanged_by_the_layout_code", () => {
  for (const apply of [false, true]) {
    const r = chatWith([]);
    if (apply) r.h.apply({ t: "layout", mode: "desktop", touch: false });
    const d = r.document;
    const tag = apply ? "after a desktop layout" : "before any layout";
    assert.equal(d.documentElement.hasAttribute("data-layout"), false, tag);
    assert.equal(d.documentElement.hasAttribute("data-touch"), false, tag);
    assert.equal(d.querySelector(".side-head h1").textContent, "Chats", tag);
    const overflows = [...d.querySelectorAll(".overflow")];
    assert.equal(overflows.length, 2, `${tag}: both ⋮ are in the DOM`);
    assert.ok(listOverflow(d).hidden === true, `${tag}: the list's ⋮ is hidden`);
    // The chat's menu (Pin chat) is Desktop's "More Info" ⋯ (pin from web Task 5).
    assert.ok(chatOverflow(d).hidden === false, `${tag}: the chat's menu button is shown`);
    assert.equal(chatOverflow(d).getAttribute("aria-label"), "More Info", tag);
    const shown = [...d.querySelector(".side-actions").children].filter((e) => e.tagName === "BUTTON" && !e.hidden);
    assert.deepEqual(shown.map((b) => b.className), ["ghost theme-toggle", "ghost notify-toggle", "ghost media-entry", "ghost reset-entry", "ghost"], tag);
    assert.deepEqual(shown.slice(2).map((b) => b.textContent), [R.MEDIA_TEXT.entry, "Reset", "Lock"], tag);
    const keep = button(d, "Keep media automatically");
    assert.ok(keep && !keep.hidden, `${tag}: the header toggle stays`);
    assert.equal(keep.parentElement.className, "pane-head");
    // The header's menu button comes after the toggle.
    assert.ok(keep.nextElementSibling === chatOverflow(d), tag);
  }
});

test("phone_list_overflow_menu_holds_theme_media_and_reset", () => {
  const r = chatsOnly();
  const d = r.document;
  const f = trackFocus(d);
  try {
    r.h.apply({ t: "layout", mode: "phone", touch: true });
    assert.equal(d.documentElement.dataset.layout, "phone");
    assert.equal(d.documentElement.dataset.touch, "true");
    assert.equal(d.querySelector(".side-head h1").textContent, "Signal");
    const more = listOverflow(d);
    assert.equal(more.hidden, false);
    assert.equal(more.textContent, "\u22EE");
    assert.equal(more.getAttribute("aria-label"), "More options");
    assert.equal(more.getAttribute("aria-haspopup"), "menu");
    assert.equal(more.getAttribute("type"), "button");
    assert.equal(more.previousElementSibling.textContent, "Lock", "after the Lock button");
    // The Lock button shows its icon; its text stays for screen readers.
    const lock = more.previousElementSibling;
    assert.equal(lock.getAttribute("aria-label"), "Lock");
    assert.equal(lock.querySelector("span.vh")?.textContent, "Lock");
    // Dark theme in effect: the item names the theme it switches to.
    r.click(more);
    assert.ok(overflowMenu(d), "the menu opens");
    assert.deepEqual(menuLabels(d), ["Light theme", R.MEDIA_TEXT.entry, "Reset"]);
    assert.equal(d.querySelector(".app").inert, true, "the rest is inert");
    assert.equal(f.last?.textContent, "Light theme", "focus on the first item");
    r.click(menuItem(d, "Light theme"));
    assert.deepEqual(r.sent.at(-1), { t: "setTheme", mode: "light" });
    assert.ok(overflowMenu(d) === null, "an item closes the menu");
    assert.equal(d.querySelector(".app").inert, false);
    r.h.apply({ t: "theme", mode: "light" });
    r.click(more);
    assert.deepEqual(menuLabels(d), ["Dark theme", R.MEDIA_TEXT.entry, "Reset"]);
    r.click(menuItem(d, "Reset"));
    assert.deepEqual(r.sent.at(-1), { t: "resetData" });
    assert.ok(overflowMenu(d) === null);
    r.click(more);
    r.click(menuItem(d, R.MEDIA_TEXT.entry));
    assert.ok(overflowMenu(d) === null);
    assert.ok(d.querySelector(".media-dialog"), "the media picker opens");
    // Closed by the user: focus back on the ⋮ (the settings entry is not shown in phone).
    r.click(button(d, R.MEDIA_TEXT.notNow));
    assert.ok(d.querySelector(".media-dialog") === null);
    assert.ok(f.last === more, "focus on the ⋮");
    // Escape and the backdrop close it; Escape gives focus back to the ⋮.
    r.click(more);
    f.last = null;
    fire(d, overflowMenu(d).querySelector("button"), "keydown", { key: "Escape" });
    assert.ok(overflowMenu(d) === null);
    assert.ok(f.last === more, "focus on the ⋮");
    r.click(more);
    fire(d, overflowMenu(d), "click");
    assert.ok(overflowMenu(d) === null, "the backdrop closes it");
    // A click inside the box does not.
    r.click(more);
    fire(d, overflowMenu(d).querySelector(".action-box"), "click");
    assert.ok(overflowMenu(d));
    // One menu at a time.
    r.click(more);
    assert.equal(d.querySelectorAll(".overflow-menu").length, 1);
  } finally { f.restore(); }
});

test("conversation_overflow_toggles_keep_media", () => {
  const r = chatWith([]);
  const d = r.document;
  r.h.apply({ t: "layout", mode: "tablet", touch: true });
  assert.equal(d.documentElement.dataset.layout, "tablet");
  assert.equal(d.querySelector(".side-head h1").textContent, "Signal");
  const more = chatOverflow(d);
  assert.equal(more.hidden, false);
  assert.equal(more.getAttribute("aria-label"), "More options");
  assert.equal(more.getAttribute("aria-haspopup"), "menu");
  r.click(more);
  const items = [...overflowMenu(d).querySelectorAll("button")];
  assert.equal(items.length, 2, "Keep media, then Pin chat");
  assert.equal(items[0].textContent, "Keep media automatically");
  assert.equal(items[0].getAttribute("role"), "menuitemcheckbox");
  assert.equal(items[0].getAttribute("aria-checked"), "false");
  r.click(items[0]);
  assert.deepEqual(r.sent.at(-1), { t: "setAutoKeep", convId: CONV.id, on: true });
  assert.ok(overflowMenu(d) === null);
  r.h.apply({ t: "conversations", items: [{ ...CONV, autoKeep: true }] });
  r.click(chatOverflow(d));
  assert.equal(overflowMenu(d).querySelector("button").getAttribute("aria-checked"), "true");
  r.click(overflowMenu(d).querySelector("button"));
  assert.deepEqual(r.sent.at(-1), { t: "setAutoKeep", convId: CONV.id, on: false });
  // Back to desktop: the list's ⋮ hides, the chat's becomes "More Info", the title is "Chats" again.
  r.h.apply({ t: "layout", mode: "desktop", touch: false });
  assert.equal(d.documentElement.hasAttribute("data-layout"), false);
  assert.equal(d.documentElement.hasAttribute("data-touch"), false);
  assert.equal(d.querySelector(".side-head h1").textContent, "Chats");
  assert.ok(listOverflow(d).hidden);
  assert.equal(chatOverflow(d).getAttribute("aria-label"), "More Info");
  assert.equal([...button(d, "Lock").querySelectorAll("span")].at(-1).className, "", "the Lock text is shown again");
  // A touch-less phone layout (a narrow desktop window) keeps the ⋮ menus.
  r.h.apply({ t: "layout", mode: "phone", touch: false });
  assert.equal(d.documentElement.hasAttribute("data-touch"), false);
  assert.equal(chatOverflow(d).hidden, false);
});

test("chat_overflow_menu_follows_a_redrawn_header", () => {
  const r = chatWith([]);
  const d = r.document;
  const f = trackFocus(d);
  try {
    r.h.apply({ t: "layout", mode: "phone", touch: true });
    const first = chatOverflow(d);
    r.click(first);
    assert.equal(first.getAttribute("aria-expanded"), "true");
    // The open chat's header is drawn again (a safety number change) with the menu open.
    r.h.apply({ t: "identityChanged", convId: CONV.id });
    const next = chatOverflow(d);
    assert.ok(next !== first, "a new header");
    assert.ok(overflowMenu(d) !== null, "the menu stays");
    assert.equal(next.getAttribute("aria-expanded"), "true", "the new ⋮ says its menu is open");
    fire(d, overflowMenu(d).querySelector("button"), "keydown", { key: "Escape" });
    assert.equal(next.getAttribute("aria-expanded"), "false");
    assert.ok(f.last === next, "focus on the shown ⋮");
  } finally { f.restore(); }
});

test("list_overflow_reset_item_names_what_it_resets", () => {
  const r = chatsOnly();
  r.h.apply({ t: "layout", mode: "phone", touch: true });
  r.click(listOverflow(r.document));
  assert.equal(menuItem(r.document, "Reset").getAttribute("aria-label"), "Reset signal-web data");
});

test("overflow_menu_closes_with_the_chat_and_waits_for_other_overlays", () => {
  const r = chatWith([]);
  const d = r.document;
  r.h.apply({ t: "layout", mode: "phone", touch: true });
  r.click(chatOverflow(d));
  assert.ok(overflowMenu(d));
  // Another chat opens (a notification click): the chat's menu goes with its header.
  r.h.apply({ t: "openChat", convId: CONV2.id });
  assert.ok(overflowMenu(d) === null);
  assert.equal(d.querySelector(".app").inert, false);
  // The media picker is open: no ⋮ menu over it.
  r.click(listOverflow(d));
  r.click(menuItem(d, R.MEDIA_TEXT.entry));
  assert.ok(d.querySelector(".media-dialog"));
  r.click(listOverflow(d));
  assert.ok(overflowMenu(d) === null);
});

// ---- pin from signal-web: the header menu (Pin chat / Unpin chat), limit and error toasts ----

const pinsSent = (r) => r.sent.filter((a) => a.t === "pinChat" || a.t === "unpinChat");
/** The status region: a body child after the app root, outside what the dialogs make inert (final review 3). */
const callStatusOf = (document) => document.querySelector("body > .call-status");
/** Four pinned chats besides CONV and CONV2 (the limit, Desktop's 4). */
const FOUR_PINNED = [0, 1, 2, 3].map((p) => ({ id: "aci:p" + p, kind: "direct", title: "P" + p, lastTs: 10 + p, unread: 0, autoKeep: false, pinned: p }));

test("desktop_header_menu_pins_and_unpins", () => {
  const r = phoneChat({ layout: "desktop", focus: true });
  const d = r.document;
  try {
    const more = chatOverflow(d);
    assert.ok(more.hidden === false, "shown on desktop");
    assert.equal(more.getAttribute("aria-label"), "More Info");
    assert.equal(more.textContent, "\u22EF");
    assert.equal(more.getAttribute("aria-haspopup"), "menu");
    assert.ok(button(d, "Keep media automatically").nextElementSibling === more, "after the Keep media button");
    // The list's ⋮ stays hidden on desktop (its buttons are shown).
    assert.ok(listOverflow(d).hidden === true);
    r.click(more);
    assert.ok(overflowMenu(d), "the menu opens");
    assert.deepEqual(menuLabels(d), ["Pin chat"]);
    assert.equal(overflowMenu(d).querySelector("[role=menu]").getAttribute("aria-label"), "More Info");
    assert.equal(more.getAttribute("aria-expanded"), "true");
    r.click(menuItem(d, "Pin chat"));
    assert.deepEqual(pinsSent(r), [{ t: "pinChat", convId: CONV.id }]);
    assert.ok(overflowMenu(d) === null, "the menu closes");
    assert.equal(more.getAttribute("aria-expanded"), "false");
    assert.ok(r.f.last === more, "focus back on the button");
    // Pinned once the core says so (pin-after-save): then the entry unpins.
    r.h.apply({ t: "conversations", items: [{ ...CONV, pinned: 0 }] });
    r.click(chatOverflow(d));
    assert.deepEqual(menuLabels(d), ["Unpin chat"]);
    r.click(menuItem(d, "Unpin chat"));
    assert.deepEqual(pinsSent(r).at(-1), { t: "unpinChat", convId: CONV.id });
  } finally { r.f.restore(); }
});

test("tablet_header_menu_has_keep_media_then_pin", () => {
  const r = phoneChat({ layout: "tablet" });
  const d = r.document;
  const more = chatOverflow(d);
  assert.equal(more.getAttribute("aria-label"), "More options");
  assert.equal(more.textContent, "\u22EE");
  r.click(more);
  assert.deepEqual(menuLabels(d), ["Keep media automatically", "Pin chat"]);
  assert.equal(overflowMenu(d).querySelector("[role=menu]").getAttribute("aria-label"), "More options");
  const keep = menuItem(d, "Keep media automatically");
  assert.equal(keep.getAttribute("role"), "menuitemcheckbox");
  assert.equal(keep.getAttribute("aria-checked"), "false");
  assert.equal(menuItem(d, "Pin chat").getAttribute("role"), "menuitem");
  // aria-checked follows autoKeep while the menu is open.
  r.h.apply({ t: "conversations", items: [{ ...CONV, autoKeep: true }] });
  assert.equal(menuItem(d, "Keep media automatically").getAttribute("aria-checked"), "true");
  assert.equal(menuItem(d, "Pin chat").hasAttribute("aria-checked"), false, "only Keep media is a checkbox");
  r.click(menuItem(d, "Keep media automatically"));
  assert.deepEqual(r.sent.at(-1), { t: "setAutoKeep", convId: CONV.id, on: false });
  assert.ok(overflowMenu(d) === null);
  r.click(chatOverflow(d));
  assert.equal(menuItem(d, "Keep media automatically").getAttribute("aria-checked"), "true");
  r.click(menuItem(d, "Pin chat"));
  assert.deepEqual(pinsSent(r), [{ t: "pinChat", convId: CONV.id }]);
});

test("phone_header_menu_has_no_pin", () => {
  const r = phoneChat({ layout: "phone" });
  const d = r.document;
  assert.equal(chatOverflow(d).getAttribute("aria-label"), "More options");
  assert.equal(chatOverflow(d).textContent, "\u22EE");
  r.click(chatOverflow(d));
  assert.deepEqual(menuLabels(d), ["Keep media automatically"]);
  assert.deepEqual(pinsSent(r), []);
});

test("header_menu_follows_the_layout", () => {
  const r = phoneChat({ layout: "tablet" });
  const d = r.document;
  r.click(chatOverflow(d));
  assert.deepEqual(menuLabels(d), ["Keep media automatically", "Pin chat"]);
  // To desktop: the open menu (its entries are the tablet's) goes; the button becomes "More Info".
  r.h.apply({ t: "layout", mode: "desktop", touch: false });
  assert.ok(overflowMenu(d) === null);
  assert.equal(d.querySelector(".app").inert, false);
  assert.ok(chatOverflow(d).hidden === false);
  assert.equal(chatOverflow(d).getAttribute("aria-label"), "More Info");
  assert.equal(chatOverflow(d).textContent, "\u22EF");
  r.click(chatOverflow(d));
  assert.deepEqual(menuLabels(d), ["Pin chat"]);
  // Back to phone: closed again, ⋮ and "More options".
  r.h.apply({ t: "layout", mode: "phone", touch: true });
  assert.ok(overflowMenu(d) === null);
  assert.equal(chatOverflow(d).getAttribute("aria-label"), "More options");
  assert.equal(chatOverflow(d).textContent, "\u22EE");
  // A header drawn again keeps the layout's button.
  r.h.apply({ t: "layout", mode: "desktop", touch: false });
  r.h.apply({ t: "identityChanged", convId: CONV.id });
  assert.equal(chatOverflow(d).getAttribute("aria-label"), "More Info");
  assert.ok(chatOverflow(d).hidden === false);
});

test("pin_limit_toast_sends_nothing", () => {
  const r = phoneChat({ layout: "desktop" });
  const d = r.document;
  r.h.apply({ t: "conversations", items: FOUR_PINNED });
  r.click(chatOverflow(d));
  r.click(menuItem(d, "Pin chat"));
  assert.deepEqual(pinsSent(r), [], "nothing sent");
  assert.ok(callStatusOf(d).textContent === "", "said on the next tick");
  r.run(0);
  assert.ok(callStatusOf(d).textContent === "You can only pin up to 4 chats");
  // Unpinning one of the four always works.
  r.click(r.row("P2"));
  r.click(chatOverflow(d));
  assert.deepEqual(menuLabels(d), ["Unpin chat"]);
  r.click(menuItem(d, "Unpin chat"));
  assert.deepEqual(pinsSent(r), [{ t: "unpinChat", convId: "aci:p2" }]);
  // Three pinned: a fourth may be pinned.
  const { pinned: _p, ...unpinned } = FOUR_PINNED[2];
  r.h.apply({ t: "conversations", items: [unpinned] });
  r.click(r.row("Lena"));
  r.click(chatOverflow(d));
  r.click(menuItem(d, "Pin chat"));
  assert.deepEqual(pinsSent(r).at(-1), { t: "pinChat", convId: CONV.id });
});

test("pin_failed_shows_a_toast", () => {
  const r = phoneChat({ layout: "desktop" });
  const d = r.document;
  r.h.apply({ t: "pinFailed", convId: CONV.id, pinned: true, code: "full" });
  r.run(0);
  assert.ok(callStatusOf(d).textContent === "You can only pin up to 4 chats");
  for (const code of ["failed", "unavailable", "locked"]) {
    r.h.apply({ t: "pinFailed", convId: CONV2.id, pinned: false, code });
    assert.ok(callStatusOf(d).textContent === "", code + ": emptied, then said");
    r.run(0);
    assert.ok(callStatusOf(d).textContent === "An error has occurred", code);
  }
  // An unknown chat: nothing is said (no tick queued, the region unchanged).
  r.h.apply({ t: "pinFailed", convId: "aci:9", pinned: true, code: "failed" });
  assert.equal(r.live(0), 0);
  assert.ok(callStatusOf(d).textContent === "An error has occurred");
});

test("pin_toggle_waits_for_the_answer", () => {
  const r = phoneChat({ layout: "desktop" });
  const d = r.document;
  r.click(chatOverflow(d));
  r.click(menuItem(d, "Pin chat"));
  assert.equal(pinsSent(r).length, 1);
  // In flight (the worker would drop a second request): the entry is disabled and sends nothing.
  r.click(chatOverflow(d));
  assert.equal(menuItem(d, "Pin chat").getAttribute("aria-disabled"), "true");
  r.click(menuItem(d, "Pin chat"));
  assert.equal(pinsSent(r).length, 1, "nothing more sent");
  // The failure answers it: the entry works again (updated in the open menu).
  r.h.apply({ t: "pinFailed", convId: CONV.id, pinned: true, code: "failed" });
  assert.equal(menuItem(d, "Pin chat").hasAttribute("aria-disabled"), false);
  r.click(menuItem(d, "Pin chat"));
  assert.equal(pinsSent(r).length, 2);
  // Another chat is not blocked by this one.
  r.click(r.row("Max"));
  r.click(chatOverflow(d));
  r.click(menuItem(d, "Pin chat"));
  assert.deepEqual(pinsSent(r).at(-1), { t: "pinChat", convId: CONV2.id });
  // The core's update answers it; an open menu shows the new state.
  r.click(r.row("Lena"));
  r.click(chatOverflow(d));
  assert.equal(menuItem(d, "Pin chat").getAttribute("aria-disabled"), "true");
  r.h.apply({ t: "conversations", items: [{ ...CONV, pinned: 0 }] });
  assert.deepEqual(menuLabels(d), ["Unpin chat"]);
  assert.equal(menuItem(d, "Unpin chat").hasAttribute("aria-disabled"), false);
  r.click(menuItem(d, "Unpin chat"));
  assert.deepEqual(pinsSent(r).at(-1), { t: "unpinChat", convId: CONV.id });
  // A screen change (a lock) answers nothing: it clears what was in flight.
  r.h.apply({ t: "screen", screen: "otherTab" });
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [{ ...CONV, pinned: 0 }, CONV2] });
  r.click(r.row("Lena"));
  r.click(chatOverflow(d));
  assert.equal(menuItem(d, "Unpin chat").hasAttribute("aria-disabled"), false);
  r.click(menuItem(d, "Unpin chat"));
  assert.equal(pinsSent(r).filter((a) => a.t === "unpinChat").length, 2);
});

test("pin_pending_waits_for_the_target_state", () => {
  const r = phoneChat({ layout: "desktop" });
  const d = r.document;
  const pinEntry = () => menuItem(d, "Pin chat") ?? menuItem(d, "Unpin chat");
  r.click(chatOverflow(d));
  r.click(menuItem(d, "Pin chat"));
  r.click(chatOverflow(d));
  assert.equal(pinEntry().getAttribute("aria-disabled"), "true");
  // An item with the same pin state (a new message) is no answer.
  r.h.apply({ t: "conversations", items: [{ ...CONV, lastTs: 50 }] });
  assert.equal(pinEntry().getAttribute("aria-disabled"), "true", "a same-state item keeps it disabled");
  r.click(pinEntry());
  assert.equal(pinsSent(r).length, 1, "nothing more sent");
  // Reaching the target (pinned) answers it.
  r.h.apply({ t: "conversations", items: [{ ...CONV, lastTs: 50, pinned: 1 }] });
  assert.equal(pinEntry().textContent, "Unpin chat");
  assert.equal(pinEntry().hasAttribute("aria-disabled"), false, "the target clears it");
  r.click(pinEntry());
  assert.deepEqual(pinsSent(r).at(-1), { t: "unpinChat", convId: CONV.id });
  // An index-only change (1 -> 0, another chat unpinned) is no answer to the unpin.
  r.click(chatOverflow(d));
  r.h.apply({ t: "conversations", items: [{ ...CONV, lastTs: 50, pinned: 0 }] });
  assert.equal(pinEntry().getAttribute("aria-disabled"), "true", "an index-only change keeps it disabled");
  // A wipe (lock) clears it: nothing answers after a lock.
  r.h.apply({ t: "wipe" });
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [{ ...CONV, lastTs: 50, pinned: 0 }, CONV2] });
  r.click(r.row("Lena"));
  r.click(chatOverflow(d));
  assert.equal(pinEntry().hasAttribute("aria-disabled"), false, "the wipe cleared it");
  r.click(pinEntry());
  assert.equal(pinsSent(r).filter((a) => a.t === "unpinChat").length, 2);
});

test("removed_open_chat_offers_unpin_but_not_pin", () => {
  const r = phoneChat({ layout: "tablet" });
  const d = r.document;
  // Lena (open, unpinned) is deleted on the phone: not listed, so no Pin.
  r.h.apply({ t: "conversationRemoved", convId: CONV.id });
  r.click(chatOverflow(d));
  assert.deepEqual(menuLabels(d), ["Keep media automatically"]);
  key(d, overflowMenu(d), "Escape");
  // On desktop the menu would be empty: it does not open.
  r.h.apply({ t: "layout", mode: "desktop", touch: false });
  r.click(chatOverflow(d));
  assert.ok(overflowMenu(d) === null, "no empty menu");
  // A pinned chat removed while open can still be unpinned (the account may hold its pin).
  const p = phoneChat({ layout: "desktop" });
  p.h.apply({ t: "conversations", items: [{ ...CONV, pinned: 0 }] });
  p.h.apply({ t: "conversationRemoved", convId: CONV.id });
  p.click(chatOverflow(p.document));
  assert.deepEqual(menuLabels(p.document), ["Unpin chat"]);
  p.click(menuItem(p.document, "Unpin chat"));
  assert.deepEqual(pinsSent(p), [{ t: "unpinChat", convId: CONV.id }]);
});

test("pin_failed_under_an_open_dialog_is_announced", () => {
  // Final review 3: a pin answer while another dialog makes the app root inert is still in the
  // accessibility tree: the region is outside the root, where it was drawn (bottom centre).
  const r = phoneChat({ layout: "desktop" });
  const d = r.document;
  const region = callStatusOf(d);
  assert.ok(region !== null && region.closest(".app") === null, "outside the inert root");
  assert.ok(region.previousElementSibling === d.querySelector(".app"), "right after the app root");
  r.click(chatOverflow(d));
  assert.ok(d.querySelector(".app").inert, "a menu makes the root inert");
  r.h.apply({ t: "pinFailed", convId: CONV.id, pinned: true, code: "failed" });
  r.run(0);
  assert.ok(region.textContent === "An error has occurred");
  assert.ok(region.closest("[inert]") === null, "not inside anything inert");
  // Another screen empties it; the chats screen drawn again keeps the one region.
  r.h.apply({ t: "screen", screen: "otherTab" });
  assert.ok(region.textContent === "");
  r.h.apply({ t: "screen", screen: "chats" });
  assert.equal(d.querySelectorAll(".call-status").length, 1);
  assert.ok(callStatusOf(d) === region);
});

test("desktop_more_info_is_hidden_with_nothing_to_offer", () => {
  // Final review 8 (N1): on desktop the removed, unpinned open chat's ⋯ would open nothing.
  const r = phoneChat({ layout: "desktop" });
  const d = r.document;
  assert.ok(chatOverflow(d).hidden === false);
  r.h.apply({ t: "conversationRemoved", convId: CONV.id });
  assert.ok(chatOverflow(d).hidden === true, "hidden for the removed unpinned chat");
  // Tablet and phone keep it (Keep media automatically).
  r.h.apply({ t: "layout", mode: "tablet", touch: true });
  assert.ok(chatOverflow(d).hidden === false);
  r.h.apply({ t: "layout", mode: "desktop", touch: false });
  assert.ok(chatOverflow(d).hidden === true);
  // A new message brings it back: listed again, so Pin chat is offered.
  r.h.apply({ t: "conversations", items: [{ ...CONV, lastTs: 60 }] });
  assert.ok(chatOverflow(d).hidden === false, "shown again");
  r.click(chatOverflow(d));
  assert.deepEqual(menuLabels(d), ["Pin chat"]);
  // A pinned chat removed while open keeps it: it may be unpinned.
  const p = phoneChat({ layout: "desktop" });
  p.h.apply({ t: "conversations", items: [{ ...CONV, pinned: 0 }] });
  p.h.apply({ t: "conversationRemoved", convId: CONV.id });
  assert.ok(chatOverflow(p.document).hidden === false);
});

test("pin_done_clears_pending_and_never_shows_a_pin", () => {
  // Final review 9 (N2): the worker's pinDone answers a resolved setPinned whose update cannot
  // come (the removed open chat; an Unchanged result while this view is stale). It only makes
  // the toggle work again: the pin state shown stays what the core's updates said.
  const p = phoneChat({ layout: "desktop" });
  const d = p.document;
  p.h.apply({ t: "conversations", items: [{ ...CONV, pinned: 0 }] });
  p.h.apply({ t: "conversationRemoved", convId: CONV.id });
  p.click(chatOverflow(d));
  p.click(menuItem(d, "Unpin chat"));
  p.click(chatOverflow(d));
  assert.equal(menuItem(d, "Unpin chat").getAttribute("aria-disabled"), "true", "in flight");
  p.h.apply({ t: "pinDone", convId: CONV.id });
  assert.deepEqual(menuLabels(d), ["Unpin chat"], "no pin state change shown");
  assert.equal(menuItem(d, "Unpin chat").hasAttribute("aria-disabled"), false, "works again");
  assert.equal(p.live(0), 0, "nothing said");
  // A pin answered Unchanged (the view was stale): enabled again, still shown unpinned.
  const r = phoneChat({ layout: "desktop" });
  const e = r.document;
  r.click(chatOverflow(e));
  r.click(menuItem(e, "Pin chat"));
  r.click(chatOverflow(e));
  assert.equal(menuItem(e, "Pin chat").getAttribute("aria-disabled"), "true");
  r.h.apply({ t: "pinDone", convId: CONV.id });
  assert.deepEqual(menuLabels(e), ["Pin chat"], "pin-after-save: no pin shown");
  assert.equal(menuItem(e, "Pin chat").hasAttribute("aria-disabled"), false);
  assert.ok(e.querySelector(".list-head") === null, "no row listed pinned");
  // Another chat's pinDone, or an unknown one, changes nothing.
  r.click(menuItem(e, "Pin chat"));
  r.click(chatOverflow(e));
  r.h.apply({ t: "pinDone", convId: CONV2.id });
  r.h.apply({ t: "pinDone", convId: "aci:9" });
  assert.equal(menuItem(e, "Pin chat").getAttribute("aria-disabled"), "true");
});

test("desktop_header_menu_keyboard", () => {
  const r = phoneChat({ layout: "desktop", focus: true });
  const d = r.document;
  try {
    const more = chatOverflow(d);
    r.click(more);
    assert.ok(r.f.last === menuItem(d, "Pin chat"), "focus on the first entry");
    assert.equal(more.getAttribute("aria-expanded"), "true");
    key(d, menuItem(d, "Pin chat"), "Escape");
    assert.ok(overflowMenu(d) === null, "Escape closes it");
    assert.ok(r.f.last === more, "focus back on More Info");
    assert.equal(more.getAttribute("aria-label"), "More Info");
    assert.equal(more.getAttribute("aria-expanded"), "false");
    assert.equal(d.querySelector(".app").inert, false);
    assert.deepEqual(pinsSent(r), []);
  } finally { r.f.restore(); }
});

test("pin_entry_label_update_keeps_an_icon", () => {
  // The menu updates the label's text node (an ActionEntry icon, Task 6, survives).
  const r = phoneChat({ layout: "desktop" });
  const d = r.document;
  r.click(chatOverflow(d));
  const item = menuItem(d, "Pin chat");
  assert.equal(item.firstChild.getAttribute("data-icon"), "pin");
  r.h.apply({ t: "conversations", items: [{ ...CONV, pinned: 0 }] });
  assert.equal(item.childNodes.length, 2, "one icon, one label");
  assert.equal(item.firstChild.getAttribute("data-icon"), "unpin", "the icon stays, as pin-slash");
  assert.equal(item.textContent, "Unpin chat");
});

test("pin_menu_is_built_without_sinks", () => {
  for (const layout of ["desktop", "tablet"]) {
    const r = phoneChat({ layout });
    const d = r.document;
    r.click(chatOverflow(d));
    const items = [...overflowMenu(d).querySelectorAll("button")];
    assert.ok(items.length > 0);
    for (const b of items) {
      // The Pin entry carries Desktop's pin symbol (an svgEl drawing) before its label.
      const pin = b.textContent === "Pin chat";
      assert.equal(b.childNodes.length, pin ? 2 : 1, layout);
      if (pin) assert.equal(b.childNodes[0].nodeName.toLowerCase(), "svg", layout);
      assert.equal(b.lastChild.nodeType, 3, layout + ": the label is a text node");
    }
    assert.equal(chatOverflow(d).childNodes.length, 1);
    assert.equal(chatOverflow(d).childNodes[0].nodeType, 3);
  }
});

test("action_entry_icon_is_drawn_before_the_label", () => {
  const { document } = installDom();
  const icon = () => document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const box = R.renderActionMenu([{ label: "Pin chat", icon, act() {} }, { label: "Plain", act() {} }], document);
  const [a, b] = [...box.querySelectorAll("button")];
  assert.equal(a.childNodes.length, 2);
  assert.equal(a.childNodes[0].nodeName.toLowerCase(), "svg");
  assert.equal(a.childNodes[1].nodeType, 3);
  assert.equal(a.textContent, "Pin chat");
  assert.equal(b.childNodes.length, 1);
  assert.equal(b.childNodes[0].nodeType, 3);
});

test("pin_texts_are_desktops_and_androids", async () => {
  const X = await import("../build/renderer/texts.js");
  assert.deepEqual({ ...X.PIN_TEXT }, {
    pin: "Pin chat", unpin: "Unpin chat", phonePin: "Pin", phoneUnpin: "Unpin",
    full: "You can only pin up to 4 chats", moreInfo: "More Info",
  });
  assert.ok(Object.isFrozen(X.PIN_TEXT));
});

// ---- phone single pane, tablet two panes, closing a chat ----

const chatsBox = (document) => document.querySelector(".chats");
const navBack = (document) => document.querySelector(".nav-back");

test("phone_shows_one_screen_and_back_closes_the_chat", async () => {
  const u = trackUrls();
  try {
    const r = draftChat();
    const d = r.document;
    r.h.apply({ t: "layout", mode: "phone", touch: true });
    // The list alone: no chat open.
    assert.equal(chatsBox(d).hasAttribute("data-open"), false);
    assert.equal(d.querySelector(".side").inert, false);
    assert.equal(d.querySelector(".pane").inert, true, "the hidden conversation screen is inert");
    r.click(r.row("Lena"));
    assert.equal(chatsBox(d).hasAttribute("data-open"), true);
    assert.equal(d.querySelector(".side").inert, true, "the hidden list is inert");
    assert.equal(d.querySelector(".pane").inert, false);
    const back = navBack(d);
    assert.ok(back, "a ← button");
    assert.ok(back.parentElement === d.querySelector(".pane-head") && back === back.parentElement.firstElementChild,
      "first in the header");
    assert.equal(back.tagName, "BUTTON");
    assert.equal(back.getAttribute("type"), "button");
    assert.equal(back.getAttribute("aria-label"), "Back");
    assert.equal(back.textContent, "\u2190");
    // A draft in the open chat goes with it.
    const photo = fileOf("IMG_1.jpg", JPEG_FILE());
    r.paste([photo]);
    await settle();
    assert.equal(r.draftEls().length, 1);
    const before = r.sent().length;
    r.click(back);
    assert.deepEqual(r.sent().slice(before).filter((a) => a.t === "closeConversation"), [{ t: "closeConversation" }]);
    assert.equal(chatsBox(d).hasAttribute("data-open"), false);
    assert.ok(d.querySelector(".pane .empty"), "the pane shows its placeholder");
    assert.equal(d.querySelector(".pane").inert, true);
    assert.equal(d.querySelector(".side").inert, false);
    assert.deepEqual(u.revoked, [u.made[0].url], "the draft's URL is revoked");
    assert.ok(new Uint8Array(photo.buf).every((x) => x === 0), "its bytes are zero-filled");
    assert.equal(d.querySelectorAll(".conv.sel").length, 0, "no row is selected");
    // Open again: the draft is not back; a second close with nothing open sends nothing.
    r.click(r.row("Lena"));
    assert.equal(r.draftEls().length, 0);
    r.click(navBack(d));
    assert.ok(navBack(d) === null, "no header with no chat");
    assert.equal(r.sent().filter((a) => a.t === "closeConversation").length, 2, "one per close");
  } finally { u.restore(); }
});

test("close_conversation_closes_its_overlays", () => {
  // A user back (the shell's navLevel "list") with the ⋮ menu open over the chat.
  const r = chatWith([]);
  const d = r.document;
  r.h.apply({ t: "layout", mode: "phone", touch: true });
  r.click(chatOverflow(d));
  assert.ok(overflowMenu(d));
  r.sent.length = 0;
  r.h.apply({ t: "navLevel", level: "list" });
  assert.ok(overflowMenu(d) === null, "the ⋮ menu goes with the chat");
  assert.equal(d.querySelector(".app").inert, false);
  assert.equal(chatsBox(d).hasAttribute("data-open"), false);
  assert.deepEqual(r.sent.filter((a) => a.t === "closeConversation"), [{ t: "closeConversation" }]);
  assert.deepEqual(r.sent.filter((a) => a.t === "navBack" || a.t === "navPush"), [], "the shell's history moved already");
});

test("tablet_shows_two_panes_with_a_placeholder_and_no_back_arrow", () => {
  const r = chatsOnly();
  const d = r.document;
  r.h.apply({ t: "layout", mode: "tablet", touch: true });
  assert.equal(d.querySelector(".side").inert, false);
  assert.equal(d.querySelector(".pane").inert, false);
  assert.equal(d.querySelector(".pane .empty")?.textContent, "Select a chat to start messaging.");
  r.click(button(d, "Lena") ?? elements(d.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lena")));
  assert.equal(chatsBox(d).hasAttribute("data-open"), true);
  assert.equal(d.querySelector(".side").inert, false, "both panes stay usable");
  assert.equal(d.querySelector(".pane").inert, false);
  // The ← is in the DOM but only the phone's CSS shows it.
  assert.ok(navBack(d));
  const css = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  assert.match(css, /(^|\})\s*\.nav-back\s*\{[^}]*display:\s*none/, "hidden by default");
  assert.match(css, /:root\[data-layout="phone"\] \.nav-back\s*\{[^}]*display:\s*inline-flex/, "shown in phone");
  assert.doesNotMatch(css, /:root\[data-layout="tablet"\] \.nav-back/);
  // Desktop: never inert, whatever is open.
  r.h.apply({ t: "layout", mode: "desktop", touch: false });
  assert.equal(d.querySelector(".side").inert, false);
  assert.equal(d.querySelector(".pane").inert, false);
});

test("rotation_between_phone_and_tablet_keeps_the_open_chat", () => {
  const r = chatWith([]);
  const d = r.document;
  r.h.apply({ t: "layout", mode: "phone", touch: true });
  const n = r.sent.length;
  r.h.apply({ t: "layout", mode: "tablet", touch: true });
  assert.equal(chatsBox(d).hasAttribute("data-open"), true);
  assert.equal(d.querySelector(".pane-head .title").textContent, "Lena");
  assert.equal(d.querySelectorAll(".messages .msg").length, 1, "its messages are still shown");
  assert.equal(d.querySelector(".side").inert, false);
  assert.equal(d.querySelector(".pane").inert, false);
  r.h.apply({ t: "layout", mode: "phone", touch: true });
  assert.equal(chatsBox(d).hasAttribute("data-open"), true);
  assert.equal(d.querySelector(".side").inert, true);
  assert.equal(d.querySelector(".pane").inert, false);
  assert.equal(d.querySelectorAll(".messages .msg").length, 1);
  assert.equal(r.sent.length, n, "a rotation sends nothing");
});

test("messages_for_a_closed_chat_are_ignored", () => {
  const r = chatWith([]);
  const d = r.document;
  r.h.apply({ t: "layout", mode: "phone", touch: true });
  r.click(navBack(d));
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [msgWith([], "m2")] });
  assert.equal(d.querySelectorAll(".msg").length, 0);
  assert.ok(d.querySelector(".pane .empty"));
  assert.equal(chatsBox(d).hasAttribute("data-open"), false);
});

// ---- fix round 1: the back slide, focus ----

/**
 * A phone renderer with fake timers and the pane's computed transition (`slide`: the CSS slides,
 * "0s": reduced motion), CONV and CONV2 listed and CONV open with one message.
 */
function phoneChat({ slide = true, layout = "phone", timers: withTimers = true, focus = false } = {}) {
  const { document, window } = installDom();
  const f = focus ? trackFocus(document) : null;
  const parent = {};
  let onMsg = null;
  const timers = [];
  const win = {
    parent, addEventListener: (t, fn) => { if (t === "message") onMsg = fn; },
    getComputedStyle: () => ({ transitionDuration: slide ? "0.2s, 0s" : "0s" }),
    ...(withTimers ? {
      setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
      clearTimeout: (id) => { if (timers[id - 1]) timers[id - 1].fn = null; },
    } : {}),
  };
  const h = M.startRenderer(win, document);
  const sent = [];
  onMsg({ source: parent, ports: [{ postMessage: (a) => sent.push(a) }] });
  const run = (ms) => {
    for (const t of timers.filter((x) => x.ms === ms && x.fn)) { const f = t.fn; t.fn = null; f(); }
  };
  const live = (ms) => timers.filter((x) => x.ms === ms && x.fn).length;
  const click = (e) => e.dispatchEvent(new window.Event("click"));
  const row = (title) => elements(document.body).find((e) => e.tagName === "BUTTON" && e.className.startsWith("conv") && e.textContent.includes(title));
  h.apply({ t: "layout", mode: layout, touch: layout !== "desktop" });
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [CONV, CONV2] });
  click(row("Lena"));
  h.apply({ t: "messages", convId: CONV.id, append: true, first: true, items: [msgWith([], "m1")] });
  return { h, document, sent, run, live, click, row, f };
}

test("phone_back_keeps_the_chat_on_screen_until_the_slide_out_ends", () => {
  const r = phoneChat();
  const d = r.document;
  r.click(navBack(d));
  // Closed at once: nothing open, the shell told, the list usable; the old screen slides out.
  assert.deepEqual(r.sent.filter((a) => a.t === "closeConversation"), [{ t: "closeConversation" }]);
  assert.equal(chatsBox(d).hasAttribute("data-open"), false);
  assert.equal(d.querySelector(".pane").inert, true);
  assert.equal(d.querySelector(".side").inert, false);
  assert.ok(d.querySelector(".pane .empty") === null, "no placeholder during the slide");
  assert.equal(d.querySelector(".pane-head .title")?.textContent, "Lena", "the chat slides out");
  assert.equal(r.live(200), 1);
  // A late message of the closed chat is not drawn into the leaving screen.
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [msgWith([], "m2")] });
  assert.equal(d.querySelectorAll(".msg").length, 1);
  r.run(200);
  assert.ok(d.querySelector(".pane .empty"), "torn down once the slide is over");
  assert.ok(d.querySelector(".pane-head") === null);
});

test("a_chat_opened_during_the_slide_out_cancels_the_teardown", () => {
  const r = phoneChat();
  const d = r.document;
  r.click(navBack(d));
  r.click(r.row("Max"));
  assert.equal(r.live(200), 0, "the deferred teardown is cancelled");
  r.run(200);
  assert.equal(d.querySelector(".pane-head .title").textContent, "Max");
  assert.equal(chatsBox(d).hasAttribute("data-open"), true);
});

test("a_layout_change_during_the_slide_out_tears_down_at_once", () => {
  for (const layout of ["tablet", "desktop"]) {
    const r = phoneChat();
    const d = r.document;
    r.click(navBack(d));
    assert.equal(r.live(200), 1, layout);
    r.h.apply({ t: "layout", mode: layout, touch: layout !== "desktop" });
    assert.ok(d.querySelector(".pane .empty") !== null, `${layout}: the placeholder at once (the pane is usable there)`);
    assert.ok(d.querySelector(".pane-head") === null, layout);
    assert.equal(r.live(200), 0, `${layout}: the timer is cancelled`);
  }
  // Phone to phone (a touch change only): the slide goes on.
  const r = phoneChat();
  r.click(navBack(r.document));
  r.h.apply({ t: "layout", mode: "phone", touch: false });
  assert.ok(r.document.querySelector(".pane-head") !== null);
  assert.equal(r.live(200), 1);
});

test("a_lock_during_the_slide_out_draws_nothing_stale", () => {
  const r = phoneChat();
  const d = r.document;
  r.click(navBack(d));
  assert.equal(r.live(200), 1);
  // Locked mid-slide: the pair screen; the timer finds no pane and draws nothing.
  r.h.apply({ t: "screen", screen: "pair" });
  assert.doesNotThrow(() => r.run(200));
  assert.ok(d.querySelector(".chats") === null, "the pair screen stays");
  // Unlocked again (before or after the timer): a clean chats screen with the placeholder.
  const q = phoneChat();
  q.click(navBack(q.document));
  q.h.apply({ t: "screen", screen: "pair" });
  q.h.apply({ t: "screen", screen: "chats" });
  q.h.apply({ t: "conversations", items: [CONV, CONV2] });
  assert.equal(q.live(200), 0, "the rebuilt chats screen cancelled the old teardown");
  assert.equal(q.document.querySelectorAll(".pane").length, 1);
  assert.ok(q.document.querySelector(".pane .empty") !== null);
  assert.ok(q.document.querySelector(".pane-head") === null, "nothing of the closed chat");
  assert.equal(q.document.querySelector(".chats").hasAttribute("data-open"), false);
  assert.doesNotThrow(() => q.run(200));
  assert.ok(q.document.querySelector(".pane .empty") !== null);
});

test("back_tears_down_at_once_without_a_slide", () => {
  // Reduced motion (no transition), tablet (no slide) and no timers: the placeholder at once.
  for (const opts of [{ slide: false }, { layout: "tablet" }, { timers: false }]) {
    const r = phoneChat(opts);
    const d = r.document;
    r.click(navBack(d));
    const tag = JSON.stringify(opts);
    assert.ok(d.querySelector(".pane .empty"), tag);
    assert.equal(r.live(200), 0, tag);
  }
});

test("focus_after_close_goes_to_the_row_or_the_search_field", () => {
  const r = phoneChat({ focus: true });
  const f = r.f;
  try {
    const d = r.document;
    r.click(navBack(d));
    assert.ok(f.last === r.row("Lena"), "the closed chat's row");
    // Its row is filtered out by the search: the search field.
    r.click(r.row("Lena"));
    const search = d.querySelector("input.search");
    search.value = "Max";
    search.dispatchEvent(new d.defaultView.Event("input"));
    assert.ok(r.row("Lena") === undefined);
    f.last = null;
    r.click(navBack(d));
    assert.ok(f.last === search, "the search field");
  } finally { f.restore(); }
});

test("opening_a_chat_on_phone_moves_focus_to_the_back_arrow", () => {
  const r = phoneChat({ focus: true });
  try {
    assert.ok(r.f.last === navBack(r.document), "the ← of the opened chat");
  } finally { r.f.restore(); }
  // Tablet and desktop: focus is not moved to it.
  for (const layout of ["tablet", "desktop"]) {
    const t = phoneChat({ layout, focus: true });
    try {
      assert.ok(t.f.last === null || !t.f.last.classList.contains("nav-back"), layout);
    } finally { t.f.restore(); }
  }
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

// ---- media picker ----

/** A table from per-day [count, bytes] pairs (day 1 first). */
const mtable = (rows, cap = 10_000) => ({
  days: rows.map(([count, bytes], i) => ({ daysBack: i + 1, count, bytes })), remainingCapBytes: cap, maxDays: rows.length,
});
const mready = (t) => ({ t: "mediaBacklog", status: "ready", ...t });

test("media_days_pick_the_exact_period_capped_by_the_remaining_cap", () => {
  const t = mtable([[2, 100], [0, 0], [3, 250], [1, 50]], 300);
  assert.deepEqual(R.mediaCumulative(t), { count: [0, 2, 2, 5, 6], bytes: [0, 100, 100, 350, 400] });
  assert.equal(R.mediaSizeMax(t), 300, "min(total at max days, remaining cap)");
  assert.equal(R.mediaSizeMax(mtable([[1, 100]], 5000)), 100);
  assert.deepEqual(R.mediaPickDays(t, 1), { days: 1, count: 2, periodBytes: 100, maxBytes: 100, capped: false, tooSmall: false });
  assert.deepEqual(R.mediaPickDays(t, 2), { days: 2, count: 2, periodBytes: 100, maxBytes: 100, capped: false, tooSmall: false });
  assert.deepEqual(R.mediaPickDays(t, 3), { days: 3, count: 5, periodBytes: 350, maxBytes: 300, capped: true, tooSmall: false });
  assert.deepEqual(R.mediaPickDays(t, 4), { days: 4, count: 6, periodBytes: 400, maxBytes: 300, capped: true, tooSmall: false });
  // Out of range days are clamped (the renderer's slider bounds them anyway).
  assert.equal(R.mediaPickDays(t, 0).days, 1);
  assert.equal(R.mediaPickDays(t, 99).days, 4);
  assert.equal(R.mediaPickDays(t, NaN).days, 1);
});

test("media_size_at_the_cap_gives_the_capped_pick", () => {
  // The cap is below the newest day's total: below it nothing fits, at it day 1 capped.
  const small = mtable([[2, 100], [1, 50]], 60);
  assert.equal(R.mediaSizeMax(small), 60);
  assert.deepEqual(R.mediaPickSize(small, 59), { days: 1, count: 2, periodBytes: 100, maxBytes: 0, capped: false, tooSmall: true });
  assert.deepEqual(R.mediaPickSize(small, 60), { days: 1, count: 2, periodBytes: 100, maxBytes: 60, capped: true, tooSmall: false });
  assert.deepEqual(R.mediaPickSize(small, 60), R.mediaPickDays(small, 1), "same as the days slider");
  // The slider at its maximum with the cap cutting in: the first day past the cap.
  const t = mtable([[2, 100], [0, 0], [3, 250], [1, 50]], 300);
  const atMax = R.mediaPickSize(t, R.sizeAt(R.SIZE_STEPS, R.mediaSizeMax(t)));
  assert.deepEqual(atMax, { days: 3, count: 5, periodBytes: 350, maxBytes: 300, capped: true, tooSmall: false });
  assert.deepEqual(atMax, R.mediaPickDays(t, 3));
  // Below the cap: the snapped exact total, as before.
  assert.equal(R.mediaPickSize(t, 299).days, 2);
  // Everything fits in the cap: no capped state, the slider max is the total.
  const fits = mtable([[2, 100], [1, 50]], 1000);
  assert.deepEqual(R.mediaPickSize(fits, R.mediaSizeMax(fits)), { days: 2, count: 3, periodBytes: 150, maxBytes: 150, capped: false, tooSmall: false });
});

test("media_size_snaps_days_to_the_furthest_day_that_fits", () => {
  const t = mtable([[2, 100], [0, 0], [3, 250], [1, 50]], 10_000);
  // Exactly the cumulative total of the furthest day that fits; empty days count as fitting.
  assert.deepEqual(R.mediaPickSize(t, 100), { days: 2, count: 2, periodBytes: 100, maxBytes: 100, capped: false, tooSmall: false });
  assert.deepEqual(R.mediaPickSize(t, 349), { days: 2, count: 2, periodBytes: 100, maxBytes: 100, capped: false, tooSmall: false });
  assert.deepEqual(R.mediaPickSize(t, 350), { days: 3, count: 5, periodBytes: 350, maxBytes: 350, capped: false, tooSmall: false });
  assert.deepEqual(R.mediaPickSize(t, 400), { days: 4, count: 6, periodBytes: 400, maxBytes: 400, capped: false, tooSmall: false });
  // Below the newest day's total nothing fits.
  assert.deepEqual(R.mediaPickSize(t, 99), { days: 1, count: 2, periodBytes: 100, maxBytes: 0, capped: false, tooSmall: true });
  assert.deepEqual(R.mediaPickSize(t, 0), { days: 1, count: 2, periodBytes: 100, maxBytes: 0, capped: false, tooSmall: true });
  // An empty newest day fits at size 0.
  assert.equal(R.mediaPickSize(mtable([[0, 0], [1, 10]]), 0).days, 1);
  assert.equal(R.mediaPickSize(mtable([[0, 0], [1, 10]]), 0).tooSmall, false);
  // Slider positions: the last one is exactly the maximum.
  assert.equal(R.sizeAt(R.SIZE_STEPS, 2 ** 30 + 7), 2 ** 30 + 7);
  assert.equal(R.sizeAt(0, 2 ** 30), 0);
  assert.equal(R.sizeAt(500, 1000), 500);
  assert.equal(R.sizeAt(-5, 1000), 0);
  assert.equal(R.sizePos(250, 1000), 250);
  assert.equal(R.sizePos(1000, 1000), R.SIZE_STEPS);
  assert.equal(R.sizePos(5, 0), 0);
  // Hostile sizes do not overflow the sums.
  const huge = mtable(Array.from({ length: 45 }, () => [2 ** 32, Number.MAX_SAFE_INTEGER]), Number.MAX_SAFE_INTEGER);
  assert.equal(R.mediaCumulative(huge).bytes[45], Number.MAX_SAFE_INTEGER);
  assert.ok(Number.isSafeInteger(R.mediaPickDays(huge, 45).count));
});

test("media_texts", () => {
  const p = (over) => ({ t: "mediaLoadProgress", done: 87, total: 214, bytesDone: 600_000_000, bytesTotal: 1_300_000_000, failed: 0, ...over });
  assert.equal(R.mediaProgressText(p()), "Loading media: 87 / 214 · 600.0 MB of 1.3 GB");
  assert.equal(R.mediaProgressText(p({ failed: 3 })), "Loading media: 87 / 214 · 600.0 MB of 1.3 GB · 3 could not be loaded");
  assert.equal(R.mediaDoneText(12, 2), "Kept 12 attachments. 2 could not be loaded.");
  assert.equal(R.mediaDoneText(12, 0), "Kept 12 attachments.");
  assert.equal(R.mediaDoneText(1, 1), "Kept 1 attachment. 1 could not be loaded.");
  assert.equal(R.mediaBackfillText(3, 10), "Preparing… (3 / 10)");
  assert.equal(R.mediaWindowText(45), "max 45 days — older media is no longer available");
  assert.equal(R.mediaCapText(300_000_000), "Limited by the storage cap (300.0 MB of 1.1 GB left)");
  assert.equal(R.mediaPeriodText({ count: 87, periodBytes: 600_000_000 }), "87 attachments · 600.0 MB");
  assert.equal(R.mediaPeriodText({ count: 1, periodBytes: 5 }), "1 attachment · 5 B");
  assert.equal(R.mediaDaysLabel(1), "Last day");
  assert.equal(R.mediaDaysLabel(12), "Last 12 days");
  assert.equal(R.MEDIA_TEXT.title, "Load media from your history");
});

/** Chats screen with a fake interval timer: `tick()` fires it. */
function mediaRenderer() {
  const { document, window } = installDom();
  const parent = {};
  let onMsg = null;
  const timers = new Map();
  let next = 1;
  const win = {
    parent, addEventListener: (_t, fn) => { onMsg = fn; },
    setInterval: (fn, ms) => { timers.set(next, { fn, ms }); return next++; },
    clearInterval: (id) => { timers.delete(id); },
  };
  const h = M.startRenderer(win, document);
  const sent = [];
  onMsg({ source: parent, ports: [{ postMessage: (a) => sent.push(a) }] });
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [CONV] });
  const fire = (e) => e.dispatchEvent(new window.Event(e.tagName === "INPUT" ? "input" : "click"));
  return {
    h, document, sent, timers, window,
    click: (el) => fire(el),
    tick: () => { for (const t of [...timers.values()]) t.fn(); },
    dialog: () => document.querySelector(".media-dialog"),
    line: () => document.querySelector(".media-line")?.textContent,
    days: () => document.getElementById("media-days"),
    size: () => document.getElementById("media-size"),
    outs: () => [...document.querySelectorAll(".media-out")].map((e) => e.textContent),
    notes: () => [...document.querySelectorAll(".media-note")].filter((e) => !e.hidden).map((e) => e.textContent),
    load: () => button(document, "Load"),
    panel: () => document.querySelector(".media-load"),
    slide: (input, v) => { input.value = String(v); input.dispatchEvent(new window.Event("input")); },
  };
}

const mediaRequests = (sent) => sent.filter((a) => ["mediaBacklog", "loadMedia", "stopMediaLoad"].includes(a.t));

test("media_dialog_opens_from_settings_and_from_the_card_after_the_import", () => {
  const m = mediaRenderer();
  const entry = elements(m.document.body).find((e) => e.getAttribute?.("aria-label") === "Load media from your history");
  assert.ok(entry && entry.tagName === "BUTTON", "settings entry");
  m.click(entry);
  assert.ok(m.dialog(), "dialog open");
  assert.equal(m.dialog().getAttribute("role"), "dialog");
  assert.equal(m.document.getElementById("media-title").textContent, "Load media from your history");
  assert.equal(m.line(), "Counting media…");
  assert.deepEqual(mediaRequests(m.sent), [{ t: "mediaBacklog" }]);
  assert.ok(m.document.querySelector(".app").inert, "the rest is inert while open");
  m.click(button(m.document, "Not now"));
  assert.equal(m.dialog(), null);
  assert.ok(!m.document.querySelector(".app").inert);
  // The card after the import opens the same dialog.
  m.h.apply(HP("importing", 3, 4));
  assert.equal(button(m.document, "Load media from your history"), undefined, "no card before the import is done");
  m.h.apply(HP("done", 3, 3));
  m.click(button(m.document, "Load media from your history"));
  assert.ok(m.dialog());
  assert.deepEqual(mediaRequests(m.sent), [{ t: "mediaBacklog" }, { t: "mediaBacklog" }]);
  // Escape closes it.
  fire(m.document, button(m.document, "Not now"), "keydown", { key: "Escape" });
  assert.equal(m.dialog(), null);
  // No card for a failed import.
  m.h.apply(HP("failed", 0, 0, "relink"));
  assert.equal(button(m.document, "Load media from your history"), undefined);
});

test("media_dialog_links_the_sliders_on_the_table", () => {
  const m = mediaRenderer();
  m.click(button(m.document, "Media"));
  // 4 days: 100, 0, 250, 50 bytes; remaining cap 300.
  m.h.apply(mready(mtable([[2, 100], [0, 0], [3, 250], [1, 50]], 300)));
  assert.equal(m.days().getAttribute("min"), "1");
  assert.equal(m.days().getAttribute("max"), "4");
  // Starts at max days, the size capped.
  assert.equal(m.days().value, "4");
  assert.equal(m.size().value, String(R.SIZE_STEPS));
  assert.deepEqual(m.outs(), ["6 attachments · 400 B", "300 B"]);
  assert.deepEqual(m.notes(), ["Limited by the storage cap (300 B of 1.1 GB left)", "max 4 days — older media is no longer available"]);
  assert.ok(!m.load().disabled);
  // Days -> size: that period's exact total.
  m.slide(m.days(), 1);
  assert.deepEqual(m.outs(), ["2 attachments · 100 B", "100 B"]);
  assert.equal(m.size().value, String(R.sizePos(100, 300)));
  assert.deepEqual(m.notes(), ["max 4 days — older media is no longer available"], "the cap does not cut in");
  assert.match(m.document.querySelector("label[for=media-days]").textContent, /^Last day$/);
  // Size -> days: the furthest day that fits, and exactly its total.
  m.slide(m.size(), R.sizePos(299, 300));
  assert.equal(m.days().value, "2");
  assert.deepEqual(m.outs(), ["2 attachments · 100 B", "100 B"]);
  assert.equal(m.document.querySelector("label[for=media-days]").textContent, "Last 2 days");
  m.slide(m.size(), 0);
  assert.equal(m.days().value, "1");
  assert.deepEqual(m.outs(), ["2 attachments · 100 B", "0 B"]);
  assert.ok(m.notes().includes("Too small for the newest day's media."));
  assert.ok(m.load().disabled, "nothing fits: no Load");
  m.slide(m.size(), R.SIZE_STEPS);
  assert.equal(m.days().value, "3", "at the cap: the first day the cap cuts, as the days slider shows it");
  assert.deepEqual(m.outs(), ["5 attachments · 350 B", "300 B"]);
  assert.ok(m.notes().includes("Limited by the storage cap (300 B of 1.1 GB left)"));
  assert.ok(!m.load().disabled);
  // Load sends exactly the choice.
  m.slide(m.days(), 3);
  assert.deepEqual(m.outs(), ["5 attachments · 350 B", "300 B"]);
  m.click(m.load());
  assert.deepEqual(mediaRequests(m.sent).at(-1), { t: "loadMedia", days: 3, maxBytes: 300 });
  assert.ok(m.load().disabled, "no second Load while starting");
  assert.ok(m.notes().includes("Starting…"));
  m.click(m.load());
  assert.equal(mediaRequests(m.sent).filter((a) => a.t === "loadMedia").length, 1);
});

test("media_dialog_says_when_there_is_nothing_to_choose", () => {
  const m = mediaRenderer();
  m.click(button(m.document, "Media"));
  m.h.apply(mready(mtable([[0, 0], [0, 0]])));
  assert.equal(m.line(), "No media to load: recent media is already kept or no longer available.");
  assert.equal(m.days(), null);
  assert.ok(m.load().disabled);
  m.click(button(m.document, "Not now"));
  m.click(button(m.document, "Media"));
  m.h.apply(mready(mtable([[1, 10]], 0)));
  assert.equal(m.line(), "Kept media full (1.1 GB). Remove kept media to keep more.");
  assert.ok(m.load().disabled);
  m.click(button(m.document, "Not now"));
  m.click(button(m.document, "Media"));
  m.h.apply({ t: "mediaBacklog", status: "failed" });
  assert.equal(m.line(), "Media could not be counted. Try again later.");
});

test("media_dialog_full_and_all_zero_states", () => {
  // Full: remaining cap 0 with media in the window.
  const m = mediaRenderer();
  m.click(button(m.document, "Media"));
  m.h.apply(mready(mtable([[3, 500], [1, 20]], 0)));
  assert.equal(m.line(), "Kept media full (1.1 GB). Remove kept media to keep more.");
  assert.equal(m.days(), null, "no sliders");
  assert.equal(m.size(), null);
  assert.ok(m.load().disabled);
  m.click(m.load());
  assert.equal(mediaRequests(m.sent).filter((a) => a.t === "loadMedia").length, 0);
  // All-zero table over the whole window, with room in the cap.
  const z = mediaRenderer();
  z.click(button(z.document, "Media"));
  z.h.apply(mready(mtable(Array.from({ length: 45 }, () => [0, 0]), 2 ** 30)));
  assert.equal(z.line(), "No media to load: recent media is already kept or no longer available.");
  assert.equal(z.days(), null);
  assert.ok(z.load().disabled);
  z.click(z.load());
  assert.equal(mediaRequests(z.sent).filter((a) => a.t === "loadMedia").length, 0);
});

test("media_dialog_shows_backfill_progress", () => {
  const m = mediaRenderer();
  m.click(button(m.document, "Media"));
  m.h.apply({ t: "mediaBackfill", done: 0, total: 12 });
  assert.equal(m.line(), "Preparing… (0 / 12)");
  m.h.apply({ t: "mediaBackfill", done: 5, total: 12 });
  assert.equal(m.line(), "Preparing… (5 / 12)");
  m.h.apply(mready(mtable([[1, 10]])));
  assert.ok(m.days());
  m.h.apply({ t: "mediaBackfill", done: 6, total: 12 }); // late: changes nothing
  assert.ok(m.days());
});

test("media_dialog_waits_for_signal_time_and_retries_capped", () => {
  const m = mediaRenderer();
  m.click(button(m.document, "Media"));
  m.h.apply({ t: "mediaBacklog", status: "waiting" });
  assert.equal(m.line(), "Waiting for Signal's time…");
  assert.equal(m.days(), null, "no table from the browser clock");
  assert.deepEqual([...m.timers.values()].map((t) => t.ms), [M.MEDIA_RETRY_MS]);
  m.tick();
  assert.equal(mediaRequests(m.sent).length, 2, "a retry every 5 s");
  // While that request is in flight, neither a tick nor a connection asks (or counts) again.
  m.tick();
  m.h.apply({ t: "connection", state: "online" });
  assert.equal(mediaRequests(m.sent).length, 2, "one request in flight");
  m.h.apply({ t: "mediaBacklog", status: "waiting" });
  m.h.apply({ t: "connection", state: "online" });
  assert.equal(mediaRequests(m.sent).length, 3, "and on a connection");
  m.h.apply({ t: "mediaBacklog", status: "waiting" });
  for (let i = 0; i < M.MEDIA_RETRIES + 5; i++) {
    m.tick();
    m.tick(); // in flight: not counted
    m.h.apply({ t: "mediaBacklog", status: "waiting" });
  }
  assert.equal(mediaRequests(m.sent).length, 1 + M.MEDIA_RETRIES, "capped");
  assert.equal(m.timers.size, 0);
  assert.equal(m.line(), "Signal's time is not available yet. Try again later.");
  m.h.apply({ t: "connection", state: "online" });
  assert.equal(mediaRequests(m.sent).length, 1 + M.MEDIA_RETRIES);
  // A late table still shows.
  m.h.apply(mready(mtable([[1, 10]])));
  assert.ok(m.days());
  // Closed: no more retries.
  const m2 = mediaRenderer();
  m2.click(button(m2.document, "Media"));
  m2.h.apply({ t: "mediaBacklog", status: "waiting" });
  m2.click(button(m2.document, "Not now"));
  assert.equal(m2.timers.size, 0);
  m2.h.apply({ t: "connection", state: "online" });
  assert.equal(mediaRequests(m2.sent).length, 1);
});

test("media_load_progress_stop_and_done", () => {
  const m = mediaRenderer();
  m.click(button(m.document, "Media"));
  m.h.apply(mready(mtable([[2, 100], [1, 50]])));
  m.click(m.load());
  m.h.apply({ t: "mediaLoadState", state: "started" });
  assert.equal(m.dialog(), null, "the dialog closes once started");
  assert.equal(m.panel().querySelector(".media-progress").textContent, "Loading media…");
  const p = { t: "mediaLoadProgress", done: 1, total: 3, bytesDone: 100, bytesTotal: 150, failed: 0 };
  m.h.apply(p);
  assert.equal(m.panel().querySelector(".media-progress").textContent, "Loading media: 1 / 3 · 100 B of 150 B");
  const stop = button(m.document, "Stop");
  assert.ok(stop);
  // Repeated progress with the same numbers is harmless: nothing is rebuilt.
  m.h.apply({ ...p });
  m.h.apply({ ...p });
  assert.equal(button(m.document, "Stop"), stop, "same Stop button (keeps focus)");
  m.click(stop);
  assert.deepEqual(mediaRequests(m.sent).at(-1), { t: "stopMediaLoad" });
  assert.ok(button(m.document, "Stopping…").disabled);
  m.click(button(m.document, "Stopping…"));
  assert.equal(mediaRequests(m.sent).filter((a) => a.t === "stopMediaLoad").length, 1);
  m.h.apply({ t: "mediaLoadState", state: "stopFailed" });
  assert.equal(m.panel().querySelector(".history-note").textContent, "Media loading could not be stopped. Try again.");
  m.click(button(m.document, "Stop"));
  m.h.apply({ t: "mediaLoadState", state: "stopped" });
  assert.equal(m.panel().querySelector(".media-progress").textContent, "Media loading stopped. What was already kept stays.");
  // Late progress of the stopped job changes nothing.
  m.h.apply({ ...p, done: 2 });
  m.h.apply({ t: "mediaLoadDone", kept: 1, failed: 0 });
  assert.equal(m.panel().querySelector(".media-progress").textContent, "Media loading stopped. What was already kept stays.");
  m.click(button(m.document, "Dismiss"));
  assert.ok(m.panel().hidden);
  // A new load shows its progress and its outcome.
  m.click(button(m.document, "Media"));
  m.h.apply(mready(mtable([[2, 100], [1, 50]])));
  m.click(m.load());
  m.h.apply({ ...p, done: 0 });
  assert.equal(m.dialog(), null, "the first progress also closes the dialog");
  m.h.apply({ ...p, done: 3, bytesDone: 150, failed: 1 });
  assert.equal(m.panel().querySelector(".media-progress").textContent,
    "Loading media: 3 / 3 · 150 B of 150 B · 1 could not be loaded");
  m.h.apply({ t: "mediaLoadDone", kept: 2, failed: 1 });
  assert.equal(m.panel().querySelector(".media-progress").textContent, "Kept 2 attachments. 1 could not be loaded.");
  assert.deepEqual([...m.panel().querySelectorAll("button")].map((b) => b.textContent), ["Dismiss"]);
});

test("media_load_answers_in_the_dialog", () => {
  const m = mediaRenderer();
  m.click(button(m.document, "Media"));
  m.h.apply(mready(mtable([[2, 100]])));
  m.click(m.load());
  m.h.apply({ t: "mediaLoadState", state: "nothingToLoad" });
  assert.ok(m.dialog());
  assert.ok(m.notes().includes("Nothing to load for this choice."));
  assert.ok(!m.load().disabled);
  m.click(m.load());
  m.h.apply({ t: "mediaLoadState", state: "failed" });
  assert.ok(m.notes().includes("Media could not be loaded. Try again."));
  // Signal's time went stale: wait again, then a fresh table.
  m.click(m.load());
  m.h.apply({ t: "mediaLoadState", state: "waiting" });
  assert.equal(m.line(), "Waiting for Signal's time…");
  assert.equal(m.timers.size, 1);
  m.tick();
  assert.deepEqual(mediaRequests(m.sent).at(-1), { t: "mediaBacklog" });
  m.h.apply(mready(mtable([[2, 100]])));
  assert.ok(m.days());
  assert.equal(m.timers.size, 0);
});

test("an_already_running_or_unreadable_job_is_shown_with_stop", () => {
  const m = mediaRenderer();
  m.click(button(m.document, "Media"));
  m.h.apply(mready(mtable([[2, 100]])));
  m.click(m.load());
  const p = { t: "mediaLoadProgress", done: 4, total: 9, bytesDone: 1000, bytesTotal: 5000, failed: 0 };
  m.h.apply(p);
  m.h.apply({ t: "mediaLoadState", state: "alreadyRunning" });
  assert.equal(m.dialog(), null);
  assert.equal(m.panel().querySelector(".media-progress").textContent, "Loading media: 4 / 9 · 1.0 kB of 5.0 kB");
  assert.ok(button(m.document, "Stop"));
  // An unreadable job (after unlock, or on Load): still shown with Stop.
  const u = mediaRenderer();
  u.h.apply({ t: "mediaLoadState", state: "unreadable" });
  assert.equal(u.panel().querySelector(".media-progress").textContent, "Loading media…");
  u.click(button(u.document, "Stop"));
  assert.deepEqual(mediaRequests(u.sent), [{ t: "stopMediaLoad" }]);
  // The job ended between Load and its status: choose again.
  const e = mediaRenderer();
  e.click(button(e.document, "Media"));
  e.h.apply(mready(mtable([[2, 100]])));
  e.click(e.load());
  e.h.apply({ t: "mediaLoadState", state: "alreadyRunning" });
  assert.ok(e.dialog());
  assert.ok(e.notes().includes("The last media load has just finished. Choose again."));
});

test("media_dialog_and_panel_go_with_the_session", () => {
  const m = mediaRenderer();
  m.h.apply({ t: "mediaLoadProgress", done: 1, total: 2, bytesDone: 1, bytesTotal: 2, failed: 0 });
  m.click(button(m.document, "Media"));
  m.h.apply({ t: "mediaBacklog", status: "waiting" });
  m.h.apply({ t: "screen", screen: "pair" });
  assert.equal(m.dialog(), null);
  assert.equal(m.timers.size, 0);
  m.h.apply({ t: "screen", screen: "chats" });
  assert.ok(m.panel().hidden, "nothing of the last session");
  // Updates without an open dialog change nothing.
  m.h.apply(mready(mtable([[2, 100]])));
  m.h.apply({ t: "mediaBackfill", done: 1, total: 2 });
  assert.equal(m.dialog(), null);
});

test("media_table_is_rendered_as_numbers_only", () => {
  const m = mediaRenderer();
  m.click(button(m.document, "Media"));
  m.h.apply(mready(mtable([[2, 100]])));
  const els = elements(m.dialog());
  assert.deepEqual([...new Set(els.map((e) => e.tagName))].sort(), ["BUTTON", "DIV", "H2", "INPUT", "LABEL", "P", "SPAN"]);
  assertInert(els.filter((e) => e.tagName !== "INPUT"), "media dialog");
});

test("media_dialog_keeps_focus_inside_and_returns_it", () => {
  const m = mediaRenderer();
  const f = trackFocus(m.document);
  try {
    const entry = button(m.document, "Media");
    m.click(entry);
    assert.equal(f.last, button(m.document, "Not now"), "focus moves into the dialog");
    m.h.apply(mready(mtable([[2, 100]])));
    fire(m.document, m.days(), "keydown", { key: "Tab" });
    assert.ok(m.dialog().contains(f.last), "Tab stays in the dialog");
    fire(m.document, m.days(), "keydown", { key: "Tab", shiftKey: true });
    assert.ok(m.dialog().contains(f.last), "Shift+Tab stays in the dialog");
    fire(m.document, m.days(), "keydown", { key: "Escape" });
    assert.equal(m.dialog(), null);
    assert.equal(f.last, entry, "focus back to the settings entry");
  } finally {
    f.restore();
  }
});

test("media_pick_size_at_a_day_boundary_equal_to_the_cap_is_not_capped", () => {
  // Cumulative 100, 300, 350; remaining cap 300 = the end of day 2.
  const t = mtable([[1, 100], [1, 200], [1, 50]], 300);
  assert.deepEqual(R.mediaPickSize(t, 300), { days: 2, count: 2, periodBytes: 300, maxBytes: 300, capped: false, tooSmall: false });
  assert.deepEqual(R.mediaPickSize(t, R.sizeAt(R.SIZE_STEPS, R.mediaSizeMax(t))), R.mediaPickSize(t, 300), "the slider's end");
  // Not at a boundary: still the capped pick.
  const u = mtable([[1, 100], [1, 250], [1, 50]], 300);
  assert.deepEqual(R.mediaPickSize(u, 300), { days: 2, count: 2, periodBytes: 350, maxBytes: 300, capped: true, tooSmall: false });
  // A cap of 0 stays the capped pick.
  assert.equal(R.mediaPickSize(mtable([[1, 10]], 0), 0).capped, true);
});

test("media_load_from_the_days_slider_sends_the_remaining_cap", () => {
  const t = mtable([[2, 100], [0, 0], [3, 250], [1, 50]], 300);
  assert.equal(R.mediaLoadBytes(t, R.mediaPickDays(t, 1), true), 300);
  assert.equal(R.mediaLoadBytes(t, R.mediaPickSize(t, 120), false), 100);
  const m = mediaRenderer();
  m.click(button(m.document, "Media"));
  m.h.apply(mready(t));
  // Days only: the period, up to the remaining cap (new media cannot crowd it out).
  m.slide(m.days(), 1);
  assert.deepEqual(m.outs(), ["2 attachments · 100 B", "100 B"]);
  m.click(m.load());
  assert.deepEqual(mediaRequests(m.sent).at(-1), { t: "loadMedia", days: 1, maxBytes: 300 });
  // A size pick sends exactly that size.
  const n = mediaRenderer();
  n.click(button(n.document, "Media"));
  n.h.apply(mready(t));
  n.slide(n.size(), R.sizePos(120, 300));
  assert.equal(n.days().value, "2");
  n.click(n.load());
  assert.deepEqual(mediaRequests(n.sent).at(-1), { t: "loadMedia", days: 2, maxBytes: 100 });
  // The initial pick (all days) counts as a days pick.
  const o = mediaRenderer();
  o.click(button(o.document, "Media"));
  o.h.apply(mready(mtable([[1, 10], [1, 20]], 1000)));
  o.click(o.load());
  assert.deepEqual(mediaRequests(o.sent).at(-1), { t: "loadMedia", days: 2, maxBytes: 1000 });
});

test("opening_a_group_chat_asks_for_a_refresh_once", () => {
  const r = rendererWithPort();
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [
    { id: "g:abc", kind: "group", title: "Team", lastTs: 2, unread: 0, autoKeep: false, sendState: "loading" },
    { id: "aci:1", kind: "direct", title: "Lena", lastTs: 1, unread: 0, autoKeep: false },
  ] });
  const rowFor = (title) => elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(title));
  const refreshes = () => r.sent.filter((a) => a.t === "refreshGroup");
  click(r.document, rowFor("Team"));
  assert.deepEqual(r.sent.filter((a) => a.t !== "pictures").slice(-2), [{ t: "openConversation", id: "g:abc" }, { t: "refreshGroup", convId: "g:abc" }]);
  // Re-renders and a click on the open chat send nothing more.
  r.h.apply({ t: "conversations", items: [{ id: "g:abc", kind: "group", title: "Team (server)", lastTs: 3, unread: 0, autoKeep: false }] });
  r.h.apply({ t: "messages", convId: "g:abc", append: false, items: [] });
  click(r.document, rowFor("Team (server)"));
  assert.equal(refreshes().length, 1);
  // A direct chat asks for none; opening the group again asks again.
  click(r.document, rowFor("Lena"));
  assert.equal(refreshes().length, 1);
  click(r.document, rowFor("Team (server)"));
  assert.equal(refreshes().length, 2);
});

test("send_state_fails_closed_for_an_unknown_conversation", () => {
  assert.equal(R.sendStateOf(undefined), "loading");
  assert.equal(R.sendStateOf({ id: "aci:1", kind: "direct", title: "L", lastTs: 1, unread: 0, autoKeep: false }), "ok");
  assert.equal(R.sendStateOf({ id: "g:a", kind: "group", title: "T", lastTs: 1, unread: 0, autoKeep: false }), "loading");
  assert.equal(R.sendStateOf({ id: "g:a", kind: "group", title: "T", lastTs: 1, unread: 0, autoKeep: false, sendState: "ended" }), "ended");
});

test("retry_is_offered_only_while_the_group_may_send", () => {
  const r = groupChat("ok");
  const conv = (sendState) => ({ t: "conversations", items: [
    { id: "g:abc", kind: "group", title: "Team", lastTs: 2, unread: 0, autoKeep: false, sendState }] });
  r.h.apply({ t: "messages", convId: "g:abc", append: false, items: [ndMsg()] });
  const retry = () => button(r.document, "Retry");
  assert.ok(retry(), "Retry while ok");
  for (const s of ["loading", "not-member", "admins-only", "pending", "ended"]) {
    r.h.apply(conv(s));
    assert.equal(retry(), undefined, `no Retry while ${s}`);
    assert.ok(r.els().some((e) => e.tagName === "BUTTON" && e.textContent === "Not delivered to 2"), "status stays");
  }
  r.h.apply(conv("unavailable"));
  // Only the composer line's Retry (refreshGroup), not the message's.
  const n = r.sent.length;
  r.click(retry());
  assert.deepEqual(r.sent.slice(n), [{ t: "refreshGroup", convId: "g:abc" }]);
  r.h.apply(conv("ok"));
  r.click(retry());
  assert.deepEqual(r.sent.at(-1), { t: "retryGroupSend", convId: "g:abc", messageId: "me.5" });
});

// ---- attachment sending: queue, progress, cancel, retry, remove --------------------

const outItem = (over = {}) => ({ bytes: new Uint8Array(4).fill(9).buffer, fileName: "a.pdf", w: 0, h: 0, caption: null,
  label: "a.pdf", size: 4, ...over });
const sentAtt = { index: 0, contentType: "application/pdf", fileName: "a.pdf", size: 4, width: 0, height: 0, blurHash: null,
  caption: null, kept: false };
const failedMsg = (over = {}) => ({ id: "me.9", convId: "aci:1", sender: "me", ts: 9, body: "", outgoing: true,
  status: "failed", attachments: [sentAtt], ...over });

/** A direct chat ("aci:1", open) whose port records each post as { a, t } (action, transfer list). */
function sendChat() {
  const { document, window } = installDom();
  const parent = {};
  let onMsg = null;
  const h = M.startRenderer({ parent, addEventListener: (_t, fn) => { onMsg = fn; } }, document);
  const posts = [];
  onMsg({ source: parent, ports: [{ postMessage: (a, t) => posts.push({ a, t }) }] });
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [
    { id: "aci:1", kind: "direct", title: "Lena", lastTs: 2, unread: 0, autoKeep: false },
    { id: "aci:2", kind: "direct", title: "Omar", lastTs: 1, unread: 0, autoKeep: false },
  ] });
  const click = (e) => e.dispatchEvent(new window.Event("click"));
  const row = (title) => elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(title));
  click(row("Lena"));
  return {
    h, document, posts, click, row,
    sent: () => posts.map((p) => p.a),
    sending: () => [...document.querySelectorAll(".sending")],
    btn: (label) => button(document, label),
  };
}

test("renderer_send_attachment_transfers_the_same_buffer", () => {
  const r = sendChat();
  const it = outItem();
  r.h.enqueue("aci:1", [it]);
  const p = r.posts.at(-1);
  assert.equal(p.a.t, "sendAttachment");
  assert.equal(p.a.bytes, it.bytes);
  assert.equal(p.t.length, 1);
  assert.equal(p.t[0], it.bytes, "the posted message's transfer list holds the same ArrayBuffer");
});

test("sending_bubble_shows_progress_and_cancel", () => {
  const r = sendChat();
  r.h.enqueue("aci:1", [outItem({ label: "Photo", size: 2048 })]);
  assert.equal(r.sending().length, 1, "a sending bubble at the end");
  const b = r.sending()[0];
  assert.ok(b.textContent.includes("Photo"));
  assert.ok(b.textContent.includes(Y.formatSize(2048)));
  const prog = () => r.sending()[0].querySelector("progress");
  assert.ok(prog());
  assert.equal(prog().getAttribute("value"), null, "indeterminate before progress");
  r.h.apply({ t: "attachmentSendStarted", convId: "aci:1", messageId: "me.9" });
  r.h.apply({ t: "attachmentProgress", convId: "aci:1", sent: 3, total: 10 });
  assert.equal(prog().getAttribute("max"), "10");
  assert.equal(prog().getAttribute("value"), "3");
  const cancel = () => r.btn("Cancel");
  assert.equal(cancel().getAttribute("type"), "button");
  assert.equal(cancel().disabled, false);
  r.click(cancel());
  assert.deepEqual(r.sent().at(-1), { t: "cancelAttachmentSend", convId: "aci:1" });
  r.h.apply({ t: "attachmentProgress", convId: "aci:1", sent: 10, total: 10 });
  assert.equal(prog().getAttribute("value"), "10");
  assert.equal(cancel().disabled, true, "disabled once sent === total");
  const n = r.posts.length;
  r.click(cancel());
  assert.equal(r.posts.length, n);
  r.h.apply({ t: "attachmentSendDone", convId: "aci:1", notSaved: false });
  assert.equal(r.sending().length, 0, "gone once done");
});

test("sending_bubble_only_in_its_own_conversation", () => {
  const r = sendChat();
  r.h.enqueue("aci:2", [outItem()]);
  assert.equal(r.sending().length, 0);
  r.click(r.row("Omar"));
  assert.equal(r.sending().length, 1, "the queue survives a chat switch (R6)");
});

test("progress_and_done_without_started_are_tolerated", () => {
  const r = sendChat();
  r.h.enqueue("aci:1", [outItem(), outItem({ fileName: "b.pdf" })]);
  r.h.apply({ t: "attachmentProgress", convId: "aci:1", sent: 1, total: 4 });
  assert.equal(r.sending()[0].querySelector("progress").getAttribute("value"), "1");
  r.h.apply({ t: "attachmentSendDone", convId: "aci:1", notSaved: false });
  assert.equal(r.sent().filter((a) => a.t === "sendAttachment").length, 2, "done handled: the next one goes");
});

test("stored_failed_message_with_the_running_id_renders_as_sending", () => {
  const r = sendChat();
  r.h.enqueue("aci:1", [outItem()]);
  r.h.apply({ t: "attachmentSendStarted", convId: "aci:1", messageId: "me.9" });
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [failedMsg()] });
  assert.equal(r.sending().length, 1, "one bubble, in place of the stored message");
  assert.ok(!text(r.document).includes("Not sent"));
  assert.equal(r.btn("Remove"), undefined);
});

test("deleted_message_is_a_plain_tombstone_even_when_running_or_failed", () => {
  const tomb = () => ({ ...failedMsg(), body: "", attachments: [], deleted: true });
  // The running send's id: no sending bubble in its place, just the tombstone.
  const r = sendChat();
  r.h.enqueue("aci:1", [outItem()]);
  r.h.apply({ t: "attachmentSendStarted", convId: "aci:1", messageId: "me.9" });
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [tomb()] });
  assert.ok(text(r.document).includes("This message was deleted"));
  assert.equal(r.btn("Remove"), undefined);
  assert.equal(r.btn("Retry"), undefined);
  assert.ok(!text(r.document).includes("Not sent"));
  // A failed queue entry for its id: no Retry/Remove controls on the tombstone.
  const f = sendChat();
  f.h.enqueue("aci:1", [outItem()]);
  f.h.apply({ t: "attachmentSendStarted", convId: "aci:1", messageId: "me.9" });
  f.h.apply({ t: "attachmentSendFailed", convId: "aci:1", error: "network", notSaved: false });
  f.h.apply({ t: "messages", convId: "aci:1", append: true, items: [tomb()] });
  assert.ok(text(f.document).includes("This message was deleted"));
  assert.equal(f.btn("Retry"), undefined);
  assert.equal(f.btn("Remove"), undefined);
  assert.ok(!text(f.document).includes("Not sent"));
});

test("failed_message_with_a_copy_offers_retry_and_remove", () => {
  const r = sendChat();
  r.h.enqueue("aci:1", [outItem({ caption: "c" })]);
  r.h.apply({ t: "attachmentSendStarted", convId: "aci:1", messageId: "me.9" });
  r.h.apply({ t: "attachmentSendFailed", convId: "aci:1", error: "network", notSaved: false });
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [failedMsg()] });
  assert.ok(text(r.document).includes("Not sent"));
  assert.ok(text(r.document).includes("No connection. Try again."));
  assert.ok(r.btn("Retry") && r.btn("Remove"));
  r.click(r.btn("Retry"));
  const last = r.posts.at(-1);
  assert.equal(last.a.t, "sendAttachment");
  assert.equal(last.a.retryOf, "me.9");
  assert.equal(last.a.caption, "c");
  assert.deepEqual(last.t, [last.a.bytes]);
  assert.equal(r.sending().length, 1, "the retried message shows as sending");
  assert.equal(r.btn("Remove"), undefined, "no Remove while its retry runs");
  r.h.apply({ t: "attachmentSendFailed", convId: "aci:1", error: "network", notSaved: false });
  assert.ok(r.btn("Retry") && r.btn("Remove"), "failed again: both back");
});

test("retry_waiting_behind_another_upload_hides_remove", () => {
  const r = sendChat();
  r.h.enqueue("aci:1", [outItem()]);
  r.h.apply({ t: "attachmentSendStarted", convId: "aci:1", messageId: "me.9" });
  r.h.apply({ t: "attachmentSendFailed", convId: "aci:1", error: "network", notSaved: false });
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [failedMsg()] });
  r.h.enqueue("aci:2", [outItem()]);
  r.click(r.btn("Retry"));
  assert.equal(r.btn("Remove"), undefined);
  assert.equal(r.btn("Retry").disabled, true);
});

test("failed_message_without_a_copy_offers_remove_only", () => {
  const r = sendChat();
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [failedMsg()] });
  assert.ok(text(r.document).includes("Not sent. Attach the file again to resend."));
  assert.equal(r.btn("Retry"), undefined);
  const remove = r.btn("Remove");
  assert.equal(remove.getAttribute("type"), "button");
  r.click(remove);
  assert.deepEqual(r.sent().at(-1), { t: "removeFailedMessage", convId: "aci:1", messageId: "me.9" });
});

test("send_error_codes_show_fixed_text", () => {
  const TEXTS = {
    network: "No connection. Try again.",
    "too-large": "This file is too large to send.",
    "identity changed": "Safety number changed. Check it, then try again.",
    locked: "Unlock to send.",
    "not-member": "You're not a member of this group.",
    "admins-only": "Only admins can send messages.",
    pending: "Accept the invite on your phone to send messages.",
    ended: "This group has ended.",
    "send failed": "Couldn't send. Try again.",
    "nothing to retry": "Couldn't send. Try again.",
  };
  for (const [code, copy] of Object.entries(TEXTS)) {
    const r = sendChat();
    r.h.enqueue("aci:1", [outItem()]);
    r.h.apply({ t: "attachmentSendStarted", convId: "aci:1", messageId: "me.9" });
    r.h.apply({ t: "attachmentSendFailed", convId: "aci:1", error: code, notSaved: false });
    r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [failedMsg()] });
    const err = r.document.querySelector(".send-failed .send-error");
    assert.equal(err?.textContent, copy, code);
  }
});

test("failure_before_the_message_was_stored_shows_a_note", () => {
  const r = sendChat();
  r.h.enqueue("aci:1", [outItem()]);
  r.h.apply({ t: "attachmentSendFailed", convId: "aci:1", error: "too-large", notSaved: false });
  const notes = [...r.document.querySelectorAll(".note.err")];
  assert.equal(notes.at(-1).textContent, "Not sent: This file is too large to send.");
  assert.equal(r.sending().length, 0);
});

test("not_kept_texts_are_shown_verbatim", () => {
  const r = sendChat();
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [
    failedMsg({ id: "me.1", ts: 1, status: "sent", notKept: "full" }),
    failedMsg({ id: "me.2", ts: 2, status: "sent", notKept: "noCopy" }),
  ] });
  const lines = [...r.document.querySelectorAll(".not-kept")].map((e) => e.textContent);
  assert.deepEqual(lines, [
    "Not kept on this device (storage full). Available for about 45 days.",
    "Not kept on this device. Available for about 45 days.",
  ]);
});

test("chat_switch_drops_retry_copies_and_lock_clears_the_queue", () => {
  const r = sendChat();
  r.h.enqueue("aci:1", [outItem()]);
  r.h.apply({ t: "attachmentSendStarted", convId: "aci:1", messageId: "me.9" });
  r.h.apply({ t: "attachmentSendFailed", convId: "aci:1", error: "network", notSaved: false });
  r.click(r.row("Omar"));
  r.click(r.row("Lena"));
  r.h.apply({ t: "messages", convId: "aci:1", append: false, items: [failedMsg()] });
  assert.equal(r.btn("Retry"), undefined, "the copy went with the chat switch");
  assert.ok(text(r.document).includes("Attach the file again to resend."));
  r.h.enqueue("aci:1", [outItem()]);
  assert.equal(r.sending().length, 1);
  r.h.apply({ t: "screen", screen: "pair" });
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [{ id: "aci:1", kind: "direct", title: "Lena", lastTs: 2, unread: 0, autoKeep: false }] });
  r.click(r.row("Lena"));
  assert.equal(r.sending().length, 0, "lock dropped the running send");
});

test("message_removed_forgets_the_copy", () => {
  const r = sendChat();
  r.h.enqueue("aci:1", [outItem()]);
  r.h.apply({ t: "attachmentSendStarted", convId: "aci:1", messageId: "me.9" });
  r.h.apply({ t: "attachmentSendFailed", convId: "aci:1", error: "network", notSaved: false });
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [failedMsg()] });
  r.h.apply({ t: "messageRemoved", convId: "aci:1", messageId: "me.9" });
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [failedMsg()] });
  assert.equal(r.btn("Retry"), undefined);
});

test("refused_item_shows_not_sent_and_the_queue_moves_on", () => {
  const r = sendChat();
  r.h.enqueue("aci:1", [outItem({ w: -1 }), outItem({ fileName: "ok.pdf" })]);
  assert.equal([...r.document.querySelectorAll(".note.err")].at(-1)?.textContent, "Not sent.");
  assert.deepEqual(r.sent().filter((a) => a.t === "sendAttachment").map((a) => a.fileName), ["ok.pdf"]);
});

test("remove_double_click_posts_once_until_answered", () => {
  const r = sendChat();
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [failedMsg()] });
  const removes = () => r.sent().filter((a) => a.t === "removeFailedMessage");
  r.click(r.btn("Remove"));
  r.click(r.btn("Remove"));
  assert.equal(removes().length, 1, "two clicks, one post");
  assert.equal(r.btn("Remove").disabled, true, "disabled while pending");
  // A refusal (an error where "remove") ends the pending removal: it can be tried again.
  r.h.apply({ t: "error", where: "remove", code: "failed", message: "This message is busy. Try again in a moment." });
  assert.equal(r.btn("Remove").disabled, false);
  r.click(r.btn("Remove"));
  assert.equal(removes().length, 2);
  r.h.apply({ t: "messageRemoved", convId: "aci:1", messageId: "me.9" });
  assert.equal(r.btn("Remove"), undefined);
  // The same id again (re-sent and failed) is not stuck as removing.
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [failedMsg()] });
  assert.equal(r.btn("Remove").disabled, false);
});

test("send_buttons_have_context_labels_and_failed_box_is_not_a_live_region", () => {
  const r = sendChat();
  r.h.enqueue("aci:1", [outItem({ label: "Photo" })]);
  assert.equal(r.btn("Cancel").getAttribute("aria-label"), "Cancel sending Photo");
  r.h.apply({ t: "attachmentSendStarted", convId: "aci:1", messageId: "me.9" });
  r.h.apply({ t: "attachmentSendFailed", convId: "aci:1", error: "network", notSaved: false });
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [
    failedMsg(), failedMsg({ id: "me.10", ts: 10, attachments: [{ ...sentAtt, fileName: null, contentType: "image/jpeg" }] }),
  ] });
  const labels = (t) => elements(r.document.body).filter((e) => e.tagName === "BUTTON" && e.textContent === t)
    .map((e) => e.getAttribute("aria-label"));
  assert.deepEqual(labels("Retry"), ["Retry sending a.pdf"]);
  assert.deepEqual(labels("Remove"), ["Remove failed message a.pdf", "Remove failed message Photo"]);
  for (const box of r.document.querySelectorAll(".send-failed")) assert.equal(box.getAttribute("role"), null);
});

// ---- drafts and the composer (Task 5) ------------------------------------------------
const chars = (s) => [...s].map((c) => c.charCodeAt(0));
const JPEG_FILE = () => new Uint8Array([0xff, 0xd8, 0xff, 0xe1, 1, 2, 3, 4]).buffer;
const HEIC_FILE = () => new Uint8Array([0, 0, 0, 24, ...chars("ftypheic"), 0, 0, 0, 0, ...chars("mif1heic")]).buffer;
const GIF_FILE = () => new Uint8Array([...chars("GIF89a"), 1, 0, 1, 0]).buffer;
const ZIP_FILE = () => new Uint8Array([0x50, 0x4b, 0x03, 0x04, 9, 9]).buffer;
const UNCHANGED_NOTE = "Sent unchanged. Files can contain hidden details, like location.";
const C2_TEXT = "This photo format can't be cleaned. Save it as JPEG and try again.";

/** A browser File-like: name, size and arrayBuffer(); `buf` is the buffer it hands out. */
const fileOf = (name, buf) => ({ name, size: buf.byteLength, type: "image/jpeg", buf, arrayBuffer: async () => buf });

/** A fake codec: HEIC does not decode; everything else is 800x600 and encodes to a clean JPEG. */
function fakeCodec() {
  const encodes = [];
  return {
    encodes,
    async decode(b) {
      const u = new Uint8Array(b);
      if (u[4] === 0x66 && u[5] === 0x74) return null; // "ft": the HEIC
      return { w: 800, h: 600, close() {} };
    },
    async encode(_img, w, h, type, q) {
      encodes.push({ w, h, type, q });
      return new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 7, ...chars("JFIF\0"), 0xff, 0xda, 0, 2, 7, 7, 0xff, 0xd9]).buffer;
    },
  };
}

const settle = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };

/** The sendChat set-up with a fake codec, plus composer helpers. */
function draftChat(convs) {
  const { document, window } = installDom();
  const parent = {};
  let onMsg = null;
  const codec = fakeCodec();
  const h = M.startRenderer({ parent, addEventListener: (_t, fn) => { onMsg = fn; } }, document, { codec });
  const posts = [];
  onMsg({ source: parent, ports: [{ postMessage: (a, t) => posts.push({ a, t }) }] });
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: convs ?? [
    { id: "aci:1", kind: "direct", title: "Lena", lastTs: 2, unread: 0, autoKeep: false },
    { id: "aci:2", kind: "direct", title: "Omar", lastTs: 1, unread: 0, autoKeep: false },
  ] });
  const click = (e) => e.dispatchEvent(new window.Event("click"));
  const row = (title) => elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(title));
  const ta = () => document.querySelector(".composer textarea");
  const paste = (files, types = files.length ? ["Files"] : ["text/plain"]) => {
    const e = new window.Event("paste", { cancelable: true, bubbles: true });
    e.clipboardData = { files, types };
    ta().dispatchEvent(e);
    return e;
  };
  const drag = (type, target, files, types = ["Files"]) => {
    const e = new window.Event(type, { cancelable: true, bubbles: true });
    e.dataTransfer = { files, types, dropEffect: "none" };
    target.dispatchEvent(e);
    return e;
  };
  return {
    h, document, window, posts, click, row, ta, paste, drag, codec,
    sent: () => posts.map((p) => p.a),
    strip: () => document.querySelector(".drafts"),
    draftEls: () => [...document.querySelectorAll(".draft")],
    status: () => document.querySelector(".draft-status"),
    btn: (label) => button(document, label),
    btns: (label) => elements(document.body).filter((e) => e.tagName === "BUTTON" && e.textContent === label),
  };
}

test("draft_strip_shows_thumbnail_remove_quality_and_fixed_notes", async () => {
  const u = trackUrls();
  try {
    const r = draftChat();
    r.click(r.row("Lena"));
    r.paste([fileOf("IMG_1.jpg", JPEG_FILE()), fileOf("a.gif", GIF_FILE()), fileOf("doc.zip", ZIP_FILE()), fileOf("IMG.HEIC", HEIC_FILE())]);
    await settle();
    const ds = r.draftEls();
    assert.equal(ds.length, 4);
    // The photo: a thumbnail with alt="" and the blob URL, Remove, Standard/High.
    const img = ds[0].querySelector("img");
    assert.equal(img.getAttribute("src"), u.made[0].url);
    assert.equal(img.getAttribute("alt"), "");
    assert.equal(u.made[0].blob.type, "image/jpeg");
    const std = elements(ds[0]).find((e) => e.textContent === "Standard");
    const high = elements(ds[0]).find((e) => e.textContent === "High");
    assert.equal(std.getAttribute("aria-pressed"), "true");
    assert.equal(high.getAttribute("aria-pressed"), "false");
    assert.equal(std.getAttribute("type"), "button");
    assert.ok(!ds[0].textContent.includes(UNCHANGED_NOTE), "no unchanged note on a photo");
    // The GIF: a thumbnail and the unchanged note; no quality choice.
    assert.equal(ds[1].querySelector("img").getAttribute("src"), u.made[1].url);
    assert.ok(ds[1].textContent.includes(UNCHANGED_NOTE));
    assert.equal(elements(ds[1]).find((e) => e.textContent === "High"), undefined);
    // The file: its name, formatSize and the unchanged note, verbatim.
    assert.equal(ds[2].querySelector("img"), null);
    assert.ok(ds[2].textContent.includes("doc.zip"));
    assert.ok(ds[2].textContent.includes(Y.formatSize(6)));
    assert.equal(ds[2].querySelector(".draft-note").textContent, UNCHANGED_NOTE);
    // The HEIC: blocked with the C2 text, verbatim.
    assert.equal(ds[3].querySelector(".draft-note").textContent, C2_TEXT);
    assert.equal(ds[3].querySelector("img"), null);
    // Every draft has Remove, labelled with its name.
    assert.deepEqual(r.btns("Remove").map((b) => b.getAttribute("aria-label")),
      ["Remove Photo", "Remove a.gif", "Remove doc.zip", "Remove IMG.HEIC"]);
    // High re-cleans at 4096 px and swaps the preview URL.
    r.click(high);
    await settle();
    assert.deepEqual(r.codec.encodes.at(-1), { w: 800, h: 600, type: "image/jpeg", q: 0.75 });
    assert.ok(u.revoked.includes(u.made[0].url));
    const d0 = r.draftEls()[0];
    assert.equal(elements(d0).find((e) => e.textContent === "High").getAttribute("aria-pressed"), "true");
    assert.equal(d0.querySelector("img").getAttribute("src"), u.made.at(-1).url);
    // Remove drops one draft and revokes its URL.
    r.click(r.btns("Remove")[1]);
    assert.equal(r.draftEls().length, 3);
    assert.ok(u.revoked.includes(u.made[1].url));
  } finally { u.restore(); }
});

test("paste_with_files_adds_drafts_and_text_paste_is_left_alone", async () => {
  const r = draftChat();
  r.click(r.row("Lena"));
  const t = r.paste([]);
  assert.equal(t.defaultPrevented, false, "a text-only paste goes to the textarea");
  const f = r.paste([fileOf("doc.zip", ZIP_FILE())]);
  assert.equal(f.defaultPrevented, true, "a paste with files pastes no text (R5)");
  await settle();
  assert.equal(r.draftEls().length, 1);
});

test("refusal_text_shows_in_a_status_line", async () => {
  const r = draftChat();
  r.click(r.row("Lena"));
  assert.equal(r.status().getAttribute("role"), "status");
  r.paste(Array.from({ length: 11 }, (_, i) => fileOf(`f${i}.zip`, ZIP_FILE())));
  await settle();
  assert.equal(r.status().textContent, "At most 10 files at a time.");
  assert.equal(r.draftEls().length, 0);
  r.paste([fileOf("e.txt", new ArrayBuffer(0))]);
  await settle();
  assert.equal(r.status().textContent, "This file is empty.");
  r.paste([fileOf("ok.zip", ZIP_FILE())]);
  await settle();
  assert.equal(r.status().textContent, "", "cleared by the next add");
});

test("send_with_drafts_queues_them_with_the_caption_and_revokes_previews", async () => {
  const u = trackUrls();
  try {
    const r = draftChat();
    r.click(r.row("Lena"));
    r.paste([fileOf("IMG_1.jpg", JPEG_FILE()), fileOf("doc.zip", ZIP_FILE())]);
    await settle();
    r.ta().value = "the caption";
    r.click(r.document.querySelector(".send"));
    const sends = r.sent().filter((a) => a.t === "sendAttachment");
    assert.equal(sends.length, 1, "one at a time");
    assert.equal(sends[0].fileName, null, "a photo carries no name");
    assert.equal(sends[0].caption, null);
    assert.equal(r.sent().some((a) => a.t === "sendText"), false, "the text is the caption, not a message");
    assert.equal(r.ta().value, "");
    assert.equal(r.draftEls().length, 0);
    assert.deepEqual(u.revoked, [u.made[0].url], "the photo's preview URL is revoked once taken (Review Focus 1)");
    r.h.apply({ t: "attachmentSendDone", convId: "aci:1", notSaved: false });
    const last = r.sent().filter((a) => a.t === "sendAttachment").at(-1);
    assert.deepEqual([last.fileName, last.caption], ["doc.zip", "the caption"], "caption on the last (R3)");
    // Enter sends drafts too; with no drafts, text goes as before.
    r.paste([fileOf("b.zip", ZIP_FILE())]);
    await settle();
    const enter = new r.window.Event("keydown", { cancelable: true });
    enter.key = "Enter";
    r.ta().dispatchEvent(enter);
    assert.equal(r.draftEls().length, 0);
    r.ta().value = "plain";
    r.click(r.document.querySelector(".send"));
    assert.deepEqual(noToken(r.sent().at(-1)), { t: "sendText", convId: "aci:1", text: "plain" });
  } finally { u.restore(); }
});

test("send_waits_for_cleaning_and_refuses_a_long_caption", async () => {
  const r = draftChat();
  r.click(r.row("Lena"));
  r.paste([fileOf("doc.zip", ZIP_FILE())]);
  await settle();
  r.ta().value = "x".repeat(64 * 1024 + 1);
  r.click(r.document.querySelector(".send"));
  assert.equal(r.status().textContent, "Caption too long.");
  assert.equal(r.draftEls().length, 1, "nothing taken");
  assert.equal(r.sent().some((a) => a.t === "sendAttachment" || a.t === "sendText"), false);
});

test("attach_button_opens_a_hidden_multiple_file_input", async () => {
  const r = draftChat();
  r.click(r.row("Lena"));
  const attach = r.document.querySelector(".attach");
  assert.equal(attach.tagName, "BUTTON");
  assert.equal(attach.getAttribute("type"), "button");
  assert.equal(attach.getAttribute("aria-label"), "Attach files");
  const input = r.document.querySelector(".composer input");
  assert.equal(input.getAttribute("type"), "file");
  assert.ok(input.hasAttribute("multiple"));
  assert.ok(input.hidden);
  let clicked = 0;
  input.click = () => { clicked++; };
  r.click(attach);
  assert.equal(clicked, 1);
  Object.defineProperty(input, "files", { value: [fileOf("a.zip", ZIP_FILE()), fileOf("b.zip", ZIP_FILE())], configurable: true });
  input.value = "C:\\fakepath\\a.zip";
  input.dispatchEvent(new r.window.Event("change"));
  assert.equal(input.value, "", "cleared so the same file can be picked again");
  await settle();
  assert.equal(r.draftEls().length, 2);
});

test("drop_on_the_chat_pane_adds_files_only_where_sending_is_possible", async () => {
  const r = draftChat([
    { id: "aci:1", kind: "direct", title: "Lena", lastTs: 3, unread: 0, autoKeep: false },
    { id: "g:1", kind: "group", title: "Team", lastTs: 2, unread: 0, autoKeep: false, sendState: "admins-only" },
  ]);
  const pane = () => r.document.querySelector(".pane");
  // No chat open: nothing is taken (the drop is still swallowed: no navigation to the file).
  assert.equal(r.drag("dragover", pane(), []).defaultPrevented, true);
  r.drag("drop", pane(), [fileOf("a.zip", ZIP_FILE())]);
  await settle();
  assert.equal(r.draftEls().length, 0);
  r.click(r.row("Lena"));
  // Non-file drags (text, links) are left to the browser.
  assert.equal(r.drag("dragover", pane(), [], ["text/plain"]).defaultPrevented, false);
  assert.equal(r.drag("drop", pane(), [], ["text/plain"]).defaultPrevented, false);
  const over = r.drag("dragover", r.document.querySelector(".messages"), []);
  assert.equal(over.defaultPrevented, true);
  assert.equal(over.dataTransfer.dropEffect, "copy");
  const drop = r.drag("drop", r.document.querySelector(".messages"), [fileOf("a.zip", ZIP_FILE())]);
  assert.equal(drop.defaultPrevented, true);
  await settle();
  assert.equal(r.draftEls().length, 1, "dropped on the messages: added");
  // A group that can't send takes nothing.
  r.click(r.row("Team"));
  assert.equal(r.drag("dragover", pane(), []).dataTransfer.dropEffect, "none");
  r.drag("drop", pane(), [fileOf("b.zip", ZIP_FILE())]);
  await settle();
  r.click(r.row("Lena"));
  assert.equal(r.draftEls().length, 0, "nothing was added (and Lena's drafts went with the switch)");
});

test("chat_switch_and_lock_clear_drafts_and_revoke_their_urls", async () => {
  const u = trackUrls();
  try {
    const r = draftChat();
    r.click(r.row("Lena"));
    const photo = fileOf("IMG_1.jpg", JPEG_FILE());
    const zip = fileOf("doc.zip", ZIP_FILE());
    r.paste([photo, zip]);
    await settle();
    assert.equal(u.made.length, 1);
    r.click(r.row("Omar"));
    assert.equal(r.draftEls().length, 0);
    assert.deepEqual(u.revoked, [u.made[0].url], "switch revokes");
    assert.ok(new Uint8Array(photo.buf).every((x) => x === 0), "the photo's original is zero-filled");
    assert.ok(new Uint8Array(zip.buf).every((x) => x === 0), "the file's bytes are zero-filled");
    r.click(r.row("Lena"));
    assert.equal(r.draftEls().length, 0, "not back after returning");
    // Lock (the button) and the pair screen drop everything.
    r.paste([fileOf("IMG_2.jpg", JPEG_FILE())]);
    await settle();
    r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lock")));
    assert.ok(u.revoked.includes(u.made.at(-1).url), "lock revokes");
    r.paste([fileOf("IMG_3.jpg", JPEG_FILE())]);
    await settle();
    r.h.apply({ t: "screen", screen: "pair" });
    for (const m of u.made) assert.ok(u.revoked.includes(m.url), `${m.url} revoked`);
  } finally { u.restore(); }
});

// ---- fix round 1 ----
test("drafts_are_cleared_when_the_group_may_no_longer_send", async () => {
  const u = trackUrls();
  try {
    const conv = (sendState) => ({ t: "conversations", items: [
      { id: "g:1", kind: "group", title: "Team", lastTs: 2, unread: 0, autoKeep: false, sendState }] });
    const r = draftChat([{ id: "g:1", kind: "group", title: "Team", lastTs: 2, unread: 0, autoKeep: false, sendState: "ok" }]);
    r.click(r.row("Team"));
    const photo = fileOf("IMG.jpg", JPEG_FILE());
    r.paste([photo]);
    await settle();
    assert.equal(u.made.length, 1);
    r.h.apply(conv("admins-only"));
    assert.deepEqual(u.revoked, [u.made[0].url], "revoked");
    assert.ok(new Uint8Array(photo.buf).every((x) => x === 0), "zero-filled");
    r.h.apply(conv("ok"));
    assert.equal(r.draftEls().length, 0, "not back when sending is allowed again");
  } finally { u.restore(); }
});

test("file_drags_outside_the_pane_are_swallowed", () => {
  const r = draftChat();
  r.click(r.row("Lena"));
  const side = r.document.querySelector(".side");
  const over = r.drag("dragover", side, []);
  assert.equal(over.defaultPrevented, true);
  assert.equal(over.dataTransfer.dropEffect, "none");
  assert.equal(r.drag("drop", side, [fileOf("a.zip", ZIP_FILE())]).defaultPrevented, true);
  assert.equal(r.drag("dragover", side, [], ["text/plain"]).defaultPrevented, false, "other drags are left alone");
  // The pane still accepts.
  assert.equal(r.drag("dragover", r.document.querySelector(".messages"), []).dataTransfer.dropEffect, "copy");
});

test("paste_falls_back_to_clipboard_items", async () => {
  const r = draftChat();
  r.click(r.row("Lena"));
  const e = new r.window.Event("paste", { cancelable: true, bubbles: true });
  const f = fileOf("shot.png", ZIP_FILE());
  e.clipboardData = { files: [], items: [
    { kind: "string", getAsFile: () => { throw new Error("not a file"); } },
    { kind: "file", getAsFile: () => null },
    { kind: "file", getAsFile: () => f },
  ] };
  r.ta().dispatchEvent(e);
  assert.equal(e.defaultPrevented, true);
  await settle();
  assert.deepEqual(r.draftEls().map((x) => x.querySelector(".att-name").textContent), ["shot.png"]);
  const t = new r.window.Event("paste", { cancelable: true, bubbles: true });
  t.clipboardData = { files: [], items: [{ kind: "string", getAsFile: () => null }] };
  r.ta().dispatchEvent(t);
  assert.equal(t.defaultPrevented, false, "text only: the textarea's");
});

// ---- wipe on lock (I1) ---------------------------------------------------------------

/** Record every ArrayBuffer.prototype.slice result (the queue's retry copies) while `fn` runs. */
async function recordingSlices(fn) {
  const orig = ArrayBuffer.prototype.slice;
  const made = [];
  ArrayBuffer.prototype.slice = function (...args) { const b = orig.apply(this, args); made.push(b); return b; };
  try { await fn(made); } finally { ArrayBuffer.prototype.slice = orig; }
}

/** A draft chat with: a running send, one waiting, a kept retry copy, a photo draft and a GIF draft. */
async function loadedChat(made) {
  const r = draftChat();
  r.click(r.row("Lena"));
  r.h.enqueue("aci:1", [outItem({ fileName: "failed.pdf" })]);
  r.h.apply({ t: "attachmentSendStarted", convId: "aci:1", messageId: "me.9" });
  r.h.apply({ t: "attachmentSendFailed", convId: "aci:1", error: "network", notSaved: false });
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [failedMsg()] });
  assert.ok(r.btn("Retry"), "a retry copy is kept");
  const waiting = outItem({ fileName: "waiting.pdf" });
  r.h.enqueue("aci:1", [outItem({ fileName: "running.pdf" }), waiting]);
  const jpeg = JPEG_FILE();
  const gif = GIF_FILE();
  r.paste([fileOf("IMG_1.jpg", jpeg), fileOf("a.gif", gif)]);
  await settle();
  assert.equal(r.draftEls().length, 2);
  const copies = made.filter((b) => b.byteLength === 4);
  assert.ok(copies.length >= 2, "retry copies were made");
  return { r, waiting, jpeg, gif, copies };
}

const zeroed = (b) => new Uint8Array(b).every((x) => x === 0);

test("wipe_update_zero_fills_queue_copies_and_drafts", async () => {
  await recordingSlices(async (made) => {
    const { r, waiting, jpeg, gif, copies } = await loadedChat(made);
    r.h.apply({ t: "wipe" });
    assert.ok(zeroed(waiting.bytes), "waiting item");
    for (const c of copies) assert.ok(zeroed(c), "retry copies (kept and running)");
    assert.ok(zeroed(jpeg), "photo original");
    assert.ok(zeroed(gif), "unchanged draft bytes");
    const n = r.sent().filter((a) => a.t === "sendAttachment").length;
    r.h.apply({ t: "attachmentSendDone", convId: "aci:1", notSaved: false });
    assert.equal(r.sent().filter((a) => a.t === "sendAttachment").length, n, "nothing more is sent");
  });
});

test("lock_button_also_wipes_the_queue", async () => {
  await recordingSlices(async (made) => {
    const { r, waiting, copies, jpeg } = await loadedChat(made);
    r.click(r.btn("Lock"));
    assert.deepEqual(r.sent().at(-1), { t: "lock" });
    assert.ok(zeroed(waiting.bytes), "waiting item");
    for (const c of copies) assert.ok(zeroed(c), "retry copies");
    assert.ok(zeroed(jpeg), "drafts");
  });
});

test("pagehide_zero_fills_queue_and_drafts", async () => {
  await recordingSlices(async (made) => {
    const { document, window } = installDom();
    const parent = {};
    const handlers = {};
    const codec = fakeCodec();
    const h = M.startRenderer({ parent, addEventListener: (t, fn) => { handlers[t] = fn; } }, document, { codec });
    handlers.message({ source: parent, ports: [{ postMessage: () => {} }] });
    assert.equal(typeof handlers.pagehide, "function", "a pagehide handler on the renderer's window");
    h.apply({ t: "screen", screen: "chats" });
    h.apply({ t: "conversations", items: [{ id: "aci:1", kind: "direct", title: "Lena", lastTs: 2, unread: 0, autoKeep: false }] });
    const row = elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lena"));
    row.dispatchEvent(new window.Event("click"));
    const waiting = outItem();
    h.enqueue("aci:1", [outItem(), waiting]);
    const jpeg = JPEG_FILE();
    const e = new window.Event("paste", { cancelable: true, bubbles: true });
    e.clipboardData = { files: [fileOf("IMG_1.jpg", jpeg)], types: ["Files"] };
    document.querySelector(".composer textarea").dispatchEvent(e);
    await settle();
    const copies = made.filter((b) => b.byteLength === 4);
    handlers.pagehide({});
    assert.ok(zeroed(waiting.bytes));
    for (const c of copies) assert.ok(zeroed(c));
    assert.ok(zeroed(jpeg));
  });
});

// ---- cancel waiting files (I2) -------------------------------------------------------

test("cancel_waiting_files_drops_the_waiting_ones_and_keeps_the_running_one", () => {
  const r = sendChat();
  // Running in another chat: this chat's line says how many wait, with its own Cancel.
  r.h.enqueue("aci:2", [outItem({ fileName: "elsewhere.pdf" })]);
  const mine = [outItem({ fileName: "1.pdf" }), outItem({ fileName: "2.pdf" })];
  r.h.enqueue("aci:1", mine);
  assert.ok(text(r.document).includes("2 files waiting to send"));
  const cancelWaiting = r.btn("Cancel waiting files");
  assert.ok(cancelWaiting, "a Cancel waiting files button on the line");
  assert.equal(cancelWaiting.getAttribute("type"), "button");
  r.click(cancelWaiting);
  for (const it of mine) assert.ok(new Uint8Array(it.bytes).every((x) => x === 0));
  assert.ok(!text(r.document).includes("waiting to send"));
  assert.equal(r.btn("Cancel waiting files"), undefined);
  r.h.apply({ t: "attachmentSendDone", convId: "aci:2", notSaved: false });
  assert.deepEqual(r.sent().filter((a) => a.t === "sendAttachment").map((a) => a.fileName), ["elsewhere.pdf"]);
});

test("cancel_waiting_files_in_the_sending_bubble", () => {
  const r = sendChat();
  const waiting = outItem({ fileName: "2.pdf" });
  r.h.enqueue("aci:1", [outItem({ fileName: "1.pdf" }), waiting]);
  assert.ok(text(r.document).includes("1 more waiting"));
  r.click(r.btn("Cancel waiting files"));
  assert.ok(new Uint8Array(waiting.bytes).every((x) => x === 0));
  assert.equal(r.sending().length, 1, "the running send stays, with its own Cancel");
  assert.ok(r.btn("Cancel"));
  assert.ok(!text(r.document).includes("more waiting"));
  r.h.apply({ t: "attachmentSendDone", convId: "aci:1", notSaved: false });
  assert.deepEqual(r.sent().filter((a) => a.t === "sendAttachment").map((a) => a.fileName), ["1.pdf"]);
});

// ---- removal refusals (M3, M1, M7) -------------------------------------------------

test("removal_refusal_has_no_send_prefix_and_only_it_clears_removing", () => {
  const r = sendChat();
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [failedMsg()] });
  r.click(r.btn("Remove"));
  assert.equal(r.btn("Remove").disabled, true);
  // Any send error (a text send, a group retry) leaves the pending removal alone (M1).
  r.h.apply({ t: "error", where: "send", code: "failed", message: "network error" });
  assert.equal(r.btn("Remove").disabled, true, "a send error does not clear removing");
  r.h.apply({ t: "error", where: "remove", code: "failed", message: "This message can't be removed." });
  const notes = [...r.document.querySelectorAll(".note.err")].map((n) => n.textContent);
  assert.equal(notes.at(-1), "This message can't be removed.", "no \"Message not sent: \" prefix");
  assert.equal(r.btn("Remove").disabled, false, "a removal refusal ends the pending removal");
});

test("remove_is_pending_only_once_posted", () => {
  // No port yet: nothing is posted, so Remove must not stay disabled.
  const { document, window } = installDom();
  const h = M.startRenderer({ parent: {}, addEventListener() {} }, document);
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [{ id: "aci:1", kind: "direct", title: "Lena", lastTs: 2, unread: 0, autoKeep: false }] });
  const click = (e) => e.dispatchEvent(new window.Event("click"));
  click(elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lena")));
  h.apply({ t: "messages", convId: "aci:1", append: true, items: [failedMsg()] });
  click(button(document, "Remove"));
  assert.equal(button(document, "Remove").disabled, false);
  // A port whose post throws: not pending either.
  const r = sendChat();
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [failedMsg()] });
  r.posts.push = () => { throw new Error("detached"); };
  r.click(r.btn("Remove"));
  assert.equal(r.btn("Remove").disabled, false);
});

// ---- Send while preparing, notes of closed chats, reopened chats (M9, M10, M11) -----------

test("send_while_preparing_or_only_blocked_says_why_and_keeps_the_text", async () => {
  const r = draftChat();
  r.click(r.row("Lena"));
  // A photo whose cleaning has not finished yet.
  let release;
  const gateP = new Promise((res) => { release = res; });
  const dec = r.codec.decode;
  r.codec.decode = async (b) => { await gateP; return dec(b); };
  r.paste([fileOf("IMG_1.jpg", JPEG_FILE())]);
  r.ta().value = "caption";
  r.click(r.btn("Send") ?? r.document.querySelector("button.send"));
  assert.equal(r.status().textContent, "Wait until the files are ready.");
  assert.equal(r.status().getAttribute("role"), "status");
  assert.equal(r.ta().value, "caption", "typed text stays");
  assert.equal(r.sent().filter((a) => a.t === "sendAttachment").length, 0);
  release();
  await settle();
  r.click(r.btns("Remove")[0]);
  // Only a blocked draft left.
  r.codec.decode = dec;
  r.paste([fileOf("IMG.HEIC", HEIC_FILE())]);
  await settle();
  const ta = r.ta();
  ta.dispatchEvent(Object.assign(new r.window.Event("keydown", { cancelable: true }), { key: "Enter" }));
  assert.equal(r.status().textContent, "Remove the files that can't be sent first.");
  assert.equal(r.ta().value, "caption");
  assert.equal(r.sent().filter((a) => a.t === "sendAttachment").length, 0);
});

test("failure_note_of_a_closed_chat_is_shown_when_it_opens", () => {
  const r = sendChat();
  r.h.enqueue("aci:1", [outItem()]);
  r.click(r.row("Omar")); // Lena's send runs on while another chat is open
  r.h.apply({ t: "attachmentSendFailed", convId: "aci:1", error: "too-large", notSaved: false });
  const notes = () => [...r.document.querySelectorAll(".note.err")].map((n) => n.textContent);
  assert.deepEqual(notes(), [], "not shown in the other chat");
  r.click(r.row("Lena"));
  assert.deepEqual(notes(), ["Not sent: This file is too large to send."]);
  // It survives the conversation's own load that follows the open.
  r.h.apply({ t: "messages", convId: "aci:1", append: false, items: [] });
  assert.deepEqual(notes(), ["Not sent: This file is too large to send."]);
  // Shown once: gone after leaving and opening again.
  r.click(r.row("Omar"));
  r.click(r.row("Lena"));
  assert.deepEqual(notes(), []);
});

test("reopened_chat_keeps_retry_for_its_waiting_items", () => {
  const r = sendChat();
  r.h.enqueue("aci:2", [outItem({ fileName: "elsewhere.pdf" })]);
  r.h.enqueue("aci:1", [outItem()]);
  r.click(r.row("Omar"));
  r.click(r.row("Lena")); // back before it ran
  r.h.apply({ t: "attachmentSendDone", convId: "aci:2", notSaved: false });
  r.h.apply({ t: "attachmentSendStarted", convId: "aci:1", messageId: "me.9" });
  r.h.apply({ t: "attachmentSendFailed", convId: "aci:1", error: "network", notSaved: false });
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [failedMsg()] });
  assert.ok(r.btn("Retry"), "a copy was kept: Retry");
});

// ---- the drafts budget counts the send queue (M15) -----------------------------------

function budgetChat(draftBudget) {
  const { document, window } = installDom();
  const parent = {};
  let onMsg = null;
  const h = M.startRenderer({ parent, addEventListener: (t, fn) => { if (t === "message") onMsg = fn; } }, document,
    { codec: fakeCodec(), draftBudget });
  onMsg({ source: parent, ports: [{ postMessage: () => {} }] });
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [{ id: "aci:1", kind: "direct", title: "Lena", lastTs: 2, unread: 0, autoKeep: false }] });
  const row = elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lena"));
  row.dispatchEvent(new window.Event("click"));
  const paste = (files) => {
    const e = new window.Event("paste", { cancelable: true, bubbles: true });
    e.clipboardData = { files, types: ["Files"] };
    document.querySelector(".composer textarea").dispatchEvent(e);
  };
  return { h, document, paste, status: () => document.querySelector(".draft-status").textContent,
    drafts: () => document.querySelectorAll(".draft").length };
}

test("renderer_drafts_budget_counts_the_queues_held_bytes", async () => {
  // 6-byte ZIP drafts against a 10-byte budget.
  const busy = budgetChat(10);
  // The queue holds a waiting 4-byte item and the running one's 4-byte copy: 8 bytes.
  busy.h.enqueue("aci:1", [outItem(), outItem()]);
  busy.paste([fileOf("doc.zip", ZIP_FILE())]);
  await settle();
  assert.equal(busy.status(), "Send or remove some files first.");
  assert.equal(busy.drafts(), 0);
  // Negative control: nothing queued, the same file fits.
  const idle = budgetChat(10);
  idle.paste([fileOf("doc.zip", ZIP_FILE())]);
  await settle();
  assert.equal(idle.status(), "");
  assert.equal(idle.drafts(), 1);
});

test("failed_controls_label_unchanged_images_image_and_photos_photo", () => {
  const r = sendChat();
  const img = (id, ts, contentType) => failedMsg({ id, ts, attachments: [{ ...sentAtt, fileName: null, contentType }] });
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [
    img("me.1", 1, "image/jpeg"), img("me.2", 2, "image/gif"), img("me.3", 3, "image/webp"), img("me.4", 4, "image/png"),
    failedMsg({ id: "me.5", ts: 5 }),
  ] });
  const labels = elements(r.document.body).filter((e) => e.tagName === "BUTTON" && e.textContent === "Remove")
    .map((e) => e.getAttribute("aria-label"));
  assert.deepEqual(labels, ["Remove failed message Photo", "Remove failed message Image", "Remove failed message Image",
    "Remove failed message Image", "Remove failed message a.pdf"]);
});

test("wipe_drops_notes_waiting_for_closed_chats", () => {
  for (const how of ["wipe", "Lock"]) {
    const r = sendChat();
    r.h.enqueue("aci:1", [outItem()]);
    r.click(r.row("Omar"));
    r.h.apply({ t: "attachmentSendFailed", convId: "aci:1", error: "too-large", notSaved: false });
    if (how === "wipe") r.h.apply({ t: "wipe" });
    else r.click(r.btn("Lock"));
    r.click(r.row("Lena"));
    assert.deepEqual([...r.document.querySelectorAll(".note.err")].map((n) => n.textContent), [], how);
  }
});

test("wipe_while_a_photo_is_cleaned_zero_fills_the_late_output", async () => {
  const r = draftChat();
  r.click(r.row("Lena"));
  let openDecode;
  const decodeGate = new Promise((res) => { openDecode = res; });
  const dec = r.codec.decode;
  r.codec.decode = async (b) => { await decodeGate; return dec(b); };
  const outputs = [];
  const enc = r.codec.encode;
  r.codec.encode = async (...a) => { const out = await enc(...a); outputs.push(out); return out; };
  const jpeg = JPEG_FILE();
  r.paste([fileOf("IMG_1.jpg", jpeg)]);
  await settle();
  assert.equal(outputs.length, 0, "still cleaning");
  r.h.apply({ t: "wipe" });
  assert.ok(zeroed(jpeg), "the photo's original at once");
  openDecode();
  await settle();
  assert.ok(outputs.length >= 1, "the encoder ran after the wipe");
  for (const out of outputs) assert.ok(zeroed(out), "the late cleaned output is zero-filled");
  assert.equal(r.draftEls().length, 0);
});

test("wipe_while_a_file_is_read_zero_fills_the_late_bytes", async () => {
  const r = draftChat();
  r.click(r.row("Lena"));
  let openRead;
  const readGate = new Promise((res) => { openRead = res; });
  const late = ZIP_FILE();
  let reads = 0;
  const slow = { name: "late.zip", size: late.byteLength, type: "", arrayBuffer: async () => { reads++; await readGate; return late; } };
  const next = ZIP_FILE();
  r.paste([slow, fileOf("next.zip", next)]);
  await settle();
  assert.equal(reads, 1, "the read is in flight");
  r.h.apply({ t: "wipe" });
  openRead();
  await settle();
  assert.ok(zeroed(late), "bytes of a read that finished after the wipe are zero-filled");
  assert.ok(!zeroed(next) || next.byteLength === 0, "the next file was never read (nothing to wipe)");
  assert.equal(r.draftEls().length, 0);
});

// ---- profile and group pictures ----------------------------------------------

const PIC_JPEG = () => new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3]).buffer;
const lastPictures = (sent) => sent.filter((a) => a.t === "pictures").at(-1);
const picturesSent = (sent) => sent.filter((a) => a.t === "pictures").length;
const rowOf = (document, name) => [...document.querySelectorAll(".conv")].find((b) => b.textContent.includes(name));

/** A renderer on the chats screen with CONV and CONV2, CONV open; `pagehide` fires the frame's pagehide. */
function pictureChat() {
  const { document, window } = installDom();
  const parent = {};
  const fns = {};
  const h = M.startRenderer({ parent, addEventListener: (t, fn) => { fns[t] = fn; } }, document);
  const sent = [];
  fns.message({ source: parent, ports: [{ postMessage: (a) => sent.push(a) }] });
  const click = (e) => e.dispatchEvent(new window.Event("click"));
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [CONV, CONV2] });
  click(rowOf(document, "Lena"));
  return { h, document, window, sent, click, pagehide: () => fns.pagehide(new window.Event("pagehide")) };
}

// Our own conversation (facts 6.16): the core may still send a raw id or our name as title.
const NTS = { id: "ed83051d-0000-4000-8000-000000000001", kind: "direct", title: "ed83051d", lastTs: 3, unread: 0,
  autoKeep: false, noteToSelf: true };

test("note_to_self_row_shows_desktops_title_icon_and_badge_never_the_id", () => {
  installDom();
  for (const title of ["ed83051d", "Our Name", ""]) {
    const row = R.renderConversationRow({ ...NTS, title }, false, () => {}, document, "blob:null/self", () => {});
    assert.equal(row.querySelector(".name").textContent, "Note to Self", title);
    assert.ok(!row.textContent.includes("ed83051d"), "no id anywhere in the row");
    assert.ok(!row.textContent.includes("Our Name"));
    assert.ok(!row.textContent.includes("Direct chat"), "not a direct chat with someone");
    // Desktop's empty chat (facts 6.16): no second line at all, so no "Official chat" here.
    assert.ok(!row.querySelector(".kind"), "no kind line");
    assert.ok(!row.textContent.includes("Official chat"));
    assert.equal(row.querySelectorAll(".col > .row").length, 1, "the name line only");
    // The notepad avatar: an icon, no initial, never our own picture (Desktop hasLocalImage).
    const av = row.querySelector(".av");
    assert.ok(av.classList.contains("nts"), av.className);
    assert.equal(av.getAttribute("aria-hidden"), "true");
    assert.equal(av.querySelector("img"), null);
    assert.equal(av.textContent, "");
    assert.equal(av.querySelector("svg").getAttribute("data-icon"), "note");
    // Desktop's official-chat badge after the name, decorative.
    const badge = row.querySelector(".name-row .official");
    assert.ok(badge, "badge");
    assert.equal(badge.getAttribute("aria-hidden"), "true");
    assert.equal(badge.querySelector("svg").getAttribute("data-icon"), "official");
    // Desktop's seal-check shape (our own drawing): a scalloped seal, not a disc, and a check.
    assert.ok(!badge.querySelector("circle"), "not a disc");
    assert.ok(badge.querySelector("path.official-seal"));
    assert.ok(badge.querySelector("path.official-check"));
  }
  // Unread: the second line holds the badge only (Desktop: messageText || isUnread).
  const unread = R.renderConversationRow({ ...NTS, unread: 4 }, false, () => {});
  const lines = unread.querySelectorAll(".col > .row");
  assert.equal(lines.length, 2);
  assert.equal(lines[1].textContent, "4");
  assert.ok(!lines[1].querySelector(".kind"));
  assert.equal(R.renderConversationRow({ ...NTS, unread: 4 }, true, () => {}).querySelectorAll(".col > .row").length, 1,
    "selected: no badge, no second line");
  // Every other chat as before: no badge, its initial, "Direct chat".
  const plain = R.renderConversationRow(CONV, false, () => {});
  assert.equal(plain.querySelector(".official"), null);
  assert.equal(plain.querySelector(".av").textContent, "L");
  assert.equal(plain.querySelector(".kind").textContent, "Direct chat");
  assert.equal(plain.querySelector(".av svg"), null);
});

test("note_to_self_header_and_list_order", () => {
  const { document, window } = installDom();
  const parent = {};
  const fns = {};
  const h = M.startRenderer({ parent, addEventListener: (t, fn) => { fns[t] = fn; } }, document);
  fns.message({ source: parent, ports: [{ postMessage: () => {} }] });
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [CONV, NTS, CONV2] });
  // Sorted by time as every chat (Max 2 < Note to Self 3).
  const names = [...document.querySelectorAll(".conv .name")].map((e) => e.textContent);
  assert.deepEqual(names, ["Note to Self", "Max", "Lena"]);
  rowOf(document, "Note to Self").dispatchEvent(new window.Event("click"));
  const head = document.querySelector(".pane-head");
  assert.equal(head.querySelector(".title").textContent, "Note to Self");
  assert.ok(head.querySelector(".official"), "badge in the header");
  assert.ok(head.textContent.includes("Official chat"), head.textContent);
  assert.ok(!head.textContent.includes("Direct chat"));
  assert.ok(!head.textContent.includes("ed83051d"));
  assert.ok(head.querySelector(".av.nts svg"), "the notepad avatar in the header");
  // Search finds it by Desktop's searchable title.
  const search = document.querySelector("input.search");
  const shown = (q) => {
    search.value = q;
    search.dispatchEvent(new window.Event("input"));
    return [...document.querySelectorAll(".conv")].filter((b) => !b.hidden && b.style.display !== "none")
      .map((b) => b.querySelector(".name").textContent);
  };
  assert.deepEqual(shown("note"), ["Note to Self"]);
  assert.deepEqual(shown("ed83"), []);
});

test("a_row_with_a_picture_shows_a_decorative_img_over_the_initial", () => {
  installDom();
  const row = R.renderConversationRow(CONV, false, () => {}, document, "blob:null/7", () => {});
  const av = row.querySelector(".av");
  assert.ok(av.className.startsWith("av c"), "the coloured class stays");
  const img = av.querySelector("img");
  assert.ok(img, "an img inside the avatar");
  assert.equal(img.getAttribute("alt"), "");
  assert.equal(img.getAttribute("draggable"), "false");
  assert.equal(img.getAttribute("src"), "blob:null/7");
  assert.equal(av.textContent, "L", "the initial is still there");
  assert.equal(av.getAttribute("aria-hidden"), "true");
  // Without a URL: no img at all (as before).
  const plain = R.renderConversationRow(CONV, false, () => {});
  assert.equal(plain.querySelector("img"), null);
  // A URL that is not a blob URL is never drawn.
  const other = R.renderConversationRow(CONV, false, () => {}, document, "https://cdn.signal.org/x", () => {});
  assert.equal(other.querySelector("img"), null);
});

test("pictures_show_in_the_row_and_the_header_in_place", () => {
  const u = trackUrls();
  try {
    const r = pictureChat();
    assert.ok(r.document.querySelector(".pane-head .av"), "the header has an avatar");
    assert.equal(r.document.querySelector(".pane-head .av").textContent, "L");
    const row = rowOf(r.document, "Lena");
    const head = r.document.querySelector(".pane-head");
    const bytes = PIC_JPEG();
    r.h.apply({ t: "picture", convId: CONV.id, bytes });
    assert.equal(u.made.length, 1, "one URL for row and header");
    assert.equal(u.made[0].blob.type, "image/jpeg");
    assert.ok(new Uint8Array(bytes).every((x) => x === 0), "bytes zero-filled");
    assert.equal(rowOf(r.document, "Lena"), row, "the row is updated in place");
    assert.equal(r.document.querySelector(".pane-head"), head, "the header is updated in place");
    for (const sel of [".conv .av img", ".pane-head .av img"]) {
      const img = r.document.querySelector(sel);
      assert.ok(img, sel);
      assert.equal(img.getAttribute("src"), u.made[0].url, sel);
      assert.equal(img.getAttribute("alt"), "", sel);
    }
    assert.equal(row.querySelector(".av").textContent, "L", "initial kept");
    assert.equal(rowOf(r.document, "Max").querySelector("img"), null, "other rows unchanged");
    // A refreshed list keeps drawing it.
    r.h.apply({ t: "conversations", items: [CONV, CONV2] });
    assert.ok(rowOf(r.document, "Lena").querySelector(".av img"));
    // null: removed and revoked.
    r.h.apply({ t: "picture", convId: CONV.id, bytes: null });
    assert.deepEqual(u.revoked, [u.made[0].url]);
    assert.equal(imgs(r.document).length, 0);
    // A bad magic value is not shown.
    const gif = new Uint8Array([0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 1, 2]).buffer;
    r.h.apply({ t: "picture", convId: CONV2.id, bytes: gif });
    assert.equal(u.made.length, 1);
    assert.equal(imgs(r.document).length, 0);
    assert.ok(new Uint8Array(gif).every((x) => x === 0));
  } finally { u.restore(); }
});

test("a_null_picture_removes_a_shown_one_and_is_harmless_otherwise", () => {
  // I2: the worker posts null on every path; for an id with nothing shown it changes nothing.
  const u = trackUrls();
  try {
    const r = pictureChat();
    const row = rowOf(r.document, "Max");
    r.h.apply({ t: "picture", convId: CONV2.id, bytes: null });
    assert.equal(u.revoked.length, 0);
    assert.equal(rowOf(r.document, "Max"), row, "not even repainted");
    r.h.apply({ t: "picture", convId: CONV.id, bytes: PIC_JPEG() });
    assert.equal(imgs(r.document).length, 2);
    // A key change: the core reports it, the refetch finds none, null crosses.
    r.h.apply({ t: "picture", convId: CONV.id, bytes: null });
    assert.deepEqual(u.revoked, [u.made[0].url]);
    assert.equal(imgs(r.document).length, 0, "the old picture is gone from row and header");
  } finally { u.restore(); }
});

test("a_picture_for_an_id_not_asked_for_is_dropped", () => {
  const u = trackUrls();
  try {
    const r = pictureChat();
    const bytes = PIC_JPEG();
    r.h.apply({ t: "picture", convId: "aci:9", bytes });
    assert.equal(u.made.length, 0);
    assert.ok(new Uint8Array(bytes).every((x) => x === 0), "zero-filled");
    // Off the chats screen nothing is drawn either.
    r.h.apply({ t: "screen", screen: "pair" });
    const late = PIC_JPEG();
    r.h.apply({ t: "picture", convId: CONV.id, bytes: late });
    assert.equal(u.made.length, 0);
    assert.ok(new Uint8Array(late).every((x) => x === 0));
  } finally { u.restore(); }
});

test("an_image_error_falls_back_to_the_initial", () => {
  const u = trackUrls();
  try {
    const r = pictureChat();
    r.h.apply({ t: "picture", convId: CONV.id, bytes: PIC_JPEG() });
    const [img] = imgs(r.document);
    img.dispatchEvent(new r.window.Event("error"));
    assert.deepEqual(u.revoked, [u.made[0].url]);
    assert.equal(imgs(r.document).length, 0, "row and header images gone");
    assert.equal(rowOf(r.document, "Lena").querySelector(".av").textContent, "L");
    assert.equal(r.document.querySelector(".pane-head .av").textContent, "L");
    // A stale image's error changes nothing (a newer picture stays).
    r.h.apply({ t: "picture", convId: CONV.id, bytes: PIC_JPEG() });
    img.dispatchEvent(new r.window.Event("error"));
    assert.equal(u.revoked.length, 1);
    assert.equal(imgs(r.document).length, 2);
  } finally { u.restore(); }
});

test("the_pictures_request_has_the_open_chat_first_at_most_50_and_is_not_resent", () => {
  const r = rendererWithPort();
  r.h.apply({ t: "screen", screen: "chats" });
  const convs = Array.from({ length: 60 }, (_, i) =>
    ({ id: `aci:${i}`, kind: i % 2 ? "group" : "direct", title: `Chat ${i}`, lastTs: 1000 - i, unread: 0, autoKeep: false }));
  r.h.apply({ t: "conversations", items: convs });
  let req = lastPictures(r.sent);
  assert.deepEqual(req, { t: "pictures", ids: convs.slice(0, 50).map((c) => c.id), open: false }, "the rows top-down, capped");
  const n = picturesSent(r.sent);
  // Unchanged: not sent again.
  r.h.apply({ t: "conversations", items: convs });
  assert.equal(picturesSent(r.sent), n);
  // Opening a chat below the cut: it comes first, then the rows, deduped, still 50.
  r.click(rowOf(r.document, "Chat 55"));
  req = lastPictures(r.sent);
  assert.equal(req.ids.length, 50);
  assert.equal(req.ids[0], "aci:55");
  assert.equal(req.open, true);
  assert.deepEqual(req.ids.slice(1), convs.slice(0, 49).map((c) => c.id));
  assert.equal(new Set(req.ids).size, 50, "no duplicates");
  // Opening a drawn chat: first, without a duplicate.
  r.click(rowOf(r.document, "Chat 3"));
  req = lastPictures(r.sent);
  assert.equal(req.ids[0], "aci:3");
  assert.equal(new Set(req.ids).size, req.ids.length);
  assert.equal(req.ids.length, 50);
  const m = picturesSent(r.sent);
  r.h.apply({ t: "conversations", items: [convs[3]] });
  assert.equal(picturesSent(r.sent), m, "a re-render with the same ids sends nothing");
  // After a screen change the shell forgot the ids: the same list is asked for again.
  r.h.apply({ t: "screen", screen: "chats" });
  assert.equal(picturesSent(r.sent), m + 1);
  assert.equal(lastPictures(r.sent).ids[0], "aci:3");
  // After a wipe as well.
  r.h.apply({ t: "wipe" });
  r.h.apply({ t: "conversations", items: [convs[3]] });
  assert.equal(picturesSent(r.sent), m + 2);
});

test("the_pictures_request_says_open_only_when_its_first_id_is_the_open_chat", () => {
  // A group that is only the top row is not open: the core queues no senders for it.
  const r = rendererWithPort();
  r.h.apply({ t: "screen", screen: "chats" });
  const convs = [
    { id: "g:top", kind: "group", title: "Top group", lastTs: 3, unread: 0, autoKeep: false },
    { id: "aci:1", kind: "direct", title: "Chat 1", lastTs: 2, unread: 0, autoKeep: false },
  ];
  r.h.apply({ t: "conversations", items: convs });
  assert.deepEqual(lastPictures(r.sent), { t: "pictures", ids: ["g:top", "aci:1"], open: false });
  r.click(rowOf(r.document, "Top group"));
  assert.deepEqual(lastPictures(r.sent), { t: "pictures", ids: ["g:top", "aci:1"], open: true },
    "the same ids, now open: sent again");
  r.click(rowOf(r.document, "Chat 1"));
  assert.deepEqual(lastPictures(r.sent), { t: "pictures", ids: ["aci:1", "g:top"], open: true });
});

test("note_to_self_is_never_in_a_pictures_request", () => {
  // Its avatar is the notepad (facts 6.16): our own picture is never asked for, open or not.
  const r = rendererWithPort();
  r.h.apply({ t: "screen", screen: "chats" });
  const convs = [NTS, { id: "aci:1", kind: "direct", title: "Chat 1", lastTs: 2, unread: 0, autoKeep: false }];
  r.h.apply({ t: "conversations", items: convs });
  assert.deepEqual(lastPictures(r.sent), { t: "pictures", ids: ["aci:1"], open: false });
  r.click(rowOf(r.document, "Note to Self"));
  assert.ok(r.document.querySelector(".pane-head .av.nts"), "our chat is open");
  for (const a of r.sent.filter((x) => x.t === "pictures")) {
    assert.ok(!a.ids.includes(NTS.id), JSON.stringify(a));
  }
  // Moving between the two: our chat open is never "open" in a request.
  r.h.apply({ t: "conversations", items: [NTS], complete: true });
  r.click(rowOf(r.document, "Chat 1"));
  assert.deepEqual(lastPictures(r.sent), { t: "pictures", ids: ["aci:1"], open: true });
  r.click(rowOf(r.document, "Note to Self"));
  assert.deepEqual(lastPictures(r.sent), { t: "pictures", ids: ["aci:1"], open: false });
  for (const a of r.sent.filter((x) => x.t === "pictures")) assert.ok(!a.ids.includes(NTS.id));
});

test("review_focus_4_wipe_lock_pagehide_and_screen_change_revoke_every_picture_url", () => {
  const u = trackUrls();
  try {
    const shown = () => {
      const r = pictureChat();
      r.h.apply({ t: "picture", convId: CONV.id, bytes: PIC_JPEG() });
      r.h.apply({ t: "picture", convId: CONV2.id, bytes: PIC_JPEG() });
      assert.equal(imgs(r.document).length, 3, "two rows and the header");
      return r;
    };
    const allRevoked = (label) => {
      assert.ok(u.made.length > 0);
      for (const m of u.made) assert.ok(u.revoked.includes(m.url), `${label}: ${m.url} revoked`);
    };
    let r = shown();
    r.h.apply({ t: "wipe" });
    allRevoked("wipe");
    assert.equal(imgs(r.document).length, 0, "wipe: no img left");
    r = shown();
    r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lock")));
    allRevoked("lock");
    assert.equal(imgs(r.document).length, 0, "lock: no img left");
    r = shown();
    r.pagehide();
    allRevoked("pagehide");
    assert.equal(imgs(r.document).length, 0, "pagehide: no img left");
    r = shown();
    r.h.apply({ t: "screen", screen: "pair" });
    allRevoked("screen");
    r = shown();
    r.h.apply({ t: "screen", screen: "chats" });
    allRevoked("screen chats");
    assert.equal(imgs(r.document).length, 0);
  } finally { u.restore(); }
});

test("pictures_of_rows_no_longer_asked_for_are_revoked", () => {
  const u = trackUrls();
  try {
    const r = rendererWithPort();
    r.h.apply({ t: "screen", screen: "chats" });
    const convs = Array.from({ length: 51 }, (_, i) =>
      ({ id: `aci:${i}`, kind: "direct", title: `Chat ${i}`, lastTs: 1000 - i, unread: 0, autoKeep: false }));
    r.h.apply({ t: "conversations", items: convs });
    r.h.apply({ t: "picture", convId: "aci:49", bytes: PIC_JPEG() });
    assert.equal(u.made.length, 1);
    // Opening the chat below the cut puts it first: the 50th row is no longer asked for, so
    // its picture goes (no stale entry).
    r.click(rowOf(r.document, "Chat 50"));
    assert.ok(!lastPictures(r.sent).ids.includes("aci:49"));
    assert.deepEqual(u.revoked, [u.made[0].url]);
  } finally { u.restore(); }
});

test("a_search_filter_sends_no_pictures_request_and_keeps_the_hidden_pictures", () => {
  const u = trackUrls();
  try {
    const r = pictureChat();
    r.h.apply({ t: "picture", convId: CONV2.id, bytes: PIC_JPEG() });
    const n = picturesSent(r.sent);
    const search = r.document.querySelector("input.search");
    for (const q of ["L", "Le", "Lena", "zzz"]) {
      search.value = q;
      search.dispatchEvent(new r.window.Event("input"));
    }
    assert.equal(picturesSent(r.sent), n, "no request while filtering");
    assert.equal(rowOf(r.document, "Max"), undefined, "Max is hidden");
    assert.deepEqual(u.revoked, [], "its picture is kept");
    // A picture for a row hidden only by the filter is still taken.
    r.h.apply({ t: "picture", convId: CONV2.id, bytes: PIC_JPEG() });
    assert.equal(u.made.length, 2);
    search.value = "";
    search.dispatchEvent(new r.window.Event("input"));
    assert.equal(picturesSent(r.sent), n, "the same set: no repost");
    assert.equal(rowOf(r.document, "Max").querySelector(".av img").getAttribute("src"), u.made[1].url);
  } finally { u.restore(); }
});

test("after_the_lock_button_no_pictures_are_asked_until_the_next_screen", () => {
  const r = pictureChat();
  r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lock")));
  const n = picturesSent(r.sent);
  // The list re-renders before the shell's screen update: nothing asked.
  r.h.apply({ t: "conversations", items: [CONV, CONV2] });
  assert.equal(picturesSent(r.sent), n);
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [CONV, CONV2] });
  assert.equal(picturesSent(r.sent), n + 1, "asked again after the screen update");
});

// ---- notification bell (facts 6.13) ----

const BELL = {
  off: ["bell-off", "Notifications off"],
  count: ["bell", "Notifications: no name or content. Your device only learns that a message arrived."],
  name: ["bell-name", "Notifications: name only. Your device's system can see and store the sender's name, outside the encrypted vault."],
  message: ["bell-message", "Notifications: name and content. Your device's system can see and store the sender's name and the message text, outside the encrypted vault."],
};

/** Chats screen with fake timeouts: `run(ms)` fires the pending ones of that delay. */
function bellRenderer({ fresh = false } = {}) {
  const { document, window } = installDom();
  const parent = {};
  let onMsg = null;
  const timers = [];
  const win = {
    parent, addEventListener: (_t, fn) => { onMsg = fn; },
    setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
    clearTimeout: (id) => { if (timers[id - 1]) timers[id - 1].fn = null; },
  };
  const h = M.startRenderer(win, document);
  const sent = [];
  onMsg({ source: parent, ports: [{ postMessage: (a) => sent.push(a) }] });
  h.apply({ t: "screen", screen: "chats" });
  // The shell's first report of the session: the bell takes clicks from here on.
  const known = () => { h.apply({ t: "notifySetting", on: false }); h.apply({ t: "notifyContent", content: "count" }); };
  if (!fresh) known();
  const bell = () => {
    const all = [...document.querySelectorAll(".notify-toggle")];
    assert.equal(all.length, 1, "one bell");
    return all[0];
  };
  return {
    h, document, bell, known,
    click: () => bell().dispatchEvent(new window.Event("click")),
    run: (ms) => { for (const t of timers.filter((x) => x.ms === ms && x.fn)) { const f = t.fn; t.fn = null; f(); } },
    status: () => document.querySelector(".notify-status").textContent,
    acts: () => sent.filter((a) => a.t === "setNotify" || a.t === "setNotifyContent"),
    /** The shell reports the state. */
    report: (state) => {
      if (state === "off") h.apply({ t: "notifySetting", on: false });
      else { h.apply({ t: "notifyContent", content: state }); h.apply({ t: "notifySetting", on: true }); }
    },
  };
}

const assertBell = (r, state, why) => {
  const [icon, text] = BELL[state];
  const b = r.bell();
  assert.equal(iconOf(b), icon, why);
  assert.equal(b.getAttribute("title"), text, why);
  assert.equal(b.getAttribute("aria-label"), text, why);
  assert.equal(b.getAttribute("data-state"), state, why);
};

test("the bell shows each state: icon, title and aria-label", () => {
  const r = bellRenderer();
  assertBell(r, "off", "off until a setting arrives");
  const b = r.bell();
  assert.equal(b.tagName, "BUTTON");
  assert.equal(b.getAttribute("type"), "button");
  assert.ok(b.closest(".side-head"), "in the chats header");
  assert.equal(b.textContent, "");
  assert.equal(b.getAttribute("aria-pressed"), null, "four states, not a pressed toggle");
  const shapes = new Set();
  for (const state of ["count", "name", "message", "off"]) {
    r.report(state);
    assertBell(r, state);
    shapes.add(r.bell().querySelector("path").getAttribute("d"));
  }
  assert.equal(shapes.size, 4, "four different drawings");
  r.report("name");
  r.h.apply({ t: "screen", screen: "link" });
  r.h.apply({ t: "screen", screen: "chats" });
  assertBell(r, "name", "a fresh chats screen keeps the last report");
});

test("no select, label or content row remains", () => {
  const r = bellRenderer();
  r.report("message");
  assert.equal(elements(r.document.body).filter((e) => e.tagName === "SELECT" || e.tagName === "OPTION").length, 0);
  assert.equal(r.document.querySelector(".notify-content-row"), null);
  assert.ok(!elements(r.document.body).some((e) => e.tagName === "LABEL" && e.textContent === "Show"));
});

test("the bell cycles off, count, name, message, off with exact messages and no optimistic change", () => {
  const r = bellRenderer();
  const steps = [
    ["off", "count", [{ t: "setNotifyContent", content: "count" }, { t: "setNotify", on: true }]],
    ["count", "name", [{ t: "setNotifyContent", content: "name" }]],
    ["name", "message", [{ t: "setNotifyContent", content: "message" }]],
    ["message", "off", [{ t: "setNotify", on: false }]],
  ];
  for (const [from, to, msgs] of steps) {
    const before = r.acts().length;
    r.click();
    assert.deepEqual(r.acts().slice(before), msgs, `${from} -> ${to}`);
    assertBell(r, from, "not optimistic");
    assert.equal(r.status(), "", "nothing said before the shell reports");
    r.report(to);
    assertBell(r, to);
    assert.equal(r.status(), BELL[to][1]);
    r.run(2000);
    assert.equal(r.status(), "", "gone after about 2 s");
  }
});

test("turning on starts at count whatever was stored", () => {
  const r = bellRenderer();
  r.h.apply({ t: "notifyContent", content: "message" });
  assertBell(r, "off");
  r.click();
  assert.deepEqual(r.acts(), [{ t: "setNotifyContent", content: "count" }, { t: "setNotify", on: true }], "content first");
});

test("clicks are ignored while an answer is pending", () => {
  const r = bellRenderer();
  r.h.apply({ t: "notifyContent", content: "message" });
  r.click();
  r.click();
  assert.equal(r.acts().length, 2);
  // Both answers of the first step are awaited, in either order.
  r.h.apply({ t: "notifySetting", on: true });
  r.click();
  assert.equal(r.acts().length, 2, "the content answer is still pending");
  assert.equal(r.status(), "", "the stale stored content is not announced");
  r.h.apply({ t: "notifyContent", content: "count" });
  assert.equal(r.status(), BELL.count[1]);
  r.click();
  assert.equal(r.acts().length, 3);
  r.click();
  r.h.apply({ t: "notifySetting", on: true });
  r.click();
  assert.equal(r.acts().length, 3, "a content step waits for the content answer");
  r.h.apply({ t: "notifyContent", content: "name" });
  r.click();
  assert.equal(r.acts().length, 4);
});

test("a content answer alone does not end the wait for the permission", () => {
  const r = bellRenderer();
  r.click();
  r.h.apply({ t: "notifyContent", content: "count" });
  r.click();
  assert.equal(r.acts().length, 2);
  // Refused ("Not now"): the shell reports off; nothing changed, so no status line.
  r.h.apply({ t: "notifySetting", on: false });
  assert.equal(r.status(), "");
  r.click();
  assert.equal(r.acts().length, 4);
});

test("leaving the chats screen drops a pending answer and the status line", () => {
  const r = bellRenderer();
  r.click();
  r.h.apply({ t: "screen", screen: "link" });
  r.h.apply({ t: "screen", screen: "chats" });
  r.click();
  assert.equal(r.acts().length, 2, "a new session: not before its first report");
  r.known();
  r.click();
  assert.equal(r.acts().length, 4);
  r.report("count");
  r.h.apply({ t: "screen", screen: "link" });
  r.h.apply({ t: "screen", screen: "chats" });
  assert.equal(r.status(), "");
});

test("clicks are ignored until the shell has reported both the switch and the content", () => {
  // Otherwise that first report would pass for the click's answer (no request ids).
  for (const first of [{ t: "notifySetting", on: false }, { t: "notifyContent", content: "count" }]) {
    const r = bellRenderer({ fresh: true });
    r.click();
    r.h.apply(first);
    r.click();
    assert.deepEqual(r.acts(), [], first.t);
    r.known();
    r.click();
    assert.equal(r.acts().length, 2, first.t);
  }
});

test("the status line is a live region that exists before it is filled", () => {
  const r = bellRenderer();
  const n = r.document.querySelector(".notify-status");
  assert.equal(n.getAttribute("role"), "status");
  // Hung under the bell's button row (an overlay, renderer.css).
  assert.ok(n.parentElement === r.bell().parentElement, "in the buttons' box");
  assert.ok(n.parentElement.classList.contains("side-actions"));
  r.report("name");
  assert.equal(r.status(), "", "a report nobody clicked for says nothing");
});

for (const [type, text] of [["notifyBlocked", "Notifications are blocked in this browser."],
  ["notifyUnsupported", "Notifications can't be shown in this browser."]]) {
  test(`${type} shows its fixed note, ends the wait and leaves the bell off`, () => {
    const r = bellRenderer();
    const note = () => elements(r.document.body).filter((e) => e.textContent === text);
    r.click();
    r.h.apply({ t: "notifyContent", content: "count" });
    r.h.apply({ t: type });
    const [n, ...more] = note();
    assert.ok(n && more.length === 0);
    assert.equal(n.getAttribute("role"), "status");
    assert.ok(n.classList.contains("notify-note"));
    assert.ok(n.closest(".side-head"));
    assertBell(r, "off");
    assert.equal(r.status(), "");
    r.h.apply({ t: "screen", screen: "link" });
    r.h.apply({ t: "screen", screen: "chats" });
    assert.equal(note().length, 1, "kept across a screen rebuild");
    r.known();
    r.click();
    assert.equal(note().length, 0, "gone on a click");
    assert.equal(r.acts().length, 4);
    r.h.apply({ t: type });
    r.h.apply({ t: "notifySetting", on: true });
    assert.equal(note().length, 0, "gone once notifications are on");
  });
}

test("no status line over a blocked or unsupported note", () => {
  for (const type of ["notifyBlocked", "notifyUnsupported"]) {
    // The note ends the click; and the shell's fail-closed order: off first, then the note.
    for (const before of [[], [{ t: "notifySetting", on: false }]]) {
      const r = bellRenderer();
      r.report("message");
      r.click(); // message -> off
      for (const u of before) r.h.apply(u);
      r.h.apply({ t: type });
      assertBell(r, "off");
      assert.equal(r.status(), "", `${type} after ${before.length} report(s)`);
    }
  }
});

test("an unknown content report is dropped", () => {
  const r = bellRenderer();
  r.report("count");
  r.h.apply({ t: "notifyContent", content: "everything" });
  assertBell(r, "count");
});

test("openChat opens the chat like a row click", async () => {
  const r = rendererWithPort();
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [CONV] });
  r.sent.length = 0;
  r.h.apply({ t: "openChat", convId: CONV.id });
  assert.deepEqual(r.sent.filter((a) => a.t !== "pictures").slice(0, 1), [{ t: "openConversation", id: CONV.id }]);
  const before = r.sent.length;
  r.h.apply({ t: "openChat", convId: CONV.id });
  assert.equal(r.sent.length, before, "already open: nothing more, as a row click");
});

const inMsg = (id, ts, sender, over = {}) => ({ id, convId: "g:abc", sender, ts, body: "hi " + id, outgoing: false,
  status: "received", attachments: [], senderName: "Name of " + sender, ...over });
const classesOf = (e) => (e.getAttribute("class") ?? "").split(" ");
const senderEls = (r) => r.els().filter((e) => classesOf(e).includes("sender"));

test("sender_name_shows_at_the_start_of_each_run", () => {
  const r = groupChat("ok");
  r.h.apply({ t: "messages", convId: "g:abc", append: false, items: [
    inMsg("a.1", 1, "a"), inMsg("a.2", 2, "a"), inMsg("b.1", 3, "b"), inMsg("a.3", 4, "a"),
  ] });
  assert.deepEqual(senderEls(r).map((e) => e.textContent), ["Name of a", "Name of b", "Name of a"]);
  const n = /c(\d)$/.exec(R.avatarClass("b"))[1];
  const el = senderEls(r)[1];
  assert.equal(el.getAttribute("class"), "sender s" + n, "own colour class of the sender");
  assert.ok(!classesOf(el).includes("c" + n), "never the avatar background class");
  assert.ok(!classesOf(el).includes("av"), "no avatar class");
  // Names sit above the body, inside the bubble.
  const bubble = r.els().find((e) => e.getAttribute("class") === "bubble" && e.textContent.includes("hi a.1"));
  assert.equal(classesOf(bubble.childNodes[0])[0], "sender");
});

test("an_outgoing_message_or_a_missing_name_changes_the_run", () => {
  const r = groupChat("ok");
  const own = { id: "me.1", convId: "g:abc", sender: "me", ts: 2, body: "mine", outgoing: true, status: "sent", attachments: [] };
  r.h.apply({ t: "messages", convId: "g:abc", append: false, items: [inMsg("a.1", 1, "a"), own, inMsg("a.2", 3, "a")] });
  assert.equal(senderEls(r).length, 2, "own message in between starts a new run");
  // 1:1 messages carry no name: no element.
  const bare = R.renderMessage({ id: "a.1", convId: "aci:1", sender: "a", ts: 1, body: "x", outgoing: false, status: "received", attachments: [] }, () => {});
  assert.equal(elements(bare).filter((e) => classesOf(e).includes("sender")).length, 0);
  const outb = R.renderMessage(own, () => {}, undefined, undefined, undefined, undefined, "Forged");
  assert.equal(elements(outb).filter((e) => classesOf(e).includes("sender")).length, 0, "never on outgoing");
});

test("sender_name_is_text_with_visible_bidi_controls", () => {
  const r = groupChat("ok");
  const evil = "<b>x</b>\u202Eabc";
  r.h.apply({ t: "messages", convId: "g:abc", append: false, items: [inMsg("a.1", 1, "a", { senderName: evil })] });
  const el = senderEls(r)[0];
  assert.equal(el.textContent, "<b>x</b>⟨U+202E⟩abc");
  assert.deepEqual(elements(el).filter((e) => !["DIV", "SPAN"].includes(e.tagName)).map((e) => e.tagName), []);
  assertInert(elements(el), "sender");
});

test("sender_name_colour_classes_exist_in_the_stylesheet", async () => {
  const { readFileSync } = await import("node:fs");
  const css = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  for (let i = 0; i < 6; i++) assert.match(css, new RegExp("\\.sender\\.s" + i + "\\b"));
});

const plainMsg = (over = {}) => ({ id: "a.1", convId: "aci:1", sender: "a", ts: 1, body: "hello", outgoing: false,
  status: "received", attachments: [], ...over });
const metaOf = (b) => elements(b).find((e) => classesOf(e).includes("meta"));

test("edited_shows_in_the_meta_line_before_the_status", () => {
  const b = R.renderMessage(plainMsg({ outgoing: true, status: "read", edited: true }), () => {});
  const meta = metaOf(b);
  assert.match(meta.textContent, /^.+ · Edited · Read$/);
  const inc = metaOf(R.renderMessage(plainMsg({ edited: true }), () => {}));
  assert.match(inc.textContent, /^[^·]+ · Edited$/);
  assert.ok(!metaOf(R.renderMessage(plainMsg(), () => {})).textContent.includes("Edited"));
  assert.ok(elements(b).some((e) => e.textContent === "hello"), "body still shown");
});

test("deleted_message_shows_only_the_notice_and_the_time", () => {
  const att = { index: 0, contentType: "image/png", fileName: null, size: 1, width: 1, height: 1, blurHash: null, caption: null, kept: true };
  const m = plainMsg({ body: "", deleted: true, outgoing: true, status: "failed", notDelivered: 2, notDeliveredNames: ["A", "B"] });
  let tiles = 0;
  const nd = { open: true, retrying: false, canRetry: true, toggle() {}, retry() {} };
  const failed = { mode: "retry", error: "", removing: false, label: "Photo", retry() {}, remove() {} };
  const b = R.renderMessage({ ...m, attachments: [att] }, () => assert.fail("no links"), undefined,
    () => { tiles++; return document.createElement("div"); }, nd, failed);
  assert.equal(tiles, 0);
  const text = b.textContent;
  assert.ok(text.startsWith("This message was deleted"), text);
  assert.ok(!text.includes("Not delivered") && !text.includes("Not sent") && !text.includes("Edited"), text);
  assert.equal(elements(b).filter((e) => e.tagName === "BUTTON" || e.tagName === "A").length, 0);
  const body = elements(b).find((e) => classesOf(e).includes("deleted"));
  assert.ok(body, "deleted notice element");
  assert.equal(body.textContent, "This message was deleted");
  assert.ok(!classesOf(body).includes("body"));
  assert.ok(metaOf(b).textContent.match(/^\S+/), "time kept");
  assert.ok(!metaOf(b).textContent.includes("Failed") && !metaOf(b).textContent.includes("Not"), metaOf(b).textContent);
  assert.ok(!elements(b).some((e) => e.getAttribute("aria-label")), "no aria-labels");
});

test("deleted_group_message_keeps_the_sender_name", () => {
  const r = groupChat("ok");
  r.h.apply({ t: "messages", convId: "g:abc", append: false, items: [inMsg("a.1", 1, "a", { body: "", deleted: true })] });
  assert.deepEqual(senderEls(r).map((e) => e.textContent), ["Name of a"]);
  assert.ok(r.els().some((e) => e.textContent === "This message was deleted"));
});

test("deleted_style_is_muted_italic", async () => {
  const { readFileSync } = await import("node:fs");
  const css = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  assert.match(css, /\.deleted\s*\{[^}]*font-style:\s*italic/);
  assert.match(css, /\.msg\.out \.deleted\s*\{[^}]*color:\s*var\(--on-primary-muted\)/);
});

// ---- replies, mentions and spoilers (PR 2, Task 4) ------------------------------------------

const rich = (over = {}) => ({ id: "a.1", convId: CONV.id, sender: "a", ts: 1, body: "", outgoing: false, status: "received", attachments: [], ...over });
const bodyOf = (b) => elements(b).find((e) => classesOf(e).includes("body"));
const byClass = (node, cls) => elements(node).filter((e) => classesOf(e).includes(cls));
const key = (document, node, k) => {
  const ev = new document.defaultView.Event("keydown", { bubbles: true, cancelable: true });
  Object.assign(ev, { key: k });
  node.dispatchEvent(ev);
  return ev;
};
// What a screen reader is given for an element: its aria-label, else its text, skipping aria-hidden subtrees.
const spoken = (n) => {
  if (n.nodeType === 3) return n.textContent;
  if (n.nodeType !== 1 || n.getAttribute("aria-hidden") === "true") return "";
  return n.getAttribute("aria-label") ?? [...n.childNodes].map(spoken).join("");
};

test("mentions_render_as_highlighted_at_name_over_the_original_offsets", () => {
  // Two placeholders, an emoji before them: offsets are UTF-16 into the unmodified body.
  const body = "\u{1F600} \uFFFC, \uFFFC: hi";
  const b = R.renderMessage(rich({ body, ranges: [
    { start: 3, length: 1, kind: "mention", name: "Bea" }, { start: 6, length: 1, kind: "mention", name: "<b>Max</b>" },
  ] }), () => {});
  assert.equal(bodyOf(b).textContent, "\u{1F600} @Bea, @<b>Max</b>: hi");
  const ms = byClass(b, "mention");
  assert.deepEqual(ms.map((e) => e.textContent), ["@Bea", "@<b>Max</b>"]);
  assert.ok(ms.every((e) => e.tagName === "SPAN" && e.getAttribute("dir") === "auto"));
  assert.ok(!elements(b).some((e) => e.tagName === "B"), "names are text");
  // Links still work around mentions.
  let opened = null;
  const l = R.renderMessage(rich({ body: "\uFFFC see https://a.example/x", ranges: [{ start: 0, length: 1, kind: "mention", name: "Bea" }] }), (u) => { opened = u; });
  const link = elements(l).find((e) => e.tagName === "BUTTON" && classesOf(e).includes("link"));
  click(document, link);
  assert.equal(opened, "https://a.example/x");
});

test("a_spoiler_is_hidden_and_out_of_the_text_until_revealed", () => {
  for (const how of ["click", "Enter", " "]) {
    const b = R.renderMessage(rich({ body: "plot: the end is near", ranges: [{ start: 6, length: 15, kind: "spoiler" }] }), () => {});
    const [sp] = byClass(b, "spoiler");
    assert.ok(sp, "a spoiler element");
    assert.ok(!b.textContent.includes("end is near"), `hidden text not in textContent (${b.textContent})`);
    assert.ok(!spoken(b).includes("end"), "nor in the accessible text");
    assert.equal(sp.getAttribute("role"), "button");
    assert.equal(sp.getAttribute("tabindex"), "0");
    assert.equal(sp.getAttribute("aria-label"), "Spoiler");
    assert.equal(sp.getAttribute("aria-expanded"), "false");
    assert.equal(sp.childNodes.length, 0, "no content at all while hidden");
    assert.equal(key(document, sp, "a").defaultPrevented, false, "other keys do nothing");
    assert.ok(!b.textContent.includes("end is near"));
    if (how === "click") click(document, sp);
    else assert.equal(key(document, sp, how).defaultPrevented, true, "Enter/Space are handled");
    assert.equal(bodyOf(b).textContent, "plot: the end is near", how);
    assert.equal(sp.getAttribute("role"), null, "no longer a button");
    assert.equal(sp.getAttribute("tabindex"), null);
    assert.equal(sp.getAttribute("aria-label"), null);
    assert.ok(classesOf(sp).includes("revealed"));
  }
});

test("each_spoiler_reveals_alone_and_a_mention_inside_hides_with_it", () => {
  // Review Focus 2: "\uFFFC" at 0 is inside the first spoiler; the second spoiler is separate.
  const body = "\uFFFC knows. Also x";
  const ranges = [
    { start: 0, length: 8, kind: "spoiler" }, { start: 0, length: 1, kind: "mention", name: "Bea" },
    { start: 14, length: 1, kind: "spoiler" },
  ];
  const b = R.renderMessage(rich({ body, ranges }), () => {});
  assert.ok(!b.textContent.includes("Bea") && !spoken(b).includes("Bea"), "the name is hidden with the spoiler");
  assert.equal(bodyOf(b).textContent, " Also ");
  const sps = byClass(b, "spoiler");
  assert.equal(sps.length, 2);
  click(document, sps[0]);
  assert.equal(bodyOf(b).textContent, "@Bea knows. Also ");
  assert.equal(byClass(b, "mention")[0].textContent, "@Bea");
  click(document, sps[1]);
  assert.equal(bodyOf(b).textContent, "@Bea knows. Also x");
  // A mention that starts inside a spoiler and ends after it is hidden with it too.
  const edge = R.renderMessage(rich({ body: "ab\uFFFCcd", ranges: [
    { start: 1, length: 2, kind: "spoiler" }, { start: 2, length: 2, kind: "mention", name: "Bea" }] }), () => {});
  assert.equal(bodyOf(edge).textContent, "ad");
  // Same start: the mention's start is inside the spoiler, so it is hidden.
  const same = R.renderMessage(rich({ body: "a\uFFFCbc", ranges: [
    { start: 1, length: 1, kind: "mention", name: "Bea" }, { start: 1, length: 3, kind: "spoiler" }] }), () => {});
  assert.equal(bodyOf(same).textContent, "a");
  // A mention that starts before a spoiler and runs into it stays visible; the spoiler hides the rest.
  const into = R.renderMessage(rich({ body: "a\uFFFCbc", ranges: [
    { start: 1, length: 2, kind: "mention", name: "Bea" }, { start: 2, length: 2, kind: "spoiler" }] }), () => {});
  assert.equal(bodyOf(into).textContent, "a@Bea");
  assert.equal(byClass(into, "spoiler").length, 1);
  const after = R.renderMessage(rich({ body: "a\uFFFCbc", ranges: [
    { start: 1, length: 1, kind: "mention", name: "Bea" }, { start: 2, length: 2, kind: "spoiler" }] }), () => {});
  assert.equal(bodyOf(after).textContent, "a@Bea");
});

test("invalid_ranges_are_ignored_and_the_body_still_renders", () => {
  const body = "hello there";
  const shown = (ranges) => bodyOf(R.renderMessage(rich({ body, ranges }), () => {})).textContent;
  for (const ranges of [
    [{ start: 50, length: 1, kind: "mention", name: "Bea" }], [{ start: 10, length: 5, kind: "mention", name: "Bea" }],
    [{ start: 0, length: 0, kind: "mention", name: "Bea" }], [{ start: 99, length: 2, kind: "spoiler" }],
    [{ start: 0, length: 0, kind: "spoiler" }],
  ]) assert.equal(shown(ranges), body, JSON.stringify(ranges));
  // Overlapping mentions: the later one is dropped.
  assert.equal(shown([{ start: 0, length: 2, kind: "mention", name: "A" }, { start: 1, length: 2, kind: "mention", name: "B" }]), "@Allo there");
  // A spoiler past the end is clamped (hidden), never shown.
  assert.equal(shown([{ start: 6, length: 99, kind: "spoiler" }]), "hello ");
});

const quoteOf = (b) => byClass(b, "quote")[0];
const withQuote = (q, over = {}) => rich({ id: "b.2", ts: 2, body: "my reply", quote: { authorName: "Bea", text: "", state: "normal", ...q }, ...over });

test("the_quote_box_shows_author_excerpt_and_hidden_spoilers", () => {
  const b = R.renderMessage(withQuote({ text: "\uFFFC said: big secret ‮x", ranges: [
    { start: 0, length: 1, kind: "mention", name: "Max" }, { start: 8, length: 10, kind: "spoiler" }] }), () => {});
  const q = quoteOf(b);
  assert.ok(q, "a quote box");
  assert.equal(byClass(q, "quote-author")[0].textContent, "Bea");
  const text = byClass(q, "quote-text")[0];
  assert.equal(text.textContent, "@Max said:  ⟨U+202E⟩x", "mention as @Name, spoiler hidden, bidi visible");
  assert.ok(!spoken(q).includes("big") && !spoken(q).includes("secret"), "nor in the accessible text");
  assert.ok(spoken(q).includes("Spoiler"));
  // Spoilers in a quote are never revealable (Desktop): no button, clicking does nothing.
  const [sp] = byClass(q, "spoiler");
  assert.ok(sp && sp.getAttribute("role") !== "button" && sp.getAttribute("tabindex") === null);
  assert.equal(sp.getAttribute("aria-label"), "Spoiler");
  click(document, sp);
  assert.ok(!b.textContent.includes("big secret"));
  // The box comes before the body; the body stays.
  const kids = elements(b);
  assert.ok(kids.indexOf(q) < kids.indexOf(bodyOf(b)));
  assert.equal(bodyOf(b).textContent, "my reply");
  // Long text with bidi controls: bounded by the parser, shown via safeText.
  const evil = "‮".repeat(5) + "<img src=x onerror=alert(1)>" + "x".repeat(2000);
  const e = R.renderMessage(withQuote({ text: evil }), () => {});
  assert.ok(!elements(e).some((x) => x.tagName === "IMG"));
  assert.ok(byClass(e, "quote-text")[0].textContent.startsWith("⟨U+202E⟩".repeat(5) + "<img"));
});

test("the_quote_box_labels_attachments_as_desktop", () => {
  const label = (q) => byClass(quoteOf(R.renderMessage(withQuote(q), () => {})), "quote-text")[0]?.textContent;
  assert.equal(label({ attachment: "photo" }), "Photo");
  assert.equal(label({ attachment: "video" }), "Video");
  assert.equal(label({ attachment: "gif" }), "GIF");
  assert.equal(label({ attachment: "audio" }), "Audio");
  assert.equal(label({ attachment: "voice" }), "Voice Message");
  assert.equal(label({ giftBadge: true }), "Donation");
  // A label only without text; with text the text is shown.
  assert.equal(label({ attachment: "photo", text: "look" }), "look");
  // A generic file shows its name, with or without text; no type label.
  const f = quoteOf(R.renderMessage(withQuote({ attachment: "file", fileName: "report‮fdp.exe", text: "see" }), () => {}));
  assert.equal(byClass(f, "quote-file")[0].textContent, "report⟨U+202E⟩fdp.exe");
  assert.equal(byClass(f, "quote-text")[0].textContent, "see");
  const nameless = quoteOf(R.renderMessage(withQuote({ attachment: "file" }), () => {}));
  assert.equal(byClass(nameless, "quote-file").length, 0);
  assert.equal(byClass(nameless, "quote-text").length, 0);
});

test("the_quote_box_states_and_group_suffix_follow_the_facts", () => {
  const box = (q) => R.renderMessage(withQuote({ text: "orig", ...q }), () => {});
  const warn = (b) => byClass(b, "quote-warn").map((e) => e.textContent);
  assert.deepEqual(warn(box({})), []);
  assert.deepEqual(warn(box({ state: "not_found" })), ["Original message not found"]);
  assert.deepEqual(warn(box({ state: "deleted" })), ["Original message not found"], "deleted reads as not found");
  assert.equal(byClass(box({ state: "deleted" }), "quote-text")[0].textContent, "orig", "the quote's own text stays");
  const g = box({ groupName: "Team ‮" });
  assert.equal(byClass(g, "quote-author")[0].textContent, "Bea · Team ⟨U+202E⟩");
  assert.deepEqual(warn(g), []);
  const gm = box({ state: "not_found", groupMissing: true });
  assert.equal(byClass(gm, "quote-author")[0].textContent, "Bea · Unknown group");
  assert.deepEqual(warn(gm), ["Original message and group not found"]);
  assert.equal(byClass(box({ groupName: "" }), "quote-author")[0].textContent, "Bea · Unknown", "an empty title as elsewhere");
});

/** A chat with `items` loaded; scrollIntoView calls are recorded. */
function richChat(items) {
  const r = chatWith([]);
  const calls = [];
  const proto = Object.getPrototypeOf(r.document.createElement("div"));
  proto.scrollIntoView = function () { calls.push(this); };
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items });
  const msgs = () => [...r.document.querySelectorAll(".msg")];
  const toast = () => r.document.querySelector(".toast");
  return { ...r, calls, msgs, toast, restore: () => { delete proto.scrollIntoView; } };
}

test("clicking_a_quote_jumps_to_a_loaded_original_and_highlights_it", () => {
  const r = richChat([rich({ id: "a.5", ts: 5, body: "original" }), withQuote({ text: "original", targetId: "a.5" }, { ts: 6 })]);
  try {
    const q = quoteOf(r.document.body);
    assert.equal(q.tagName, "BUTTON");
    assert.equal(q.getAttribute("type"), "button");
    click(r.document, q);
    const target = r.msgs().find((e) => e.textContent.startsWith("original"));
    assert.deepEqual(r.calls, [target]);
    assert.ok(classesOf(target).includes("flash"), "briefly highlighted");
    assert.equal(r.toast().textContent, "", "no toast");
    assert.ok(!r.sent.some((a) => a.t === "openConversation" && a.id !== CONV.id), "never switches chat");
  } finally { r.restore(); }
});

test("a_quote_whose_target_is_not_loaded_does_nothing", () => {
  const r = richChat([withQuote({ text: "older", targetId: "a.0" }, { ts: 6 })]);
  try {
    const n = r.sent.length;
    click(r.document, quoteOf(r.document.body));
    assert.deepEqual(r.calls, []);
    assert.equal(r.sent.length, n, "nothing asked for (pinned: no load-around)");
    assert.equal(r.toast().textContent, "");
    assert.ok(!r.msgs().some((e) => classesOf(e).includes("flash")));
  } finally { r.restore(); }
});

test("a_quote_without_target_shows_the_not_found_toast_or_nothing", () => {
  const r = richChat([
    withQuote({ text: "gone", state: "not_found" }, { id: "q.1", ts: 6 }),
    withQuote({ text: "g", state: "not_found", groupMissing: true }, { id: "q.2", ts: 7 }),
    withQuote({ text: "private", groupName: "Team" }, { id: "q.3", ts: 8 }),
  ]);
  try {
    const qs = byClass(r.document.body, "quote");
    click(r.document, qs[0]);
    assert.equal(r.toast().textContent, "Original message not found");
    assert.equal(r.toast().getAttribute("role"), "status");
    assert.equal(r.toast().hidden, false, "the status region stays in the accessibility tree");
    click(r.document, byClass(r.document.body, "quote")[1]);
    assert.equal(r.toast().textContent, "Original message and group not found");
    // A found private reply: no button, no toast, no navigation.
    const priv = byClass(r.document.body, "quote")[2];
    assert.notEqual(priv.tagName, "BUTTON");
    r.toast().textContent = "";
    click(r.document, priv);
    assert.equal(r.toast().textContent, "");
    assert.deepEqual(r.calls, []);
  } finally { r.restore(); }
});

test("a_reveal_survives_a_rerender_and_is_reset_by_an_edit", () => {
  const m = rich({ id: "a.5", ts: 5, body: "the butler", ranges: [{ start: 4, length: 6, kind: "spoiler" }] });
  const r = richChat([m]);
  try {
    const sp = () => byClass(r.document.body, "spoiler")[0];
    assert.ok(!r.document.body.textContent.includes("butler"));
    click(r.document, sp());
    assert.ok(r.document.body.textContent.includes("butler"));
    // Another message arrives (full re-render): still revealed.
    r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [rich({ id: "a.6", ts: 6, body: "next" })] });
    assert.ok(r.document.body.textContent.includes("butler"));
    // A receipt-like update with the same body and ranges keeps it.
    r.h.apply({ t: "messages", convId: CONV.id, append: true, update: true, items: [{ ...m }] });
    assert.ok(r.document.body.textContent.includes("butler"));
    // An edit: hidden again.
    r.h.apply({ t: "messages", convId: CONV.id, append: true, update: true, items: [{ ...m, body: "the gardener", edited: true, ranges: [{ start: 4, length: 8, kind: "spoiler" }] }] });
    assert.ok(!r.document.body.textContent.includes("gardener"));
    assert.equal(sp().getAttribute("aria-expanded"), "false");
  } finally { r.restore(); }
});

test("an_update_scrolls_to_the_end_only_near_the_bottom", () => {
  const r = chatWith([]);
  const sec = r.document.querySelector("section.messages");
  // The height before the re-render and after it: the measurement must use the one before.
  let before = 1000;
  let after = 1000;
  let rendered = false;
  const orig = sec.replaceChildren.bind(sec);
  sec.replaceChildren = (...n) => { rendered = true; return orig(...n); };
  Object.defineProperty(sec, "scrollHeight", { configurable: true, get: () => (rendered ? after : before) });
  Object.defineProperty(sec, "clientHeight", { configurable: true, get: () => 400 });
  const upd = (body) => {
    rendered = false;
    r.h.apply({ t: "messages", convId: CONV.id, append: true, update: true, items: [{ ...msgWith([], "m1"), body }] });
  };
  // Far from the bottom (reading older messages): an update does not move the view.
  sec.scrollTop = 100;
  upd("edit 1");
  assert.equal(sec.scrollTop, 100);
  // 81 px away: still not.
  sec.scrollTop = 1000 - 400 - 81;
  upd("edit 2");
  assert.equal(sec.scrollTop, 519);
  // Within 80 px: follows to the end.
  sec.scrollTop = 1000 - 400 - 80;
  upd("edit 3");
  assert.equal(sec.scrollTop, 1000);
  // Near before, far after (the update made the content taller): still follows, to the new end.
  after = 5000;
  sec.scrollTop = 1000 - 400 - 80;
  upd("a much longer edit");
  assert.equal(sec.scrollTop, 5000, "measured before the re-render");
  // Far before, near after (the content shrank): does not move.
  after = 550;
  sec.scrollTop = 100;
  upd("short");
  assert.equal(sec.scrollTop, 100, "measured before the re-render");
  after = 1000;
  // An addition keeps today's behaviour: to the end, wherever the view was.
  sec.scrollTop = 100;
  rendered = false;
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [{ ...msgWith([], "m2"), ts: 2, body: "new" }] });
  assert.equal(sec.scrollTop, 1000);
  // An older page does not scroll to the end.
  sec.scrollTop = 100;
  r.h.apply({ t: "messages", convId: CONV.id, append: false, items: [{ ...msgWith([], "m0"), ts: 0, body: "old" }] });
  assert.equal(sec.scrollTop, 100);
});

test("rich_bubbles_stay_inert", () => {
  for (const p of XSS_PAYLOADS) {
    const b = R.renderMessage(withQuote({ text: p, attachment: "file", fileName: p, groupName: p, authorName: p }, {
      body: "\uFFFC " + p, ranges: [{ start: 0, length: 1, kind: "mention", name: p }, { start: 2, length: p.length, kind: "spoiler" }],
    }), () => {});
    const els = elements(b);
    assert.deepEqual(els.filter((e) => !["DIV", "SPAN", "BUTTON"].includes(e.tagName)).map((e) => e.tagName), [], p);
    assertInert(els, p);
  }
});

// ---- fix round 1 -------------------------------------------------------------

test("links_in_a_revealed_spoiler_open_with_the_keyboard", () => {
  let opened = null;
  const b = R.renderMessage(rich({ body: "see https://a.example/y", ranges: [{ start: 0, length: 23, kind: "spoiler" }] }), (u) => { opened = u; });
  const [sp] = byClass(b, "spoiler");
  assert.equal(key(document, sp, "Enter").defaultPrevented, true);
  const link = elements(sp).find((e) => e.tagName === "BUTTON");
  assert.ok(link, "the link is there once revealed");
  for (const k of ["Enter", " "]) assert.equal(key(document, link, k).defaultPrevented, false, `${JSON.stringify(k)} reaches the link`);
  click(document, link);
  assert.equal(opened, "https://a.example/y");
  // On the revealed span itself, too: nothing is swallowed any more.
  assert.equal(key(document, sp, "Enter").defaultPrevented, false);
});

test("a_new_jump_clears_the_previous_highlight", () => {
  const r = richChat([
    rich({ id: "a.5", ts: 5, body: "first" }), rich({ id: "a.6", ts: 6, body: "second" }),
    withQuote({ text: "first", targetId: "a.5" }, { id: "q.1", ts: 7 }), withQuote({ text: "second", targetId: "a.6" }, { id: "q.2", ts: 8 }),
  ]);
  try {
    const flashed = () => r.msgs().filter((e) => classesOf(e).includes("flash")).map((e) => bodyOf(e).textContent);
    click(r.document, byClass(r.document.body, "quote")[0]);
    assert.deepEqual(flashed(), ["first"]);
    click(r.document, byClass(r.document.body, "quote")[1]);
    assert.deepEqual(flashed(), ["second"]);
    // Also after a re-render in between.
    r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [rich({ id: "a.9", ts: 9, body: "more" })] });
    assert.deepEqual(flashed(), ["second"]);
    click(r.document, byClass(r.document.body, "quote")[0]);
    assert.deepEqual(flashed(), ["first"]);
  } finally { r.restore(); }
});

test("the_toast_is_announced_again_for_the_same_text", () => {
  const { document, window } = installDom();
  const parent = {};
  let onMsg = null;
  const timers = [];
  const win = {
    parent, addEventListener: (t, fn) => { if (t === "message") onMsg = fn; },
    setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; }, clearTimeout: (id) => { if (timers[id - 1]) timers[id - 1].fn = null; },
  };
  const h = M.startRenderer(win, document);
  onMsg({ source: parent, ports: [{ postMessage() {} }] });
  const run = (ms) => {
    for (const t of timers.filter((x) => x.ms === ms && x.fn)) { const f = t.fn; t.fn = null; f(); }
  };
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [CONV] });
  click(document, elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lena")));
  h.apply({ t: "messages", convId: CONV.id, append: true, items: [withQuote({ text: "gone", state: "not_found" })] });
  const toast = document.querySelector(".toast");
  assert.equal(toast.getAttribute("role"), "status");
  assert.equal(toast.hidden, false, "the empty region stays in the accessibility tree");
  assert.equal(toast.textContent, "");
  click(document, byClass(document.body, "quote")[0]);
  assert.equal(toast.textContent, "", "cleared first");
  run(0);
  assert.equal(toast.textContent, "Original message not found", "set on the next tick");
  // The same text again: cleared and set again, so it is announced again.
  click(document, byClass(document.body, "quote")[0]);
  assert.equal(toast.textContent, "");
  run(0);
  assert.equal(toast.textContent, "Original message not found");
  run(4000);
  assert.equal(toast.textContent, "", "emptied (visually hidden) after a while");
  assert.equal(toast.hidden, false);
});

test("combining_marks_cannot_stack_across_pieces", () => {
  const marks = (s) => [...s].filter((c) => c === "\u0301").length;
  // Three marks before a spoiler and three inside it, on one base character.
  const body = "a" + "\u0301".repeat(3) + "\u0301".repeat(3) + "b";
  const b = R.renderMessage(rich({ body, ranges: [{ start: 4, length: 3, kind: "spoiler" }] }), () => {});
  click(document, byClass(b, "spoiler")[0]);
  assert.equal(marks(bodyOf(b).textContent), T.MAX_COMBINING_RUN);
  // A mention's name ending in marks, followed by more marks.
  const m = R.renderMessage(rich({ body: "\uFFFC" + "\u0301".repeat(4), ranges: [{ start: 0, length: 1, kind: "mention", name: "e" + "\u0301".repeat(3) }] }), () => {});
  assert.equal(marks(bodyOf(m).textContent), T.MAX_COMBINING_RUN);
  assert.equal(T.clampTo("\u0301\u0301", 100, 3).text, "\u0301");
  assert.equal(T.clampTo("x\u0301", 100, 3).run, 1);
});

test("a_reveal_is_reset_when_the_edited_flag_changes", () => {
  const m = rich({ id: "a.5", ts: 5, body: "the butler", ranges: [{ start: 4, length: 6, kind: "spoiler" }] });
  const r = richChat([m]);
  try {
    click(r.document, byClass(r.document.body, "spoiler")[0]);
    assert.ok(r.document.body.textContent.includes("butler"));
    // An edit that kept the body and ranges: the first one still resets (edited flips).
    r.h.apply({ t: "messages", convId: CONV.id, append: true, update: true, items: [{ ...m, edited: true }] });
    assert.ok(!r.document.body.textContent.includes("butler"));
  } finally { r.restore(); }
});

// ---- reactions (PR 3, Task 4) ---------------------------------------------------------------

const HEART = "\u2764\uFE0F", UP = "\u{1F44D}", JOY = "\u{1F602}", SHAKE = "\u{1F91D}";
// Four groups (core ReactionsView): the renderer shows chips[0..2] and "+2" for chips[2..].
const REACTIONS = {
  chips: [
    { emoji: HEART, count: 2, mine: true },
    { emoji: UP, count: 1, mine: false, name: "Bea" },
    { emoji: JOY, count: 1, mine: false, name: "Max" },
    { emoji: SHAKE, count: 1, mine: false, name: "Kai" },
  ],
  by: [
    { name: "Kai", emoji: SHAKE, group: 3 },
    { name: "You", emoji: HEART, group: 0 },
    { name: "Max", emoji: JOY, group: 2 },
    { name: "Bea", emoji: UP, group: 1 },
    { name: "Unknown member", emoji: HEART, group: 0 },
  ],
  tabs: [0, 1, 2, 3],
  more: { count: 2, mine: false },
};
const THREE = {
  chips: [{ emoji: JOY, count: 3, mine: false }, { emoji: UP, count: 1, mine: true }, { emoji: HEART, count: 1, mine: false, name: "<b>Bea</b>\u202E" }],
  by: [{ name: "A", emoji: JOY, group: 0 }, { name: "You", emoji: UP, group: 1 }, { name: "B", emoji: JOY, group: 0 },
    { name: "<b>Bea</b>\u202E", emoji: HEART, group: 2 }, { name: "C", emoji: JOY, group: 0 }],
  // The viewer's fixed order: ❤️ 👍 then 😂.
  tabs: [2, 1, 0],
};
const chipsOf = (b) => byClass(b, "reaction");
const reactionsBox = (b) => byClass(b, "reactions")[0];

test("reaction_chips_render_under_the_bubble_as_text_with_desktops_labels", () => {
  const w = R.renderMessage(rich({ body: "hi", reactions: THREE }), () => {});
  const box = reactionsBox(w);
  assert.ok(box, "a chips row");
  const bubble = byClass(w, "bubble")[0];
  assert.deepEqual([...w.children], [bubble, box], "under the bubble, outside it");
  const chips = chipsOf(w);
  assert.equal(chips.length, 3);
  for (const b of chips) {
    assert.equal(b.tagName, "BUTTON");
    assert.equal(b.getAttribute("type"), "button");
  }
  // Emoji as text, the count only above 1 (Desktop).
  assert.deepEqual(chips.map((b) => byClass(b, "reaction-emoji")[0].textContent), [JOY, UP, HEART]);
  assert.deepEqual(chips.map((b) => byClass(b, "reaction-count").map((e) => e.textContent)), [["3"], [], []]);
  // Ours highlighted.
  assert.deepEqual(chips.map((b) => classesOf(b).includes("mine")), [false, true, false]);
  // icu:Message__reaction-emoji-label--many / --you / --single.
  assert.deepEqual(chips.map(spoken), [`3 people reacted with ${JOY}`, `You reacted with ${UP}`, `<b>Bea</b>⟨U+202E⟩ reacted with ${HEART}`]);
  assert.ok(!elements(w).some((e) => e.tagName === "B"), "names are text");
  assertInert(elements(box), "chips");
  // Labels are text nodes, never attributes built from content.
  assert.ok(chips.every((b) => b.getAttribute("aria-label") === null));
});

test("more_than_three_groups_show_two_chips_and_plus_n_as_desktop", () => {
  const chips = chipsOf(R.renderMessage(rich({ body: "hi", reactions: REACTIONS }), () => {}));
  assert.equal(chips.length, 3);
  assert.equal(byClass(chips[0], "reaction-emoji")[0].textContent, HEART);
  assert.deepEqual(byClass(chips[0], "reaction-count").map((e) => e.textContent), ["2"]);
  assert.equal(byClass(chips[1], "reaction-emoji")[0].textContent, UP);
  // The third is "+{more.count}" without an emoji; Desktop keeps the third group's label on it.
  assert.equal(byClass(chips[2], "reaction-emoji").length, 0);
  assert.deepEqual(byClass(chips[2], "reaction-count").map((e) => e.textContent), ["+2"]);
  // DIFFERS (facts 5.9): "+N", then the labels of the groups it stands for (at most three).
  assert.equal(spoken(chips[2]), `+2, Max reacted with ${JOY}, Kai reacted with ${SHAKE}`);
  assert.deepEqual(chips.map((b) => classesOf(b).includes("mine")), [true, false, false]);
  // `more.mine` highlights the "+N" chip.
  const mine = chipsOf(R.renderMessage(rich({ body: "hi", reactions: { ...REACTIONS, more: { count: 2, mine: true } } }), () => {}));
  assert.ok(classesOf(mine[2]).includes("mine"));
});

test("a_deleted_message_never_shows_reactions", () => {
  const w = R.renderMessage(rich({ body: "", deleted: true, reactions: THREE }), () => {});
  assert.equal(reactionsBox(w), undefined);
  assert.equal(chipsOf(w).length, 0);
  assert.equal(reactionsBox(R.renderMessage(rich({ body: "hi" }), () => {})), undefined, "none without reactions");
});

test("long_or_bidi_emoji_and_names_stay_text_in_the_chips", () => {
  const evil = "\u202E".repeat(3) + "x".repeat(60);
  const w = R.renderMessage(rich({ body: "hi", reactions: { chips: [{ emoji: evil, count: 1, mine: false, name: evil }],
    by: [{ name: evil, emoji: evil, group: 0 }], tabs: [0] } }), () => {});
  const e = byClass(w, "reaction-emoji")[0];
  assert.ok(e.textContent.startsWith("⟨U+202E⟩".repeat(3)), "bidi controls shown, never applied");
  assert.equal(e.getAttribute("dir"), null);
  assert.ok(classesOf(reactionsBox(w)).includes("reactions"));
});

const dialogOf = (document) => document.querySelector(".reactions-dialog");
const tabsOf = (d) => byClass(d, "reactions-tab");
const rowsOf = (d) => byClass(d, "reactor").map((r) => [byClass(r, "reactor-name")[0].textContent, byClass(r, "reactor-emoji")[0].textContent]);
const ALL_ROWS = REACTIONS.by.map((b) => [b.name, b.emoji]);

test("activating_a_chip_opens_the_reactor_list_dialog", () => {
  const r = richChat([rich({ id: "a.5", ts: 5, body: "hi", reactions: REACTIONS })]);
  const f = trackFocus(r.document);
  try {
    assert.equal(dialogOf(r.document) === null, true);
    click(r.document, chipsOf(r.document.body)[1]);
    const d = dialogOf(r.document);
    assert.ok(d, "open");
    assert.equal(d.getAttribute("role"), "dialog");
    assert.equal(d.getAttribute("aria-modal"), "true");
    assert.equal(d.getAttribute("aria-label"), "Reactions", "icu:ReactionViewer__Label");
    assert.ok(!appOf(r.document).contains(d) && appOf(r.document).inert, "outside the inert UI");
    // Tabs: "All · N" (thin space, middle dot, thin space), then `tabs` order with emoji and count.
    const tabs = tabsOf(d);
    assert.deepEqual(tabs.map((t) => t.textContent), ["All\u2009·\u20095", `${HEART}2`, `${UP}1`, `${JOY}1`, `${SHAKE}1`]);
    const list = d.querySelector("[role=tablist]");
    assert.ok(list && tabs.every((t) => t.parentNode === list && t.getAttribute("role") === "tab" && t.tagName === "BUTTON"));
    assert.deepEqual(tabs.map((t) => t.getAttribute("aria-selected")), ["true", "false", "false", "false", "false"]);
    assert.deepEqual(tabs.map((t) => t.getAttribute("tabindex")), ["0", "-1", "-1", "-1", "-1"], "roving tabindex");
    const panel = d.querySelector("[role=tabpanel]");
    assert.ok(panel);
    assert.equal(panel.getAttribute("aria-labelledby"), tabs[0].id);
    assert.equal(tabs[0].getAttribute("aria-controls"), panel.id);
    // The "All" tab: every reactor, in the core's order.
    assert.deepEqual(rowsOf(d), ALL_ROWS);
    assert.equal(f.last, tabs[0], "focus on the All tab (Desktop)");
    assertInert(elements(d), "dialog");
  } finally { f.restore(); r.restore(); }
});

test("enter_and_space_on_a_chip_open_the_list", () => {
  for (const k of ["Enter", " "]) {
    const r = richChat([rich({ id: "a.5", ts: 5, body: "hi", reactions: THREE })]);
    try {
      const ev = key(r.document, chipsOf(r.document.body)[0], k);
      assert.ok(dialogOf(r.document), k);
      assert.equal(ev.defaultPrevented, true, `${k}: handled once`);
    } finally { r.restore(); }
  }
});

test("arrow_keys_move_between_tabs_and_filter_the_rows", () => {
  const r = richChat([rich({ id: "a.5", ts: 5, body: "hi", reactions: REACTIONS })]);
  const f = trackFocus(r.document);
  try {
    click(r.document, chipsOf(r.document.body)[0]);
    const d = dialogOf(r.document);
    const sel = () => tabsOf(dialogOf(r.document)).findIndex((t) => t.getAttribute("aria-selected") === "true");
    key(r.document, tabsOf(d)[0], "ArrowRight");
    assert.equal(sel(), 1);
    assert.equal(f.last, tabsOf(dialogOf(r.document))[1]);
    assert.deepEqual(rowsOf(dialogOf(r.document)), [["You", HEART], ["Unknown member", HEART]], "the group's rows, in order");
    assert.deepEqual(tabsOf(dialogOf(r.document)).map((t) => t.getAttribute("tabindex")), ["-1", "0", "-1", "-1", "-1"]);
    const panel = dialogOf(r.document).querySelector("[role=tabpanel]");
    assert.equal(panel.getAttribute("aria-labelledby"), tabsOf(dialogOf(r.document))[1].id);
    key(r.document, tabsOf(dialogOf(r.document))[1], "ArrowLeft");
    assert.equal(sel(), 0);
    key(r.document, tabsOf(dialogOf(r.document))[0], "ArrowLeft");
    assert.equal(sel(), 4, "wraps to the last");
    assert.deepEqual(rowsOf(dialogOf(r.document)), [["Kai", SHAKE]]);
    key(r.document, tabsOf(dialogOf(r.document))[4], "ArrowRight");
    assert.equal(sel(), 0, "wraps to the first");
    key(r.document, tabsOf(dialogOf(r.document))[0], "End");
    assert.equal(sel(), 4);
    key(r.document, tabsOf(dialogOf(r.document))[4], "Home");
    assert.equal(sel(), 0);
    // A click selects too; the tabs order is the core's (`tabs`), not the chips'.
    click(r.document, tabsOf(dialogOf(r.document))[3]);
    assert.deepEqual(rowsOf(dialogOf(r.document)), [["Max", JOY]]);
  } finally { f.restore(); r.restore(); }
});

test("escape_closes_the_list_and_focus_returns_to_the_chips", () => {
  const r = richChat([rich({ id: "a.5", ts: 5, body: "hi", reactions: REACTIONS })]);
  const f = trackFocus(r.document);
  try {
    click(r.document, chipsOf(r.document.body)[1]);
    const ev = key(r.document, tabsOf(dialogOf(r.document))[0], "Escape");
    assert.equal(ev.defaultPrevented, true);
    assert.equal(dialogOf(r.document) === null, true, "closed");
    assert.equal(appOf(r.document).inert, false);
    assert.equal(f.last, chipsOf(r.document.body)[1], "the chip that opened it");
    // The backdrop and the Close button close it too; a click inside does not.
    click(r.document, chipsOf(r.document.body)[0]);
    click(r.document, dialogOf(r.document).querySelector(".reactions-box"));
    assert.ok(dialogOf(r.document));
    click(r.document, dialogOf(r.document));
    assert.equal(dialogOf(r.document) === null, true);
    assert.equal(f.last, chipsOf(r.document.body)[0]);
    click(r.document, chipsOf(r.document.body)[0]);
    const close = dialogOf(r.document).querySelector(".reactions-close");
    assert.equal(spoken(close), "Close");
    assert.equal(close.getAttribute("type"), "button");
    click(r.document, close);
    assert.equal(dialogOf(r.document) === null, true);
  } finally { f.restore(); r.restore(); }
});

test("tab_and_shift_tab_stay_in_the_reactor_list", () => {
  const r = richChat([rich({ id: "a.5", ts: 5, body: "hi", reactions: THREE })]);
  try {
    click(r.document, chipsOf(r.document.body)[0]);
    const ev = key(r.document, tabsOf(dialogOf(r.document))[0], "Tab");
    assert.equal(ev.defaultPrevented, true, "focus trap");
  } finally { r.restore(); }
});

test("the_open_list_follows_updates_and_closes_when_the_reactions_go", () => {
  const plain = rich({ id: "a.5", ts: 5, body: "hi" });
  const m = { ...plain, reactions: REACTIONS };
  const r = richChat([m]);
  const f = trackFocus(r.document);
  const upd = (x) => r.h.apply({ t: "messages", convId: CONV.id, append: true, update: true, items: [x] });
  try {
    click(r.document, chipsOf(r.document.body)[0]);
    key(r.document, tabsOf(dialogOf(r.document))[0], "ArrowRight");
    key(r.document, tabsOf(dialogOf(r.document))[1], "ArrowRight"); // 👍
    // A new reactor: the list is rebuilt, the 👍 tab stays selected.
    upd({ ...m, reactions: { ...REACTIONS, chips: [REACTIONS.chips[0], { emoji: UP, count: 2, mine: false }, ...REACTIONS.chips.slice(2)],
      by: [{ name: "Ada", emoji: UP, group: 1 }, ...REACTIONS.by] } });
    let d = dialogOf(r.document);
    assert.ok(d, "still open");
    assert.equal(tabsOf(d)[0].textContent, "All\u2009·\u20096");
    assert.equal(tabsOf(d)[2].getAttribute("aria-selected"), "true");
    assert.deepEqual(rowsOf(d), [["Ada", UP], ["Bea", UP]]);
    // Its group goes: back to "All" (Desktop).
    const joy = { chips: [{ emoji: JOY, count: 1, mine: false, name: "Max" }], by: [{ name: "Max", emoji: JOY, group: 0 }], tabs: [0] };
    upd({ ...m, reactions: joy });
    d = dialogOf(r.document);
    assert.deepEqual(tabsOf(d).map((t) => t.getAttribute("aria-selected")), ["true", "false"]);
    assert.deepEqual(rowsOf(d), [["Max", JOY]]);
    assert.equal(f.last, tabsOf(d)[0], "focus stays in the list");
    // Every reaction removed: the list closes, focus goes to the message list.
    upd(plain);
    assert.equal(dialogOf(r.document) === null, true);
    assert.equal(appOf(r.document).inert, false);
    assert.equal(f.last === r.document.querySelector(".messages"), true, "focus to the message list, not body");
    // Deleted for everyone while open: closed too.
    upd({ ...plain, reactions: THREE });
    click(r.document, chipsOf(r.document.body)[0]);
    upd({ ...plain, body: "", deleted: true });
    assert.equal(dialogOf(r.document) === null, true);
    // Switching chat closes it.
    upd({ ...plain, reactions: THREE });
    click(r.document, chipsOf(r.document.body)[0]);
    click(r.document, elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Max") && classesOf(e).includes("conv")));
    assert.equal(dialogOf(r.document) === null, true);
    assert.equal(appOf(r.document).inert, false);
  } finally { f.restore(); r.restore(); }
});

test("the_reactor_list_rows_are_text", () => {
  const r = richChat([rich({ id: "a.5", ts: 5, body: "hi", reactions: THREE })]);
  try {
    click(r.document, chipsOf(r.document.body)[0]);
    const d = dialogOf(r.document);
    assert.deepEqual(rowsOf(d)[3], ["<b>Bea</b>⟨U+202E⟩", HEART]);
    assert.ok(!elements(d).some((e) => e.tagName === "B"));
    const names = byClass(d, "reactor-name");
    assert.ok(names.every((n) => n.getAttribute("dir") === "auto"));
    // The tab order is `tabs`: ❤️, 👍, then 😂.
    assert.deepEqual(tabsOf(d).map((t) => t.textContent), ["All\u2009·\u20095", `${HEART}1`, `${UP}1`, `${JOY}3`]);
  } finally { r.restore(); }
});

test("an_unrelated_update_leaves_the_open_list_and_its_focus_alone", () => {
  const m = rich({ id: "a.5", ts: 5, body: "hi", reactions: THREE });
  const r = richChat([m]);
  const f = trackFocus(r.document);
  try {
    click(r.document, chipsOf(r.document.body)[0]);
    const box = dialogOf(r.document).querySelector(".reactions-box");
    const close = dialogOf(r.document).querySelector(".reactions-close");
    close.focus();
    r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [rich({ id: "a.6", ts: 6, body: "next" })] });
    assert.equal(dialogOf(r.document).querySelector(".reactions-box") === box, true, "not rebuilt");
    assert.equal(f.last === close, true, "focus stays");
    // The image viewer and the media picker do not open over it.
    assert.equal(r.document.querySelectorAll(".viewer, .media-dialog").length, 0);
  } finally { f.restore(); r.restore(); }
});

// ---- reactions, fix round 1 ------------------------------------------------------------------

test("the_plus_n_label_names_at_most_three_hidden_groups", () => {
  const C = (emoji, over = {}) => ({ emoji, count: 1, mine: false, name: "N" + emoji, ...over });
  const chips = [C(HEART, { count: 2, name: undefined }), C(UP), C(JOY, { mine: true, name: undefined }), C(SHAKE, { count: 3, name: undefined }), C("\u{1F62E}"), C("\u{1F622}")];
  for (const c of chips) if (c.name === undefined) delete c.name;
  const r = { chips, by: [], tabs: chips.map((_, i) => i), more: { count: 6, mine: true } };
  const plus = chipsOf(R.renderMessage(rich({ body: "hi", reactions: r }), () => {}))[2];
  assert.equal(spoken(plus), `+6, You reacted with ${JOY}, 3 people reacted with ${SHAKE}, N\u{1F62E} reacted with \u{1F62E}`);
  assert.ok(!spoken(plus).includes("\u{1F622}"), "the fourth hidden group is not named");
  assert.equal(byClass(plus, "reaction-count")[0].textContent, "+6", "shown: only +N");
});

test("every_modal_overlay_is_focusable_so_escape_reaches_it", () => {
  const r = richChat([rich({ id: "a.5", ts: 5, body: "hi", reactions: THREE })]);
  const f = trackFocus(r.document);
  try {
    click(r.document, chipsOf(r.document.body)[1]);
    const d = dialogOf(r.document);
    assert.equal(d.getAttribute("tabindex"), "-1", "a click on a non-focusable part focuses the overlay");
    // Focus on the overlay (after a click on the box or a row): Escape still closes.
    f.last = d;
    const ev = key(r.document, d, "Escape");
    assert.equal(ev.defaultPrevented, true);
    assert.equal(dialogOf(r.document) === null, true);
    assert.equal(f.last === chipsOf(r.document.body)[1], true, "focus back on the chip");
    // Escape from a row inside the box bubbles to it too.
    click(r.document, chipsOf(r.document.body)[0]);
    key(r.document, byClass(dialogOf(r.document), "reactor")[0], "Escape");
    assert.equal(dialogOf(r.document) === null, true);
  } finally { f.restore(); r.restore(); }
  // The media picker's overlay too (same helper); the viewer already was.
  const m = mediaRenderer();
  m.click(elements(m.document.body).find((e) => e.getAttribute?.("aria-label") === "Load media from your history"));
  const md = m.dialog();
  assert.equal(md.getAttribute("tabindex"), "-1");
  key(m.document, md, "Escape");
  assert.equal(m.document.querySelector(".media-dialog") === null, true);
});

/** A reactions chat whose document.activeElement is the last focused element. */
function focusChat(reactions) {
  const r = richChat([rich({ id: "a.5", ts: 5, body: "hi", reactions })]);
  const f = trackFocus(r.document);
  Object.defineProperty(r.document, "activeElement", { configurable: true, get: () => f.last ?? r.document.body });
  return { ...r, f, done: () => { delete r.document.activeElement; f.restore(); r.restore(); } };
}

test("tab_cycles_tab_close_panel_both_ways", () => {
  const r = focusChat(REACTIONS);
  try {
    click(r.document, chipsOf(r.document.body)[0]);
    const d = dialogOf(r.document);
    const [all] = tabsOf(d);
    const close = d.querySelector(".reactions-close");
    const panel = d.querySelector("[role=tabpanel]");
    const tab = (node, shiftKey = false) => {
      const ev = new r.document.defaultView.Event("keydown", { bubbles: true, cancelable: true });
      Object.assign(ev, { key: "Tab", shiftKey });
      node.dispatchEvent(ev);
      assert.equal(ev.defaultPrevented, true);
    };
    assert.equal(r.f.last === all, true);
    tab(all); assert.equal(r.f.last === close, true, "tab -> Close");
    tab(close); assert.equal(r.f.last === panel, true, "Close -> panel");
    tab(panel); assert.equal(r.f.last === all, true, "panel -> tab (wraps)");
    tab(all, true); assert.equal(r.f.last === panel, true, "back: tab -> panel");
    tab(panel, true); assert.equal(r.f.last === close, true, "back: panel -> Close");
    tab(close, true); assert.equal(r.f.last === all, true, "back: Close -> tab");
  } finally { r.done(); }
});

test("an_update_of_the_open_reactions_keeps_focus_on_the_same_control", () => {
  const r = focusChat(REACTIONS);
  const upd = (by) => r.h.apply({ t: "messages", convId: CONV.id, append: true, update: true,
    items: [rich({ id: "a.5", ts: 5, body: "hi", reactions: { ...REACTIONS,
      chips: [{ ...REACTIONS.chips[0], count: 2 + by }, ...REACTIONS.chips.slice(1)],
      by: [...Array.from({ length: by }, () => ({ name: "Z", emoji: HEART, group: 0 })), ...REACTIONS.by] } })] });
  try {
    click(r.document, chipsOf(r.document.body)[0]);
    r.f.last = dialogOf(r.document).querySelector(".reactions-close");
    upd(1);
    assert.equal(r.f.last === dialogOf(r.document).querySelector(".reactions-close"), true, "Close keeps focus");
    r.f.last = dialogOf(r.document).querySelector("[role=tabpanel]");
    upd(2);
    assert.equal(r.f.last === dialogOf(r.document).querySelector("[role=tabpanel]"), true, "the panel keeps focus");
    // A tab other than the selected one (focused by script): that tab keeps it.
    r.f.last = tabsOf(dialogOf(r.document))[3];
    upd(3);
    assert.equal(r.f.last === tabsOf(dialogOf(r.document))[3], true, "the same tab keeps focus");
  } finally { r.done(); }
});

test("lock_and_message_removed_close_the_reactor_list", () => {
  let r = richChat([rich({ id: "a.5", ts: 5, body: "hi", reactions: THREE })]);
  try {
    click(r.document, chipsOf(r.document.body)[0]);
    assert.ok(dialogOf(r.document));
    click(r.document, elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lock")));
    assert.equal(dialogOf(r.document) === null, true, "lock");
    assert.equal(appOf(r.document).inert, false);
  } finally { r.restore(); }
  r = richChat([rich({ id: "a.5", ts: 5, body: "hi", reactions: THREE })]);
  try {
    click(r.document, chipsOf(r.document.body)[0]);
    r.h.apply({ t: "messageRemoved", convId: CONV.id, messageId: "a.5" });
    assert.equal(dialogOf(r.document) === null, true, "messageRemoved");
    assert.equal(appOf(r.document).inert, false);
  } finally { r.restore(); }
});

test("the_dialog_carries_the_reactions_name_not_the_tablist", () => {
  const r = richChat([rich({ id: "a.5", ts: 5, body: "hi", reactions: THREE })]);
  try {
    click(r.document, chipsOf(r.document.body)[0]);
    const dialog = dialogOf(r.document);
    assert.equal(dialog.getAttribute("aria-label"), "Reactions");
    const list = dialog.querySelector("[role=tablist]");
    assert.equal(list.getAttribute("aria-labelledby"), null, "named by the dialog");
    assert.equal(dialog.querySelector(".vh"), null, "no hidden duplicate label");
  } finally { r.restore(); }
});

// ---- send actions: menu, reply bar, reaction picker, edit, delete, mentions (PR 4, Task 5) ----

const DAY = 24 * 60 * 60 * 1000;
const WOW = "\u{1F62E}", SAD = "\u{1F622}", DOWN = "\u{1F44E}", FIRE = "\u{1F525}";
const SIX = [HEART, UP, DOWN, JOY, WOW, SAD];
const GROUP = { id: "g:abc", kind: "group", title: "Team", lastTs: 3, unread: 0, autoKeep: false, sendState: "ok" };
const HA = "0123456789abcdef0123456789abcdef", HB = "fedcba9876543210fedcba9876543210", HC = "00112233445566778899aabbccddeeff";
const OBJ = "\uFFFC";
/** Our own recent message that takes every action (the core's flags). */
const mine = (over = {}) => rich({ id: "me.1", sender: "me", outgoing: true, status: "sent", body: "my text", ts: Date.now() - 60_000,
  canReact: true, canEdit: true, canDelete: true, ...over });
const actionsBtn = (document, id) => {
  const i = [...document.querySelectorAll(".msg")].findIndex((m) => m.textContent.includes(id));
  return i < 0 ? undefined : document.querySelectorAll(".msg")[i].querySelector(".msg-actions");
};
const menuOf = (document) => document.querySelector(".action-menu");
const menuItems = (document) => [...(menuOf(document)?.querySelectorAll("[role=menuitem]") ?? [])];
const pickerOf = (document) => document.querySelector(".react-picker");
const confirmOf = (document) => document.querySelector(".delete-confirm");
const ta = (document) => document.querySelector(".composer textarea");
const typeIn = (document, text) => {
  const t = ta(document);
  t.value = text;
  t.dispatchEvent(new document.defaultView.Event("input", { bubbles: true }));
};
const sentOf = (r, t) => r.sent.filter((a) => a.t === t);
/** The open chat (direct by default, or GROUP) with `items` shown; `sent` cleared. */
function actionChat(items, conv = CONV) {
  const r = rendererWithPort();
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [CONV, CONV2, GROUP] });
  r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(conv.title)));
  r.h.apply({ t: "messages", convId: conv.id, append: true, items: items.map((m) => ({ ...m, convId: conv.id })) });
  return r;
}
/** The menu entries offered for `m` (none: no button). */
function entriesFor(m, conv = CONV) {
  const r = actionChat([m], conv);
  const b = r.document.querySelector(".msg-actions");
  if (!b) return null;
  click(r.document, b);
  return menuItems(r.document).map((i) => i.textContent);
}

test("a_message_has_a_keyboard_reachable_more_actions_button", () => {
  const r = actionChat([rich({ id: "a.1", ts: Date.now(), body: "hello" })]);
  const f = trackFocus(r.document);
  try {
    const b = r.document.querySelector(".msg-actions");
    assert.ok(b, "an actions control");
    assert.equal(b.tagName, "BUTTON");
    assert.equal(b.getAttribute("type"), "button");
    assert.equal(b.getAttribute("aria-label"), "More actions", "icu:messageContextMenuButton");
    assert.equal(b.getAttribute("aria-haspopup"), "menu");
    assert.notEqual(b.getAttribute("tabindex"), "-1", "in the tab order");
    click(r.document, b);
    const menu = menuOf(r.document);
    assert.ok(menu, "the menu opens");
    assert.ok(!appOf(r.document).contains(menu) && appOf(r.document).inert, "a modal over the inert UI");
    assert.equal(menu.querySelector("[role=menu]").getAttribute("aria-label"), "More actions");
    // Desktop's order (MessageContextMenu.dom.tsx): Reply, React.
    assert.deepEqual(menuItems(r.document).map((i) => i.textContent), ["Reply", "React"]);
    assert.ok(menuItems(r.document).every((i) => i.tagName === "BUTTON" && i.getAttribute("type") === "button"));
    assert.equal(f.last, menuItems(r.document)[0], "focus on the first entry");
    key(r.document, menuItems(r.document)[0], "ArrowDown");
    assert.equal(f.last, menuItems(r.document)[1]);
    key(r.document, menuItems(r.document)[1], "ArrowDown");
    assert.equal(f.last, menuItems(r.document)[0], "wraps");
    key(r.document, menuItems(r.document)[0], "End");
    assert.equal(f.last, menuItems(r.document)[1]);
    key(r.document, menuItems(r.document)[1], "Home");
    assert.equal(f.last, menuItems(r.document)[0]);
    const ev = key(r.document, menuItems(r.document)[0], "Escape");
    assert.equal(ev.defaultPrevented, true);
    assert.equal(menuOf(r.document), null, "Escape closes it");
    assert.equal(appOf(r.document).inert, false);
    assert.equal(f.last, r.document.querySelector(".msg-actions"), "focus back on the button");
    // The backdrop closes it too.
    click(r.document, r.document.querySelector(".msg-actions"));
    click(r.document, menuOf(r.document));
    assert.equal(menuOf(r.document), null);
    assert.equal(menuOf(r.document) === null && sentOf(r, "react").length, 0, "nothing sent");
  } finally { f.restore(); }
});

test("our_own_messages_offer_edit_and_delete_only_within_desktops_limits", () => {
  const now = Date.now();
  assert.deepEqual(entriesFor(mine()), ["Reply", "React", "Edit", "Delete"]);
  // The core's flags: no Edit (ten edits, no body, ...) / no delete (Note to Self, ...).
  assert.deepEqual(entriesFor(mine({ canEdit: undefined })), ["Reply", "React", "Delete"]);
  assert.deepEqual(entriesFor(mine({ canDelete: undefined })), ["Reply", "React", "Edit"]);
  // 24 h, by the renderer's clock from the sent time (Desktop: canEditMessage, canDeleteForEveryone).
  assert.deepEqual(entriesFor(mine({ ts: now - DAY - 60_000 })), ["Reply", "React"]);
  assert.deepEqual(entriesFor(mine({ ts: now - DAY + 60_000 })), ["Reply", "React", "Edit", "Delete"]);
  // Reached nobody: no flags, and no reply to our own failed message (canReply).
  assert.equal(entriesFor(mine({ status: "failed", canReact: undefined, canEdit: undefined, canDelete: undefined })), null);
  // A partly delivered group message takes every action, a reply too (Desktop's canReplyOrReact).
  assert.deepEqual(entriesFor(mine({ status: "failed" }), GROUP), ["Reply", "React", "Edit", "Delete"]);
  // Incoming: never edit or delete.
  assert.deepEqual(entriesFor(rich({ id: "a.1", body: "x", ts: now, canEdit: undefined })), ["Reply", "React"]);
  // A tombstone takes nothing; our failed delete offers "Retry Delete for Everyone" within 24 h.
  const tomb = { id: "me.2", sender: "me", outgoing: true, status: "sent", body: "", deleted: true, ts: now - 1000 };
  assert.equal(entriesFor(rich(tomb)), null);
  assert.deepEqual(entriesFor(rich({ ...tomb, deleteFailed: true })), ["Retry Delete for Everyone"]);
  assert.equal(entriesFor(rich({ ...tomb, deleteFailed: true, ts: now - DAY - 60_000 })), null);
  // Our failed edit: "Retry Send" (icu:retrySend) after the others.
  assert.deepEqual(entriesFor(mine({ edited: true, editFailed: true })), ["Reply", "React", "Edit", "Delete", "Retry Send"]);
});

test("a_group_that_may_not_send_offers_only_what_the_core_takes", () => {
  const now = Date.now();
  const r = actionChat([rich({ id: "a.1", body: "x", ts: now, senderName: "Ana" }), mine()], GROUP);
  // Sorted by time: ours (a minute ago) first.
  for (const [state, want] of [["admins-only", [["React", "Delete"], ["React"]]], ["ended", [null, null]],
    ["not-member", [null, null]], ["pending", [null, null]], ["loading", [null, null]]]) {
    r.h.apply({ t: "conversations", items: [{ ...GROUP, sendState: state }] });
    const got = [...r.document.querySelectorAll(".msg")].map((m) => {
      const b = m.querySelector(".msg-actions");
      if (!b) return null;
      click(r.document, b);
      const items = menuItems(r.document).map((i) => i.textContent);
      key(r.document, menuItems(r.document)[0], "Escape");
      return items;
    });
    assert.deepEqual(got, want, state);
  }
});

test("react_shows_desktops_six_defaults_and_toggles_ours", () => {
  const reactions = { chips: [{ emoji: UP, count: 1, mine: true }], by: [{ name: "You", emoji: UP, group: 0 }], tabs: [0] };
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now(), reactions })]);
  const f = trackFocus(r.document);
  try {
    const open = () => {
      click(r.document, r.document.querySelector(".msg-actions"));
      click(r.document, menuItems(r.document).find((i) => i.textContent === "React"));
      return pickerOf(r.document);
    };
    const p = open();
    assert.ok(p, "the picker opens");
    assert.equal(menuOf(r.document), null, "in place of the menu");
    assert.equal(p.getAttribute("role"), "dialog");
    assert.equal(p.getAttribute("aria-label"), "React to Message", "icu:reactToMessage");
    const buttons = [...p.querySelectorAll("button.react-emoji")];
    assert.deepEqual(buttons.map((b) => b.textContent), SIX, "Desktop's six, in order");
    // Ours is selected and says it removes (icu:Reactions--remove).
    assert.deepEqual(buttons.map((b) => b.getAttribute("aria-pressed")), ["false", "true", "false", "false", "false", "false"]);
    assert.equal(buttons[1].getAttribute("aria-label"), "Remove reaction");
    assert.equal(buttons[1].getAttribute("title"), "Remove reaction");
    assert.equal(buttons[0].getAttribute("aria-label"), null, "the emoji itself is the name");
    assert.equal(f.last, buttons[1], "focus on ours");
    key(r.document, buttons[1], "ArrowRight");
    assert.equal(f.last, buttons[2]);
    click(r.document, buttons[3]);
    assert.deepEqual(sentOf(r, "react"), [{ t: "react", convId: CONV.id, msgId: "a.1", emoji: JOY, remove: false }]);
    assert.equal(pickerOf(r.document), null, "closed after a pick");
    assert.equal(f.last, r.document.querySelector(".msg-actions"), "focus back on the button");
    click(r.document, [...open().querySelectorAll("button.react-emoji")][1]);
    assert.deepEqual(sentOf(r, "react").at(-1), { t: "react", convId: CONV.id, msgId: "a.1", emoji: UP, remove: true });
    // Escape closes it without sending (the Send slot is free again: only that).
    const acts = () => r.sent.filter((a) => a.t !== "voiceSlot").length;
    const n = acts();
    key(r.document, open().querySelector("button"), "Escape");
    assert.equal(pickerOf(r.document), null);
    assert.equal(acts(), n);
  } finally { f.restore(); }
});

test("a_current_reaction_outside_the_six_can_be_removed_from_the_picker", () => {
  const reactions = { chips: [{ emoji: FIRE, count: 1, mine: true }], by: [{ name: "You", emoji: FIRE, group: 0 }], tabs: [0] };
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now(), reactions })]);
  click(r.document, r.document.querySelector(".msg-actions"));
  click(r.document, menuItems(r.document).find((i) => i.textContent === "React"));
  const buttons = [...pickerOf(r.document).querySelectorAll("button.react-emoji")];
  assert.equal(buttons.length, 7);
  assert.deepEqual(buttons.slice(0, 6).map((b) => b.getAttribute("aria-pressed")), Array(6).fill("false"));
  assert.equal(buttons[6].textContent, FIRE);
  assert.equal(buttons[6].getAttribute("aria-label"), "Remove reaction");
  click(r.document, buttons[6]);
  assert.deepEqual(sentOf(r, "react"), [{ t: "react", convId: CONV.id, msgId: "a.1", emoji: FIRE, remove: true }]);
});

test("reply_shows_a_bar_with_the_quoted_author_and_excerpt_and_a_close_control", () => {
  const r = actionChat([rich({ id: "a.1", body: "where are you?", ts: Date.now() }), mine({ id: "me.1", body: "home" })]);
  const f = trackFocus(r.document);
  try {
    const reply = (id) => {
      click(r.document, actionsBtn(r.document, id === "a.1" ? "where" : "home"));
      click(r.document, menuItems(r.document).find((i) => i.textContent === "Reply"));
    };
    reply("a.1");
    const bar = r.document.querySelector(".composer .reply-bar");
    assert.ok(bar, "a bar in the composer");
    assert.equal(bar.querySelector(".quote-author").textContent, "Lena", "the chat's title for the other person");
    assert.equal(bar.querySelector(".quote-text").textContent, "where are you?");
    const close = bar.querySelector(".reply-close");
    assert.equal(close.getAttribute("aria-label"), "Close", "icu:close");
    assert.equal(close.getAttribute("type"), "button");
    assert.equal(f.last, ta(r.document), "focus in the composer");
    typeIn(r.document, "on my way");
    key(r.document, ta(r.document), "Enter");
    assert.deepEqual(sentOf(r, "sendText").map(noToken), [{ t: "sendText", convId: CONV.id, text: "on my way", replyTo: "a.1" }]);
    assert.equal(r.document.querySelector(".reply-bar"), null, "gone once sent");
    // Our own message: "You"; Close drops it and nothing is quoted.
    reply("me.1");
    assert.equal(r.document.querySelector(".reply-bar .quote-author").textContent, "You");
    click(r.document, r.document.querySelector(".reply-close"));
    assert.equal(r.document.querySelector(".reply-bar"), null);
    assert.equal(f.last, ta(r.document));
    typeIn(r.document, "plain");
    key(r.document, ta(r.document), "Enter");
    assert.deepEqual(noToken(sentOf(r, "sendText").at(-1)), { t: "sendText", convId: CONV.id, text: "plain" });
    // Escape in the composer drops the reply too.
    reply("a.1");
    key(r.document, ta(r.document), "Escape");
    assert.equal(r.document.querySelector(".reply-bar"), null);
  } finally { f.restore(); }
});

test("the_reply_bar_uses_the_group_sender_and_goes_with_its_message", () => {
  const r = actionChat([rich({ id: "a.1", body: "photo time", ts: Date.now(), senderName: "<b>Ana</b>\u202E" })], GROUP);
  click(r.document, r.document.querySelector(".msg-actions"));
  click(r.document, menuItems(r.document).find((i) => i.textContent === "Reply"));
  const bar = r.document.querySelector(".reply-bar");
  assert.equal(bar.querySelector(".quote-author").textContent, "<b>Ana</b>⟨U+202E⟩", "a name as text");
  assertInert(elements(bar), "reply bar");
  // Deleted for everyone meanwhile: the bar goes (no deleted text stays on screen).
  r.h.apply({ t: "messages", convId: GROUP.id, append: true, update: true,
    items: [rich({ id: "a.1", convId: GROUP.id, body: "", deleted: true, ts: Date.now(), senderName: "<b>Ana</b>\u202E" })] });
  assert.equal(r.document.querySelector(".reply-bar"), null);
});

test("edit_puts_the_text_in_the_composer_with_an_editing_bar", () => {
  const r = actionChat([mine({ body: "teh plan" })]);
  const f = trackFocus(r.document);
  try {
    const edit = () => {
      click(r.document, r.document.querySelector(".msg-actions"));
      click(r.document, menuItems(r.document).find((i) => i.textContent === "Edit"));
    };
    edit();
    assert.equal(ta(r.document).value, "teh plan");
    assert.equal(f.last, ta(r.document));
    const bar = r.document.querySelector(".composer .edit-bar");
    assert.ok(bar);
    assert.equal(bar.querySelector(".edit-title").textContent, "Edit message", "icu:CompositionInput__editing-message");
    const discard = bar.querySelector(".edit-discard");
    assert.equal(discard.getAttribute("aria-label"), "Discard message", "icu:CompositionArea__edit-action--discard");
    const sendBtn = r.document.querySelector(".composer .send");
    assert.equal(sendBtn.getAttribute("aria-label"), "Send edited message", "icu:CompositionArea__edit-action--send");
    assert.equal(r.document.querySelector(".composer .attach").disabled, true, "no attachments in an edit");
    typeIn(r.document, "the plan");
    key(r.document, ta(r.document), "Enter");
    assert.deepEqual(sentOf(r, "edit"), [{ t: "edit", convId: CONV.id, msgId: "me.1", text: "the plan", styles: [] }],
      "an edit always says its styles (plan R7)");
    assert.equal(sentOf(r, "sendText").length, 0);
    // Still editing until the core answers (a refusal keeps the text).
    assert.ok(r.document.querySelector(".edit-bar"));
    key(r.document, ta(r.document), "Enter");
    assert.equal(sentOf(r, "edit").length, 1, "one at a time");
    r.h.apply({ t: "actionDone", action: "edit", convId: CONV.id, msgId: "me.1", status: "sent" });
    assert.equal(r.document.querySelector(".edit-bar"), null);
    assert.equal(ta(r.document).value, "");
    assert.equal(r.document.querySelector(".composer .send").getAttribute("aria-label"), "Send");
    // Discard: the composer is empty again and nothing is sent.
    edit();
    click(r.document, r.document.querySelector(".edit-discard"));
    assert.equal(r.document.querySelector(".edit-bar"), null);
    assert.equal(ta(r.document).value, "");
    edit();
    key(r.document, ta(r.document), "Escape");
    assert.equal(r.document.querySelector(".edit-bar"), null, "Escape discards");
    assert.equal(sentOf(r, "edit").length, 1);
  } finally { f.restore(); }
});

test("delete_asks_with_desktops_confirmation", () => {
  const r = actionChat([mine()]);
  const f = trackFocus(r.document);
  try {
    const ask = () => {
      click(r.document, r.document.querySelector(".msg-actions"));
      click(r.document, menuItems(r.document).find((i) => i.textContent === "Delete"));
      return confirmOf(r.document);
    };
    const d = ask();
    assert.ok(d);
    assert.equal(d.getAttribute("role"), "alertdialog");
    assert.equal(d.getAttribute("aria-modal"), "true");
    assert.ok(appOf(r.document).inert);
    const title = d.querySelector(".delete-title");
    const text = d.querySelector(".delete-text");
    assert.equal(title.textContent, "Delete selected message?", "icu:DeleteMessagesModal--title-2, one message");
    assert.equal(text.textContent, "Who would you like to delete this message for?", "icu:DeleteMessagesModal--description");
    assert.equal(d.getAttribute("aria-labelledby"), title.id);
    assert.equal(d.getAttribute("aria-describedby"), text.id);
    const buttons = [...d.querySelectorAll("button")];
    assert.deepEqual(buttons.map((b) => b.textContent), ["Cancel", "Delete for everyone"]);
    assert.equal(f.last, buttons[0], "focus on Cancel");
    click(r.document, buttons[0]);
    assert.equal(confirmOf(r.document), null);
    assert.equal(sentOf(r, "delete").length, 0);
    assert.equal(f.last, r.document.querySelector(".msg-actions"));
    key(r.document, ask().querySelector("button"), "Escape");
    assert.equal(confirmOf(r.document), null);
    click(r.document, [...ask().querySelectorAll("button")][1]);
    assert.deepEqual(sentOf(r, "delete"), [{ t: "delete", convId: CONV.id, msgId: "me.1" }]);
    assert.equal(confirmOf(r.document), null);
  } finally { f.restore(); }
});

test("a_failed_edit_shows_desktops_button_and_confirmation_and_sends_again", () => {
  const r = actionChat([mine({ id: "me.1", body: "fixed", edited: true, editFailed: true })]);
  const f = trackFocus(r.document);
  try {
    const [edited] = r.document.querySelectorAll(".msg");
    // icu:editFailed in place of the time (MessageMetadata.dom.tsx).
    const b = edited.querySelector(".meta-failed");
    assert.ok(b);
    assert.equal(b.tagName, "BUTTON");
    assert.equal(b.textContent, "Edit failed, click for details");
    assert.ok(!r.document.body.textContent.includes("Not sent"));
    click(r.document, b);
    const d = confirmOf(r.document);
    assert.equal(d.getAttribute("role"), "alertdialog");
    assert.equal(d.querySelector(".delete-text").textContent, "This edit could not be sent. Check your connection and try again",
      "icu:ResendMessageEdit__body");
    assert.deepEqual([...d.querySelectorAll("button")].map((x) => x.textContent), ["Cancel", "Send again"]);
    click(r.document, [...d.querySelectorAll("button")][0]);
    assert.equal(sentOf(r, "retry").length, 0);
    assert.equal(f.last, r.document.querySelector(".meta-failed"), "focus back on the button");
    click(r.document, r.document.querySelector(".meta-failed"));
    click(r.document, [...confirmOf(r.document).querySelectorAll("button")][1]);
    assert.deepEqual(sentOf(r, "retry"), [{ t: "retry", convId: CONV.id, msgId: "me.1" }]);
    // The menu keeps "Retry Send".
    click(r.document, r.document.querySelector(".msg-actions"));
    assert.ok(menuItems(r.document).some((i) => i.textContent === "Retry Send"));
  } finally { f.restore(); }
});

test("a_failed_delete_shows_desktops_button_and_alertdialog_or_just_delete_failed", () => {
  const now = Date.now();
  const tomb = { id: "me.2", sender: "me", outgoing: true, status: "sent", body: "", deleted: true, deleteFailed: true, ts: now - 1000 };
  const r = actionChat([rich(tomb)]);
  const b = r.document.querySelector(".meta-failed");
  assert.equal(b.textContent, "Delete failed, click for details", "icu:deleteFailedClickForDetails");
  click(r.document, b);
  const d = confirmOf(r.document);
  assert.equal(d.getAttribute("role"), "alertdialog");
  const title = d.querySelector(".delete-title");
  assert.equal(title.textContent, "Retry failed delete?", "icu:retryDeleteForEveryone--title");
  assert.ok(classesOf(title).includes("vh"), "screen reader only");
  assert.equal(d.getAttribute("aria-labelledby"), title.id);
  assert.equal(d.querySelector(".delete-text").textContent, "Message failed to delete. Check your connection and try again.");
  assert.deepEqual([...d.querySelectorAll("button")].map((x) => x.textContent), ["Cancel", "Try again"]);
  click(r.document, [...d.querySelectorAll("button")][1]);
  assert.deepEqual(sentOf(r, "retry"), [{ t: "retry", convId: CONV.id, msgId: "me.2" }]);
  // The menu keeps "Retry Delete for Everyone".
  click(r.document, r.document.querySelector(".msg-actions"));
  assert.deepEqual(menuItems(r.document).map((i) => i.textContent), ["Retry Delete for Everyone"]);
  // Past 24 h no retry is possible: just "Delete failed" (icu:deleteFailed), no button.
  const old = actionChat([rich({ ...tomb, ts: now - DAY - 60_000 })]);
  assert.equal(old.document.querySelector(".meta-failed"), null);
  assert.equal(old.document.querySelector(".msg .meta").textContent, "Delete failed");
});

test("action_failures_are_fixed_toasts_never_a_retry_state", async () => {
  const r = actionChat([mine(), rich({ id: "a.1", body: "x", ts: Date.now() })]);
  const toast = () => r.document.querySelector(".toast");
  const fail = async (action, msgId, error) => {
    r.h.apply({ t: "actionFailed", action, convId: CONV.id, msgId, error });
    await new Promise((res) => setTimeout(res, 5));
    return toast().textContent;
  };
  assert.equal(await fail("react", "a.1", "send failed"), "Failed to send reaction. Please try again.", "icu:Reactions--error");
  assert.equal(await fail("delete", "me.1", "send queue full"), "Failed to delete message for everyone. Please retry later.",
    "icu:deleteForEveryoneFailed");
  for (const e of ["too old", "too many edits", "not editable", "not own message", "bad target"]) {
    assert.equal(await fail("edit", "me.1", e), "Edits can only be applied within 24 hours from the time you sent this message.", e);
  }
  assert.equal(await fail("edit", "me.1", "send failed"), "An error has occurred", "icu:Toast--error");
  assert.equal(await fail("edit", "me.1", "group ended"), "This group has ended.");
  // A rate-limited action ("send failed" from the shell) is a toast too: no "Not sent", no retry.
  assert.equal(r.document.querySelector(".edit-failed"), null);
  assert.ok(!r.document.body.textContent.includes("Not sent"));
  // Locked: nothing to say (the lock screen follows); another chat's answer: not shown here.
  r.h.apply({ t: "actionFailed", action: "react", convId: CONV.id, msgId: "a.1", error: "locked" });
  r.h.apply({ t: "actionFailed", action: "react", convId: CONV2.id, msgId: "x.1", error: "send failed" });
  await new Promise((res) => setTimeout(res, 5));
  assert.equal(toast().textContent, "This group has ended.", "unchanged");
});

test("a_delete_that_gave_up_is_announced_once", async () => {
  const now = Date.now();
  const t = { id: "me.2", sender: "me", outgoing: true, status: "sent", body: "", deleted: true, ts: now - 1000 };
  const r = actionChat([rich(t)]);
  r.h.apply({ t: "messages", convId: CONV.id, append: true, update: true, items: [rich({ ...t, deleteFailed: true })] });
  await new Promise((res) => setTimeout(res, 5));
  assert.equal(r.document.querySelector(".toast").textContent, "Failed to delete message for everyone. Please retry later.");
});

test("typing_at_in_a_group_opens_the_member_list_by_keyboard", () => {
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now(), senderName: "Ana" })], GROUP);
  assert.deepEqual(sentOf(r, "members"), [{ t: "members", convId: GROUP.id }], "asked once for the open group");
  const list = () => r.document.querySelector(".mention-list");
  typeIn(r.document, "hi @");
  assert.equal(list(), null, "nothing before the members arrive");
  r.h.apply({ t: "members", convId: GROUP.id, items: [{ handle: HA, name: "Ana" }, { handle: HB, name: "Bo" }, { handle: HC, name: "Émile Zola" }] });
  typeIn(r.document, "hi @");
  const l = list();
  assert.ok(l, "the list opens on @");
  assert.equal(l.getAttribute("role"), "listbox");
  const opts = () => [...list().querySelectorAll("[role=option]")];
  assert.deepEqual(opts().map((o) => o.textContent), ["Ana", "Bo", "Émile Zola"], "names only");
  assert.deepEqual(opts().map((o) => o.getAttribute("aria-selected")), ["true", "false", "false"]);
  assert.equal(ta(r.document).getAttribute("aria-activedescendant"), opts()[0].id);
  assert.equal(ta(r.document).getAttribute("aria-controls"), list().id);
  key(r.document, ta(r.document), "ArrowDown");
  assert.deepEqual(opts().map((o) => o.getAttribute("aria-selected")), ["false", "true", "false"]);
  key(r.document, ta(r.document), "ArrowUp");
  key(r.document, ta(r.document), "ArrowUp");
  assert.deepEqual(opts().map((o) => o.getAttribute("aria-selected")), ["false", "false", "true"], "wraps");
  key(r.document, ta(r.document), "ArrowDown");
  key(r.document, ta(r.document), "ArrowDown");
  const ev = key(r.document, ta(r.document), "Enter");
  assert.equal(ev.defaultPrevented, true);
  assert.equal(ta(r.document).value, "hi @Bo ", "the name goes in, then a space");
  assert.equal(list(), null);
  assert.equal(sentOf(r, "sendText").length, 0, "Enter picked, it did not send");
  // A search: word prefixes, diacritics ignored (Desktop's member search).
  typeIn(r.document, "hi @Bo and @emi");
  assert.deepEqual(opts().map((o) => o.textContent), ["Émile Zola"]);
  typeIn(r.document, "hi @Bo and @zo");
  assert.deepEqual(opts().map((o) => o.textContent), ["Émile Zola"]);
  typeIn(r.document, "hi @Bo and @x");
  assert.equal(list(), null, "no match: closed");
  typeIn(r.document, "hi @Bo and @e");
  key(r.document, ta(r.document), "Tab");
  assert.equal(ta(r.document).value, "hi @Bo and @Émile Zola ");
  typeIn(r.document, "hi @Bo and @Émile Zola !");
  key(r.document, ta(r.document), "Enter");
  assert.deepEqual(sentOf(r, "sendText").map(noToken), [{
    t: "sendText", convId: GROUP.id, text: `hi ${OBJ} and ${OBJ} !`,
    mentions: [{ start: 3, length: 1, member: HB }, { start: 9, length: 1, member: HC }],
  }]);
  // Escape closes the list and leaves the text.
  typeIn(r.document, "@");
  assert.ok(list());
  key(r.document, ta(r.document), "Escape");
  assert.equal(list(), null);
  assert.equal(ta(r.document).value, "@");
  // No handle reaches the DOM.
  assert.ok(![HA, HB, HC].some((h) => r.document.body.toString().includes(h)));
});

test("member_names_in_the_list_are_text_and_a_direct_chat_has_none", () => {
  const r = actionChat([], GROUP);
  r.h.apply({ t: "members", convId: GROUP.id, items: [{ handle: HA, name: "<img src=x onerror=alert(1)>\u202E" }] });
  typeIn(r.document, "@");
  const l = r.document.querySelector(".mention-list");
  assert.equal(l.querySelector("[role=option]").textContent, "<img src=x onerror=alert(1)>⟨U+202E⟩");
  assert.ok(!elements(l).some((e) => e.tagName === "IMG"));
  assertInert(elements(l), "mention list");
  // A failed listing keeps the list; an answer for another chat is ignored.
  r.h.apply({ t: "members", convId: GROUP.id, failed: true });
  r.h.apply({ t: "members", convId: CONV.id, items: [{ handle: HB, name: "Bo" }] });
  typeIn(r.document, "@");
  assert.deepEqual([...r.document.querySelectorAll(".mention-list [role=option]")].map((o) => o.textContent.length > 0), [true]);
  const d = actionChat([]);
  assert.deepEqual(sentOf(d, "members"), [], "no member list in a direct chat");
  typeIn(d.document, "@");
  assert.equal(d.document.querySelector(".mention-list"), null);
});

test("an_edit_keeps_mentions_by_their_place_also_when_names_repeat_or_before_the_members_arrive", () => {
  const body = `hi ${OBJ} and ${OBJ}`;
  const ranges = [{ start: 3, length: 1, kind: "mention", name: "Bo" }, { start: 9, length: 1, kind: "mention", name: "Ana" }];
  // Ana left the group: the core lists only Bo's mention to keep (Desktop makes hers plain text).
  const editRanges = [{ start: 3, length: 1, kind: "mention" }];
  const r = actionChat([mine({ body, ranges, editRanges })], GROUP);
  // No members answer yet, and two members are called Bo: the kept mention needs neither.
  click(r.document, r.document.querySelector(".msg-actions"));
  click(r.document, menuItems(r.document).find((i) => i.textContent === "Edit"));
  assert.equal(ta(r.document).value, "hi @Bo and @Ana");
  typeIn(r.document, "hi @Bo and @Ana!");
  key(r.document, ta(r.document), "Enter");
  assert.deepEqual(sentOf(r, "edit"), [{ t: "edit", convId: GROUP.id, msgId: "me.1", text: `hi ${OBJ} and @Ana!`,
    keep: [{ start: 3, from: 3 }], styles: [] }]);
  assert.ok(![HA, HB].some((h) => r.document.body.toString().includes(h)));
});

test("a_spoiler_follows_an_edit_and_only_a_toggle_off_uncovers_it", async () => {
  const ranges = [{ start: 4, length: 6, kind: "spoiler" }];
  const editRanges = [{ start: 0, length: 3, kind: "bold" }, { start: 4, length: 6, kind: "spoiler" }];
  const r = actionChat([mine({ body: "teh secret plan", ranges, editRanges })]);
  const openEdit = () => {
    click(r.document, r.document.querySelector(".msg-actions"));
    click(r.document, menuItems(r.document).find((i) => i.textContent === "Edit"));
  };
  const done = () => r.h.apply({ t: "actionDone", action: "edit", convId: CONV.id, msgId: "me.1", status: "sent" });
  openEdit();
  assert.equal(ta(r.document).value, "teh secret plan", "the spoiler's text, ours to edit");
  // A change after both runs: they go along unchanged.
  typeIn(r.document, "teh secret plans");
  key(r.document, ta(r.document), "Enter");
  assert.deepEqual(sentOf(r, "edit"), [{ t: "edit", convId: CONV.id, msgId: "me.1", text: "teh secret plans",
    styles: [{ start: 0, length: 3, style: "bold" }, { start: 4, length: 6, style: "spoiler" }] }]);
  done();
  // A change inside the spoiler: it covers the changed text too.
  openEdit();
  typeIn(r.document, "teh sekret plan");
  key(r.document, ta(r.document), "Enter");
  assert.deepEqual(sentOf(r, "edit")[1].styles, [{ start: 0, length: 3, style: "bold" }, { start: 4, length: 6, style: "spoiler" }]);
  done();
  // The hidden word deleted and typed again elsewhere, one key at a time: refused with the toast
  // (the content check), the text stays.
  openEdit();
  typeIn(r.document, "teh  plan");
  for (const end of [" ", " s", " se", " sec", " secr", " secre", " secret"]) typeIn(r.document, "teh  plan" + end);
  key(r.document, ta(r.document), "Enter");
  await new Promise((res) => setTimeout(res, 5));
  assert.equal(sentOf(r, "edit").length, 2, "not sent");
  assert.equal(r.document.querySelector(".toast").textContent, "An error has occurred");
  assert.ok(r.document.querySelector(".edit-bar"), "still editing");
  assert.equal(ta(r.document).value, "teh  plan secret");
  click(r.document, r.document.querySelector(".edit-discard"));
  // The user's Spoiler toggle-off: sent without it (the core leaves the spoilers to us, R7).
  openEdit();
  const t = ta(r.document);
  t.selectionStart = 4;
  t.selectionEnd = 10;
  assert.equal(r.h.formatSelection("spoiler"), true);
  key(r.document, t, "Enter");
  assert.deepEqual(sentOf(r, "edit")[2], { t: "edit", convId: CONV.id, msgId: "me.1", text: "teh secret plan",
    styles: [{ start: 0, length: 3, style: "bold" }] });
});

test("an_unchanged_edit_sends_nothing", () => {
  const editRanges = [{ start: 4, length: 6, kind: "spoiler" }];
  const r = actionChat([mine({ body: "teh secret plan", ranges: [{ start: 4, length: 6, kind: "spoiler" }], editRanges })]);
  click(r.document, r.document.querySelector(".msg-actions"));
  click(r.document, menuItems(r.document).find((i) => i.textContent === "Edit"));
  key(r.document, ta(r.document), "Enter");
  typeIn(r.document, "teh secret plan  ");
  key(r.document, ta(r.document), "Enter");
  assert.equal(sentOf(r, "edit").length, 0, "Desktop: not dirty (trimEnd, same ranges)");
  assert.ok(r.document.querySelector(".edit-bar"), "still editing");
});

test("a_refused_edit_keeps_its_text", async () => {
  const r = actionChat([mine({ body: "plan" })]);
  click(r.document, r.document.querySelector(".msg-actions"));
  click(r.document, menuItems(r.document).find((i) => i.textContent === "Edit"));
  typeIn(r.document, "new plan");
  key(r.document, ta(r.document), "Enter");
  r.h.apply({ t: "actionFailed", action: "edit", convId: CONV.id, msgId: "me.1", error: "too old" });
  await new Promise((res) => setTimeout(res, 5));
  assert.equal(r.document.querySelector(".toast").textContent, "Edits can only be applied within 24 hours from the time you sent this message.");
  assert.ok(r.document.querySelector(".edit-bar"));
  assert.equal(ta(r.document).value, "new plan");
  // It can be sent again.
  key(r.document, ta(r.document), "Enter");
  assert.equal(sentOf(r, "edit").length, 2);
});

test("note_to_self_edits_have_no_24_hour_window", () => {
  const old = Date.now() - 3 * DAY;
  assert.deepEqual(entriesFor(mine({ ts: old, editAnyTime: true, canDelete: undefined })), ["Reply", "React", "Edit"]);
  assert.deepEqual(entriesFor(mine({ ts: old, canDelete: undefined })), ["Reply", "React"]);
});

test("editing_over_a_draft_asks_desktops_discard_question", () => {
  const r = actionChat([mine({ body: "plan" })]);
  const f = trackFocus(r.document);
  try {
    typeIn(r.document, "my draft");
    const edit = () => {
      click(r.document, r.document.querySelector(".msg-actions"));
      click(r.document, menuItems(r.document).find((i) => i.textContent === "Edit"));
    };
    edit();
    const d = confirmOf(r.document);
    assert.ok(d, "asked first");
    assert.equal(d.querySelector(".delete-title").textContent, "Discard draft?", "icu:DiscardDraftDialog__title");
    assert.equal(d.querySelector(".delete-text").textContent, "This action can't be undone.", "icu:DiscardDraftDialog__description");
    assert.deepEqual([...d.querySelectorAll("button")].map((x) => x.textContent), ["Cancel", "Discard"]);
    click(r.document, [...d.querySelectorAll("button")][0]);
    assert.equal(ta(r.document).value, "my draft", "Cancel keeps the draft");
    assert.equal(r.document.querySelector(".edit-bar"), null);
    edit();
    click(r.document, [...confirmOf(r.document).querySelectorAll("button")][1]);
    assert.equal(ta(r.document).value, "plan", "Discard: the edit starts");
    assert.ok(r.document.querySelector(".edit-bar"));
    assert.equal(f.last, ta(r.document));
  } finally { f.restore(); }
});

test("focus_stays_on_the_same_control_when_messages_rerender", () => {
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now() - 1000 }), mine({ id: "me.1" })]);
  const f = trackFocus(r.document);
  Object.defineProperty(r.document, "activeElement", { get: () => f.last, configurable: true });
  try {
    // Sorted by time: ours (a minute ago) is the first message.
    const second = () => r.document.querySelectorAll(".msg")[0].querySelector(".msg-actions");
    second().focus();
    const before = second();
    // A message arrives: the list is rebuilt, focus goes to the new node of the same control.
    r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [rich({ id: "a.2", body: "new", ts: Date.now() })] });
    assert.ok(second() !== before, "rebuilt");
    assert.ok(f.last === second(), "the same control of the same message");
    // After an action (the delete's tombstone has no actions): the message list gets it.
    r.h.apply({ t: "messages", convId: CONV.id, append: true, update: true,
      items: [rich({ id: "me.1", sender: "me", outgoing: true, status: "sent", body: "", deleted: true, ts: Date.now() - 60_000 })] });
    assert.ok(f.last === r.document.querySelector(".messages"), "the message list");
  } finally { f.restore(); delete r.document.activeElement; }
});

test("a_lapsed_actions_button_goes_when_clicked", async () => {
  const r = actionChat([mine({ ts: Date.now() - DAY + 40, canReact: undefined, canEdit: undefined })], { ...GROUP });
  r.h.apply({ t: "conversations", items: [{ ...GROUP, sendState: "admins-only" }] });
  assert.ok(r.document.querySelector(".msg-actions"), "Delete is still offered");
  await new Promise((res) => setTimeout(res, 80));
  click(r.document, r.document.querySelector(".msg-actions"));
  assert.equal(menuOf(r.document), null);
  assert.equal(r.document.querySelector(".msg-actions"), null, "hidden: nothing is left to offer");
});

test("the_member_list_follows_caret_moves_by_keyboard", () => {
  const r = actionChat([], GROUP);
  r.h.apply({ t: "members", convId: GROUP.id, items: [{ handle: HA, name: "Ana" }] });
  typeIn(r.document, "hi @a");
  assert.ok(r.document.querySelector(".mention-list"));
  const t = ta(r.document);
  t.selectionStart = 2;
  t.dispatchEvent(Object.assign(new r.document.defaultView.Event("keyup", { bubbles: true }), { key: "ArrowLeft" }));
  assert.equal(r.document.querySelector(".mention-list"), null, "the caret left the mention");
  t.selectionStart = 5;
  t.dispatchEvent(Object.assign(new r.document.defaultView.Event("keyup", { bubbles: true }), { key: "End" }));
  assert.ok(r.document.querySelector(".mention-list"), "back at the mention");
  // Escape closes it, and a caret move alone does not bring it back.
  key(r.document, t, "Escape");
  t.dispatchEvent(Object.assign(new r.document.defaultView.Event("keyup", { bubbles: true }), { key: "Escape" }));
  assert.equal(r.document.querySelector(".mention-list"), null);
});

test("reply_edit_menus_and_the_member_list_go_on_chat_switch_and_lock", () => {
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now() })]);
  click(r.document, r.document.querySelector(".msg-actions"));
  click(r.document, menuItems(r.document).find((i) => i.textContent === "Reply"));
  assert.ok(r.document.querySelector(".reply-bar"));
  r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Max")));
  assert.equal(r.document.querySelector(".reply-bar"), null, "chat switch");
  r.h.apply({ t: "messages", convId: CONV2.id, append: true, items: [rich({ id: "b.1", convId: CONV2.id, body: "y", ts: Date.now() })] });
  click(r.document, r.document.querySelector(".msg-actions"));
  assert.ok(menuOf(r.document));
  click(r.document, elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lock")));
  assert.equal(menuOf(r.document), null, "lock");
  assert.equal(appOf(r.document).inert, false);
});

test("the_actions_ui_stays_inert_and_id_free", () => {
  const r = actionChat([mine(), rich({ id: "a.1", body: "<script>x</script>", ts: Date.now() })]);
  for (const b of r.document.querySelectorAll(".msg-actions")) {
    click(r.document, b);
    assertInert(elements(menuOf(r.document)), "menu");
    key(r.document, menuItems(r.document)[0], "Escape");
  }
  const html = r.document.body.toString();
  assert.ok(!html.includes("me.1") && !html.includes("a.1"), "no message ids in the DOM");
});

test("an_open_menu_or_picker_closes_when_its_message_is_deleted_or_removed", () => {
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now() })]);
  click(r.document, r.document.querySelector(".msg-actions"));
  click(r.document, menuItems(r.document).find((i) => i.textContent === "React"));
  assert.ok(pickerOf(r.document));
  r.h.apply({ t: "messages", convId: CONV.id, append: true, update: true, items: [rich({ id: "a.1", body: "", deleted: true, ts: Date.now() })] });
  assert.equal(pickerOf(r.document), null, "deleted meanwhile");
  assert.equal(appOf(r.document).inert, false);
  const s = actionChat([mine()]);
  click(s.document, s.document.querySelector(".msg-actions"));
  s.h.apply({ t: "messageRemoved", convId: CONV.id, messageId: "me.1" });
  assert.equal(menuOf(s.document), null, "removed");
  assert.equal(appOf(s.document).inert, false);
});

test("a_failed_edit_shows_its_button_even_when_the_chat_may_not_send", () => {
  const r = actionChat([mine({ id: "me.1", body: "fixed", edited: true, editFailed: true })], GROUP);
  r.h.apply({ t: "conversations", items: [{ ...GROUP, sendState: "ended" }] });
  const b = r.document.querySelector(".meta-failed");
  assert.ok(b, "Desktop shows icu:editFailed whenever the edit failed");
  click(r.document, b);
  click(r.document, [...confirmOf(r.document).querySelectorAll("button")][1]);
  // The core checks the retry (a refusal comes back as a toast).
  assert.deepEqual(sentOf(r, "retry"), [{ t: "retry", convId: GROUP.id, msgId: "me.1" }]);
});

// ---- loading indicators (startup-speed Task 2) --------------------------------------
const LOADING = "Loading...";
const CONNECTING = "Connecting...";
/** Shown progressbars below `node` (one inside a hidden element is not in the accessibility tree). */
const bars = (node) => elements(node).filter((e) => {
  if (e.getAttribute("role") !== "progressbar") return false;
  for (let n = e; n; n = n.parentNode) if (n.hidden === true) return false;
  return true;
});
const listOf = (document) => document.querySelector("nav.list");
const statusOf = (node) => elements(node).filter((e) => e.getAttribute("role") === "status");
const msg = (over = {}) => ({ ...msgWith([], "m0", CONV.id), body: "hi", ...over });

/** Live regions the element is in (itself included): role status/alert or aria-live. */
function liveRegions(e) {
  let n = 0;
  for (let x = e; x && x.getAttribute; x = x.parentNode) {
    const al = x.getAttribute("aria-live");
    if (al === "off") continue; // an explicit off overrides the role's implicit politeness
    if (["status", "alert"].includes(x.getAttribute("role")) || al !== null) n++;
  }
  return n;
}

/**
 * The one loading indicator below `node`: its text. The bar is indeterminate (no
 * aria-valuenow) and named by the visible text through aria-labelledby (said once, not twice),
 * and sits in exactly `live` polite live regions (1: its own, or the messages section's).
 */
function indicator(node, live = 1) {
  const b = bars(node);
  assert.equal(b.length, 1, "one progressbar");
  assert.equal(b[0].hasAttribute("aria-valuenow"), false);
  assert.equal(b[0].hasAttribute("aria-label"), false, "named by its text, not a second copy");
  const label = b[0].ownerDocument.getElementById(b[0].getAttribute("aria-labelledby"));
  assert.ok(label && node.contains(label), "labelled by the visible text");
  assert.equal(liveRegions(b[0]), live, "live regions");
  for (let x = b[0]; x && x.getAttribute; x = x.parentNode) assert.notEqual(x.getAttribute("aria-live"), "assertive");
  return label.textContent;
}

test("startup_shows_loading_until_core_ready", () => {
  const { h, document } = renderer();
  // The shell has not reported a screen yet: the worker is still loading the core.
  assert.equal(indicator(document.body), LOADING);
  h.apply({ t: "release", version: 3, channel: "release", signer: SIG });
  h.apply({ t: "theme", mode: "light" });
  assert.equal(indicator(document.body), LOADING, "still loading");
  h.apply({ t: "screen", screen: "pair" });
  assert.equal(bars(document.body).length, 0);
  assert.ok(!text(document).includes(LOADING));
});

test("compile_step_shows_indeterminate_loading", () => {
  const { document } = renderer();
  const [bar] = bars(document.body);
  assert.match(bar.className, /\bindeterminate\b/);
  assert.equal(bar.hasAttribute("aria-valuenow"), false);
  // Built from fixed text only: no ids, URLs or numbers.
  assert.equal(document.querySelector(".startup").textContent, LOADING);
});

test("connecting_shown_until_online", () => {
  const { h, document } = renderer();
  h.apply({ t: "screen", screen: "chats" });
  assert.equal(indicator(listOf(document).parentNode.querySelector(".list-status")), CONNECTING);
  assert.ok(!text(document).includes("No chats yet."), "no empty list before it loaded");
  // A live update while connecting shows its row; the indicator stays.
  h.apply({ t: "conversations", items: [CONV] });
  assert.ok(listOf(document).textContent.includes("Lena"));
  assert.equal(indicator(document.querySelector(".list-status")), CONNECTING);
  // Never online: it keeps saying "Connecting...", never "Loading...".
  assert.ok(!text(document).includes(LOADING));
  h.apply({ t: "connection", state: "online" });
  assert.equal(indicator(document.querySelector(".list-status")), LOADING);
  h.apply({ t: "conversations", items: [CONV, CONV2], complete: true });
  assert.equal(bars(document.body).length, 0);
  assert.ok(!text(document).includes(LOADING) && !text(document).includes(CONNECTING));
  // A later reconnect does not hide a loaded list behind an indicator.
  h.apply({ t: "connection", state: "connecting" });
  assert.equal(bars(document.body).length, 0);
  // Offline: the worker loads the stored list anyway, so "Loading..." (not "Connecting...").
  const o = renderer();
  o.h.apply({ t: "screen", screen: "chats" });
  o.h.apply({ t: "connection", state: "offline" });
  assert.equal(indicator(o.document.querySelector(".list-status")), LOADING);
});

test("chat_list_shows_loading_until_first_list", () => {
  const { h, document } = renderer();
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "connection", state: "online" });
  assert.equal(indicator(document.querySelector(".list-status")), LOADING);
  assert.ok(!listOf(document).textContent.includes("No chats yet."));
  h.apply({ t: "conversations", items: [], complete: true });
  assert.equal(bars(document.body).length, 0);
  assert.ok(listOf(document).textContent.includes("No chats yet."));
  assert.equal(document.querySelector(".list-status").hidden, true);
  // A core error is not the list (the worker ends a failed load with an empty complete list).
  const f = renderer();
  f.h.apply({ t: "screen", screen: "chats" });
  f.h.apply({ t: "connection", state: "offline" });
  f.h.apply({ t: "error", where: "core", code: "failed", message: "could not connect" });
  assert.equal(indicator(f.document.querySelector(".list-status")), LOADING);
});

test("messages_show_loading_until_first_page", () => {
  const { h, document, sent, click } = rendererWithPort();
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "connection", state: "online" });
  h.apply({ t: "conversations", items: [CONV, CONV2], complete: true });
  const row = (name) => elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(name));
  click(row("Lena"));
  assert.ok(sent.some((a) => a.t === "openConversation" && a.id === CONV.id));
  const pane = () => document.querySelector("main.pane");
  assert.equal(indicator(pane()), LOADING);
  // A live message before the page is shown, but the chat is still loading.
  h.apply({ t: "messages", convId: CONV.id, items: [msg({ id: "live", body: "early" })], append: true });
  assert.ok(pane().textContent.includes("early"));
  assert.equal(indicator(pane()), LOADING);
  // Its first page, empty here: the indicator goes.
  h.apply({ t: "messages", convId: CONV.id, items: [], append: true, first: true });
  assert.equal(bars(pane()).length, 0);
  assert.ok(!pane().textContent.includes(LOADING));
  // Another chat: loading again; a late page of the chat left behind changes nothing.
  click(row("Max"));
  assert.equal(indicator(pane()), LOADING);
  h.apply({ t: "messages", convId: CONV.id, items: [msg({ id: "late" })], append: true, first: true });
  assert.equal(indicator(pane()), LOADING);
  // An update is not the page.
  h.apply({ t: "messages", convId: CONV2.id, items: [msg({ id: "u", convId: CONV2.id })], append: true, update: true });
  assert.equal(indicator(pane()), LOADING);
  h.apply({ t: "messages", convId: CONV2.id, items: [msg({ id: "m1", convId: CONV2.id, body: "hello" })], append: true, first: true });
  assert.equal(bars(pane()).length, 0);
  assert.ok(pane().textContent.includes("hello"));
  // A failed open: the worker's empty page, then its error, which stays shown.
  click(row("Lena"));
  assert.equal(indicator(pane()), LOADING);
  h.apply({ t: "messages", convId: CONV.id, items: [], append: true, first: true });
  h.apply({ t: "error", where: "core", code: "failed", message: "could not load" });
  assert.equal(bars(pane()).length, 0);
  assert.ok(pane().textContent.includes("could not load"));
});

test("indicators_clear_on_lock", () => {
  const { h, document, click } = rendererWithPort();
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [CONV] });
  click(elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lena")));
  assert.equal(bars(document.body).length, 2, "list and messages loading");
  const ids = bars(document.body).map((b) => b.getAttribute("aria-labelledby"));
  assert.notEqual(ids[0], ids[1], "each bar names its own label");
  click(elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent === "Lock"));
  h.apply({ t: "screen", screen: "pair" });
  assert.equal(bars(document.body).length, 0);
  assert.ok(!text(document).includes(LOADING) && !text(document).includes(CONNECTING));
  // The next unlock starts over: connecting, no list or chat of the earlier session.
  h.apply({ t: "screen", screen: "chats" });
  assert.equal(indicator(document.querySelector(".list-status")), CONNECTING);
  assert.ok(!listOf(document).textContent.includes("Lena"));
  assert.equal(document.querySelector("main.pane").textContent, "Select a chat to start messaging.");
  // On wipe (the shell retires this renderer) nothing is left loading either.
  h.apply({ t: "conversations", items: [CONV] });
  click(elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lena")));
  assert.equal(bars(document.body).length, 2);
  h.apply({ t: "wipe" });
  assert.equal(bars(document.body).length, 0);
  assert.ok(!text(document).includes(LOADING) && !text(document).includes(CONNECTING));
  // Also while still starting up.
  const s = renderer();
  s.h.apply({ t: "wipe" });
  assert.equal(bars(s.document.body).length, 0);
  assert.ok(!text(s.document).includes(LOADING));
});

test("core_load_failure_ends_startup_loading", () => {
  // The worker could not load the core (init() rejected, or the script failed): there is no
  // screen, so the startup indicator gives way to the error.
  const { h, document } = renderer();
  h.apply({ t: "error", where: "core", code: "failed", message: "could not load the core: bad wasm" });
  assert.equal(bars(document.body).length, 0);
  assert.ok(!text(document).includes(LOADING));
  const note = document.querySelector(".note.err");
  assert.ok(note, "the error note");
  assert.equal(note.getAttribute("role"), "alert");
  assert.equal(note.textContent, "Error: could not load the core: bad wasm");
  // Shown as text only.
  const x = renderer();
  x.h.apply({ t: "error", where: "core", code: "failed", message: "<img src=x onerror=alert(1)>" });
  assert.deepEqual(elements(x.document.querySelector(".note.err")).map((e) => e.tagName).filter((t) => t === "IMG"), []);
  // Other errors before a screen are not a failed start (they are dropped, as before).
  const y = renderer();
  y.h.apply({ t: "error", where: "send", code: "failed", message: "x" });
  assert.equal(bars(y.document.body).length, 1);
});

test("the_list_line_is_the_one_live_region_while_the_list_loads", () => {
  // "Connecting..." -> "Loading..." is announced by the list line alone: the connection pill
  // is silenced (aria-live off) until the list has loaded, then announces reconnects again.
  const { h, document } = renderer();
  h.apply({ t: "screen", screen: "chats" });
  const line = document.querySelector(".list-status");
  const pill = document.querySelector(".pill");
  assert.equal(line.getAttribute("role"), "status");
  assert.equal(pill.getAttribute("aria-live"), "off");
  h.apply({ t: "connection", state: "online" });
  assert.equal(indicator(line), LOADING);
  assert.equal(liveRegions(line), 1);
  assert.equal(liveRegions(pill), 0, "the pill's change is not announced as well");
  h.apply({ t: "conversations", items: [], complete: true });
  assert.equal(pill.hasAttribute("aria-live"), false, "the pill announces again");
  assert.equal(pill.getAttribute("role"), "status");
  // The next unlock silences it again.
  h.apply({ t: "screen", screen: "pair" });
  h.apply({ t: "screen", screen: "chats" });
  assert.equal(document.querySelector(".pill").getAttribute("aria-live"), "off");
});

test("a_core_failure_after_start_is_shown_on_any_screen", () => {
  // The shell's coreFailed (a worker error mid-session): Desktop's general error, as an alert,
  // with or without an open chat; nothing else changes.
  for (const open of [false, true]) {
    const { h, document, click } = rendererWithPort();
    h.apply({ t: "screen", screen: "chats" });
    h.apply({ t: "conversations", items: [CONV], complete: true });
    if (open) click(elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lena")));
    h.apply({ t: "coreFailed" });
    const alerts = elements(document.body).filter((e) => e.getAttribute("role") === "alert" && e.textContent === "An error has occurred");
    assert.equal(alerts.length, 1, `open: ${open}`);
    assert.ok(listOf(document).textContent.includes("Lena"), "the list stays");
    h.apply({ t: "coreFailed" });
    assert.equal(elements(document.body).filter((e) => e.textContent === "An error has occurred" && e.getAttribute("role") === "alert").length, 1, "said once");
  }
  const p = renderer();
  p.h.apply({ t: "screen", screen: "pair" });
  p.h.apply({ t: "coreFailed" });
  assert.ok(text(p.document).includes("An error has occurred"));
  // A new screen starts clean.
  p.h.apply({ t: "screen", screen: "pair" });
  assert.ok(!text(p.document).includes("An error has occurred"));
});

test("core_load_error_gives_way_to_a_late_screen", () => {
  const { h, document } = renderer();
  h.apply({ t: "error", where: "core", code: "failed", message: "could not load the core" });
  h.apply({ t: "screen", screen: "pair" });
  assert.equal(document.querySelector(".note.err"), null);
});

test("the_core_failure_alert_is_a_full_width_bar_above_the_panes", () => {
  const { h, document } = renderer();
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "coreFailed" });
  const note = document.querySelector(".core-failed");
  assert.ok(note, "shown");
  // Booleans only: an assertion message with DOM nodes would print the whole document.
  assert.ok(note.parentNode === document.body, "outside the .app flex row");
  assert.ok(note.nextSibling === document.querySelector(".app"), "right above the panes");
  h.apply({ t: "screen", screen: "pair" });
  assert.ok(document.querySelector(".core-failed") === null, "a new screen starts clean");
});

test("the_pill_says_what_it_missed_once_when_it_is_heard_again", () => {
  const { document } = installDom();
  const ticks = [];
  const win = { parent: {}, addEventListener() {}, setTimeout: (f) => { ticks.push(f); return ticks.length; }, clearTimeout() {} };
  const h = M.startRenderer(win, document);
  h.apply({ t: "screen", screen: "chats" });
  const pill = () => document.querySelector(".pill");
  h.apply({ t: "connection", state: "online" }); // changed while silenced
  const online = pill().textContent;
  h.apply({ t: "conversations", items: [], complete: true });
  assert.equal(pill().hasAttribute("aria-live"), false);
  assert.equal(pill().textContent, "", "emptied first ...");
  for (const f of ticks.splice(0)) f();
  assert.equal(pill().textContent, online, "... and filled on the next tick: announced once");
  // Unchanged while silenced: nothing is said again.
  const q = installDom();
  const t2 = [];
  const h2 = M.startRenderer({ parent: {}, addEventListener() {}, setTimeout: (f) => { t2.push(f); return 1; }, clearTimeout() {} }, q.document);
  h2.apply({ t: "screen", screen: "chats" });
  const before = q.document.querySelector(".pill").textContent;
  h2.apply({ t: "conversations", items: [], complete: true });
  assert.equal(q.document.querySelector(".pill").textContent, before);
  assert.equal(t2.length, 0);
});

// ---- startup-speed Task 3: pending outgoing texts ------------------------------------------
const pendingEls = (document) => [...document.querySelectorAll(".msg.pending")];
const lastText = (r) => sentOf(r, "sendText").at(-1);
const sendNow = (r, text) => {
  typeIn(r.document, text);
  key(r.document, ta(r.document), "Enter");
  return lastText(r);
};
const stored = (a, id, over = {}) => mine({ id, body: a.text, ts: Date.now(), status: "sent", ...over });
const msgTexts = (document) => [...document.querySelectorAll(".msg")].map((m) => m.querySelector(".body")?.textContent);

test("enter_shows_pending_bubble_with_sending", () => {
  const r = actionChat([rich({ id: "a.1", body: "hi", ts: Date.now() - 1000 })]);
  const a = sendNow(r, "hello there");
  assert.match(a.token, /^[0-9a-f]{32}$/, "an opaque random token");
  assert.deepEqual({ ...a, token: undefined }, { t: "sendText", convId: CONV.id, text: "hello there", token: undefined });
  assert.equal(ta(r.document).value, "", "the composer is empty");
  const [p] = pendingEls(r.document);
  assert.ok(p, "shown at once");
  assert.ok(p.classList.contains("out"));
  assert.equal(p.querySelector(".body").textContent, "hello there");
  const meta = p.querySelector(".meta");
  assert.ok(meta.textContent.endsWith("Sending"), "icu:AxoOutgoingStatus.Sending in the status's place: " + meta.textContent);
  assert.equal(p.querySelector("button"), null, "nothing interactive while sending");
  assert.deepEqual(msgTexts(r.document), ["hi", "hello there"], "after the stored messages");
  // A second token for the next send; tokens never reach the DOM.
  const b = sendNow(r, "again");
  assert.notEqual(b.token, a.token);
  assert.ok(![a.token, b.token].some((t) => r.document.body.toString().includes(t)));
  assertInert(elements(p).filter((e) => e !== p), "pending bubble");
});

test("stored_message_replaces_pending", () => {
  const r = actionChat([]);
  const a = sendNow(r, "hello");
  assert.equal(pendingEls(r.document).length, 1, "pending until the core answers");
  // The answer carries the stored message: one render swaps them.
  r.h.apply({ t: "textSendDone", convId: CONV.id, token: a.token, message: stored(a, "me.2") });
  assert.equal(pendingEls(r.document).length, 0);
  assert.deepEqual(msgTexts(r.document), ["hello"], "exactly once");
  assert.ok(r.document.querySelector(".msg .meta").textContent.endsWith("Sent"));
  // A stale or unknown answer changes nothing.
  r.h.apply({ t: "textSendDone", convId: CONV.id, token: a.token });
  r.h.apply({ t: "textSendFailed", convId: CONV.id, token: a.token, code: "failed", message: "send failed" });
  assert.deepEqual(msgTexts(r.document), ["hello"]);
  assert.equal(r.document.body.textContent.includes("Not sent"), false);
});

test("failure_turns_pending_into_not_sent", () => {
  const r = actionChat([]);
  const a = sendNow(r, "hello");
  r.h.apply({ t: "textSendFailed", convId: CONV.id, token: a.token, code: "failed", message: "sending too fast, message dropped" });
  const [p] = pendingEls(r.document);
  assert.ok(p, "the bubble stays");
  assert.equal(p.querySelector(".body").textContent, "hello");
  assert.ok(p.querySelector(".bubble").classList.contains("failed"));
  assert.equal(p.querySelector(".send-status").textContent, "Not sent");
  assert.equal(p.querySelector(".send-error").textContent, "sending too fast, message dropped");
  assert.equal(p.querySelector(".meta").textContent.includes("Sending"), false);
  assert.equal(r.document.querySelector(".note.err"), null, "no separate note");
  // Retry sends the same text again under a new token, back to "Sending".
  const retry = [...p.querySelectorAll("button")].find((b) => b.textContent === "Retry");
  assert.ok(retry);
  click(r.document, retry);
  const b = lastText(r);
  assert.equal(b.text, "hello");
  assert.notEqual(b.token, a.token);
  assert.equal(pendingEls(r.document).length, 1);
  assert.ok(pendingEls(r.document)[0].querySelector(".meta").textContent.endsWith("Sending"));
  // A refusal reads as the chat's fixed text; Remove drops the bubble.
  r.h.apply({ t: "textSendFailed", convId: CONV.id, token: b.token, code: "not-member", message: "" });
  assert.equal(pendingEls(r.document)[0].querySelector(".send-error").textContent, "You're not a member of this group.");
  const remove = [...pendingEls(r.document)[0].querySelectorAll("button")].find((x) => x.textContent === "Remove");
  click(r.document, remove);
  assert.equal(pendingEls(r.document).length, 0);
  assert.equal(sentOf(r, "sendText").length, 2, "Remove sends nothing");
});

test("two_quick_sends_keep_order", () => {
  const r = actionChat([rich({ id: "a.1", body: "first", ts: Date.now() - 5000 })]);
  const one = sendNow(r, "one");
  const two = sendNow(r, "two");
  const three = sendNow(r, "three");
  assert.deepEqual(msgTexts(r.document), ["first", "one", "two", "three"]);
  // "one" is stored and answered.
  r.h.apply({ t: "textSendDone", convId: CONV.id, token: one.token, message: stored(one, "me.10", { ts: Date.now() }) });
  assert.deepEqual(msgTexts(r.document), ["first", "one", "two", "three"]);
  assert.equal(pendingEls(r.document).length, 2);
  // "two" fails while offline, "three" is sent: each keeps its place, none lost or doubled.
  r.h.apply({ t: "textSendFailed", convId: CONV.id, token: two.token, code: "failed", message: "network error" });
  r.h.apply({ t: "textSendDone", convId: CONV.id, token: three.token, message: stored(three, "me.11", { ts: Date.now() + 1 }) });
  assert.deepEqual(msgTexts(r.document), ["first", "one", "three", "two"], "stored ones by time, the failed one after them");
  assert.equal(pendingEls(r.document).length, 1);
  // A core echo of the same stored message again changes nothing.
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [stored(three, "me.11", { ts: Date.now() + 1 })] });
  assert.deepEqual(msgTexts(r.document), ["first", "one", "three", "two"]);
});

test("lock_or_switch_drops_pending", () => {
  const r = actionChat([]);
  const a = sendNow(r, "secret one");
  assert.equal(pendingEls(r.document).length, 1);
  // Switching chats: the bubble and its text go.
  r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Max")));
  assert.equal(pendingEls(r.document).length, 0);
  assert.equal(r.document.body.textContent.includes("secret one"), false);
  r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lena")));
  r.h.apply({ t: "messages", convId: CONV.id, append: true, first: true, items: [] });
  assert.equal(pendingEls(r.document).length, 0, "not back on return");
  // Its failure still says so in that chat (it was not sent), without its text.
  r.h.apply({ t: "textSendFailed", convId: CONV.id, token: a.token, code: "failed", message: "network error" });
  assert.ok(r.document.body.textContent.includes("Message not sent: network error"));
  assert.equal(r.document.body.textContent.includes("secret one"), false);
  // Lock: everything pending goes at once.
  sendNow(r, "secret two");
  assert.equal(pendingEls(r.document).length, 1);
  click(r.document, elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent === "Lock"));
  assert.equal(pendingEls(r.document).length, 0);
  assert.equal(r.document.body.textContent.includes("secret two"), false);
  // And the shell's wipe.
  const r2 = actionChat([]);
  sendNow(r2, "secret three");
  r2.h.apply({ t: "wipe" });
  assert.equal(pendingEls(r2.document).length, 0);
  assert.equal(r2.document.body.textContent.includes("secret three"), false);
});

test("reply_and_mentions_shown_in_pending", () => {
  const r = actionChat([rich({ id: "a.1", body: "where are you?", ts: Date.now() - 1000, senderName: "Ana" })], GROUP);
  r.h.apply({ t: "members", convId: GROUP.id, items: [{ handle: HA, name: "Ana" }, { handle: HB, name: "Bo" }] });
  click(r.document, r.document.querySelector(".msg-actions"));
  click(r.document, menuItems(r.document).find((i) => i.textContent === "Reply"));
  typeIn(r.document, "hi @");
  key(r.document, ta(r.document), "ArrowDown");
  key(r.document, ta(r.document), "Enter");
  typeIn(r.document, "hi @Bo !");
  key(r.document, ta(r.document), "Enter");
  const a = lastText(r);
  assert.equal(a.replyTo, "a.1");
  assert.deepEqual(a.mentions, [{ start: 3, length: 1, member: HB }]);
  const [p] = pendingEls(r.document);
  assert.ok(p);
  assert.equal(p.querySelector(".quote-author").textContent, "Ana");
  assert.equal(p.querySelector(".quote-text").textContent, "where are you?");
  assert.equal(p.querySelector(".body .mention").textContent, "@Bo");
  assert.equal(p.querySelector(".body").textContent, "hi @Bo !");
  // The final bubble shows the same.
  r.h.apply({ t: "textSendDone", convId: GROUP.id, token: a.token, message: { ...stored(a, "me.3"), convId: GROUP.id,
    ranges: [{ start: 3, length: 1, kind: "mention", name: "Bo" }],
    quote: { authorName: "Ana", text: "where are you?", state: "normal", targetId: "a.1" } } });
  const fin = [...r.document.querySelectorAll(".msg")].at(-1);
  assert.equal(fin.querySelector(".quote-author").textContent, "Ana");
  assert.equal(fin.querySelector(".body").textContent, "hi @Bo !");
  assert.ok(![HA, HB, a.token].some((h) => r.document.body.toString().includes(h)));
});

test("a_not_sent_text_keeps_focus_across_a_rerender_and_retry_focuses_the_list", () => {
  const r = actionChat([]);
  const f = trackFocus(r.document);
  Object.defineProperty(r.document, "activeElement", { configurable: true, get: () => f.last ?? r.document.body });
  try {
    const a = sendNow(r, "hello");
    r.h.apply({ t: "textSendFailed", convId: CONV.id, token: a.token, code: "failed", message: "network error" });
    const remove = () => [...pendingEls(r.document)[0].querySelectorAll("button")].find((b) => b.textContent === "Remove");
    remove().focus();
    // Another message arrives: the list is rebuilt, focus stays on the same control.
    r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [rich({ id: "a.9", body: "hey", ts: Date.now() })] });
    assert.ok(f.last === remove(), "the same control is focused again");
    // Retry: its buttons go, focus goes to the list.
    click(r.document, [...pendingEls(r.document)[0].querySelectorAll("button")].find((b) => b.textContent === "Retry"));
    assert.ok(f.last === r.document.querySelector(".messages"), "the list");
  } finally { delete r.document.activeElement; f.restore(); }
});

test("the_stored_message_and_its_pending_bubble_are_never_shown_together", () => {
  const r = actionChat([]);
  // Every render of the list is checked: "hello" never shows twice.
  const counts = [];
  const section = r.document.querySelector(".messages");
  const orig = section.replaceChildren.bind(section);
  section.replaceChildren = (...nodes) => {
    counts.push(nodes.filter((n) => n.querySelector?.(".body")?.textContent === "hello").length);
    return orig(...nodes);
  };
  const a = sendNow(r, "hello");
  r.h.apply({ t: "textSendDone", convId: CONV.id, token: a.token, message: stored(a, "me.2") });
  assert.deepEqual(msgTexts(r.document), ["hello"], "swapped in the answer's render");
  assert.equal(pendingEls(r.document).length, 0);
  // Its core event, posted again later, changes nothing.
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [stored(a, "me.2")] });
  assert.ok(counts.length >= 2, String(counts));
  assert.ok(counts.every((n) => n <= 1), String(counts));
  assert.deepEqual(msgTexts(r.document), ["hello"]);
});

test("a_retry_after_a_network_failure_shows_one_message", () => {
  const r = actionChat([]);
  const a = sendNow(r, "offline");
  const rec = stored(a, "me.5", { status: "failed", canReact: undefined, canEdit: undefined, canDelete: undefined });
  r.h.apply({ t: "textSendFailed", convId: CONV.id, token: a.token, code: "failed", message: "network error", record: rec });
  assert.equal(pendingEls(r.document).length, 0, "the stored record replaced the bubble");
  assert.deepEqual(msgTexts(r.document), ["offline"]);
  const msgEl = r.document.querySelector(".msg");
  assert.equal(msgEl.querySelector(".send-status").textContent, "Not sent");
  const retry = [...msgEl.querySelectorAll("button")].find((b) => b.textContent === "Retry");
  click(r.document, retry);
  assert.deepEqual(sentOf(r, "retryGroupSend"), [{ t: "retryGroupSend", convId: CONV.id, messageId: "me.5" }], "in place");
  assert.equal(sentOf(r, "sendText").length, 1, "no new message");
  // The core sends it again in place: the same message, now sent.
  r.h.apply({ t: "messages", convId: CONV.id, append: false, update: true, items: [{ ...rec, status: "sent" }] });
  r.h.apply({ t: "retryDone", convId: CONV.id, messageId: "me.5" });
  assert.deepEqual(msgTexts(r.document), ["offline"], "exactly one message");
  assert.ok(r.document.querySelector(".msg .meta").textContent.endsWith("Sent"));
  assert.equal(r.document.body.textContent.includes("Not sent"), false);
});

test("two_identical_failed_texts_each_become_their_own_record", () => {
  const r = actionChat([]);
  const a = sendNow(r, "same");
  const b = sendNow(r, "same");
  const rec = (x, id, ts) => stored(x, id, { status: "failed", ts, canReact: undefined, canEdit: undefined, canDelete: undefined });
  r.h.apply({ t: "textSendFailed", convId: CONV.id, token: b.token, code: "failed", message: "network error", record: rec(b, "me.2", Date.now() + 1) });
  assert.equal(pendingEls(r.document).length, 1, "only b's bubble went");
  r.h.apply({ t: "textSendFailed", convId: CONV.id, token: a.token, code: "failed", message: "network error", record: rec(a, "me.1", Date.now()) });
  assert.equal(pendingEls(r.document).length, 0);
  assert.deepEqual(msgTexts(r.document), ["same", "same"], "two messages, none lost or doubled");
  assert.equal([...r.document.querySelectorAll(".msg .send-status")].length, 2);
});

// ---- Task 3 fix round 1 ------------------------------------------------------------------
test("a_full_queue_says_an_error_occurred_and_keeps_the_text", () => {
  const r = actionChat([]);
  for (let i = 0; i < P.LIMITS.pendingTexts; i++) sendNow(r, "m" + i);
  const n = sentOf(r, "sendText").length;
  typeIn(r.document, "one too many");
  key(r.document, ta(r.document), "Enter");
  assert.equal(sentOf(r, "sendText").length, n, "not sent");
  assert.equal(ta(r.document).value, "one too many", "the text stays");
  assert.equal(r.document.querySelector(".toast").textContent, "An error has occurred", "icu:Toast--error");
});

test("a_record_shown_already_drops_the_pending_bubble", () => {
  const r = actionChat([]);
  const a = sendNow(r, "x");
  // The hold overflowed: the record came as the core's event first.
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [stored(a, "me.7", { status: "failed", canReact: undefined, canEdit: undefined, canDelete: undefined })] });
  r.h.apply({ t: "textSendFailed", convId: CONV.id, token: a.token, code: "failed", message: "network error", recordShown: true });
  assert.equal(pendingEls(r.document).length, 0);
  assert.deepEqual(msgTexts(r.document), ["x"], "one message");
  assert.equal(r.document.querySelector(".note.err"), null);
});

test("a_failed_group_text_becomes_its_stored_record_with_not_delivered_and_retry", () => {
  const r = actionChat([], GROUP);
  const a = sendNow(r, "team");
  const rec = { ...stored(a, "me.8", { status: "failed", canReact: undefined, canEdit: undefined, canDelete: undefined }), convId: GROUP.id,
    notDelivered: 2, notDeliveredNames: ["Ana", "Bo"] };
  r.h.apply({ t: "textSendFailed", convId: GROUP.id, token: a.token, code: "failed", message: "network error", record: rec });
  assert.equal(pendingEls(r.document).length, 0);
  assert.deepEqual(msgTexts(r.document), ["team"]);
  assert.ok(r.document.body.textContent.includes("Not delivered to 2"));
  const retry = [...r.document.querySelectorAll(".msg button")].find((b) => b.textContent === "Retry");
  click(r.document, retry);
  assert.deepEqual(sentOf(r, "retryGroupSend"), [{ t: "retryGroupSend", convId: GROUP.id, messageId: "me.8" }]);
});

// ---- Task 5: emoji :shortcode completion and picker (facts 6.14) ---------------------------

const SMILE = "\u{1F604}";
const emojiList = (d) => d.querySelector(".emoji-list");
const emojiOpts = (d) => [...(emojiList(d)?.querySelectorAll("[role=option]") ?? [])];
const emojiPicker = (d) => d.querySelector(".emoji-picker");
const emojiButton = (d) => d.querySelector(".composer .emoji-btn");
const sectionTitles = (d) => [...emojiPicker(d).querySelectorAll(".emoji-section-title")].map((t) => t.textContent);
const cellOf = (d, emoji, section) => [...emojiPicker(d).querySelectorAll(section ? `[data-section="${section}"] .emoji-cell` : ".emoji-cell")]
  .find((b) => b.textContent === emoji);
const keyOn = (d, node, k, over = {}) => {
  const ev = new d.defaultView.Event("keydown", { bubbles: true, cancelable: true });
  Object.assign(ev, { key: k, ...over });
  node.dispatchEvent(ev);
  return ev;
};
const typeKey = (d, text) => {
  // ":" typed at the end of `text` (Desktop's ":" key binding): the key comes before the character.
  const t = ta(d);
  t.value = text;
  return keyOn(d, t, ":");
};

test("colon_two_chars_opens_completion", () => {
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now() })]);
  typeIn(r.document, ":s");
  assert.equal(emojiList(r.document), null, "one character: nothing yet");
  typeIn(r.document, ":sm");
  const l = emojiList(r.document);
  assert.ok(l, "two characters: the list");
  assert.equal(l.getAttribute("role"), "listbox");
  const opts = emojiOpts(r.document);
  assert.ok(opts.length > 1 && opts.length <= 10, "at most ten");
  assert.equal(opts[0].textContent, `${SMILE}:smile:`);
  assert.equal(opts[0].querySelector("[aria-hidden=true]").textContent, SMILE, "the emoji is presentation");
  assert.deepEqual(opts.map((o) => o.getAttribute("aria-selected")).slice(0, 2), ["true", "false"]);
  assert.equal(ta(r.document).getAttribute("aria-controls"), l.id);
  assert.equal(ta(r.document).getAttribute("aria-activedescendant"), opts[0].id);
  assert.equal(ta(r.document).getAttribute("aria-autocomplete"), "list");
  key(r.document, ta(r.document), "ArrowDown");
  assert.deepEqual(emojiOpts(r.document).map((o) => o.getAttribute("aria-selected")).slice(0, 2), ["false", "true"]);
  key(r.document, ta(r.document), "ArrowUp");
  key(r.document, ta(r.document), "ArrowUp");
  assert.equal(emojiOpts(r.document).at(-1).getAttribute("aria-selected"), "true", "wraps");
  // Escape closes the list and leaves the text.
  const ev = key(r.document, ta(r.document), "Escape");
  assert.equal(ev.defaultPrevented, true);
  assert.equal(emojiList(r.document), null);
  assert.equal(ta(r.document).getAttribute("aria-activedescendant"), null);
  assert.equal(ta(r.document).value, ":sm");
  // ArrowLeft / ArrowRight close it too (the caret leaves the token).
  typeIn(r.document, ":smi");
  key(r.document, ta(r.document), "ArrowLeft");
  assert.equal(emojiList(r.document), null);
  // Not inside a word.
  typeIn(r.document, "a:sm");
  assert.equal(emojiList(r.document), null);
  // A closed token that is an emoji's name becomes it (a paste, say).
  typeIn(r.document, "hi :smile:");
  assert.equal(ta(r.document).value, `hi ${SMILE}`);
  assert.deepEqual(sentOf(r, "useEmoji").at(-1), { t: "useEmoji", emoji: SMILE });
  // ":" typed after a name: the emoji in place of ":name", the colon is not typed.
  const k = typeKey(r.document, "ok :+1");
  assert.equal(k.defaultPrevented, true);
  assert.equal(ta(r.document).value, "ok \u{1F44D}");
  const k2 = typeKey(r.document, "ok :nosuchname");
  assert.equal(k2.defaultPrevented, false, "not a name: the colon is typed");
  assert.equal(sentOf(r, "sendText").length, 0);
});

test("enter_or_tab_inserts_emoji_and_keeps_mentions", () => {
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now(), senderName: "Ana" })], GROUP);
  r.h.apply({ t: "members", convId: GROUP.id, items: [{ handle: HA, name: "Ana" }] });
  typeIn(r.document, "hi @");
  key(r.document, ta(r.document), "Enter");
  assert.equal(ta(r.document).value, "hi @Ana ");
  typeIn(r.document, "hi @Ana :sm");
  const ev = key(r.document, ta(r.document), "Enter");
  assert.equal(ev.defaultPrevented, true);
  assert.equal(ta(r.document).value, `hi @Ana ${SMILE} `, "the emoji, then a space");
  assert.equal(emojiList(r.document), null);
  assert.equal(sentOf(r, "sendText").length, 0, "Enter picked, it did not send");
  assert.deepEqual(sentOf(r, "useEmoji").at(-1), { t: "useEmoji", emoji: SMILE });
  typeIn(r.document, `hi @Ana ${SMILE} :hear`);
  key(r.document, ta(r.document), "Tab");
  assert.equal(ta(r.document).value, `hi @Ana ${SMILE} \u2764\uFE0F `);
  key(r.document, ta(r.document), "Enter");
  assert.deepEqual(sentOf(r, "sendText").map(noToken), [{
    t: "sendText", convId: GROUP.id, text: `hi ${OBJ} ${SMILE} \u2764\uFE0F `, mentions: [{ start: 3, length: 1, member: HA }],
  }]);
  // A pick from the list by pointer: the same.
  typeIn(r.document, ":sm");
  const o = emojiOpts(r.document)[0];
  click(r.document, o);
  assert.equal(ta(r.document).value, `${SMILE} `);
});

test("picker_search_categories_recents", () => {
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now() })]);
  r.h.apply({ t: "emojiPrefs", skinTone: 0, recents: [FIRE] });
  const f = trackFocus(r.document);
  try {
    const b = emojiButton(r.document);
    assert.ok(b, "the composer's emoji button");
    assert.equal(b.getAttribute("aria-label"), "Add an Emoji", "icu:FunButton__Label--EmojiPicker");
    assert.equal(b.getAttribute("aria-haspopup"), "dialog");
    typeIn(r.document, "ab");
    click(r.document, b);
    const p = emojiPicker(r.document);
    assert.ok(p);
    assert.equal(p.getAttribute("role"), "dialog");
    assert.equal(p.getAttribute("aria-label"), "Add an Emoji", "named by its button");
    const search = p.querySelector("input.emoji-search");
    assert.equal(f.last, search, "focus in the search field");
    assert.equal(p.querySelector(`label[for="${search.id}"]`).textContent, "Search emoji");
    assert.equal(search.getAttribute("placeholder"), "Search emoji");
    const nav = p.querySelector(".emoji-nav");
    assert.equal(nav.getAttribute("role"), "listbox");
    assert.equal(nav.getAttribute("aria-label"), "Emoji Categories");
    assert.deepEqual([...nav.querySelectorAll("[role=option]")].map((o) => o.getAttribute("aria-label")),
      ["Recently Used", "Smileys & People", "Animals & Nature", "Food & Drink", "Activities", "Travel & Places", "Objects", "Symbols", "Flags"]);
    assert.equal(nav.querySelector("[aria-selected=true]").getAttribute("aria-label"), "Recently Used", "recents first when there are some");
    assert.deepEqual(sectionTitles(r.document),
      ["Recently Used", "Smileys & People", "Animals & Nature", "Food & Drink", "Activities", "Travel & Places", "Objects", "Symbols", "Flags"]);
    const grids = [...p.querySelectorAll("[role=grid]")];
    assert.equal(grids.length, 9);
    for (const g of grids) {
      assert.equal(p.querySelector("#" + g.getAttribute("aria-labelledby")).className, "emoji-section-title");
      assert.equal(g.getAttribute("aria-colcount"), "8");
    }
    const cells = [...p.querySelectorAll(".emoji-cell")];
    // Desktop's tab stops: each section's first cell until one is focused, then that one only.
    assert.equal(cells.filter((c) => c.getAttribute("tabindex") === "0").length, 9, "one per section");
    assert.equal(cells[0].getAttribute("tabindex"), "0");
    cells[3].dispatchEvent(new r.document.defaultView.Event("focus"));
    assert.deepEqual(cells.filter((c) => c.getAttribute("tabindex") === "0"), [cells[3]], "the focused one");
    assert.equal(cells[0].textContent, FIRE);
    assert.equal(cells.length, 1 + 1911, "every emoji of the table, and the recents");
    const smiley = cellOf(r.document, "\u{1F600}");
    assert.equal(smiley.getAttribute("aria-label"), "grinning");
    assert.equal(smiley.getAttribute("title"), ":grinning:");
    assert.equal(smiley.closest("[role=gridcell]").getAttribute("aria-colindex"), "1");
    assert.equal(smiley.closest("[role=row]").getAttribute("aria-rowindex"), "1");
    // A click inserts at the caret (here the end) and the picker stays open (Desktop's composer picker).
    click(r.document, cellOf(r.document, FIRE, "Recents"));
    assert.equal(ta(r.document).value, `ab${FIRE}`);
    assert.deepEqual(sentOf(r, "useEmoji").at(-1), { t: "useEmoji", emoji: FIRE });
    assert.ok(emojiPicker(r.document), "still open after a click");
    // Recents do not change while it is open.
    r.h.apply({ t: "emojiPrefs", skinTone: 0, recents: ["\u{1F600}", FIRE] });
    assert.equal(p.querySelectorAll('[data-section="Recents"] .emoji-cell').length, 1);
    // Arrow keys move in the grid: Right, Down (same column, next row), Home / End of the row.
    const first = cellOf(r.document, "\u{1F600}", "SMILIES_AND_PEOPLE");
    keyOn(r.document, first, "ArrowRight");
    assert.equal(f.last.textContent, "\u{1F603}");
    keyOn(r.document, f.last, "ArrowDown");
    const row2 = [...p.querySelectorAll('[data-section="SMILIES_AND_PEOPLE"] [role=row]')][1];
    assert.equal(f.last, row2.querySelectorAll(".emoji-cell")[1]);
    keyOn(r.document, f.last, "End");
    assert.equal(f.last, row2.querySelectorAll(".emoji-cell")[7]);
    keyOn(r.document, f.last, "Home");
    assert.equal(f.last, row2.querySelectorAll(".emoji-cell")[0]);
    keyOn(r.document, first, "ArrowUp");
    assert.equal(f.last, cellOf(r.document, FIRE, "Recents"), "up from the first row: the section before");
    keyOn(r.document, first, "End", { ctrlKey: true });
    assert.equal(f.last, [...p.querySelectorAll(".emoji-cell")].at(-1));
    // Search: one section of results; the bar hides; nothing found says so.
    search.value = "heart";
    search.dispatchEvent(new r.document.defaultView.Event("input"));
    assert.deepEqual(sectionTitles(r.document), ["Search Results"]);
    assert.equal(p.querySelector(".emoji-cell").textContent, "\u2764\uFE0F");
    assert.equal(nav.hidden, true);
    search.value = "zzzqqq";
    search.dispatchEvent(new r.document.defaultView.Event("input"));
    assert.equal(p.querySelector(".emoji-empty").textContent, "No emoji found \u{1F641}");
    search.value = "";
    search.dispatchEvent(new r.document.defaultView.Event("input"));
    // A category from the bar.
    click(r.document, [...nav.querySelectorAll("[role=option]")][8]);
    assert.equal(nav.querySelector("[aria-selected=true]").getAttribute("aria-label"), "Flags");
    // Enter on a cell inserts it and closes the picker (a keyboard pick); focus back in the composer.
    const ev = keyOn(r.document, cellOf(r.document, "\u{1F600}"), "Enter");
    assert.equal(ev.defaultPrevented, true);
    assert.equal(ta(r.document).value, `ab${FIRE}\u{1F600}`, "after the last insertion");
    assert.equal(emojiPicker(r.document), null);
    assert.equal(f.last, ta(r.document));
    // Escape closes it; nothing is inserted; focus back in the composer.
    click(r.document, b);
    keyOn(r.document, emojiPicker(r.document).querySelector("input"), "Escape");
    assert.equal(emojiPicker(r.document), null);
    assert.equal(f.last, ta(r.document));
    assert.equal(ta(r.document).value, `ab${FIRE}\u{1F600}`);
    // Every text in it is a constant; every emoji one of the table.
    assertInert(elements(r.document.body), "emoji picker");
  } finally { f.restore(); }
});

test("skin_tone_applies", () => {
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now() })]);
  r.h.apply({ t: "emojiPrefs", skinTone: null, recents: [] });
  click(r.document, emojiButton(r.document));
  const p = emojiPicker(r.document);
  assert.deepEqual(sectionTitles(r.document)[0], "Smileys & People", "no recents: no section");
  // No default yet: an emoji with skin tones asks for one (Desktop's FunPanelEmojis Cell).
  const up = cellOf(r.document, UP);
  assert.equal(up.getAttribute("aria-description"), "Long press to select skin tone");
  click(r.document, up);
  const pop = p.querySelector(".emoji-tones");
  assert.ok(pop, "the tone list");
  assert.equal(pop.getAttribute("role"), "dialog");
  assert.equal(p.querySelector("#" + pop.getAttribute("aria-labelledby")).textContent, "Select skin tone for \u2068+1\u2069");
  const list = pop.querySelector("[role=listbox]");
  assert.equal(list.getAttribute("aria-label"), "Skin tone");
  const opts = [...list.querySelectorAll("[role=option]")];
  assert.deepEqual(opts.map((o) => o.getAttribute("aria-label")),
    ["None", "Light skin tone", "Medium-light skin tone", "Medium skin tone", "Medium-dark skin tone", "Dark skin tone"]);
  assert.deepEqual(opts.map((o) => o.textContent), [UP, ...["\u{1F3FB}", "\u{1F3FC}", "\u{1F3FD}", "\u{1F3FE}", "\u{1F3FF}"].map((t) => UP + t)]);
  assert.equal(sentOf(r, "useEmoji").length, 0, "nothing picked yet");
  // A click elsewhere in the picker closes the list (Desktop's modal popover); Escape too.
  p.querySelector("input.emoji-search").dispatchEvent(new r.document.defaultView.Event("click", { bubbles: true }));
  assert.ok(p.querySelector(".emoji-tones") === null, "closed by a click elsewhere");
  click(r.document, up);
  keyOn(r.document, p.querySelector(".emoji-tone"), "Escape");
  assert.ok(p.querySelector(".emoji-tones") === null, "closed by Escape");
  assert.ok(emojiPicker(r.document), "Escape closed the list only");
  click(r.document, up);
  click(r.document, p.querySelectorAll(".emoji-tones [role=option]")[3]);
  assert.deepEqual(sentOf(r, "setSkinTone"), [{ t: "setSkinTone", tone: 3 }]);
  assert.equal(ta(r.document).value, `${UP}\u{1F3FD}`);
  assert.deepEqual(sentOf(r, "useEmoji").at(-1), { t: "useEmoji", emoji: `${UP}\u{1F3FD}` });
  assert.equal(emojiPicker(r.document), null, "a tone pick closes the picker");
  // Stored: the picker and the completion use it.
  r.h.apply({ t: "emojiPrefs", skinTone: 3, recents: [UP] });
  click(r.document, emojiButton(r.document));
  assert.ok(cellOf(r.document, `${UP}\u{1F3FD}`, "Recents"), "recents in the tone");
  assert.ok(cellOf(r.document, `${UP}\u{1F3FD}`, "SMILIES_AND_PEOPLE"));
  assert.equal(cellOf(r.document, UP), undefined);
  assert.ok(cellOf(r.document, "\u{1F600}"), "an emoji without tones is itself");
  // The header's button chooses the default (shown with ✋).
  const hb = emojiPicker(r.document).querySelector('[data-section="SMILIES_AND_PEOPLE"] .emoji-tone-button');
  assert.equal(hb.getAttribute("aria-label"), "Change Skin Tone Preference");
  click(r.document, hb);
  const pop2 = emojiPicker(r.document).querySelector(".emoji-tones");
  assert.equal(pop2.querySelector(".emoji-tones-title").textContent, "Choose your default skintone");
  assert.equal(pop2.querySelector("[role=option]").textContent, "\u270B");
  click(r.document, pop2.querySelectorAll("[role=option]")[0]);
  assert.deepEqual(sentOf(r, "setSkinTone").at(-1), { t: "setSkinTone", tone: 0 });
  assert.ok(emojiPicker(r.document), "the default alone keeps the picker open");
  assert.ok(cellOf(r.document, UP, "SMILIES_AND_PEOPLE"), "drawn in the new tone");
  keyOn(r.document, emojiPicker(r.document).querySelector("input"), "Escape");
  // The completion inserts the default tone.
  r.h.apply({ t: "emojiPrefs", skinTone: 5, recents: [UP] });
  typeIn(r.document, ":+1");
  assert.equal(emojiOpts(r.document)[0].textContent, `${UP}\u{1F3FF}:+1:`);
  key(r.document, ta(r.document), "Tab");
  assert.equal(ta(r.document).value, `${UP}\u{1F3FF} `);
});

test("reaction_more_opens_picker_any_table_emoji", () => {
  const reactions = { chips: [{ emoji: JOY, count: 1, mine: false }], by: [{ name: "Bo", emoji: JOY, group: 0 }], tabs: [0] };
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now(), reactions })]);
  r.h.apply({ t: "emojiPrefs", skinTone: 0, recents: [] });
  const open = () => {
    click(r.document, r.document.querySelector(".msg-actions"));
    click(r.document, menuItems(r.document).find((i) => i.textContent === "React"));
    return pickerOf(r.document);
  };
  const p = open();
  const more = p.querySelector("button.react-more");
  assert.ok(more, "Desktop's More after the six");
  assert.equal(more.getAttribute("aria-label"), "More", "icu:Reactions--more");
  assert.equal(more.getAttribute("aria-haspopup"), "dialog");
  key(r.document, [...p.querySelectorAll("button.react-emoji")][5], "ArrowRight");
  click(r.document, more);
  const ep = emojiPicker(r.document);
  assert.ok(ep && pickerOf(r.document).contains(ep), "the emoji picker, in the reaction overlay");
  assert.equal(ep.getAttribute("aria-label"), "More");
  assert.equal(sectionTitles(r.document)[0], "This Message", "the message's reactions first");
  assert.ok(cellOf(r.document, JOY, "ThisMessage"));
  // Escape goes back to the six.
  keyOn(r.document, ep.querySelector("input"), "Escape");
  assert.equal(emojiPicker(r.document), null);
  assert.ok(pickerOf(r.document).querySelector("button.react-more"));
  // Any emoji of the table reacts; a click closes it.
  click(r.document, pickerOf(r.document).querySelector("button.react-more"));
  click(r.document, cellOf(r.document, FIRE));
  assert.deepEqual(sentOf(r, "react"), [{ t: "react", convId: CONV.id, msgId: "a.1", emoji: FIRE, remove: false }]);
  assert.deepEqual(sentOf(r, "useEmoji").at(-1), { t: "useEmoji", emoji: FIRE });
  assert.equal(pickerOf(r.document), null);
  // Ours is not one of the six: its slot shows it to remove, no More (Desktop L118-127).
  const mineFire = { chips: [{ emoji: FIRE, count: 1, mine: true }], by: [{ name: "You", emoji: FIRE, group: 0 }], tabs: [0] };
  r.h.apply({ t: "messages", convId: CONV.id, append: true, update: true, items: [rich({ id: "a.1", body: "x", ts: Date.now(), reactions: mineFire })] });
  assert.equal(open().querySelector("button.react-more"), null);
});

test("recents_persist_in_vault", () => {
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now() })]);
  r.h.apply({ t: "emojiPrefs", skinTone: 2, recents: [FIRE, UP] });
  click(r.document, emojiButton(r.document));
  assert.deepEqual([...emojiPicker(r.document).querySelectorAll('[data-section="Recents"] .emoji-cell')].map((c) => c.textContent),
    [FIRE, `${UP}\u{1F3FC}`]);
  keyOn(r.document, emojiPicker(r.document).querySelector("input"), "Escape");
  // A malformed update changes nothing (direct callers too).
  r.h.apply({ t: "emojiPrefs", skinTone: 9, recents: ["lol"] });
  click(r.document, emojiButton(r.document));
  assert.equal(emojiPicker(r.document).querySelectorAll('[data-section="Recents"] .emoji-cell').length, 2);
  // Lock: the picker goes, and so do the recents (the vault has them, the renderer keeps nothing).
  r.h.apply({ t: "screen", screen: "pair" });
  assert.equal(emojiPicker(r.document), null);
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [CONV] });
  click(r.document, elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(CONV.title)));
  click(r.document, emojiButton(r.document));
  assert.equal(emojiPicker(r.document).querySelector('[data-section="Recents"]'), null);
});

test("picker_page_up_and_down_page_as_desktop", () => {
  // Desktop's GridKeyboardDelegate onPageUp / onPageDown (L158-210) on the offsetTop fallback: a cell
  // not near the viewport's edge first goes to the column's last (first) cell in view; one near
  // it moves a viewport; headers count; 25% margin, 20 px scroll paddings.
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now() })]);
  r.h.apply({ t: "emojiPrefs", skinTone: 0, recents: [FIRE] });
  const f = trackFocus(r.document);
  try {
    click(r.document, emojiButton(r.document));
    const p = emojiPicker(r.document);
    const body = p.querySelector(".emoji-body");
    // Layout: each section a 44 px header, then 44 px rows; 12 px between sections.
    let y = 0;
    for (const sec of p.querySelectorAll(".emoji-section")) {
      y += 44;
      for (const row of sec.querySelectorAll("[role=row]")) {
        const top = y;
        Object.defineProperty(row, "offsetTop", { value: top, configurable: true });
        Object.defineProperty(row, "offsetHeight", { value: 44, configurable: true });
        y += 44;
      }
      y += 12;
    }
    Object.defineProperty(body, "clientHeight", { value: 440, configurable: true });
    Object.defineProperty(body, "scrollTop", { value: 0, writable: true, configurable: true });
    const smiley = (row) => p.querySelectorAll('[data-section="SMILIES_AND_PEOPLE"] [role=row]')[row].querySelectorAll(".emoji-cell")[0];
    // Smileys row k starts at 144 + 44k. Not near the bottom: to the column's last cell in view (start <= 400).
    keyOn(r.document, smiley(0), "PageDown");
    assert.ok(f.last === smiley(5), "first to the last cell in view");
    // Near the bottom now: a viewport on (start <= 364 + 440 - 40).
    keyOn(r.document, smiley(5), "PageDown");
    assert.ok(f.last === smiley(14), "then a page");
    // Scrolled to 400; row 14 is not near the top: to the column's first cell in view (end >= 440).
    body.scrollTop = 400;
    keyOn(r.document, smiley(14), "PageUp");
    assert.ok(f.last === smiley(6), "first to the first cell in view");
    // Near the top: a viewport back (end >= 452 - 440 + 40), across the header into Recents.
    keyOn(r.document, smiley(6), "PageUp");
    assert.ok(f.last === cellOf(r.document, FIRE, "Recents"), "then a page, into the section before");
  } finally { f.restore(); }
});

test("no_completion_while_an_ime_composes", () => {
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now() })]);
  const t = ta(r.document);
  t.value = ":sm";
  const ev = new r.document.defaultView.Event("input", { bubbles: true });
  Object.assign(ev, { isComposing: true });
  t.dispatchEvent(ev);
  assert.ok(emojiList(r.document) === null, "not while composing");
  t.value = "hi :smile:";
  t.dispatchEvent(Object.assign(new r.document.defaultView.Event("input", { bubbles: true }), { isComposing: true }));
  assert.equal(t.value, "hi :smile:", "nothing replaced while composing");
  t.dispatchEvent(new r.document.defaultView.Event("compositionend", { bubbles: true }));
  assert.equal(t.value, `hi ${SMILE}`, "the composed text is completed at its end");
  t.value = ":sm";
  t.dispatchEvent(new r.document.defaultView.Event("compositionend", { bubbles: true }));
  assert.ok(emojiList(r.document));
});

// ---- ArrowUp edits the last message (startup speed, Task 6; facts 6.9) ----------------------

/** ArrowUp on the composer (`props`: modifiers, isComposing). */
const arrowUp = (document, props = {}) => {
  const ev = new document.defaultView.Event("keydown", { bubbles: true, cancelable: true });
  Object.assign(ev, { key: "ArrowUp", ...props });
  ta(document).dispatchEvent(ev);
  return ev;
};
const editBarOf = (document) => document.querySelector(".compose-bar").textContent.includes("Edit message");
/** Nothing happens: no edit, and the key keeps its default (the caret moves). */
function noEdit(r, value, why) {
  const ev = arrowUp(r.document);
  assert.equal(ev.defaultPrevented, false, why);
  assert.ok(!editBarOf(r.document), why);
  assert.equal(ta(r.document).value, value, why);
}

test("arrow_up_in_empty_composer_edits_last_editable", () => {
  const now = Date.now();
  // Given out of order: the newest by sent time, not by arrival.
  const r = actionChat([
    mine({ id: "me.2", body: "newest", ts: now - 1000 }),
    mine({ id: "me.1", body: "older", ts: now - 2000 }),
    rich({ id: "a.9", body: "theirs, newer", ts: now - 500 }),
  ]);
  const ev = arrowUp(r.document);
  assert.equal(ev.defaultPrevented, true);
  assert.equal(ta(r.document).value, "newest");
  assert.ok(editBarOf(r.document), "PR 4's edit mode");
  assert.equal(r.document.querySelector(".send").getAttribute("aria-label"), "Send edited message");
  // Already editing: ArrowUp moves the caret and keeps what was typed, also an emptied text.
  typeIn(r.document, "changed");
  assert.equal(arrowUp(r.document).defaultPrevented, false);
  assert.equal(ta(r.document).value, "changed");
  typeIn(r.document, "");
  assert.equal(arrowUp(r.document).defaultPrevented, false);
  assert.equal(ta(r.document).value, "");
});

test("arrow_up_with_draft_or_overlay_or_ime_does_nothing", () => {
  const r = actionChat([mine()]);
  for (const mod of ["shiftKey", "ctrlKey", "altKey", "metaKey"]) {
    assert.equal(arrowUp(r.document, { [mod]: true }).defaultPrevented, false, mod);
    assert.equal(ta(r.document).value, "", mod);
  }
  assert.equal(arrowUp(r.document, { isComposing: true }).defaultPrevented, false, "IME");
  assert.equal(ta(r.document).value, "", "IME");
  // A draft: text (also only blanks), a quote.
  for (const text of ["hi", " "]) {
    typeIn(r.document, text);
    noEdit(r, text, "text draft");
    assert.equal(confirmOf(r.document), null, "no discard dialog, unlike the menu's Edit");
  }
  typeIn(r.document, "");
  click(r.document, actionsBtn(r.document, "my text"));
  // An overlay (the action menu) is open.
  noEdit(r, "", "overlay");
  click(r.document, menuItems(r.document).find((i) => i.textContent === "Reply"));
  noEdit(r, "", "quote draft");
});

test("arrow_up_with_a_file_draft_does_nothing", async () => {
  const r = draftChat();
  r.click(r.row("Lena"));
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [mine()] });
  r.paste([new File([new Uint8Array([0x50, 0x4b, 3, 4])], "a.zip")]);
  await new Promise((res) => setTimeout(res, 5));
  assert.ok(r.document.querySelector(".drafts").childNodes.length > 0, "a file draft");
  noEdit(r, "", "file draft");
  // Without it the same key edits.
  click(r.document, r.document.querySelector(".drafts button"));
  arrowUp(r.document);
  assert.equal(ta(r.document).value, "my text");
});

test("arrow_up_skips_non_editable", () => {
  const now = Date.now();
  // Desktop's selector passes over what canEditMessage refuses: deleted, no body, too old, theirs.
  const r = actionChat([
    mine({ id: "me.1", body: "editable", ts: now - 9000 }),
    mine({ id: "me.2", body: "", ts: now - 3000, canEdit: undefined }),
    mine({ id: "me.3", body: "", ts: now - 2000, deleted: true, canEdit: undefined, canReact: undefined, canDelete: undefined }),
    mine({ id: "me.4", body: "too old", ts: now - DAY - 60_000 }),
    rich({ id: "a.1", body: "theirs", ts: now - 1000 }),
  ]);
  assert.equal(arrowUp(r.document).defaultPrevented, true);
  assert.equal(ta(r.document).value, "editable");
  noEdit(actionChat([rich({ id: "a.1", body: "x" })]), "", "no message of ours");
  // The newest it picks takes no edit (ten edits; reached nobody): never an older one instead.
  const older = mine({ id: "me.1", body: "older", ts: now - 9000 });
  noEdit(actionChat([older, mine({ id: "me.2", body: "ten edits", ts: now - 100, canEdit: undefined })]), "", "over the limit");
  noEdit(actionChat([older, mine({ id: "me.2", body: "reached nobody", ts: now - 100, status: "failed",
    canEdit: undefined, canReact: undefined, canDelete: undefined })]), "", "reached nobody");
  // Note to Self (the core's flags: react, never delete for everyone): no 24 h window.
  const note = (over) => mine({ canDelete: undefined, ts: now - DAY - 60_000, ...over });
  const self = actionChat([note({ body: "note", editAnyTime: true })]);
  assert.equal(arrowUp(self.document).defaultPrevented, true);
  assert.equal(ta(self.document).value, "note");
  noEdit(actionChat([
    note({ id: "me.1", body: "older note", ts: now - 3 * DAY, editAnyTime: true }),
    note({ id: "me.2", body: "old, ten edits", ts: now - 2 * DAY, canEdit: undefined }),
  ]), "", "Note to Self over the limit");
});

test("arrow_up_waits_for_a_message_on_its_way", () => {
  const r = actionChat([mine({ body: "earlier" })]);
  typeIn(r.document, "just sent");
  key(r.document, ta(r.document), "Enter");
  const a = sentOf(r, "sendText")[0];
  noEdit(r, "", "the sent text is not stored yet: not the one before it");
  const stored = mine({ id: "me.2", body: "just sent", ts: Date.now() });
  r.h.apply({ t: "textSendDone", convId: CONV.id, token: a.token, message: stored });
  arrowUp(r.document);
  assert.equal(ta(r.document).value, "just sent");

  // Files too: until the running send names its stored message.
  const f = actionChat([mine({ body: "earlier" })]);
  f.h.enqueue(CONV.id, [outItem()]);
  noEdit(f, "", "a file being sent");
  f.h.apply({ t: "attachmentSendStarted", convId: CONV.id, messageId: "me.9" });
  noEdit(f, "", "named, but stored (and shown) only after the upload");
  f.h.apply({ t: "messages", convId: CONV.id, append: true, items: [mine({ id: "me.9", body: "", ts: Date.now(), canEdit: undefined })] });
  arrowUp(f.document);
  assert.equal(ta(f.document).value, "earlier", "a file without a caption is not editable");
});

test("arrow_up_waits_after_a_chat_switch", () => {
  const r = actionChat([mine({ body: "earlier" })]);
  typeIn(r.document, "on its way");
  key(r.document, ta(r.document), "Enter");
  const row = (c) => elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(c.title));
  r.click(row(CONV2));
  r.click(row(CONV));
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [mine({ body: "earlier" })] });
  noEdit(r, "", "the bubble went with the switch, the send is still unanswered");
  r.h.apply({ t: "textSendDone", convId: CONV.id, token: sentOf(r, "sendText")[0].token });
  arrowUp(r.document);
  assert.equal(ta(r.document).value, "earlier");
});

test("arrow_up_does_nothing_under_a_failed_bubble", () => {
  const r = actionChat([mine({ body: "earlier" })]);
  typeIn(r.document, "lost");
  key(r.document, ta(r.document), "Enter");
  r.h.apply({ t: "textSendFailed", convId: CONV.id, token: sentOf(r, "sendText")[0].token, code: "failed", message: "send failed" });
  assert.equal(pendingEls(r.document).length, 1, "nothing stored: the bubble says so");
  noEdit(r, "", "the failed message is the newest");
});

test("arrow_up_is_not_held_by_a_retry_waiting_to_be_sent", () => {
  const r = actionChat([mine({ body: "earlier" })]);
  // A failed file of this chat, kept for Retry.
  r.h.enqueue(CONV.id, [outItem()]);
  r.h.apply({ t: "attachmentSendStarted", convId: CONV.id, messageId: "me.9" });
  r.h.apply({ t: "attachmentSendFailed", convId: CONV.id, error: "network", notSaved: false });
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [failedMsg({ ts: 2 })] });
  // Another chat's upload holds the queue: the retry waits.
  r.h.enqueue(CONV2.id, [outItem()]);
  click(r.document, button(r.document, "Retry"));
  assert.ok(r.document.body.textContent.includes("Cancel waiting"), "the retry is queued");
  arrowUp(r.document);
  assert.equal(ta(r.document).value, "earlier", "an old message sent again is no newer one");
  // A new file behind it does hold.
  const w = actionChat([mine({ body: "earlier" })]);
  w.h.enqueue(CONV2.id, [outItem()]);
  w.h.enqueue(CONV.id, [outItem()]);
  noEdit(w, "", "a new file waits");
});

test("arrow_up_in_an_open_list_moves_the_list", () => {
  const r = actionChat([mine()], GROUP);
  r.h.apply({ t: "members", convId: GROUP.id, items: [{ handle: HA, name: "Ana" }, { handle: HB, name: "Bo" }] });
  const selected = () => [...r.document.querySelectorAll("[role=option]")].map((o) => o.getAttribute("aria-selected"));
  for (const [text, list] of [["@", ".mention-list"], [":sm", ".emoji-box [role=listbox]"]]) {
    typeIn(r.document, text);
    assert.ok(r.document.querySelector(list), list);
    assert.equal(selected()[0], "true", list);
    const ev = arrowUp(r.document);
    assert.equal(ev.defaultPrevented, true, list);
    assert.equal(selected().at(-1), "true", list + ": up from the first wraps to the last");
    assert.ok(!editBarOf(r.document), list);
    assert.equal(ta(r.document).value, text, list);
    key(r.document, ta(r.document), "Escape");
    typeIn(r.document, "");
  }
});

// ---- saving every attachment (startup speed, Task 7) ------------------------------------------

const KINDS = [
  ["image/jpeg", "photo.jpg"], ["image/png", null], ["image/gif", null], ["image/webp", null],
  ["image/heic", null], ["image/svg+xml", "logo.svg"], ["video/mp4", null], ["audio/aac", null],
  ["audio/mpeg", "song.mp3"], ["application/pdf", "doc.pdf"], ["application/octet-stream", "data.bin"],
  ["text/plain", "notes.txt"],
];

test("every_attachment_kind_offers_save", () => {
  for (const outgoing of [false, true]) {
    for (const [contentType, fileName] of KINDS) {
      const label = `${outgoing ? "sent" : "received"} ${contentType}`;
      const m = { ...msgWith([att({ contentType, fileName })]), outgoing, status: outgoing ? "sent" : "received" };
      const r = actionChat([m]);
      const save = button(r.document, "Save");
      assert.ok(save, label);
      assert.equal(save.getAttribute("type"), "button", label);
      click(r.document, save);
      assert.deepEqual(r.sent.at(-1), { t: "saveAttachment", msgId: "m1", index: 0 }, label);
      // The message menu offers Download (icu:MessageContextMenu__download), keyboard-reachable.
      click(r.document, r.document.querySelector(".msg-actions"));
      const items = menuItems(r.document);
      assert.equal(items[0]?.textContent, "Download", label);
      assert.equal(items[0].tagName, "BUTTON", label);
      click(r.document, items[0]);
      assert.deepEqual(r.sent.at(-1), { t: "saveAttachment", msgId: "m1", index: 0 }, `${label}: one attachment, one save`);
      assert.equal(menuOf(r.document), null, label);
    }
  }
  // Ours, kept or not kept, and our failed one: Save on every tile.
  for (const over of [{ notKept: "full" }, { notKept: "noCopy" }, { status: "failed" }]) {
    const m = { ...msgWith([att()]), outgoing: true, status: "sent", ...over };
    const r = actionChat([m]);
    click(r.document, button(r.document, "Save"));
    assert.deepEqual(r.sent.at(-1), { t: "saveAttachment", msgId: "m1", index: 0 }, JSON.stringify(over));
    // Never sent: the core's placeholder has no file. Not "transferred history" for ours.
    r.h.apply({ t: "attachmentError", msgId: "m1", index: 0, code: "unavailable" });
    assert.equal(r.document.querySelector(".att-error").textContent,
      over.status === "failed" ? "No longer available" : "Not available in transferred history", JSON.stringify(over));
  }
  // An album: each item has its own Save.
  const album = msgWith([0, 1, 2].map((index) => att({ index })));
  const r = actionChat([album]);
  const saves = elements(r.document.body).filter((e) => e.tagName === "BUTTON" && e.textContent === "Save");
  assert.equal(saves.length, 3);
  saves.forEach((b, i) => {
    click(r.document, b);
    assert.deepEqual(r.sent.at(-1), { t: "saveAttachment", msgId: "m1", index: i });
  });
});

test("several_attachments_have_no_download_entry", () => {
  for (const outgoing of [false, true]) {
    for (const [contentType, fileName] of KINDS) {
      const atts = [0, 1].map((index) => att({ index, contentType, fileName }));
      const r = actionChat([{ ...msgWith(atts), outgoing, status: outgoing ? "sent" : "received" }]);
      click(r.document, r.document.querySelector(".msg-actions"));
      const labels = menuItems(r.document).map((i) => i.textContent);
      assert.ok(labels.length > 0, "the menu itself stays");
      assert.ok(!labels.some((l) => /download|save/i.test(l)), `${contentType}: ${labels}`);
    }
  }
});

test("one_attachment_download_saves_exactly_that_one", () => {
  const r = actionChat([msgWith([att({ index: 5 })])]);
  click(r.document, r.document.querySelector(".msg-actions"));
  const before = r.sent.length;
  click(r.document, menuItems(r.document)[0]);
  assert.deepEqual(r.sent.slice(before).filter((a) => a.t !== "voiceSlot"), [{ t: "saveAttachment", msgId: "m1", index: 5 }]);
});

test("viewer_has_save", () => {
  const u = trackUrls();
  try {
    const { document, click: tap, sent } = shownImage();
    tap(tileImg(document));
    const v = viewerOf(document);
    const save = [...v.querySelectorAll("button")].find((b) => b.textContent === "Save");
    assert.ok(save, "icu:save in the lightbox's controls");
    assert.equal(save.getAttribute("type"), "button");
    fire(document, save, "click");
    assert.deepEqual(sent.at(-1), { t: "saveAttachment", msgId: "m1", index: 0 });
    assert.ok(viewerOf(document), "the viewer stays open (the shell asks)");
    // $mod+S (Lightbox.dom.tsx L314): Ctrl or Cmd.
    for (const mod of [{ ctrlKey: true }, { metaKey: true }]) {
      sent.length = 0;
      const ev = new document.defaultView.Event("keydown", { bubbles: true, cancelable: true });
      Object.assign(ev, { key: "s", ...mod });
      v.dispatchEvent(ev);
      assert.equal(ev.defaultPrevented, true, JSON.stringify(mod));
      assert.deepEqual(sent, [{ t: "saveAttachment", msgId: "m1", index: 0 }], JSON.stringify(mod));
    }
    // A plain "s" does nothing.
    sent.length = 0;
    fire(document, v, "keydown", { key: "s" });
    assert.deepEqual(sent, []);
  } finally { u.restore(); }
});

test("view_once_and_deleted_cannot_be_saved", () => {
  // View-once: the core keeps no pointers (receive.rs view_once_body), so nothing to save.
  const vo = { ...msgWith([]), body: "View-once media — open it on your phone" };
  const r = actionChat([vo]);
  assert.equal(button(r.document, "Save"), undefined);
  const b = r.document.querySelector(".msg-actions");
  assert.ok(b, "view-once: the menu (Reply, React)");
  click(r.document, b);
  assert.deepEqual(menuItems(r.document).map((i) => i.textContent), ["Reply", "React"], "view-once: no Download");
  // Deleted for everyone: a tombstone (no attachments) has no Save and no Download.
  const del = { ...msgWith([]), outgoing: true, status: "sent", sender: "me", deleted: true, deleteFailed: true, ts: Date.now() };
  const d = actionChat([del]);
  assert.equal(button(d.document, "Save"), undefined);
  const db = d.document.querySelector(".msg-actions");
  assert.ok(db, "our failed delete: the menu (Retry Delete for Everyone)");
  click(d.document, db);
  assert.deepEqual(menuItems(d.document).map((i) => i.textContent), ["Retry Delete for Everyone"], "deleted: no Download");
  // A shown message deleted for everyone: its tiles and Download go.
  const live = actionChat([msgWith([att()])]);
  live.h.apply({ t: "messages", convId: CONV.id, append: true, update: true, items: [{ ...msgWith([]), deleted: true }] });
  assert.equal(button(live.document, "Save"), undefined);
  assert.equal(live.document.querySelector(".msg-actions"), null, "a received tombstone: no menu, so no Download");
});

test("picker_pages_keep_full_steps_and_scroll_as_desktop", () => {
  // The layout through getBoundingClientRect (the production path): the picker scrolls itself as
  // Desktop's scrollToIndex (align "auto", 20 px paddings) and focuses without the browser's scroll.
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now() })]);
  r.h.apply({ t: "emojiPrefs", skinTone: 0, recents: [FIRE] });
  const f = trackFocus(r.document);
  try {
    click(r.document, emojiButton(r.document));
    const p = emojiPicker(r.document);
    const body = p.querySelector(".emoji-body");
    Object.defineProperty(body, "clientHeight", { value: 440, configurable: true });
    Object.defineProperty(body, "scrollTop", { value: 0, writable: true, configurable: true });
    body.getBoundingClientRect = () => ({ top: 0, bottom: 440, height: 440 });
    let y = 0;
    for (const sec of p.querySelectorAll(".emoji-section")) {
      y += 44;
      for (const row of sec.querySelectorAll("[role=row]")) {
        const top = y;
        row.getBoundingClientRect = () => ({ top: top - body.scrollTop, bottom: top + 44 - body.scrollTop, height: 44 });
        y += 44;
      }
      y += 12;
    }
    const smiley = (row) => p.querySelectorAll('[data-section="SMILIES_AND_PEOPLE"] [role=row]')[row].querySelectorAll(".emoji-cell")[0];
    // A category jump put Smileys' header at the top (row k starts at 144 + 44k).
    body.scrollTop = 100;
    const steps = [
      ["PageDown", 8, 120], ["PageDown", 17, 516], ["PageDown", 26, 912],
      ["PageUp", 18, 912], ["PageUp", 9, 520], ["ArrowUp", 8, 476],
    ];
    let at = smiley(0);
    for (const [k, row, scroll] of steps) {
      keyOn(r.document, at, k);
      assert.ok(f.last === smiley(row), `${k}: to row ${row}`);
      assert.equal(body.scrollTop, scroll, `${k}: scrolled to ${scroll}`);
      at = f.last;
    }
  } finally { f.restore(); }
});

test("picker_sections_have_no_content_visibility_placeholders", async () => {
  // A skipped section's placeholder height made PageUp jump categories (real Chrome): not used.
  const { readFileSync } = await import("node:fs");
  const css = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  assert.ok(!/content-visibility|contain-intrinsic-size/.test(css));
});

test("picker_layout_fits_the_grid_and_keeps_the_bar", async () => {
  // Real Chrome (classic scrollbars): rows of 8 x 44 px overflowed a 349 px body, and the bar, a
  // shrinking flex item, was 2 px tall. Desktop: FunScroller__Viewport has scrollbar-width thin and
  // scrollbar-gutter stable (FunScroller.scss L58-59), its sub nav does not shrink.
  const { readFileSync } = await import("node:fs");
  const css = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  const rule = (sel) => {
    const m = css.match(new RegExp(`(?:^|\\n)${sel.replace(/[.]/g, "\\.")} \\{([^}]*)\\}`));
    assert.ok(m, `rule ${sel}`);
    return m[1];
  };
  const picker = rule(".emoji-picker");
  assert.match(picker, /width: max-content;/, "the picker takes the grid's width plus the gutter");
  assert.ok(!/calc\(8 \* 44px/.test(picker), "no fixed width that guesses the scrollbar");
  const nav = rule(".emoji-nav");
  assert.match(nav, /flex: none;/, "the bar keeps its height");
  assert.match(nav, /contain: inline-size;/, "the bar does not widen the picker");
  const body = rule(".emoji-body");
  assert.match(body, /scrollbar-gutter: stable;/);
  assert.match(body, /scrollbar-width: thin;/);
  assert.ok(!/overflow-x: (hidden|clip)/.test(body), "no cell is clipped");
  assert.match(rule(".emoji-row"), /grid-template-columns: repeat\(8, 44px\);/);
  assert.match(rule(".emoji-empty"), /width: calc\(8 \* 44px\);/, "an empty search keeps the grid's width");
});

test("picker_bar_follows_the_scroll_as_desktop", () => {
  // Desktop's FunScroller (L64-96): an IntersectionObserver on the sections, root margin -20 px top
  // and bottom; the bar shows the section that entered that view last (ties: the first in order).
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now() })]);
  r.h.apply({ t: "emojiPrefs", skinTone: 0, recents: [FIRE] });
  click(r.document, emojiButton(r.document));
  const p = emojiPicker(r.document);
  const body = p.querySelector(".emoji-body");
  const nav = p.querySelector(".emoji-nav");
  // Each section: a 44 px header and 44 px rows, 12 px between sections. The body is offset in the
  // picker, which the sections' offsetTop (relative to the body) must not count.
  Object.defineProperty(body, "offsetTop", { value: 120, configurable: true });
  Object.defineProperty(body, "clientHeight", { value: 440, configurable: true });
  Object.defineProperty(body, "scrollTop", { value: 0, writable: true, configurable: true });
  const top = {};
  let y = 0;
  for (const sec of p.querySelectorAll(".emoji-section")) {
    const h = 44 + 44 * sec.querySelectorAll("[role=row]").length;
    top[sec.getAttribute("data-section")] = y;
    Object.defineProperty(sec, "offsetTop", { value: y, configurable: true });
    Object.defineProperty(sec, "offsetHeight", { value: h, configurable: true });
    y += h + 12;
  }
  const at = (st) => {
    body.scrollTop = st;
    body.dispatchEvent(new r.document.defaultView.Event("scroll"));
    return nav.querySelector("[aria-selected=true]").getAttribute("aria-label");
  };
  assert.equal(top.Recents, 0);
  assert.equal(top.SMILIES_AND_PEOPLE, 100);
  assert.equal(at(0), "Recently Used", "both in view at once: the first");
  assert.equal(at(60), "Recently Used", "Recents' end is still in the view (88 > 80)");
  assert.equal(at(70), "Smileys & People", "Recents left the view (88 < 90)");
  // The next section enters 20 px above the bottom edge: Desktop shows it while Smileys fills the view.
  const next = top.ANIMALS_AND_NATURE;
  assert.equal(at(next - 440 + 19), "Smileys & People", "Animals not yet 20 px in");
  assert.equal(at(next - 440 + 21), "Animals & Nature", "Animals entered last");
  assert.equal(at(next - 440 + 10), "Smileys & People", "Animals left again: Smileys");
});

test("picker_arrow_keys_keep_the_cell_in_view_sideways", () => {
  // A window narrower than the grid (Chrome, classic scrollbars, below about 418 px): the body
  // scrolls sideways, so a key move also brings the focused cell fully into view horizontally.
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now() })]);
  r.h.apply({ t: "emojiPrefs", skinTone: 0, recents: [FIRE] });
  const f = trackFocus(r.document);
  try {
    click(r.document, emojiButton(r.document));
    const p = emojiPicker(r.document);
    const body = p.querySelector(".emoji-body");
    Object.defineProperty(body, "clientHeight", { value: 440, configurable: true });
    Object.defineProperty(body, "clientWidth", { value: 300, configurable: true });
    Object.defineProperty(body, "scrollTop", { value: 0, writable: true, configurable: true });
    Object.defineProperty(body, "scrollLeft", { value: 0, writable: true, configurable: true });
    body.getBoundingClientRect = () => ({ top: 0, bottom: 440, height: 440, left: 0, right: 300, width: 300 });
    const row = p.querySelectorAll('[data-section="SMILIES_AND_PEOPLE"] [role=row]')[0];
    row.getBoundingClientRect = () => ({ top: 100 - body.scrollTop, bottom: 144 - body.scrollTop, height: 44, left: -body.scrollLeft, right: 352 - body.scrollLeft, width: 352 });
    const cells = [...row.querySelectorAll(".emoji-cell")];
    cells.forEach((c, col) => {
      c.getBoundingClientRect = () => ({ top: 100 - body.scrollTop, bottom: 144 - body.scrollTop, height: 44, left: col * 44 - body.scrollLeft, right: col * 44 + 44 - body.scrollLeft, width: 44 });
    });
    body.scrollTop = 60;
    const steps = [
      ["ArrowRight", 1, 0], ["ArrowRight", 2, 0], ["ArrowRight", 3, 0], ["ArrowRight", 4, 0], ["ArrowRight", 5, 0],
      ["ArrowRight", 6, 8], ["ArrowRight", 7, 52], ["ArrowLeft", 6, 52], ["ArrowLeft", 1, 44], ["ArrowLeft", 0, 0],
    ];
    let at = cells[0];
    for (const [k, col, left] of steps) {
      if (k === "ArrowLeft" && col === 1) { for (let i = 0; i < 4; i++) { keyOn(r.document, at, k); at = f.last; } }
      keyOn(r.document, at, k);
      assert.ok(f.last === cells[col], `${k}: to column ${col}`);
      assert.equal(body.scrollLeft, left, `${k} to column ${col}: scrollLeft ${left}`);
      assert.equal(body.scrollTop, 60, "the row was in view: no vertical scroll");
      at = f.last;
    }
  } finally { f.restore(); }
});

test("picker_bar_hides_its_scrollbar_and_maps_the_wheel_sideways_as_desktop", async () => {
  // Desktop: FunSubNav__ScrollerViewport has scrollbar-width none (FunSubNav.scss L81), and a
  // non-passive wheel listener turns deltaX + deltaY into an instant sideways scroll (FunSubNav.dom.tsx L72-83).
  const { readFileSync } = await import("node:fs");
  const css = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  const m = css.match(/\n\.emoji-nav \{([^}]*)\}/);
  assert.ok(m, "rule .emoji-nav");
  assert.match(m[1], /scrollbar-width: none;/);
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now() })]);
  click(r.document, emojiButton(r.document));
  const nav = emojiPicker(r.document).querySelector(".emoji-nav");
  const calls = [];
  nav.scrollBy = (o) => calls.push(o);
  const ev = new r.document.defaultView.Event("wheel", { bubbles: true, cancelable: true });
  Object.assign(ev, { deltaX: 3, deltaY: 40 });
  nav.dispatchEvent(ev);
  assert.ok(ev.defaultPrevented, "the wheel's own scroll is prevented");
  assert.deepEqual(calls, [{ left: 43, behavior: "instant" }]);
});

test("picker_bar_scrolls_the_selected_entry_into_view_as_desktop", () => {
  // Desktop's FunSubNavListBoxItemButton: the selected entry is scrolled into view, inline
  // "nearest", within the viewport's 100 px scroll padding (FunSubNav.dom.tsx L230-240, FunSubNav.scss L82).
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now() })]);
  r.h.apply({ t: "emojiPrefs", skinTone: 0, recents: [FIRE] });
  const proto = r.document.defaultView.HTMLElement.prototype;
  const had = Object.prototype.hasOwnProperty.call(proto, "getBoundingClientRect");
  const orig = proto.getBoundingClientRect;
  try {
    click(r.document, emojiButton(r.document));
    const p = emojiPicker(r.document);
    const nav = p.querySelector(".emoji-nav");
    const n = nav.querySelectorAll(".emoji-nav-item").length;
    assert.equal(n, 9);
    Object.defineProperty(nav, "clientWidth", { value: 300, configurable: true });
    Object.defineProperty(nav, "scrollWidth", { value: n * 46 - 2, configurable: true });
    Object.defineProperty(nav, "scrollLeft", { value: 0, writable: true, configurable: true });
    proto.getBoundingClientRect = function () {
      if (this === nav) return { left: 0, right: 300, width: 300, top: 0, bottom: 44, height: 44 };
      if (this.classList?.contains("emoji-nav-item")) {
        const i = [...nav.children].indexOf(this);
        return { left: i * 46 - nav.scrollLeft, right: i * 46 + 44 - nav.scrollLeft, width: 44, top: 0, bottom: 44, height: 44 };
      }
      return { left: 0, right: 0, width: 0, top: 0, bottom: 0, height: 0 };
    };
    const select = (sid) => {
      const b = p.querySelector(`[data-section="${sid}"] .emoji-cell`);
      b.dispatchEvent(new r.document.defaultView.Event("focus"));
      const sel = nav.querySelector("[aria-selected=true]");
      return [...nav.children].indexOf(sel);
    };
    // Entry 5 (Travel) ends at 274: with the 100 px padding it needs 374, so 74.
    assert.equal(select("TRAVEL_AND_PLACES"), 5);
    assert.equal(nav.scrollLeft, 74);
    assert.equal(select("SMILIES_AND_PEOPLE"), 1, "46 - 100 < 74: to the start");
    assert.equal(nav.scrollLeft, 0);
    assert.equal(select("FLAGS"), 8, "the last entry: clamped to the end");
    assert.equal(nav.scrollLeft, n * 46 - 2 - 300);
    assert.equal(select("ACTIVITIES"), 4, "184 - 100 = 84 < 112");
    assert.equal(nav.scrollLeft, 84);
    assert.equal(select("OBJECTS"), 6, "276 + 44 + 100 = 420 > 384: 120, clamped to 112");
    assert.equal(nav.scrollLeft, 112);
  } finally { if (had) proto.getBoundingClientRect = orig; else delete proto.getBoundingClientRect; }
});

// ---- Final review T6 ---------------------------------------------------------------------
test("arrow_up_is_not_held_by_a_running_retry_outside_the_loaded_window", () => {
  const r = actionChat([mine({ body: "earlier" })]);
  r.h.enqueue(CONV.id, [outItem()]);
  r.h.apply({ t: "attachmentSendStarted", convId: CONV.id, messageId: "me.9" });
  r.h.apply({ t: "attachmentSendFailed", convId: CONV.id, error: "network", notSaved: false });
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [failedMsg({ ts: 2 })] });
  click(r.document, button(r.document, "Retry"));
  r.h.apply({ t: "attachmentSendStarted", convId: CONV.id, messageId: "me.9" });
  // Reopened: the newest page is loaded, the old failed message is not, while it is sent again.
  const row = (c) => elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(c.title));
  r.click(row(CONV2));
  r.click(row(CONV));
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [mine({ body: "earlier" })] });
  arrowUp(r.document);
  assert.equal(ta(r.document).value, "earlier", "an old message sent again keeps its place: never the newest");
});

// ---- Final review T5 ---------------------------------------------------------------------
/** The picker's bar `w` px wide (9 entries of 44 px, 2 px apart), its scrollTo recorded. */
function navAt(w, { reduced = false } = {}) {
  const r = actionChat([rich({ id: "a.1", body: "x", ts: Date.now() })]);
  r.h.apply({ t: "emojiPrefs", skinTone: 0, recents: [FIRE] });
  const win = r.document.defaultView;
  win.matchMedia = (q) => ({ matches: reduced && q === "(prefers-reduced-motion: reduce)", media: q });
  click(r.document, emojiButton(r.document));
  const p = emojiPicker(r.document);
  const nav = p.querySelector(".emoji-nav");
  const n = nav.querySelectorAll(".emoji-nav-item").length;
  Object.defineProperty(nav, "clientWidth", { value: w, configurable: true });
  Object.defineProperty(nav, "scrollWidth", { value: n * 46 - 2, configurable: true });
  Object.defineProperty(nav, "scrollLeft", { value: 0, writable: true, configurable: true });
  const calls = [];
  nav.scrollTo = (o) => { calls.push(o); nav.scrollLeft = o.left; };
  // The entries are drawn again on each change: measured through the prototype.
  const proto = win.HTMLElement.prototype;
  const had = Object.prototype.hasOwnProperty.call(proto, "getBoundingClientRect");
  const orig = proto.getBoundingClientRect;
  proto.getBoundingClientRect = function () {
    if (this === nav) return { left: 0, right: w, width: w, top: 0, bottom: 44, height: 44 };
    if (this.classList?.contains("emoji-nav-item")) {
      const x = [...nav.children].indexOf(this) * 46 - nav.scrollLeft;
      return { left: x, right: x + 44, width: 44, top: 0, bottom: 44, height: 44 };
    }
    return { left: 0, right: 0, width: 0, top: 0, bottom: 0, height: 0 };
  };
  const done = () => { if (had) proto.getBoundingClientRect = orig; else delete proto.getBoundingClientRect; };
  const SIDS = ["Recents", "SMILIES_AND_PEOPLE", "ANIMALS_AND_NATURE", "FOOD_AND_DRINK", "ACTIVITIES", "TRAVEL_AND_PLACES",
    "OBJECTS", "SYMBOLS", "FLAGS"];
  const select = (i) => {
    p.querySelector(`[data-section="${SIDS[i]}"] .emoji-cell`).dispatchEvent(new win.Event("focus"));
    return [...nav.children].indexOf(nav.querySelector("[aria-selected=true]"));
  };
  return { nav, calls, select, done };
}

test("picker_bar_scrolls_smoothly_unless_reduced_motion", () => {
  const a = navAt(300);
  try {
    assert.equal(a.select(5), 5);
    assert.deepEqual(a.calls.at(-1), { left: 74, behavior: "smooth" }, "Desktop's behavior: 'smooth'");
  } finally { a.done(); }
  const b = navAt(300, { reduced: true });
  try {
    b.select(5);
    assert.deepEqual(b.calls.at(-1), { left: 74, behavior: "instant" });
  } finally { b.done(); }
});

test("picker_bar_matches_chrome_scroll_into_view_nearest_when_narrow", () => {
  // Measured in Chrome: scrollIntoView({ inline: "nearest" }) on a 200 px bar with
  // scroll-padding 100px (the padding leaves no room: CSSOM's rules for an element larger than
  // the optimal viewing region).
  const chrome200 = [[0, 3, 38], [0, 4, 84], [0, 7, 212], [212, 2, 36], [212, 3, 82], [212, 5, 174], [212, 1, 0]];
  for (const [from, idx, want] of chrome200) {
    const t = navAt(200);
    try {
      t.nav.scrollLeft = from;
      t.select(idx);
      assert.equal(t.nav.scrollLeft, want, `from ${from} to entry ${idx}`);
    } finally { t.done(); }
  }
  // 120 px (a phone-narrow window).
  for (const [from, idx, want] of [[0, 6, 176], [292, 2, 36], [292, 8, 292]]) {
    const t = navAt(120);
    try {
      t.nav.scrollLeft = from;
      t.select(idx);
      assert.equal(t.nav.scrollLeft, want, `120: from ${from} to entry ${idx}`);
    } finally { t.done(); }
  }
});

const convRows = (document) => [...document.querySelectorAll("button.conv")].map((b) => b.textContent);

test("conversation_removed_drops_row", () => {
  const r = rendererWithPort();
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [CONV, CONV2] });
  assert.equal(convRows(r.document).length, 2);
  r.h.apply({ t: "conversationRemoved", convId: "aci:none" }); // unknown: nothing
  assert.equal(convRows(r.document).length, 2);
  r.h.apply({ t: "conversationRemoved", convId: CONV2.id });
  const rows = convRows(r.document);
  assert.equal(rows.length, 1);
  assert.ok(rows[0].includes("Lena") && !r.document.body.textContent.includes("Max"));
  // A new message brings it back.
  r.h.apply({ t: "conversations", items: [{ ...CONV2, lastTs: 9 }] });
  assert.equal(convRows(r.document).length, 2);
});

test("conversation_removed_empties_open_chat", () => {
  // Review Focus 4 (renderer): the open chat stays open, empty, with its header.
  const omar = { id: "aci:3", kind: "direct", title: "Omar", lastTs: 3, unread: 0, autoKeep: false };
  const r = chatWith([], [CONV, CONV2, omar]);
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [{ ...msgWith([], "m2"), body: "second" }] });
  assert.equal(r.document.querySelectorAll(".msg").length, 2);
  r.h.apply({ t: "conversationRemoved", convId: omar.id }); // another chat: the open one keeps its messages
  assert.equal(r.document.querySelectorAll(".msg").length, 2);
  r.h.apply({ t: "conversationRemoved", convId: CONV.id });
  assert.equal(r.document.querySelectorAll(".msg").length, 0, "no message rows");
  assert.ok(!r.document.body.textContent.includes("second"));
  assert.equal(r.document.querySelector(".pane-head .title")?.textContent, "Lena", "header kept");
  assert.ok(!r.document.querySelector(".more"), "nothing older to load");
  assert.deepEqual(convRows(r.document).filter((t) => t.includes("Lena")), [], "its row goes");
  assert.ok(r.document.querySelector("textarea"), "the composer stays");
  // A late message of it shows (the chat is open), and its update brings the row back.
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [{ ...msgWith([], "m3"), ts: 5, body: "new one" }] });
  assert.equal(r.document.querySelectorAll(".msg").length, 1);
  r.h.apply({ t: "conversations", items: [{ ...CONV, lastTs: 5 }] });
  assert.equal(convRows(r.document).filter((t) => t.includes("Lena")).length, 1);
  // Removed again, then another chat opened: it does not come back.
  r.h.apply({ t: "conversationRemoved", convId: CONV.id });
  r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Max")));
  assert.deepEqual(convRows(r.document).filter((t) => t.includes("Lena")), []);
  assert.equal(convRows(r.document).length, 1);
});


// ---- the back chain: levels reported to the shell, a user back followed ---------------------

const navOf = (sent) => sent.filter((a) => a.t === "navPush" || a.t === "navBack");

/** `mode` layout, chats screen, CONV open with an image (m1, its bytes shown) and our message me.1. */
function navChat(mode = "phone") {
  const r = rendererWithPort();
  r.h.apply({ t: "layout", mode, touch: mode !== "desktop" });
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [CONV, CONV2] });
  r.row = (title) => elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.className.startsWith("conv") && e.textContent.includes(title));
  r.click(r.row("Lena"));
  r.h.apply({ t: "messages", convId: CONV.id, append: true, first: true, items: [msgWith([att()]), mine()] });
  r.click(button(r.document, "Show"));
  r.h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/jpeg", bytes: bytes() });
  r.full = () => r.click(r.document.querySelector(".att-full"));
  return r;
}

test("renderer_reports_levels_and_follows_nav_level", () => {
  const r = navChat("phone");
  const d = r.document;
  assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "chat" }], "the chat's open");
  r.sent.length = 0;
  r.full();
  assert.ok(viewerOf(d));
  assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "viewer" }]);
  key(d, viewerOf(d), "Escape");
  assert.equal(viewerOf(d), null);
  assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "viewer" }, { t: "navBack" }], "its own close: one back");
  r.sent.length = 0;
  r.click(actionsBtn(d, "my text"));
  assert.ok(menuOf(d));
  assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "sheet" }]);
  // A user back to the list: the menu and the chat close, no navBack (the shell moved already).
  r.sent.length = 0;
  r.h.apply({ t: "navLevel", level: "list" });
  assert.equal(menuOf(d), null);
  assert.equal(chatsBox(d).hasAttribute("data-open"), false);
  assert.deepEqual(navOf(r.sent), []);
  assert.deepEqual(sentOf(r, "closeConversation"), [{ t: "closeConversation" }]);
  // A user back to the chat closes the viewer only.
  r.click(r.row("Lena"));
  r.h.apply({ t: "messages", convId: CONV.id, append: true, first: true, items: [msgWith([att()])] });
  r.click(button(d, "Show"));
  r.h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/jpeg", bytes: bytes() });
  r.full();
  assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "chat" }, { t: "navPush", level: "viewer" }]);
  r.sent.length = 0;
  r.h.apply({ t: "navLevel", level: "chat" });
  assert.equal(viewerOf(d), null);
  assert.equal(chatsBox(d).hasAttribute("data-open"), true);
  assert.deepEqual(r.sent.filter((a) => a.t !== "voiceSlot"), [], "nothing sent: no navBack, no close");
  // At or below the open levels: nothing closes.
  r.h.apply({ t: "navLevel", level: "sheet" });
  r.h.apply({ t: "navLevel", level: "viewer" });
  r.h.apply({ t: "navLevel", level: "chat" });
  assert.equal(chatsBox(d).hasAttribute("data-open"), true);
  assert.deepEqual(r.sent.filter((a) => a.t !== "voiceSlot"), []);
  // The ⋮ menu is a sheet; its own close sends one back.
  r.click(chatOverflow(d));
  key(d, overflowMenu(d), "Escape");
  assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "sheet" }, { t: "navBack" }]);
  // The ←: the chat's back.
  r.sent.length = 0;
  r.click(navBack(d));
  assert.deepEqual(navOf(r.sent), [{ t: "navBack" }]);
  assert.deepEqual(sentOf(r, "closeConversation"), [{ t: "closeConversation" }]);
  // Reopened, then a screen change (lock) and a wipe: nothing is reported for what goes.
  r.click(r.row("Lena"));
  r.sent.length = 0;
  r.h.apply({ t: "wipe" });
  r.h.apply({ t: "screen", screen: "pair" });
  assert.deepEqual(navOf(r.sent), []);
});

test("nav_level_closes_every_sheet_kind_with_its_user_close", () => {
  const r = navChat("tablet");
  const d = r.document;
  const f = trackFocus(d);
  try {
    r.sent.length = 0;
    r.click(actionsBtn(d, "my text"));
    r.h.apply({ t: "navLevel", level: "chat" });
    assert.equal(menuOf(d), null);
    // The user close: focus back on the "…" that opened it (focusable on touch too, fix round 1 I1).
    assert.ok(f.last === actionsBtn(d, "my text"), "the user close: focus back on its button");
    r.click(chatOverflow(d));
    r.h.apply({ t: "navLevel", level: "chat" });
    assert.equal(overflowMenu(d), null);
    assert.equal(f.last, chatOverflow(d));
    assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "sheet" }, { t: "navPush", level: "sheet" }]);
    assert.equal(chatsBox(d).hasAttribute("data-open"), true);
    // Off the chats screen a navLevel does nothing.
    r.h.apply({ t: "screen", screen: "pair" });
    r.h.apply({ t: "navLevel", level: "list" });
  } finally { f.restore(); }
});

test("notification_open_adds_the_chat_level_once", () => {
  const r = rendererWithPort();
  r.h.apply({ t: "layout", mode: "phone", touch: true });
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [CONV, CONV2] });
  r.h.apply({ t: "openChat", convId: CONV.id });
  assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "chat" }]);
  r.h.apply({ t: "openChat", convId: CONV.id });
  assert.equal(navOf(r.sent).length, 1, "the same chat again: nothing");
  r.h.apply({ t: "messages", convId: CONV.id, append: true, first: true, items: [msgWith([att()])] });
  r.click(button(r.document, "Show"));
  r.h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "image/jpeg", bytes: bytes() });
  r.click(r.document.querySelector(".att-full"));
  assert.ok(viewerOf(r.document));
  r.sent.length = 0;
  // Another chat while viewing: the viewer's level goes, the chat level stays (no new entry).
  r.h.apply({ t: "openChat", convId: CONV2.id });
  assert.equal(viewerOf(r.document), null);
  assert.deepEqual(navOf(r.sent), [{ t: "navBack" }]);
});

test("desktop_renderer_sends_no_nav_messages", () => {
  const r = navChat("desktop");
  const d = r.document;
  r.full();
  key(d, viewerOf(d), "Escape");
  r.click(actionsBtn(d, "my text"));
  key(d, menuOf(d), "Escape");
  r.h.apply({ t: "navLevel", level: "list" });
  assert.equal(chatsBox(d).hasAttribute("data-open"), true, "a navLevel is ignored on desktop");
  r.h.apply({ t: "openChat", convId: CONV2.id });
  assert.deepEqual(navOf(r.sent), []);
  assert.deepEqual(sentOf(r, "closeConversation"), []);
});

test("switch_from_desktop_to_phone_pushes_the_open_levels", () => {
  const r = navChat("desktop");
  const d = r.document;
  r.full();
  assert.deepEqual(navOf(r.sent), []);
  r.h.apply({ t: "layout", mode: "phone", touch: true });
  assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "chat" }, { t: "navPush", level: "viewer" }]);
  r.sent.length = 0;
  r.h.apply({ t: "layout", mode: "tablet", touch: true });
  r.h.apply({ t: "layout", mode: "phone", touch: true });
  assert.deepEqual(navOf(r.sent), [], "phone <-> tablet: the entries stay");
  r.h.apply({ t: "layout", mode: "desktop", touch: false });
  assert.deepEqual(navOf(r.sent), [], "to desktop: the shell collapses, nothing is sent");
  assert.ok(viewerOf(d), "the viewer stays open");
  key(d, viewerOf(d), "Escape");
  assert.deepEqual(navOf(r.sent), []);
  r.h.apply({ t: "layout", mode: "tablet", touch: true });
  assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "chat" }], "the open chat gets its entry again");
});

test("renderer_bundle_has_no_history_access", () => {
  // The shell owns history (nav.ts); the sandboxed renderer only posts navPush/navBack.
  for (const api of ["pushState", "replaceState", "popstate", "history.go", "history.back", "history.forward", "window.top"]) {
    assert.ok(!B.RENDERER_SRCDOC.includes(api), api);
  }
});

test("chats_redrawn_on_chats_reports_the_closed_sheets", () => {
  // Fix round 1 (M4): a "screen: chats" while on chats closes the sheets: the shell is told.
  const r = navChat("phone");
  const d = r.document;
  r.click(chatOverflow(d));
  assert.ok(overflowMenu(d));
  r.sent.length = 0;
  r.h.apply({ t: "screen", screen: "chats" });
  assert.equal(overflowMenu(d), null);
  assert.deepEqual(navOf(r.sent), [{ t: "navBack" }], "the sheet's entry goes, the chat's stays");
  // From another screen (a lock) nothing is reported for what went.
  r.h.apply({ t: "screen", screen: "pair" });
  r.sent.length = 0;
  r.h.apply({ t: "screen", screen: "chats" });
  assert.deepEqual(navOf(r.sent), []);
});


// ---- touch: long press, action sheet, swipe to reply (Task 4) -------------------------------

/**
 * `actionChat` in `layout` (phone touch by default) with fake timers: `fire()` runs the pending
 * long-press timers. CONV open with `items`; `sent` cleared.
 */
function touchChat(items = [rich({ id: "a.1", body: "hello", ts: Date.now() })], { mode = "phone", touch = true, conv = CONV } = {}) {
  const { document, window } = installDom();
  const parent = {};
  let onMsg = null;
  const timers = [];
  const win = {
    parent, addEventListener: (t, fn) => { if (t === "message") onMsg = fn; },
    setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
    clearTimeout: (id) => { if (timers[id - 1]) timers[id - 1].fn = null; },
  };
  const h = M.startRenderer(win, document);
  const sent = [];
  onMsg({ source: parent, ports: [{ postMessage: (a) => sent.push(a) }] });
  h.apply({ t: "layout", mode, touch });
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [CONV, CONV2, GROUP] });
  const row = (title) => elements(document.body).find((e) => e.tagName === "BUTTON" && e.className.startsWith("conv") && e.textContent.includes(title));
  click(document, row(conv.title));
  h.apply({ t: "messages", convId: conv.id, append: true, items: items.map((m) => ({ ...m, convId: conv.id })) });
  sent.length = 0;
  const fire = () => {
    for (const t of timers.filter((x) => x.fn && x.ms === 500)) { const f = t.fn; t.fn = null; f(); }
  };
  const live = () => timers.filter((x) => x.fn && x.ms === 500).length;
  /** Run the pending timers of `ms` (the swallow window after a long press's release: 100). */
  const run = (ms) => {
    for (const t of timers.filter((x) => x.fn && x.ms === ms)) { const f = t.fn; t.fn = null; f(); }
  };
  return { h, document, window, sent, fire, live, run, row };
}
/** Dispatch a pointer event of `type` on `node` (bubbling, cancelable) with those properties. */
function pointer(node, type, { x, y, id = 1, pointerType = "touch" }) {
  const ev = new node.ownerDocument.defaultView.Event(type, { bubbles: true, cancelable: true });
  Object.assign(ev, { clientX: x, clientY: y, pointerId: id, pointerType });
  node.dispatchEvent(ev);
  return ev;
}
const msgNode = (document, text) => [...document.querySelectorAll(".msg")].find((m) => m.textContent.includes(text));
const sheetOf = (document) => document.querySelector(".action-sheet");
const sheetItems = (document) => [...(sheetOf(document)?.querySelectorAll("[role=menuitem]") ?? [])].map((i) => i.textContent);
const replyBar = (document) => document.querySelector(".composer .reply-bar");
/** A swipe on `node` from (100,10) through `moves` (each [x, y]); up at the last one. */
function swipe(node, moves, { up = true } = {}) {
  pointer(node, "pointerdown", { x: 100, y: 10 });
  for (const [x, y] of moves) pointer(node, "pointermove", { x, y });
  if (up) { const [x, y] = moves.at(-1) ?? [100, 10]; pointer(node, "pointerup", { x, y }); }
}

test("long_press_opens_the_reaction_row_and_action_sheet", () => {
  const r = touchChat();
  const d = r.document;
  const node = msgNode(d, "hello");
  pointer(node, "pointerdown", { x: 100, y: 10 });
  assert.ok(sheetOf(d) === null, "nothing before the timer");
  r.fire();
  const s = sheetOf(d);
  assert.ok(s, "the sheet opens");
  assert.ok(!appOf(d).contains(s) && appOf(d).inert, "a modal over the inert UI");
  const row = [...s.querySelectorAll("button.react-emoji")];
  assert.deepEqual(row.map((b) => b.textContent), SIX, "Desktop's six");
  assert.ok(s.querySelector(".react-more"), "and More");
  assert.ok(s.querySelector(".react-box").compareDocumentPosition(s.querySelector(".action-box")) & 4, "the reaction row on top");
  assert.deepEqual(sheetItems(d), ["Reply"], "the entries without React");
  assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "sheet" }], "a sheet level");
  pointer(node, "pointerup", { x: 100, y: 10 });
  const ev = new r.window.Event("click", { bubbles: true, cancelable: true });
  node.dispatchEvent(ev);
  assert.equal(ev.defaultPrevented, true, "the click after the long press is swallowed");
  assert.ok(sheetOf(d), "still open");
  assert.ok(replyBar(d) === null);
  click(d, row[1]);
  assert.deepEqual(sentOf(r, "react"), [{ t: "react", convId: CONV.id, msgId: "a.1", emoji: UP, remove: false }]);
  assert.ok(sheetOf(d) === null, "closed after a pick");
  assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "sheet" }, { t: "navBack" }]);
  // Again: Reply from the sheet; More shows the emoji picker in the sheet, Escape goes back to it.
  pointer(node, "pointerdown", { x: 100, y: 10, id: 2 });
  r.fire();
  click(d, sheetOf(d).querySelector(".react-more"));
  assert.ok(sheetOf(d).querySelector(".emoji-picker"), "the emoji picker in the sheet's place");
  keyOn(d, sheetOf(d).querySelector(".emoji-picker input"), "Escape");
  assert.ok(sheetOf(d)?.querySelector(".react-box"), "back to the sheet");
  assert.deepEqual(sheetItems(d), ["Reply"]);
  assert.equal(navOf(r.sent).length, 3, "the same sheet level all along");
  click(d, sheetOf(d).querySelector(".react-more"));
  click(d, cellOf(d, FIRE));
  assert.deepEqual(sentOf(r, "react").at(-1), { t: "react", convId: CONV.id, msgId: "a.1", emoji: FIRE, remove: false });
  assert.ok(sheetOf(d) === null, "a pick from More closes it");
  pointer(node, "pointerdown", { x: 100, y: 10, id: 4 });
  r.fire();
  click(d, [...sheetOf(d).querySelectorAll("[role=menuitem]")].find((i) => i.textContent === "Reply"));
  assert.ok(sheetOf(d) === null);
  assert.equal(replyBar(d).querySelector(".quote-text").textContent, "hello");
  // A shell back closes it like a user close.
  pointer(node, "pointerdown", { x: 100, y: 10, id: 3 });
  r.fire();
  r.h.apply({ t: "navLevel", level: "chat" });
  assert.ok(sheetOf(d) === null);
  // Our own message without React (canReact false): only the entries, no reaction row.
  const r2 = touchChat([mine({ canReact: false })]);
  pointer(msgNode(r2.document, "my text"), "pointerdown", { x: 100, y: 10 });
  r2.fire();
  assert.ok(sheetOf(r2.document).querySelector(".react-box") === null);
  assert.deepEqual(sheetItems(r2.document), ["Reply", "Edit", "Delete"]);
  // Nothing to offer: no sheet at all.
  const r3 = touchChat([rich({ id: "a.1", body: "gone", deleted: true, ts: Date.now() })]);
  pointer(msgNode(r3.document, "") ?? r3.document.querySelector(".msg"), "pointerdown", { x: 100, y: 10 });
  r3.fire();
  assert.ok(sheetOf(r3.document) === null);
  assert.ok(r3.document.querySelector(".action-menu") === null);
});

test("swipe_right_starts_a_reply", () => {
  const r = touchChat();
  const d = r.document;
  const node = msgNode(d, "hello");
  swipe(node, [[180, 14]], { up: false });
  assert.equal(node.style.getPropertyValue("--swipe"), "80px", "follows the finger");
  pointer(node, "pointermove", { x: 260, y: 14 });
  assert.equal(node.style.getPropertyValue("--swipe"), "96px", "capped at SWIPE_MAX_PX");
  pointer(node, "pointerup", { x: 260, y: 14 });
  assert.equal(node.style.getPropertyValue("--swipe"), "", "removed at the end");
  assert.ok(replyBar(d), "a reply starts");
  assert.equal(replyBar(d).querySelector(".quote-text").textContent, "hello");
  r.fire();
  assert.ok(sheetOf(d) === null, "the swipe cleared the long-press timer");
  assert.equal(r.live(), 0);
  // A pointercancel ends it too, with no reply.
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [rich({ id: "a.2", body: "second", ts: Date.now() + 1 })] });
  click(d, d.querySelector(".reply-close"));
  const n2 = msgNode(d, "second");
  swipe(n2, [[190, 12]], { up: false });
  pointer(n2, "pointercancel", { x: 190, y: 12 });
  assert.equal(n2.style.getPropertyValue("--swipe"), "");
  assert.ok(replyBar(d) === null);
});

test("short_swipe_and_edge_start_do_nothing", () => {
  const r = touchChat();
  const d = r.document;
  const node = msgNode(d, "hello");
  swipe(node, [[140, 11]]);
  assert.ok(replyBar(d) === null, "dx 40: no reply");
  assert.equal(node.style.getPropertyValue("--swipe"), "");
  // A start in the system back zone: no gesture at all (no swipe, no long press).
  pointer(node, "pointerdown", { x: 10, y: 10 });
  pointer(node, "pointermove", { x: 100, y: 12 });
  assert.equal(node.style.getPropertyValue("--swipe"), "");
  r.fire();
  pointer(node, "pointerup", { x: 100, y: 12 });
  assert.ok(replyBar(d) === null);
  assert.ok(sheetOf(d) === null);
  // A swipe to the left does nothing either.
  pointer(node, "pointerdown", { x: 200, y: 10 });
  pointer(node, "pointermove", { x: 100, y: 10 });
  pointer(node, "pointerup", { x: 100, y: 10 });
  assert.ok(replyBar(d) === null);
  assert.equal(node.style.getPropertyValue("--swipe"), "");
});

test("vertical_scroll_never_starts_a_reply_or_long_press", () => {
  const r = touchChat();
  const d = r.document;
  const node = msgNode(d, "hello");
  // A scroll first: the later sideways move is part of it.
  swipe(node, [[104, 40], [180, 44]], { up: false });
  assert.equal(node.style.getPropertyValue("--swipe"), "");
  r.fire();
  assert.ok(sheetOf(d) === null, "no long press after the scroll started");
  pointer(node, "pointerup", { x: 180, y: 44 });
  assert.ok(replyBar(d) === null);
  // A slow drift: still a scroll.
  swipe(node, [[103, 14], [106, 30], [190, 34]], { up: false });
  r.fire();
  pointer(node, "pointerup", { x: 190, y: 34 });
  assert.ok(replyBar(d) === null);
  assert.ok(sheetOf(d) === null);
  // A diagonal (|dx| not more than twice |dy|) is not a swipe either.
  swipe(node, [[118, 19], [200, 60]]);
  assert.ok(replyBar(d) === null);
  // The browser taking over (pointercancel) clears the timer.
  pointer(node, "pointerdown", { x: 100, y: 10 });
  pointer(node, "pointercancel", { x: 100, y: 10 });
  r.fire();
  assert.ok(sheetOf(d) === null);
  assert.equal(r.live(), 0);
});

test("rerender_during_long_press_or_swipe_cancels_it", () => {
  const r = touchChat();
  const d = r.document;
  pointer(msgNode(d, "hello"), "pointerdown", { x: 100, y: 10 });
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [rich({ id: "a.2", body: "new one", ts: Date.now() + 1 })] });
  r.fire();
  assert.ok(sheetOf(d) === null, "no sheet for the vanished node");
  assert.equal(r.live(), 0, "the timer was cleared");
  // A swipe in progress: the re-render ends it; up starts no reply and no translation stays.
  const old = msgNode(d, "hello");
  swipe(old, [[180, 12]], { up: false });
  assert.equal(old.style.getPropertyValue("--swipe"), "80px");
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [rich({ id: "a.3", body: "newer", ts: Date.now() + 2 })] });
  assert.equal(old.style.getPropertyValue("--swipe"), "", "the old node's translation goes");
  const now = msgNode(d, "hello");
  assert.ok(now !== old);
  pointer(now, "pointermove", { x: 200, y: 12 });
  pointer(now, "pointerup", { x: 200, y: 12 });
  assert.ok(replyBar(d) === null, "no reply");
  assert.equal(now.style.getPropertyValue("--swipe"), "", "the new node has no --swipe");
  // The chat closed meanwhile (back): nothing happens later either.
  pointer(now, "pointerdown", { x: 100, y: 10 });
  r.h.apply({ t: "navLevel", level: "list" });
  r.fire();
  assert.ok(sheetOf(d) === null);
});

test("fine_pointer_phone_keeps_menus_and_no_gestures", () => {
  const r = touchChat(undefined, { touch: false });
  const d = r.document;
  const node = msgNode(d, "hello");
  const b = node.querySelector(".msg-actions");
  assert.ok(b, "the … button");
  assert.equal(d.documentElement.dataset.touch, undefined);
  for (const pointerType of ["touch", "mouse"]) {
    pointer(node, "pointerdown", { x: 100, y: 10, pointerType });
    pointer(node, "pointermove", { x: 190, y: 12, pointerType });
    assert.equal(node.style.getPropertyValue("--swipe"), "");
    r.fire();
    pointer(node, "pointerup", { x: 190, y: 12, pointerType });
  }
  assert.equal(r.live(), 0, "no timer at all");
  assert.ok(sheetOf(d) === null);
  assert.ok(replyBar(d) === null);
  const cm = new r.window.Event("contextmenu", { bubbles: true, cancelable: true });
  node.dispatchEvent(cm);
  assert.equal(cm.defaultPrevented, false, "the context menu is left alone");
  click(d, b);
  assert.deepEqual(menuItems(d).map((i) => i.textContent), ["Reply", "React"], "the … menu as on desktop");
  // Touch layout, but a mouse or a pen: no gesture either.
  const t = touchChat();
  const n = msgNode(t.document, "hello");
  for (const pointerType of ["mouse", "pen"]) {
    pointer(n, "pointerdown", { x: 100, y: 10, pointerType });
    pointer(n, "pointermove", { x: 190, y: 12, pointerType });
    pointer(n, "pointerup", { x: 190, y: 12, pointerType });
  }
  assert.equal(t.live(), 0);
  assert.ok(replyBar(t.document) === null);
  // Touch: the context menu is prevented on the messages and the list.
  const cm2 = new t.window.Event("contextmenu", { bubbles: true, cancelable: true });
  n.dispatchEvent(cm2);
  assert.equal(cm2.defaultPrevented, true);
  const cm3 = new t.window.Event("contextmenu", { bubbles: true, cancelable: true });
  t.row("Max").dispatchEvent(cm3);
  assert.equal(cm3.defaultPrevented, true);
});

test("long_press_on_a_chat_row_opens_its_menu_not_the_chat", () => {
  const r = touchChat();
  const d = r.document;
  const row = r.row("Max");
  pointer(row, "pointerdown", { x: 100, y: 10 });
  r.fire();
  pointer(row, "pointerup", { x: 100, y: 10 });
  click(d, row);
  assert.deepEqual(sentOf(r, "openConversation"), [], "the chat does not open");
  assert.ok(sheetOf(d) === null);
  assert.ok(d.querySelector(".action-menu, .react-picker, .overflow-menu") === null, "no other overlay");
  // The row's menu opened instead (pin from web Task 6); Escape closes it.
  assert.ok(d.querySelector(".row-menu"), "the row menu");
  key(d, d.querySelector(".row-menu [role=menuitem]"), "Escape");
  assert.ok(d.querySelector(".row-menu") === null);
  // A tap (up before the timer) opens it as always.
  pointer(row, "pointerdown", { x: 100, y: 10 });
  pointer(row, "pointerup", { x: 100, y: 10 });
  click(d, row);
  assert.deepEqual(sentOf(r, "openConversation").map((a) => a.id), [CONV2.id]);
});

test("deleted_or_read_only_messages_get_no_swipe_reply", () => {
  const r = touchChat([rich({ id: "a.1", body: "", deleted: true, ts: Date.now() })]);
  const node = r.document.querySelector(".msg");
  swipe(node, [[180, 12]]);
  assert.ok(replyBar(r.document) === null, "a tombstone");
  assert.equal(node.style.getPropertyValue("--swipe"), "", "and no translation");
  const g = touchChat([rich({ id: "a.1", body: "hi team", ts: Date.now() })], { conv: { ...GROUP, sendState: "admins-only" } });
  g.h.apply({ t: "conversations", items: [CONV, CONV2, { ...GROUP, sendState: "admins-only" }] });
  const n = msgNode(g.document, "hi team");
  swipe(n, [[180, 12]], { up: false });
  assert.equal(n.style.getPropertyValue("--swipe"), "", "a chat that may not send: no Reply");
  pointer(n, "pointerup", { x: 180, y: 12 });
  assert.ok(g.document.querySelector(".reply-bar") === null);
});

test("touch_hides_the_more_actions_button_in_css", () => {
  const css = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  // Visually hidden but focusable and in the accessibility tree; shown while keyboard-focused (fix round 1 I1).
  assert.ok(!/:root\[data-touch\] \.msg-actions[^{]*\{[^}]*display: none/.test(css), "never display: none");
  assert.match(css, /:root\[data-touch\] \.msg-actions:not\(:focus-visible\) \{[^}]*position: absolute;[^}]*clip-path: inset\(50%\);/);
  // Pinch-zoom stays the browser's on the timeline (I3).
  assert.match(css, /:root\[data-touch\] \.msg \{[^}]*touch-action: pan-y pinch-zoom;[^}]*transform: translateX\(var\(--swipe, 0px\)\)/);
  assert.match(css, /:root\[data-touch\] \.conv \{ user-select: none; -webkit-touch-callout: none; \}/);
});

test("a_second_finger_ends_the_gesture", () => {
  const r = touchChat();
  const d = r.document;
  const node = msgNode(d, "hello");
  pointer(node, "pointerdown", { x: 100, y: 10 });
  const ev = new r.window.Event("pointerdown", { bubbles: true, cancelable: true });
  Object.assign(ev, { clientX: 150, clientY: 40, pointerId: 2, pointerType: "touch", isPrimary: false });
  node.dispatchEvent(ev);
  r.fire();
  assert.ok(sheetOf(d) === null, "a pinch is no long press");
  pointer(node, "pointermove", { x: 190, y: 12 });
  pointer(node, "pointerup", { x: 190, y: 12 });
  assert.ok(replyBar(d) === null);
  // A gesture whose pointerup was lost does not block the next one.
  pointer(node, "pointerdown", { x: 100, y: 10, id: 3 });
  pointer(node, "pointerdown", { x: 100, y: 10, id: 4 });
  r.fire();
  assert.ok(sheetOf(d));
});

test("the_sheet_closes_when_touch_ends", () => {
  const r = touchChat();
  const d = r.document;
  pointer(msgNode(d, "hello"), "pointerdown", { x: 100, y: 10 });
  r.fire();
  assert.ok(sheetOf(d));
  r.sent.length = 0;
  r.h.apply({ t: "layout", mode: "phone", touch: false });
  assert.ok(sheetOf(d) === null, "closed: its style is touch only");
  assert.equal(appOf(d).inert, false);
  assert.deepEqual(navOf(r.sent), [{ t: "navBack" }], "its level goes");
  // A menu opened from the "…" stays (not a sheet).
  click(d, msgNode(d, "hello").querySelector(".msg-actions"));
  r.h.apply({ t: "layout", mode: "tablet", touch: true });
  r.h.apply({ t: "layout", mode: "phone", touch: false });
  assert.ok(menuOf(d));
});


// ---- fix round 1 ----

test("touch_keeps_the_more_actions_button_reachable_by_keyboard", () => {
  // I1: on touch the "…" is visually hidden (CSS), not removed: it is in the DOM, focusable and opens the actions.
  const r = touchChat([rich({ id: "a.1", body: "hello", ts: Date.now() })]);
  const d = r.document;
  const f = trackFocus(d);
  try {
    const b = msgNode(d, "hello").querySelector(".msg-actions");
    assert.ok(b, "the … is there on touch");
    assert.notEqual(b.getAttribute("tabindex"), "-1", "in the tab order");
    assert.equal(b.hidden, false);
    assert.equal(b.getAttribute("aria-label"), "More actions");
    click(d, b);
    assert.deepEqual(menuItems(d).map((i) => i.textContent), ["Reply", "React"], "the actions open");
    assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "sheet" }]);
    key(d, menuItems(d)[0], "Escape");
    assert.ok(menuOf(d) === null);
    assert.ok(f.last === msgNode(d, "hello").querySelector(".msg-actions"), "focus back on the …");
    // A sheet from a long press closes to the message list (the … was not used).
    pointer(msgNode(d, "hello"), "pointerdown", { x: 100, y: 10 });
    r.fire();
    key(d, sheetOf(d), "Escape");
    assert.ok(sheetOf(d) === null);
    assert.ok(f.last === d.querySelector(".messages"), "focus on the message list");
  } finally { f.restore(); }
});

test("contextmenu_on_touch_opens_the_sheet_once", () => {
  // I1: a right click or an accessibility long-click arrives as contextmenu: the sheet opens.
  const r = touchChat();
  const d = r.document;
  const node = msgNode(d, "hello");
  const cm = new r.window.Event("contextmenu", { bubbles: true, cancelable: true });
  node.querySelector(".bubble").dispatchEvent(cm);
  assert.equal(cm.defaultPrevented, true);
  assert.ok(sheetOf(d), "the sheet opens");
  assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "sheet" }]);
  key(d, sheetOf(d), "Escape");
  r.sent.length = 0;
  // With a touch press under way (Android sends contextmenu before our timer): one sheet only.
  pointer(node, "pointerdown", { x: 100, y: 10, id: 5 });
  node.dispatchEvent(new r.window.Event("contextmenu", { bubbles: true, cancelable: true }));
  r.fire();
  assert.equal(d.querySelectorAll(".action-sheet").length, 1, "one sheet");
  assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "sheet" }], "one level");
  // Its release's click on the backdrop is swallowed as after a long press.
  pointer(node, "pointerup", { x: 100, y: 10, id: 5 });
  click(d, sheetOf(d));
  assert.ok(sheetOf(d), "still open");
  // Outside a message: prevented, nothing opens.
  key(d, sheetOf(d), "Escape");
  const cm2 = new r.window.Event("contextmenu", { bubbles: true, cancelable: true });
  d.querySelector(".messages").dispatchEvent(cm2);
  assert.equal(cm2.defaultPrevented, true);
  assert.ok(sheetOf(d) === null);
});

test("desktop_keeps_contextmenu_and_the_visible_more_button", () => {
  const r = touchChat(undefined, { mode: "desktop", touch: false });
  const d = r.document;
  const node = msgNode(d, "hello");
  const cm = new r.window.Event("contextmenu", { bubbles: true, cancelable: true });
  node.dispatchEvent(cm);
  assert.equal(cm.defaultPrevented, false, "the browser's own menu");
  assert.ok(sheetOf(d) === null);
  assert.equal(d.documentElement.dataset.touch, undefined, "no touch CSS");
  click(d, node.querySelector(".msg-actions"));
  assert.deepEqual(menuItems(d).map((i) => i.textContent), ["Reply", "React"]);
  assert.deepEqual(navOf(r.sent), [], "no history on desktop");
});

test("the_swallow_ends_with_the_release_window", () => {
  // I2: only the release's own click is eaten; a later bare click (a screen reader's) acts.
  const r = touchChat();
  const d = r.document;
  const node = msgNode(d, "hello");
  pointer(node, "pointerdown", { x: 100, y: 10 });
  r.fire();
  pointer(node, "pointerup", { x: 100, y: 10 });
  r.run(100);
  // (linkedom has no capture phase: the backdrop shows whether the flag is still armed.)
  click(d, sheetOf(d));
  assert.ok(sheetOf(d) === null, "a bare click after the window is not swallowed");
  pointer(node, "pointerdown", { x: 100, y: 10, id: 7 });
  r.fire();
  pointer(node, "pointerup", { x: 100, y: 10, id: 7 });
  r.run(100);
  click(d, [...sheetOf(d).querySelectorAll("[role=menuitem]")].find((i) => i.textContent === "Reply"));
  assert.ok(sheetOf(d) === null, "the item acted");
  assert.ok(replyBar(d), "a reply starts");
  // A pointercancel ends it the same way (backdrop click after the window closes the sheet).
  click(d, d.querySelector(".reply-close"));
  pointer(node, "pointerdown", { x: 100, y: 10, id: 2 });
  r.fire();
  pointer(node, "pointercancel", { x: 100, y: 10, id: 2 });
  r.run(100);
  click(d, sheetOf(d));
  assert.ok(sheetOf(d) === null);
});

test("backdrop_click_right_after_the_long_press_keeps_the_sheet", () => {
  // M2: Chrome sends the release's click to the sheet's backdrop now under the finger.
  const r = touchChat();
  const d = r.document;
  const node = msgNode(d, "hello");
  pointer(node, "pointerdown", { x: 100, y: 10 });
  r.fire();
  pointer(node, "pointerup", { x: 100, y: 10 });
  const ev = new r.window.Event("click", { bubbles: true, cancelable: true });
  sheetOf(d).dispatchEvent(ev);
  assert.ok(sheetOf(d), "the sheet stays open");
  // The next backdrop click is a real one.
  click(d, sheetOf(d));
  assert.ok(sheetOf(d) === null);
});

test("a_key_clears_the_swallow", () => {
  const r = touchChat();
  const d = r.document;
  const node = msgNode(d, "hello");
  pointer(node, "pointerdown", { x: 100, y: 10 });
  r.fire();
  key(d, sheetOf(d), "Tab");
  click(d, sheetOf(d));
  assert.ok(sheetOf(d) === null, "the click after a key is not swallowed");
});

test("a_second_finger_anywhere_ends_the_gesture", () => {
  // M3: the second finger on the composer, outside the message list.
  const r = touchChat();
  const d = r.document;
  const node = msgNode(d, "hello");
  pointer(node, "pointerdown", { x: 100, y: 10 });
  const ev = new r.window.Event("pointerdown", { bubbles: true, cancelable: true });
  Object.assign(ev, { clientX: 150, clientY: 700, pointerId: 2, pointerType: "touch", isPrimary: false });
  ta(d).dispatchEvent(ev);
  r.fire();
  assert.ok(sheetOf(d) === null, "no long press");
  assert.equal(r.live(), 0);
  // On a chat row press too.
  r.h.apply({ t: "navLevel", level: "list" });
  const row = r.row("Max");
  pointer(row, "pointerdown", { x: 100, y: 10, id: 3 });
  const ev2 = new r.window.Event("pointerdown", { bubbles: true, cancelable: true });
  Object.assign(ev2, { clientX: 150, clientY: 700, pointerId: 4, pointerType: "touch", isPrimary: false });
  d.body.dispatchEvent(ev2);
  r.fire();
  pointer(row, "pointerup", { x: 100, y: 10, id: 3 });
  click(d, row);
  assert.deepEqual(sentOf(r, "openConversation").map((a) => a.id), [CONV2.id], "no long press: the tap opens it");
});

test("release_moves_focus_to_the_sheets_first_control", () => {
  // M4: Chrome's compat mousedown focuses the overlay; the release (and its swallowed click) puts it back.
  const reactions = { chips: [{ emoji: UP, count: 1, mine: true }], by: [{ name: "You", emoji: UP, group: 0 }], tabs: [0] };
  const r = touchChat([rich({ id: "a.1", body: "hello", ts: Date.now(), reactions })]);
  const d = r.document;
  const f = trackFocus(d);
  try {
    const node = msgNode(d, "hello");
    pointer(node, "pointerdown", { x: 100, y: 10 });
    r.fire();
    const ours = [...sheetOf(d).querySelectorAll(".react-emoji")][1];
    assert.ok(f.last === ours, "on open: our reaction");
    f.last = null;
    pointer(node, "pointerup", { x: 100, y: 10 });
    assert.ok(f.last === ours, "on release");
    f.last = sheetOf(d);
    click(d, sheetOf(d));
    assert.ok(f.last === ours, "after the swallowed click");
  } finally { f.restore(); }
});

// ---- fix round 2 ----

test("contextmenu_during_a_swipe_ends_it", () => {
  // A swipe in progress, then a contextmenu (an a11y long-click, Android): the sheet opens, the swipe is over.
  const r = touchChat();
  const d = r.document;
  const node = msgNode(d, "hello");
  swipe(node, [[150, 12]], { up: false });
  assert.equal(node.style.getPropertyValue("--swipe"), "50px");
  node.dispatchEvent(new r.window.Event("contextmenu", { bubbles: true, cancelable: true }));
  assert.ok(sheetOf(d) !== null, "the sheet opens");
  assert.equal(node.style.getPropertyValue("--swipe"), "", "the translation goes");
  pointer(node, "pointermove", { x: 200, y: 12 });
  pointer(node, "pointerup", { x: 200, y: 12 });
  assert.ok(replyBar(d) === null, "no reply from its release");
  assert.equal(node.style.getPropertyValue("--swipe"), "");
  // A press pending on another message: its timer is cleared too.
  key(d, sheetOf(d), "Escape");
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [rich({ id: "a.2", body: "second", ts: Date.now() + 1 })] });
  pointer(msgNode(d, "hello"), "pointerdown", { x: 100, y: 10, id: 3 });
  msgNode(d, "second").dispatchEvent(new r.window.Event("contextmenu", { bubbles: true, cancelable: true }));
  assert.equal(r.live(), 0, "the other press's timer is cleared");
});

test("edge_zone_long_press_by_contextmenu_keeps_the_sheet_after_release", () => {
  // A press in the 24 px edge zone starts no gesture; Android's contextmenu still opens the sheet,
  // and the click of that finger's release (on the backdrop) is swallowed.
  const r = touchChat();
  const d = r.document;
  const node = msgNode(d, "hello");
  pointer(node, "pointerdown", { x: 10, y: 10, id: 4 });
  node.dispatchEvent(new r.window.Event("contextmenu", { bubbles: true, cancelable: true }));
  assert.ok(sheetOf(d) !== null, "the sheet opens");
  pointer(node, "pointerup", { x: 10, y: 10, id: 4 });
  click(d, sheetOf(d));
  assert.ok(sheetOf(d) !== null, "the release's click closes nothing");
  // Only that click: after the window a backdrop click closes it.
  r.run(100);
  click(d, sheetOf(d));
  assert.ok(sheetOf(d) === null);
  // No finger down (a mouse right click, an a11y long-click): nothing is swallowed.
  node.dispatchEvent(new r.window.Event("contextmenu", { bubbles: true, cancelable: true }));
  click(d, sheetOf(d));
  assert.ok(sheetOf(d) === null, "a click closes it at once");
});

// ---- received text styles (text styles, Task 1) ---------------------------------------------

// The element tree of a node: [tag.class, children...] for elements, the text for text nodes
// and for safeText's bare text spans.
const tree = (n) => n.nodeType === 3 ? n.textContent
  : n.tagName === "SPAN" && n.attributes.length === 0 && [...n.childNodes].every((c) => c.nodeType === 3) ? n.textContent
  : [n.tagName.toLowerCase() + (n.className ? "." + String(n.className).split(" ").join(".") : ""), ...[...n.childNodes].map(tree)];

test("rich_text_nests_styles_like_desktop", () => {
  const b = R.renderMessage(rich({ body: "ab cd", ranges: [
    { start: 0, length: 5, kind: "bold" }, { start: 3, length: 2, kind: "italic" },
  ] }), () => {});
  assert.deepEqual([...bodyOf(b).childNodes].map(tree), [["strong", "ab ", ["em", "cd"]]]);
  assert.equal(bodyOf(b).textContent, "ab cd", "the text is unchanged");
  // All four on one run: strong innermost, then em, s, span.mono outermost.
  const all = R.renderMessage(rich({ body: "x y", ranges: ["bold", "italic", "strikethrough", "monospace"]
    .map((kind) => ({ start: 0, length: 1, kind })) }), () => {});
  assert.deepEqual([...bodyOf(all).childNodes].map(tree), [["span.mono", ["s", ["em", ["strong", "x"]]]], " y"]);
  // Overlapping styles of different kinds: each piece wrapped by what covers it.
  const over = R.renderMessage(rich({ body: "abcd", ranges: [
    { start: 0, length: 3, kind: "bold" }, { start: 1, length: 3, kind: "strikethrough" },
  ] }), () => {});
  assert.deepEqual([...bodyOf(over).childNodes].map(tree), [["strong", "a", ["s", "bc"]], ["s", "d"]]);
  // Names and text are never markup.
  const evil = R.renderMessage(rich({ body: "<b>x</b>", ranges: [{ start: 0, length: 8, kind: "bold" }] }), () => {});
  assert.deepEqual([...bodyOf(evil).childNodes].map(tree), [["strong", "<b>x</b>"]]);
});

test("styled_text_inside_a_hidden_spoiler_stays_hidden_until_revealed", () => {
  const b = R.renderMessage(rich({ body: "ab cd", ranges: [
    { start: 0, length: 5, kind: "spoiler" }, { start: 0, length: 2, kind: "bold" },
  ] }), () => {});
  const [sp] = byClass(b, "spoiler");
  assert.equal(sp.childNodes.length, 0, "the hidden span has no children");
  assert.ok(!b.textContent.includes("ab"));
  assert.ok(!elements(b).some((e) => e.tagName === "STRONG"), "no styled element while hidden");
  click(document, sp);
  assert.ok(classesOf(sp).includes("revealed"));
  assert.deepEqual([...sp.childNodes].map(tree), [["strong", "ab"], " cd"]);
});

test("styles_keep_links_and_mentions", () => {
  let opened = null;
  const l = R.renderMessage(rich({ body: "see https://signal.org", ranges: [{ start: 0, length: 22, kind: "bold" }] }), (u) => { opened = u; });
  // The bold is split at the link's edges; the link holds its bold part (linkedNodes).
  assert.deepEqual(elements(l).filter((e) => e.tagName === "STRONG").map((e) => e.textContent), ["see ", "https://signal.org"]);
  const link = elements(l).find((e) => e.tagName === "BUTTON" && classesOf(e).includes("link"));
  assert.ok(link, "the link stays a link in the bold text");
  assert.deepEqual([...link.childNodes].map(tree), [["strong", "https://signal.org"]]);
  click(document, link);
  assert.equal(opened, "https://signal.org");
  const m = R.renderMessage(rich({ body: "hi \uFFFC", ranges: [
    { start: 3, length: 1, kind: "mention", name: "Ann" }, { start: 3, length: 1, kind: "bold" },
  ] }), () => {});
  assert.deepEqual([...bodyOf(m).childNodes].map(tree), ["hi ", ["strong", ["span.mention", "@Ann"]]]);
  // In a quote too.
  const q = R.renderMessage(rich({ body: "re", quote: { authorName: "Bea", text: "old news", state: "normal",
    ranges: [{ start: 4, length: 4, kind: "italic" }] } }), () => {});
  assert.ok(elements(q).some((e) => e.tagName === "EM" && e.textContent === "news"), "the quote shows the style");
});

test("a_style_inside_a_url_keeps_one_link_to_the_full_url", () => {
  // Desktop L292-306: links are found over the whole text and stay one link across formatting.
  const linksOf = (body, ranges) => {
    const opened = [];
    const b = R.renderMessage(rich({ body, ranges }), (u) => opened.push(u));
    const links = elements(b).filter((e) => e.tagName === "BUTTON" && classesOf(e).includes("link"));
    for (const l of links) click(document, l);
    return { b, links, opened };
  };
  const path = linksOf("https://example.com/path", [{ start: 20, length: 4, kind: "bold" }]);
  assert.equal(path.links.length, 1, "one button");
  assert.deepEqual(path.opened, ["https://example.com/path"], "the full URL");
  assert.equal(path.links[0].textContent, "https://example.com/path");
  assert.ok(elements(path.links[0]).some((e) => e.tagName === "STRONG" && e.textContent === "path"), "bold inside the link");
  const host = linksOf("https://example.com/", [{ start: 8, length: 7, kind: "italic" }]);
  assert.equal(host.links.length, 1);
  assert.deepEqual(host.opened, ["https://example.com/"]);
  assert.ok(elements(host.links[0]).some((e) => e.tagName === "EM" && e.textContent === "example"));
  const lead = linksOf("see https://signal.org/donate now", [{ start: 0, length: 8, kind: "bold" }]);
  assert.equal(lead.links.length, 1, "a bold over 'see http' still links the whole URL");
  assert.deepEqual(lead.opened, ["https://signal.org/donate"]);
  assert.equal(bodyOf(lead.b).textContent, "see https://signal.org/donate now");
  // A trailing period stays outside the link, styled or not.
  const dot = linksOf("go https://a.example/x.", [{ start: 0, length: 23, kind: "monospace" }]);
  assert.deepEqual(dot.opened, ["https://a.example/x"]);
});

const linkButtons = (n) => elements(n).filter((e) => e.tagName === "BUTTON" && classesOf(e).includes("link"));

test("a_url_over_a_hidden_spoiler_is_no_link_until_revealed", () => {
  // Controller ruling: neither the visible part nor the confirm dialog may show the hidden text.
  const opened = [];
  const b = R.renderMessage(rich({ body: "go https://a.example/secret now", ranges: [{ start: 21, length: 6, kind: "spoiler" }] }),
    (u) => opened.push(u));
  assert.equal(linkButtons(b).length, 0, "no link while the spoiler is hidden");
  assert.ok(bodyOf(b).textContent.startsWith("go https://a.example/"), "the visible part is plain text");
  assert.ok(!b.textContent.includes("secret"));
  click(document, byClass(b, "spoiler")[0]);
  const links = linkButtons(b);
  assert.equal(links.length, 1, "revealed: one link");
  assert.equal(links[0].textContent, "https://a.example/secret");
  click(document, links[0]);
  assert.deepEqual(opened, ["https://a.example/secret"]);
  assert.equal(bodyOf(b).textContent, "go https://a.example/secret now");
  // Already revealed (a re-render): one link at once.
  const got = [];
  const nodes = R.renderRich("https://a.example/secret", [{ start: 18, length: 6, kind: "spoiler" }],
    { onOpenLink: (u) => got.push(u), spoilers: { revealed: new Set([0]), reveal: () => {} } }, document);
  const wrap = document.createElement("div");
  wrap.append(...nodes);
  assert.equal(linkButtons(wrap).length, 1);
  click(document, linkButtons(wrap)[0]);
  assert.deepEqual(got, ["https://a.example/secret"]);
  // Two spoilers in one URL: a link only once both are revealed; other links stay links.
  const two = R.renderMessage(rich({ body: "https://a.example/ab/cd https://b.example/", ranges: [
    { start: 18, length: 2, kind: "spoiler" }, { start: 21, length: 2, kind: "spoiler" },
  ] }), () => {});
  assert.equal(linkButtons(two).length, 1, "only the other URL");
  click(document, byClass(two, "spoiler")[0]);
  assert.equal(linkButtons(two).length, 1, "one spoiler still hidden: still no link");
  assert.ok(!two.textContent.includes("cd"));
  click(document, byClass(two, "spoiler").find((e) => !classesOf(e).includes("revealed")));
  assert.deepEqual(linkButtons(two).map((e) => e.textContent), ["https://a.example/ab/cd", "https://b.example/"]);
});

test("each_url_links_once_its_own_spoilers_are_revealed", () => {
  // Spoiler 0 covers the end of the first URL, the gap and the start of the second; spoiler 1
  // lies inside the second URL only.
  const body = "https://a.example/xy https://b.example/zw/qq";
  const opened = [];
  const b = R.renderMessage(rich({ body, ranges: [
    { start: 18, length: 11, kind: "spoiler" }, { start: 42, length: 2, kind: "spoiler" },
  ] }), (u) => opened.push(u));
  assert.equal(linkButtons(b).length, 0);
  click(document, byClass(b, "spoiler")[0]);
  assert.deepEqual(linkButtons(b).map((e) => e.textContent), ["https://a.example/xy"], "the first URL is linked, not the second");
  assert.ok(!b.textContent.includes("qq"), "the second spoiler is still hidden");
  click(document, byClass(b, "spoiler").find((e) => !classesOf(e).includes("revealed")));
  assert.deepEqual(linkButtons(b).map((e) => e.textContent), ["https://a.example/xy", "https://b.example/zw/qq"]);
  for (const l of linkButtons(b)) click(document, l);
  assert.deepEqual(opened, ["https://a.example/xy", "https://b.example/zw/qq"]);
  assert.equal(bodyOf(b).textContent, body);
});

test("a_keyboard_reveal_focuses_the_link_of_the_revealed_spoiler", () => {
  // As each_url_links_once_its_own_spoilers_are_revealed: one shared spoiler, one in URL 2 only.
  const f = trackFocus(document);
  Object.defineProperty(document, "activeElement", { configurable: true, get: () => f.last ?? document.body });
  try {
    const b = R.renderMessage(rich({ body: "https://a.example/xy https://b.example/zw/qq", ranges: [
      { start: 18, length: 11, kind: "spoiler" }, { start: 42, length: 2, kind: "spoiler" },
    ] }), () => {});
    const hidden = () => byClass(b, "spoiler").find((e) => !classesOf(e).includes("revealed"));
    let sp = hidden();
    sp.focus();
    key(document, sp, "Enter");
    assert.equal(f.last?.textContent, "https://a.example/xy", "the shared spoiler's ready link");
    sp = hidden();
    sp.focus();
    key(document, sp, "Enter");
    assert.equal(f.last?.tagName, "BUTTON");
    assert.equal(f.last?.textContent, "https://b.example/zw/qq", "the second URL's link, not the first");
    // A reveal that links nothing leaves the focus alone.
    const c = R.renderMessage(rich({ body: "https://a.example/xy/zz", ranges: [
      { start: 18, length: 2, kind: "spoiler" }, { start: 21, length: 2, kind: "spoiler" },
    ] }), () => {});
    const first = byClass(c, "spoiler")[0];
    first.focus();
    key(document, first, "Enter");
    assert.equal(f.last, first, "still on the revealed span");
  } finally { delete document.activeElement; f.restore(); }
});

test("a_styled_link_opens_what_linkify_opens", () => {
  const both = (body, ranges) => {
    const opened = [[], []];
    const plain = R.renderMessage(rich({ body }), (u) => opened[0].push(u));
    const styled = R.renderMessage(rich({ body, ranges }), (u) => opened[1].push(u));
    for (const l of linkButtons(plain)) click(document, l);
    for (const l of linkButtons(styled)) click(document, l);
    assert.equal(opened[0].length, 1);
    assert.deepEqual(opened[1], opened[0]);
    return { url: opened[0][0], styled };
  };
  // Combining marks past MAX_COMBINING_RUN are cut from the URL as from its label.
  const marks = both("see https://a.example/e" + "\u0301".repeat(12) + "x end", [{ start: 0, length: 3, kind: "bold" }]);
  assert.equal(marks.url, "https://a.example/e" + "\u0301".repeat(4) + "x");
  assert.equal(linkButtons(marks.styled)[0].textContent, marks.url);
  // A URL cut by the byte budget opens only what is shown.
  const budget = both("x".repeat(64 * 1024 - 30) + " https://a.example/" + "y".repeat(100), [{ start: 0, length: 1, kind: "italic" }]);
  assert.ok(budget.url.length < 40, budget.url);
  assert.ok(budget.url.startsWith("https://a.example/"), budget.url);
});

test("a_huge_styled_message_renders_in_linear_time", () => {
  // ~1 MiB of URL-like text with a style range (the core's body limit), and a long run of
  // trailing punctuation: the link scan sees only the shown text and trims in linear time.
  const huge = "https://a.example/" + ".".repeat(1024 * 1024) + "a";
  let t = performance.now();
  const b = R.renderMessage(rich({ body: huge, ranges: [{ start: 0, length: 5, kind: "bold" }] }), () => {});
  assert.ok(performance.now() - t < 200, `styled: ${performance.now() - t} ms`);
  // As linkify: the shown URL is cut by the byte budget and too long, so no link either way.
  assert.equal(linkButtons(b).length, linkButtons(R.renderMessage(rich({ body: huge }), () => {})).length);
  const punct = "https://a.example/" + ".".repeat(60 * 1024) + "a";
  t = performance.now();
  R.renderMessage(rich({ body: punct }), () => {});
  assert.ok(performance.now() - t < 200, `plain: ${performance.now() - t} ms`);
  const trailing = "https://a.example/x" + ")".repeat(60 * 1024);
  t = performance.now();
  const tb = R.renderMessage(rich({ body: trailing, ranges: [{ start: 0, length: 1, kind: "bold" }] }), () => {});
  assert.ok(performance.now() - t < 200, `trailing: ${performance.now() - t} ms`);
  const got = [];
  for (const l of linkButtons(tb)) { l.addEventListener("click", () => got.push(l.textContent)); click(document, l); }
  assert.deepEqual(got, ["https://a.example/x"], "the punctuation is trimmed");
});

test("a_style_crossing_a_hidden_spoiler_edge", () => {
  const b = R.renderMessage(rich({ body: "abcdef", ranges: [
    { start: 0, length: 4, kind: "bold" }, { start: 2, length: 4, kind: "spoiler" },
  ] }), () => {});
  const [sp] = byClass(b, "spoiler");
  assert.equal(sp.childNodes.length, 0, "the hidden part shows nothing");
  assert.deepEqual([...bodyOf(b).childNodes].filter((n) => n !== sp).map(tree), [["strong", "ab"]]);
  assert.ok(!b.textContent.includes("cd"));
  click(document, sp);
  assert.deepEqual([...sp.childNodes].map(tree), [["strong", "cd"], "ef"], "revealed, it shows its styles");
});

test("the_reply_bar_shows_the_styles", () => {
  const q = R.replyQuoteOf(rich({ body: "old news", ranges: [{ start: 4, length: 4, kind: "bold" }] }), "Bea");
  assert.deepEqual(q.ranges, [{ start: 4, length: 4, kind: "bold" }]);
  const bar = R.renderReplyBar(q, () => {});
  assert.ok(elements(bar).some((e) => e.tagName === "STRONG" && e.textContent === "news"));
});

// ---- text styles, Task 4: the composer's styles are sent (plan R2, R7) --------------------

test("submit_sends_styles_and_the_pending_bubble_shows_them", () => {
  const r = actionChat([]);
  typeIn(r.document, "bold text");
  const t = ta(r.document);
  t.selectionStart = 0;
  t.selectionEnd = 4;
  assert.equal(r.h.formatSelection("bold"), true);
  key(r.document, t, "Enter");
  assert.deepEqual(noToken(lastText(r)), { t: "sendText", convId: CONV.id, text: "bold text",
    styles: [{ start: 0, length: 4, style: "bold" }] });
  const [p] = pendingEls(r.document);
  const strong = elements(p).filter((e) => e.tagName === "STRONG");
  assert.deepEqual(strong.map((e) => e.textContent), ["bold"]);
  // The composer is empty and its styles are gone: the next text is plain.
  typeIn(r.document, "plain");
  key(r.document, ta(r.document), "Enter");
  assert.deepEqual(noToken(lastText(r)), { t: "sendText", convId: CONV.id, text: "plain" });
  // A collapsed caret formats nothing (R4).
  typeIn(r.document, "x");
  t.selectionStart = 1;
  t.selectionEnd = 1;
  assert.equal(r.h.formatSelection("italic"), false);
});

test("undo_that_selects_the_text_it_restores_keeps_styles_on_their_letters", () => {
  // Final review M1: undo restores "ab" after the bold "ab" and selects it (caret at its start).
  const r = actionChat([]);
  typeIn(r.document, "ab");
  const t = ta(r.document);
  t.selectionStart = 0;
  t.selectionEnd = 2;
  assert.equal(r.h.formatSelection("bold"), true);
  t.value = "abab";
  t.selectionStart = 2;
  t.selectionEnd = 4;
  t.dispatchEvent(Object.assign(new r.document.defaultView.Event("input", { bubbles: true }), { inputType: "historyUndo" }));
  t.selectionStart = t.selectionEnd = 4;
  key(r.document, t, "Enter");
  assert.deepEqual(noToken(lastText(r)), { t: "sendText", convId: CONV.id, text: "abab",
    styles: [{ start: 0, length: 2, style: "bold" }] });
});

test("a_caption_carries_the_styles_on_the_last_draft", async () => {
  const r = draftChat();
  r.click(r.row("Lena"));
  r.paste([fileOf("a.zip", ZIP_FILE()), fileOf("b.zip", ZIP_FILE())]);
  await settle();
  const t = r.ta();
  t.value = "see this";
  t.dispatchEvent(new r.window.Event("input", { bubbles: true }));
  t.selectionStart = 4;
  t.selectionEnd = 8;
  assert.equal(r.h.formatSelection("italic"), true);
  r.click(r.document.querySelector(".send"));
  const first = r.sent().filter((a) => a.t === "sendAttachment");
  assert.equal(first.length, 1);
  assert.equal("styles" in first[0], false, "no caption, no styles");
  r.h.apply({ t: "attachmentSendDone", convId: "aci:1", notSaved: false });
  const last = r.sent().filter((a) => a.t === "sendAttachment").at(-1);
  assert.deepEqual([last.fileName, last.caption, last.styles], ["b.zip", "see this", [{ start: 4, length: 4, style: "italic" }]]);
});

// ---- Task 4 fix round 4: styles travel with cut, copy, paste and drag in the composer ----

/** An `input` of kind `inputType` after the composer's value became `value` (caret at `caret`). */
const inputAs = (document, value, caret, inputType) => {
  const t = ta(document);
  t.value = value;
  t.selectionStart = t.selectionEnd = caret;
  t.dispatchEvent(Object.assign(new document.defaultView.Event("input", { bubbles: true }), { inputType }));
};
const clipEvent = (document, type, text, field = "clipboardData") => {
  const e = new document.defaultView.Event(type, { bubbles: true, cancelable: true });
  e[field] = { files: [], items: [], types: ["text/plain"], getData: (k) => (k === "text/plain" ? text : "") };
  ta(document).dispatchEvent(e);
};
const select = (document, a, b) => { const t = ta(document); t.selectionStart = a; t.selectionEnd = b; };

test("a_cut_spoiler_pasted_at_the_end_is_sent_spoilered", () => {
  const r = actionChat([mine({ body: "teh secret plan", ranges: [{ start: 4, length: 6, kind: "spoiler" }],
    editRanges: [{ start: 4, length: 6, kind: "spoiler" }] })]);
  click(r.document, r.document.querySelector(".msg-actions"));
  click(r.document, menuItems(r.document).find((i) => i.textContent === "Edit"));
  select(r.document, 4, 8);
  clipEvent(r.document, "cut", "");
  inputAs(r.document, "teh et plan", 4, "deleteByCut");
  clipEvent(r.document, "paste", "secr");
  inputAs(r.document, "teh et plansecr", 15, "insertFromPaste");
  key(r.document, ta(r.document), "Enter");
  const [a] = sentOf(r, "edit");
  assert.equal(a.text, "teh et plansecr");
  assert.ok(a.styles.some((s) => s.style === "spoiler" && s.start <= 11 && s.start + s.length >= 15), JSON.stringify(a.styles));
});

test("a_copied_bold_word_pastes_bold_and_other_text_plain", () => {
  const r = actionChat([]);
  typeIn(r.document, "make it bold");
  select(r.document, 8, 12);
  r.h.formatSelection("bold");
  clipEvent(r.document, "copy", "");
  clipEvent(r.document, "paste", "bold");
  inputAs(r.document, "make it bold bold", 17, "insertFromPaste");
  clipEvent(r.document, "paste", "plain");
  inputAs(r.document, "make it bold bold plain", 23, "insertFromPaste");
  key(r.document, ta(r.document), "Enter");
  assert.deepEqual(noToken(lastText(r)).styles, [{ start: 8, length: 4, style: "bold" }, { start: 13, length: 4, style: "bold" }]);
});

test("a_drag_moved_spoiler_stays_spoilered", () => {
  const r = actionChat([mine({ body: "teh secret plan", ranges: [{ start: 4, length: 6, kind: "spoiler" }],
    editRanges: [{ start: 4, length: 6, kind: "spoiler" }] })]);
  click(r.document, r.document.querySelector(".msg-actions"));
  click(r.document, menuItems(r.document).find((i) => i.textContent === "Edit"));
  select(r.document, 4, 10);
  ta(r.document).dispatchEvent(new r.document.defaultView.Event("dragstart", { bubbles: true }));
  inputAs(r.document, "teh  plan", 4, "deleteByDrag");
  clipEvent(r.document, "drop", "secret", "dataTransfer");
  inputAs(r.document, "teh  plan secret", 16, "insertFromDrop");
  key(r.document, ta(r.document), "Enter");
  const [a] = sentOf(r, "edit");
  assert.ok(a.styles.some((s) => s.style === "spoiler" && s.start <= 10 && s.start + s.length >= 16), JSON.stringify(a.styles));
});

// ---- text styles, Task 5: the styled mirror behind the composer textarea (plan R5) --------

const ALL_REAL = { bold: "real", italic: "real", monospace: "real" };
/** A mirror node as [tag, class, ...children] (text as itself); attributes other than class fail. */
const mirrorTree = (n) => {
  if (n.nodeType === 3) return n.data;
  const attrs = [...n.attributes].map((a) => a.name).filter((a) => a !== "class");
  assert.deepEqual(attrs, [], "no attribute but class");
  return [n.tagName.toLowerCase(), n.className, ...[...n.childNodes].map(mirrorTree)];
};
const mirrorOf = (document) => document.querySelector(".composer .compose-mirror");

test("mirror_is_text_nodes_in_styled_spans_only", () => {
  const nodes = R.renderDraftMirror("ab cd\n", [{ start: 0, end: 5, style: "bold" }, { start: 3, end: 5, style: "spoiler" }], [], ALL_REAL, document);
  assert.deepEqual(nodes.map(mirrorTree), [
    ["span", "draft-bold", "ab "],
    ["span", "draft-bold", ["span", "draft-spoiler", "cd"]],
    "\n",
    "\u200b",
  ]);
  const wrap = document.createElement("div");
  wrap.append(...nodes);
  assert.equal(wrap.textContent, "ab cd\n\u200b");
  // Every class in the fixed order, the neutral looks, a mention innermost.
  const all = R.renderDraftMirror("@Ann", [
    { start: 0, end: 4, style: "spoiler" }, { start: 0, end: 4, style: "monospace" }, { start: 0, end: 4, style: "strikethrough" },
    { start: 0, end: 4, style: "italic" }, { start: 0, end: 4, style: "bold" },
  ], [{ start: 0, end: 4 }], { bold: "neutral", italic: "neutral", monospace: "neutral" }, document);
  assert.deepEqual(all.map(mirrorTree), [["span", "draft-bold-n", ["span", "draft-italic-n", ["span", "draft-strike",
    ["span", "draft-mono-n", ["span", "draft-spoiler", ["span", "mention", "@Ann"]]]]]]]);
  // Markup in the text stays text; spans past the end, empty or reversed, draw nothing.
  const evil = "<img src=x onerror=1>";
  const out = R.renderDraftMirror(evil, [{ start: 3, end: 99, style: "italic" }, { start: 2, end: 2, style: "bold" }, { start: 5, end: 4, style: "bold" }],
    [{ start: 50, end: 60 }], ALL_REAL, document);
  const box = document.createElement("div");
  box.append(...out);
  assert.equal(box.textContent, evil);
  assert.ok(elements(box).every((e) => e === box || e.tagName === "SPAN"), "no element but span");
  assert.deepEqual(out.map(mirrorTree), ["<im", ["span", "draft-italic", "g src=x onerror=1>"]]);
  // A span ending inside a surrogate pair covers the whole pair; no text node splits it.
  const pair = R.renderDraftMirror("a\u{1F600}b", [{ start: 0, end: 2, style: "bold" }], [], ALL_REAL, document);
  assert.deepEqual(pair.map(mirrorTree), [["span", "draft-bold", "a\u{1F600}"], "b"]);
  // Many overlapping runs and mentions: each piece has exactly the classes covering it.
  const v = "x".repeat(400);
  const many = [];
  for (let i = 0; i < 100; i++) many.push({ start: i * 4, end: i * 4 + 2, style: "bold" }, { start: i * 4 + 1, end: i * 4 + 3, style: "italic" });
  const ms = Array.from({ length: 50 }, (_, i) => ({ start: i * 8 + 2, end: i * 8 + 4 }));
  const got = R.renderDraftMirror(v, many, ms, ALL_REAL, document);
  let at = 0;
  for (const n of got) {
    const classes = [];
    let x = n;
    while (x.nodeType !== 3) { classes.push(x.className); x = x.firstChild; }
    const want = [];
    if (many.some((r) => r.style === "bold" && r.start <= at && at < r.end)) want.push("draft-bold");
    if (many.some((r) => r.style === "italic" && r.start <= at && at < r.end)) want.push("draft-italic");
    if (ms.some((r) => r.start <= at && at < r.end)) want.push("mention");
    assert.deepEqual(classes, want, `at ${at}`);
    at += x.data.length;
  }
  assert.equal(at, 400);
  // Nothing at all for an empty value.
  assert.deepEqual(R.renderDraftMirror("", [], [], ALL_REAL, document), []);
});

test("a_mention_under_a_spoiler_or_monospace_stand_in_shows_their_fill", () => {
  // Final review I1: the mention is innermost, so its own fill would hide the grey around it.
  const nodes = R.renderDraftMirror("@Ann x", [{ start: 0, end: 4, style: "spoiler" }, { start: 0, end: 4, style: "monospace" }],
    [{ start: 0, end: 4 }], { bold: "neutral", italic: "neutral", monospace: "neutral" }, document);
  assert.deepEqual(nodes.map(mirrorTree), [["span", "draft-mono-n", ["span", "draft-spoiler", ["span", "mention", "@Ann"]]], " x"]);
  const css = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  const m = /(?:^|\n)\.compose-mirror \.draft-spoiler \.mention,\s*\.compose-mirror \.draft-mono-n \.mention \{([^}]*)\}/.exec(css);
  assert.ok(m, "a rule for a mention inside a spoiler or a monospace stand-in");
  assert.match(m[1], /background: transparent;/);
  assert.match(m[1], /color: inherit;/, "the mirror's text colour, measured on both fills");
  assert.ok(!/padding|margin|border|font|letter-spacing/.test(m[1]), "metric-neutral");
});

// A width table per class set: `base` the textarea font's advance per character, `by[cls]` a
// look's own (missing: the base); a text's width is the sum, plus `pair[cls+text]` (kerning).
function widths(base, by = {}, pair = {}) {
  const asked = [];
  const width = (classes, text) => {
    const key = classes.join(" ");
    asked.push([key, text]);
    if (pair[key + "|" + text] !== undefined) return pair[key + "|" + text];
    let w = 0;
    for (const ch of text) {
      const t = (classes.length ? by[key] : undefined) ?? base;
      w += t[ch] ?? base[ch] ?? NaN;
    }
    return w;
  };
  return { width, asked };
}
// measureStyleLook measures in batches (one layout each): a per-request width as a batch.
const each = (w) => (reqs) => reqs.map((r) => w(r.classes, r.text));
const lookOf = (w, samples, cache) => R.measureStyleLook(each(w), samples, cache);
const NEUTRAL = { bold: "neutral", italic: "neutral", monospace: "neutral" };
const REAL = { bold: "real", italic: "real", monospace: "real" };
// DejaVu Sans (system-ui on the CI runner) and its looks at 15 px, as headless Chrome measured them.
const DEJAVU = { W: 14.84375, j: 4.171875, i: 4.171875, l: 4.171875, 0: 9.546875, O: 11.8125, a: 9.203125, " ": 4.78125, m: 14.625, M: 12.953125 };
const DEJAVU_MONO = Object.fromEntries(Object.keys(DEJAVU).map((k) => [k, 9.03125]));
const DEJAVU_BOLD = { W: 16.546875, j: 5.15625, i: 5.15625, l: 5.15625, 0: 10.4375, O: 12.765625, a: 10.125, " ": 5.234375, m: 15.640625, M: 14.9375 };

test("neutral_look_when_a_style_changes_widths", () => {
  const same = widths(DEJAVU);
  assert.deepEqual(lookOf(same.width), REAL, "every look keeps every width");
  assert.deepEqual(lookOf(widths(DEJAVU, { "draft-bold": DEJAVU_BOLD }).width), { ...REAL, bold: "neutral" });
  // CI (ubuntu, DejaVu): monospace's probe width is within 0.11 px of the base's, yet every glyph
  // differs (W 5.8 px narrower, i 4.9 px wider): the sum hid it. Each character is measured.
  const ci = widths(DEJAVU, { "draft-bold": DEJAVU_BOLD, "draft-mono": DEJAVU_MONO });
  assert.ok(Math.abs(ci.width(["draft-mono"], R.STYLE_PROBE) - ci.width([], R.STYLE_PROBE)) < 0.5, "the sums agree");
  assert.deepEqual(lookOf(ci.width), { bold: "neutral", italic: "real", monospace: "neutral" });
  // Tiny per-glyph drifts are a doubt too: one layout unit (1/64 px) at most per character.
  const drift = Object.fromEntries(Object.entries(DEJAVU).map(([k, v]) => [k, v + 0.05]));
  assert.deepEqual(lookOf(widths(DEJAVU, { "draft-italic": drift }).width), { ...REAL, italic: "neutral" });
  // Each look is asked alone, for the probe and each of its characters.
  const asked = new Set(same.asked.map(([k]) => k));
  assert.deepEqual([...asked].sort(), ["", "draft-bold", "draft-italic", "draft-mono"]);
  for (const ch of R.STYLE_PROBE) assert.ok(same.asked.some(([k, t]) => k === "draft-mono" && t === ch), "asked " + ch);
  assert.ok(same.asked.some(([k, t]) => k === "draft-mono" && t === R.STYLE_PROBE));
  // Fails closed: a mirror not laid out (zero widths) or a broken measure gives the stand-ins.
  assert.deepEqual(lookOf(() => 0), NEUTRAL, "not laid out");
  assert.deepEqual(lookOf((c) => (c.length ? 0.3 : 0)), NEUTRAL);
  assert.deepEqual(lookOf(() => NaN), NEUTRAL, "not a number");
  assert.deepEqual(lookOf((c, t) => (c.length ? NaN : t.length * 9)), NEUTRAL);
  assert.deepEqual(lookOf(() => { throw new Error("gone"); }), NEUTRAL, "a throwing measure");
});

test("look_is_measured_on_the_drafts_own_styled_text", () => {
  const base = { ...DEJAVU, c: 7.5, f: 5, "\u00e9": 9.2, A: 10.25, V: 10.25, x: 8 };
  // Italic keeps the probe's widths but not é's: only a draft with an italic é makes it neutral.
  const it = widths(base, { "draft-italic": { ...base, "\u00e9": 8.1 } });
  assert.deepEqual(lookOf(it.width, R.lookSamples("caf\u00e9 x", [{ start: 0, end: 4, style: "bold" }])), REAL);
  assert.deepEqual(lookOf(it.width, R.lookSamples("caf\u00e9 x", [{ start: 0, end: 4, style: "italic" }])), { ...REAL, italic: "neutral" });
  // Every glyph keeps its width but the look's kerning of "AV" differs: each line is measured whole.
  const kern = widths(base, {}, { "draft-bold|AV": 19 });
  assert.deepEqual(lookOf(kern.width, R.lookSamples("AV x", [{ start: 0, end: 2, style: "bold" }])), { ...REAL, bold: "neutral" });
  // A multi-line run is measured per line (a width of pre text is its widest line).
  const lines = widths(base);
  lookOf(lines.width, R.lookSamples("AV\nx", [{ start: 0, end: 4, style: "monospace" }]));
  assert.ok(lines.asked.some(([k, t]) => k === "draft-mono" && t === "AV"));
  assert.ok(lines.asked.some(([k, t]) => k === "draft-mono" && t === "x"));
  assert.ok(!lines.asked.some(([, t]) => t.includes("\n")), "no newline is measured");
  // Bold and italic each keep widths, bold italic does not: a draft with both gives both stand-ins.
  const both = widths(base, {}, { "draft-bold draft-italic|x": 9 });
  const bi = R.lookSamples("x x", [{ start: 0, end: 1, style: "bold" }, { start: 0, end: 1, style: "italic" }]);
  assert.deepEqual(lookOf(both.width, bi), { ...REAL, bold: "neutral", italic: "neutral" });
  assert.deepEqual(lookOf(both.width, R.lookSamples("x x", [{ start: 0, end: 1, style: "bold" }, { start: 2, end: 3, style: "italic" }])), REAL);
});

test("look_width_cache_is_an_lru_bounded_by_entries_and_key_bytes", () => {
  const c = new R.LookWidths(3, 1000);
  c.set("a", 1); c.set("b", 2); c.set("c", 3);
  assert.equal(c.get("a"), 1, "a is now the most recent");
  c.set("d", 4);
  assert.equal(c.get("b"), undefined, "the least recently used goes");
  assert.deepEqual([c.get("a"), c.get("c"), c.get("d")], [1, 3, 4]);
  assert.equal(c.size, 3);
  c.set("a", 0);
  assert.equal(c.get("a"), 0, "a zero width is a known 0");
  const bytes = new R.LookWidths(100, 40); // key bytes: 2 per UTF-16 code unit
  bytes.set("x".repeat(10), 1); bytes.set("y".repeat(10), 2); bytes.set("z".repeat(5), 3);
  assert.equal(bytes.get("x".repeat(10)), undefined, "over 40 bytes: the oldest goes");
  assert.ok(bytes.keyBytes <= 40);
  assert.equal(bytes.size, 2);
  bytes.clear();
  assert.deepEqual([bytes.size, bytes.keyBytes], [0, 0]);
});

test("look_width_cache_stays_bounded_after_many_distinct_long_lines", () => {
  // Review round 2 (Important): whole lines were cache keys. Now only the probe and single
  // characters are kept; lines are measured per redraw.
  const cache = new R.LookWidths();
  const base = { ...DEJAVU, b: 9, c: 8, d: 9, e: 9 };
  const w = widths(base);
  for (let i = 0; i < 300; i++) {
    const line = "abcde".repeat(400) + i.toString(36).replace(/[^a-e]/g, "a") + "W".repeat(i % 7);
    lookOf(w.width, R.lookSamples(line, [{ start: 0, end: line.length, style: "bold" }]), cache);
  }
  assert.ok(cache.size <= 64, "the probe and some characters: " + cache.size);
  assert.ok(cache.keyBytes <= 4096, "bytes " + cache.keyBytes);
  for (const k of cache.keys()) {
    const text = k.slice(k.indexOf("|") + 1);
    assert.ok(text === R.STYLE_PROBE || [...text].length === 1, "kept " + JSON.stringify(k.slice(0, 40)));
  }
  assert.ok(R.LOOK_CACHE_ENTRIES > 0 && R.LOOK_CACHE_BYTES > 0);
  const def = new R.LookWidths();
  for (let i = 0; i < R.LOOK_CACHE_ENTRIES + 500; i++) def.set("draft-bold draft-italic draft-mono|" + String.fromCodePoint(0x4e00 + i), 15);
  assert.ok(def.size <= R.LOOK_CACHE_ENTRIES && def.keyBytes <= R.LOOK_CACHE_BYTES, "default bounds hold");
});

test("a_large_styled_draft_redraws_in_bounded_work", () => {
  // Review round 2 (Minor): per redraw at most a few batches (one layout each) and at most
  // LOOK_SAMPLE_CAP code units of styled text measured; past the cap its looks are stand-ins.
  const base = { ...DEJAVU, b: 9, c: 8, d: 9, e: 9, "\n": 0 };
  const count = () => {
    const w = widths(base);
    let batches = 0, units = 0;
    const batch = (reqs) => { batches++; for (const r of reqs) units += r.text.length; return each(w.width)(reqs); };
    return { batch, get batches() { return batches; }, get units() { return units; } };
  };
  const big = ("abcde ".repeat(20) + "\n").repeat(600); // ~72 Ki code units, 600 lines, all bold
  const cache = new R.LookWidths();
  const m = count();
  const t = performance.now();
  const look = R.measureStyleLook(m.batch, R.lookSamples(big, [{ start: 0, end: big.length, style: "bold" }]), cache);
  const ms = performance.now() - t;
  assert.equal(look.bold, "neutral", "past the cap: the stand-in");
  assert.ok(m.batches <= 5, "batches " + m.batches);
  assert.ok(m.units <= 4 * R.LOOK_SAMPLE_CAP, "measured " + m.units);
  assert.ok(ms < 200, `${ms.toFixed(1)} ms`);
  // Under the cap it is measured (and real); many pieces still take a few batches.
  const many = Array.from({ length: 500 }, (_, i) => "ab" + "cde".slice(0, i % 3)).join(" ");
  const spans = [];
  for (let i = 0; i < many.length; i += 6) spans.push({ start: i, end: i + 2, style: i % 12 ? "bold" : "italic" });
  const m2 = count();
  assert.deepEqual(R.measureStyleLook(m2.batch, R.lookSamples(many, spans), cache), REAL);
  assert.ok(m2.batches <= 5, "batches " + m2.batches);
  // CJK: 3000 distinct characters in bold, all kept; the next keystroke measures no character again.
  const cjk = Array.from({ length: 3000 }, (_, i) => String.fromCodePoint(0x4e00 + i)).join("");
  const wide = Object.fromEntries([...cjk, "x"].map((ch) => [ch, 15]));
  const wc = widths({ ...DEJAVU, ...wide });
  const asked = [];
  const cb = (reqs) => { for (const r of reqs) asked.push(r.text); return each(wc.width)(reqs); };
  const cjkCache = new R.LookWidths();
  assert.equal(R.measureStyleLook(cb, R.lookSamples(cjk, [{ start: 0, end: 3000, style: "bold" }]), cjkCache).bold, "real");
  asked.length = 0;
  assert.equal(R.measureStyleLook(cb, R.lookSamples(cjk + "x", [{ start: 0, end: 3001, style: "bold" }]), cjkCache).bold, "real");
  const chars = asked.filter((t) => [...t].length === 1);
  assert.deepEqual(chars.sort(), ["x", "x"], "only the new character, base and bold");
});

test("look_samples_are_the_drafts_measured_style_pieces", () => {
  const s = R.lookSamples("Wjil0Oa mM Wjil0Oa", [
    { start: 0, end: 7, style: "bold" }, { start: 8, end: 10, style: "italic" }, { start: 11, end: 18, style: "monospace" },
    { start: 3, end: 9, style: "strikethrough" }, { start: 12, end: 14, style: "spoiler" },
  ]);
  assert.deepEqual(s, [
    { text: "Wjil0Oa", styles: ["bold"] }, { text: "mM", styles: ["italic"] }, { text: "Wjil0Oa", styles: ["monospace"] },
  ], "split only at measured styles' edges, deduplicated, strike and spoiler not measured");
  assert.deepEqual(R.lookSamples("abc", [{ start: 0, end: 3, style: "spoiler" }]), []);
  assert.deepEqual(R.lookSamples("abcd", [{ start: 0, end: 3, style: "bold" }, { start: 1, end: 4, style: "monospace" }]),
    [{ text: "a", styles: ["bold"] }, { text: "bc", styles: ["bold", "monospace"] }, { text: "d", styles: ["monospace"] }]);
  // Clamped and widened to whole surrogate pairs, as the mirror draws them.
  assert.deepEqual(R.lookSamples("a\ud83d\ude00b", [{ start: 2, end: 9, style: "italic" }]), [{ text: "\ud83d\ude00b", styles: ["italic"] }]);
});

test("mirror_follows_typing_edits_and_toggles", () => {
  const r = actionChat([mine({ body: "teh secret plan", ranges: [{ start: 4, length: 6, kind: "spoiler" }],
    editRanges: [{ start: 4, length: 6, kind: "spoiler" }] })]);
  const m = mirrorOf(r.document);
  assert.ok(m, "the mirror is in the composer");
  assert.equal(m.getAttribute("aria-hidden"), "true");
  assert.ok(m.hasAttribute("inert"));
  const wrap = m.parentNode;
  assert.equal(wrap.className, "compose-input");
  assert.equal(wrap.lastChild, ta(r.document), "the textarea after the mirror, in div.compose-input");
  const same = () => {
    const v = ta(r.document).value;
    assert.equal(m.textContent, v.endsWith("\n") ? v + "\u200b" : v);
  };
  typeIn(r.document, "make it bold");
  same();
  select(r.document, 8, 12);
  assert.equal(r.h.formatSelection("bold"), true);
  // linkedom lays nothing out: the measure fails closed to the stand-ins.
  assert.deepEqual([...m.childNodes].map(mirrorTree), ["make it ", ["span", "draft-bold-n", "bold"]]);
  inputAs(r.document, "make it bold\n", 13, "insertLineBreak");
  same();
  // Typing inside the run joins it (R3).
  inputAs(r.document, "make it boxld\n", 11, "insertText");
  assert.deepEqual([...m.childNodes].map(mirrorTree), ["make it ", ["span", "draft-bold-n", "boxld"], "\n", "\u200b"]);
  // A composition end, a paste of a copied bold word.
  select(r.document, 8, 13);
  clipEvent(r.document, "copy", "");
  clipEvent(r.document, "paste", "boxld");
  inputAs(r.document, "make it boxld\nboxld", 19, "insertFromPaste");
  assert.deepEqual([...m.childNodes].map(mirrorTree), ["make it ", ["span", "draft-bold-n", "boxld"], "\n", ["span", "draft-bold-n", "boxld"]]);
  ta(r.document).value = "make it boxld\nboxld!";
  ta(r.document).selectionStart = ta(r.document).selectionEnd = 20;
  ta(r.document).dispatchEvent(new r.document.defaultView.Event("compositionend", { bubbles: true }));
  same();
  // The scroll position follows the textarea.
  ta(r.document).scrollTop = 7;
  ta(r.document).dispatchEvent(new r.document.defaultView.Event("scroll"));
  assert.equal(m.scrollTop, 7);
  // Sent: the mirror is empty with the composer.
  key(r.document, ta(r.document), "Enter");
  assert.equal(ta(r.document).value, "");
  assert.equal(m.childNodes.length, 0);
  // An edit: the mirror shows the message's spoiler at once.
  click(r.document, r.document.querySelector(".msg-actions"));
  click(r.document, menuItems(r.document).find((i) => i.textContent === "Edit"));
  const m2 = mirrorOf(r.document);
  assert.deepEqual([...m2.childNodes].map(mirrorTree), ["teh ", ["span", "draft-spoiler", "secret"], " plan"]);
  // Escape leaves the edit: empty again.
  key(r.document, ta(r.document), "Escape");
  assert.equal(mirrorOf(r.document).childNodes.length, 0);
});

// Fix round 2: a resize that shows or hides the textarea's scrollbar (no input, no scroll)
// updates the mirror's right padding; the observer goes with the composer.
test("mirror_padding_follows_a_resize_of_the_textarea", () => {
  const r = rendererWithPort();
  const view = r.document.defaultView;
  const observers = [];
  view.ResizeObserver = class {
    constructor(fn) { this.fn = fn; this.els = []; this.live = true; observers.push(this); }
    observe(el) { this.els.push(el); }
    disconnect() { this.live = false; }
  };
  view.getComputedStyle = () => ({ lineHeight: "normal", paddingRight: "14px", borderLeftWidth: "1px", borderRightWidth: "1px" });
  try {
    r.h.apply({ t: "screen", screen: "chats" });
    r.h.apply({ t: "conversations", items: [CONV, CONV2, GROUP] });
    r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(CONV.title)));
    const t = ta(r.document);
    const m = mirrorOf(r.document);
    const box = { offset: 300, client: 298 };
    Object.defineProperty(t, "offsetWidth", { get: () => box.offset });
    Object.defineProperty(t, "clientWidth", { get: () => box.client });
    typeIn(r.document, "some text");
    assert.equal(m.style.getPropertyValue("padding-right"), "", "no scrollbar: the stylesheet's padding");
    const ro = observers.find((o) => o.live && o.els.includes(t));
    assert.ok(ro, "the textarea is observed");
    // A window resize shows a 15 px scrollbar: only the observer fires.
    box.client = 283;
    ro.fn([]);
    assert.equal(m.style.getPropertyValue("padding-right"), "29px");
    box.client = 298;
    ro.fn([]);
    assert.equal(m.style.getPropertyValue("padding-right"), "");
    // Another chat: the old composer's observer is disconnected, the new textarea observed.
    r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(CONV2.title)));
    assert.equal(ro.live, false, "disconnected with its composer");
    assert.ok(observers.some((o) => o.live && o.els.includes(ta(r.document))));
    assert.equal(observers.filter((o) => o.live).length, 1);
  } finally {
    delete view.ResizeObserver;
    delete view.getComputedStyle;
  }
});

// Fix round 3: a screen change drops the composer and its resize watcher with it.
test("a_screen_change_leaves_no_mirror_watcher", () => {
  const r = rendererWithPort();
  const view = r.document.defaultView;
  const observers = [];
  view.ResizeObserver = class {
    constructor(fn) { this.fn = fn; this.live = true; observers.push(this); }
    observe() {}
    disconnect() { this.live = false; }
  };
  try {
    for (const next of ["link", "pair", "otherTab"]) {
      r.h.apply({ t: "screen", screen: "chats" });
      r.h.apply({ t: "conversations", items: [CONV, CONV2, GROUP] });
      r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(CONV.title)));
      assert.equal(observers.filter((o) => o.live).length, 1, "the open composer is watched");
      r.h.apply({ t: "screen", screen: next });
      assert.equal(observers.filter((o) => o.live).length, 0, `no watcher after the ${next} screen`);
    }
    // The same screen again keeps the open chat: its one watcher stays.
    r.h.apply({ t: "screen", screen: "chats" });
    r.h.apply({ t: "conversations", items: [CONV, CONV2, GROUP] });
    r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(CONV.title)));
    r.h.apply({ t: "screen", screen: "chats" });
    assert.ok(ta(r.document), "the chat is still open");
    assert.equal(observers.filter((o) => o.live).length, 1);
    // The integrity alert (a screen it never leaves) drops it too.
    r.h.apply({ t: "screen", screen: "integrityAlert" });
    assert.equal(observers.filter((o) => o.live).length, 0, "no watcher after the integrityAlert screen");
  } finally {
    delete view.ResizeObserver;
  }
});

// ---- text styles, Task 6: the formatting toolbar and Desktop's shortcuts (plan R4, R9, R10) ----

test("toolbar_has_desktops_buttons_labels_and_shortcuts", () => {
  installDom();
  const toggled = [];
  const bar = R.renderFormatToolbar(new Set(["italic"]), false, (s) => toggled.push(s), document);
  assert.equal(bar.className, "format-toolbar");
  assert.equal(bar.getAttribute("role"), "toolbar");
  assert.equal(bar.getAttribute("aria-label"), "Text formatting");
  const bs = [...bar.querySelectorAll("button")];
  assert.deepEqual(R.TOOLBAR_STYLES, ["bold", "italic", "strikethrough", "monospace", "spoiler"]);
  assert.deepEqual(bs.map((b) => b.className), R.TOOLBAR_STYLES.map((s) => "format-" + s));
  assert.deepEqual(bs.map((b) => b.getAttribute("aria-label")), [
    "Mark selected text as bold", "Mark selected text as italic", "Mark selected text as strikethrough",
    "Mark selected text as monospace", "Mark selected text as a spoiler"]);
  assert.deepEqual(bs.map((b) => b.getAttribute("title")),
    ["Bold Ctrl+B", "Italic Ctrl+I", "Strikethrough Ctrl+Shift+X", "Monospace Ctrl+E", "Spoiler Ctrl+Shift+B"]);
  assert.deepEqual(bs.map((b) => b.getAttribute("aria-pressed")), ["false", "true", "false", "false", "false"]);
  assert.deepEqual(bs.map((b) => b.getAttribute("type")), Array(5).fill("button"));
  // The visible glyph is aria-hidden: the label names the button.
  assert.deepEqual(bs.map((b) => [b.childNodes.length, b.firstChild.tagName, b.firstChild.getAttribute("aria-hidden"), b.textContent]),
    [["B"], ["I"], ["S"], ["M"], ["\u2593"]].map(([t]) => [1, "SPAN", "true", t]));
  // Roving tabindex: one tab stop; →/← move (wrapping), the focused button becomes the stop.
  assert.deepEqual(bs.map((b) => b.getAttribute("tabindex")), ["0", "-1", "-1", "-1", "-1"]);
  const f = trackFocus(document);
  try {
    assert.equal(key(document, bs[0], "ArrowLeft").defaultPrevented, true);
    assert.equal(f.last, bs[4]);
    key(document, bs[4], "ArrowRight");
    assert.equal(f.last, bs[0]);
    bs[2].dispatchEvent(new document.defaultView.Event("focus"));
    assert.deepEqual(bs.map((b) => b.getAttribute("tabindex")), ["-1", "-1", "0", "-1", "-1"]);
  } finally { f.restore(); }
  click(document, bs[3]);
  assert.deepEqual(toggled, ["monospace"]);
  // macOS: ⌘ and ⇧ (Desktop's formatShortcut).
  const mac = [...R.renderFormatToolbar(new Set(), true, () => {}, document).querySelectorAll("button")].map((b) => b.getAttribute("title"));
  assert.deepEqual(mac, ["Bold \u2318B", "Italic \u2318I", "Strikethrough \u2318\u21e7X", "Monospace \u2318E", "Spoiler \u2318\u21e7B"]);
  assert.equal(R.formatShortcut(false, "X", true), "Ctrl+Shift+X");
  assert.equal(R.formatShortcut(true, "B", false), "\u2318B");
  // Only buttons and spans, no attribute but the fixed ones.
  for (const e of elements(bar)) {
    assert.ok(["DIV", "BUTTON", "SPAN"].includes(e.tagName), e.tagName);
    for (const a of e.getAttributeNames()) assert.ok(["class", "role", "aria-label", "aria-pressed", "aria-hidden", "title", "type", "tabindex"].includes(a), a);
  }
});

/** actionChat (its window with `winExtra`) with the composer focused (linkedom has no focus: activeElement is `focus.on`). */
function fmtChat(text, winExtra = {}, conv = CONV) {
  const { document, window } = installDom();
  const parent = {};
  let onMsg = null;
  const h = M.startRenderer({ parent, addEventListener: (_t, fn) => { onMsg = fn; }, ...winExtra }, document);
  const sent = [];
  onMsg({ source: parent, ports: [{ postMessage: (a) => sent.push(a) }] });
  const r = { h, document, sent, click: (e) => e.dispatchEvent(new window.Event("click")) };
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [CONV, CONV2, GROUP] });
  r.click(elements(document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(conv.title)));
  r.h.apply({ t: "messages", convId: conv.id, append: true, items: [] });
  const focus = { on: ta(r.document) };
  Object.defineProperty(r.document, "activeElement", { configurable: true, get: () => focus.on });
  typeIn(r.document, text);
  const sel = (a, b) => {
    select(r.document, a, b);
    r.document.dispatchEvent(new r.document.defaultView.Event("selectionchange"));
  };
  const bar = () => r.document.querySelector(".composer .compose-input .format-toolbar");
  return { ...r, focus, sel, bar };
}
/** A keydown on `node` with `props` (code, ctrlKey, shiftKey, …). */
const keyWith = (document, node, props) => {
  const ev = new document.defaultView.Event("keydown", { bubbles: true, cancelable: true });
  Object.assign(ev, { key: "", code: "", ctrlKey: false, shiftKey: false, altKey: false, metaKey: false, ...props });
  node.dispatchEvent(ev);
  return ev;
};
const pressed = (bar) => [...bar.querySelectorAll("button")].filter((b) => b.getAttribute("aria-pressed") === "true").map((b) => b.className);

test("toolbar_shows_on_a_selection_and_hides_when_it_collapses", () => {
  const r = fmtChat("bold text\n\nx");
  assert.equal(r.bar() === null, true, "nothing without a selection");
  r.sel(0, 4);
  assert.ok(r.bar(), "a selection shows it");
  assert.deepEqual(pressed(r.bar()), []);
  r.sel(4, 4);
  assert.equal(r.bar() === null, true, "a collapsed selection hides it");
  r.sel(9, 11);
  assert.equal(r.bar() === null, true, "a newline-only selection shows none (R4)");
  // The textarea's own select event shows it too.
  select(r.document, 0, 4);
  ta(r.document).dispatchEvent(new r.document.defaultView.Event("select"));
  assert.ok(r.bar());
  // A blur hides it, unless focus moved into the toolbar.
  const blur = (to) => ta(r.document).dispatchEvent(Object.assign(new r.document.defaultView.Event("blur"), { relatedTarget: to }));
  blur(r.bar().querySelector("button"));
  assert.ok(r.bar(), "focus into the toolbar keeps it");
  blur(null);
  assert.equal(r.bar() === null, true, "blur hides it");
  // Not focused: a selection shows nothing.
  r.focus.on = r.document.body;
  r.sel(0, 4);
  assert.equal(r.bar() === null, true);
  r.focus.on = ta(r.document);
  r.sel(0, 5);
  assert.ok(r.bar());
  // Escape hides it for this selection (nothing else to leave); a new selection shows it again.
  assert.equal(keyWith(r.document, ta(r.document), { key: "Escape" }).defaultPrevented, true);
  assert.equal(r.bar() === null, true);
  r.sel(0, 5);
  assert.equal(r.bar() === null, true, "still dismissed for the same selection");
  r.sel(0, 4);
  assert.ok(r.bar(), "a new selection");
  // Escape inside the toolbar too, and the composer gets focus back.
  const f = trackFocus(r.document);
  try {
    keyWith(r.document, r.bar().querySelector("button"), { key: "Escape" });
    assert.equal(r.bar() === null, true);
    assert.equal(f.last, ta(r.document));
  } finally { f.restore(); }
  // Typing over the selection collapses it: gone.
  r.sel(0, 9);
  assert.ok(r.bar());
  inputAs(r.document, "y\n\nx", 1, "insertText");
  assert.equal(r.bar() === null, true);
  // The toolbar is reflected in the sink rules: only div, button, span.
  r.sel(0, 1);
  assert.ok(elements(r.bar()).every((e) => ["DIV", "BUTTON", "SPAN"].includes(e.tagName)));
});

test("shortcuts_toggle_only_with_a_selection", () => {
  const r = fmtChat("abcd efgh\n\nx");
  const t = ta(r.document);
  r.sel(0, 4);
  assert.equal(keyWith(r.document, t, { key: "b", code: "KeyB", ctrlKey: true }).defaultPrevented, true);
  assert.deepEqual(pressed(r.bar()), ["format-bold"], "the toolbar follows");
  assert.deepEqual([t.selectionStart, t.selectionEnd], [0, 4], "the selection stays");
  // Collapsed or newline-only: nothing, and the browser's own key runs (R4).
  r.sel(6, 6);
  assert.equal(keyWith(r.document, t, { key: "b", code: "KeyB", ctrlKey: true }).defaultPrevented, false);
  r.sel(9, 11);
  assert.equal(keyWith(r.document, t, { key: "e", code: "KeyE", ctrlKey: true }).defaultPrevented, false, "newline-only");
  r.sel(0, 4);
  assert.deepEqual(pressed(r.bar()), ["format-bold"], "nothing changed meanwhile");
  // By e.key, case-insensitive (tinykeys): Shift gives "X" and "B".
  for (const k of [{ key: "X", code: "KeyX", shiftKey: true }, { key: "e", code: "KeyE" }, { key: "B", code: "KeyB", shiftKey: true }, { key: "I", code: "KeyI" }]) {
    assert.equal(keyWith(r.document, t, { ctrlKey: true, ...k }).defaultPrevented, true, k.key);
  }
  // Extra or wrong modifiers (tinykeys rejects unlisted ones), Ctrl+X without Shift, other letters: not ours.
  for (const k of [{ key: "b", ctrlKey: true, altKey: true }, { key: "b", metaKey: true }, { key: "b", ctrlKey: true, metaKey: true },
    { key: "x", ctrlKey: true }, { key: "u", ctrlKey: true }, { key: "E", ctrlKey: true, shiftKey: true }, { key: "i", ctrlKey: true, shiftKey: true }]) {
    assert.equal(keyWith(r.document, t, k).defaultPrevented, false, JSON.stringify(k));
  }
  assert.deepEqual(pressed(r.bar()), R.TOOLBAR_STYLES.map((s) => "format-" + s));
  // Dvorak: the typed letter counts, not the key's place. Ctrl+C (physical KeyI) and Ctrl+X
  // (physical KeyB) stay copy and cut; Ctrl+B typed on physical KeyN bolds (here: off again).
  const copy = keyWith(r.document, t, { key: "c", code: "KeyI", ctrlKey: true });
  const cut = keyWith(r.document, t, { key: "x", code: "KeyB", ctrlKey: true });
  assert.deepEqual([copy.defaultPrevented, cut.defaultPrevented], [false, false], "copy and cut are the browser's");
  assert.deepEqual(pressed(r.bar()), R.TOOLBAR_STYLES.map((s) => "format-" + s), "and change no style");
  assert.equal(keyWith(r.document, t, { key: "b", code: "KeyN", ctrlKey: true }).defaultPrevented, true);
  keyWith(r.document, t, { key: "Enter" });
  const styles = noToken(lastText(r)).styles.map((s) => s.style).sort();
  assert.deepEqual(styles, ["italic", "monospace", "spoiler", "strikethrough"]);
  assert.ok(noToken(lastText(r)).styles.every((s) => s.start === 0 && s.length === 4));
  // macOS (R10): ⌘, not Ctrl; never ⌘ with Ctrl.
  const m = fmtChat("abcd", { navigator: { platform: "MacIntel" } });
  m.sel(0, 4);
  assert.equal(keyWith(m.document, ta(m.document), { key: "b", ctrlKey: true }).defaultPrevented, false);
  assert.equal(keyWith(m.document, ta(m.document), { key: "b", metaKey: true, ctrlKey: true }).defaultPrevented, false);
  assert.equal(keyWith(m.document, ta(m.document), { key: "b", metaKey: true }).defaultPrevented, true);
  m.sel(0, 3);
  assert.equal(m.bar().querySelector(".format-bold").getAttribute("title"), "Bold \u2318B");
  assert.deepEqual(pressed(m.bar()), ["format-bold"]);
});

test("a_shortcut_refused_by_the_cap_is_still_ours", () => {
  // 250 bold runs (LIMITS.ranges): the 251st toggle-on is refused.
  const text = "a ".repeat(251);
  const r = fmtChat(text);
  for (let i = 0; i < 250; i++) { select(r.document, 2 * i, 2 * i + 1); assert.equal(r.h.formatSelection("bold"), true); }
  r.sel(500, 501);
  const before = noTokenMirror(r.document);
  // A shortcut on a usable selection is prevented even when refused: Ctrl+E is no browser search.
  assert.equal(keyWith(r.document, ta(r.document), { key: "b", ctrlKey: true }).defaultPrevented, true);
  assert.deepEqual(pressed(r.bar()), [], "not bold");
  click(r.document, r.bar().querySelector(".format-bold"));
  assert.deepEqual(pressed(r.bar()), [], "the toolbar press changes nothing either");
  assert.equal(r.bar().querySelector(".format-bold").getAttribute("aria-pressed"), "false");
  assert.equal(noTokenMirror(r.document), before, "the mirror is as it was");
  // Another style still goes on.
  assert.equal(keyWith(r.document, ta(r.document), { key: "i", ctrlKey: true }).defaultPrevented, true);
  assert.deepEqual(pressed(r.bar()), ["format-italic"]);
});
/** The mirror's spans as one string (to compare before and after). */
const noTokenMirror = (document) => [...mirrorOf(document).querySelectorAll("span")].map((x) => x.className + ":" + x.textContent).join("|");

test("toolbar_click_keeps_focus_and_selection", () => {
  const r = fmtChat("make it bold");
  const t = ta(r.document);
  r.sel(8, 12);
  const f = trackFocus(r.document);
  try {
    const b = r.bar().querySelector(".format-bold");
    const down = new r.document.defaultView.Event("pointerdown", { bubbles: true, cancelable: true });
    b.dispatchEvent(down);
    assert.equal(down.defaultPrevented, true, "pointerdown takes no focus");
    const md = new r.document.defaultView.Event("mousedown", { bubbles: true, cancelable: true });
    b.dispatchEvent(md);
    assert.equal(md.defaultPrevented, true);
    click(r.document, b);
    assert.equal(f.last, null, "nothing took focus");
    assert.deepEqual([t.selectionStart, t.selectionEnd], [8, 12]);
    assert.deepEqual(pressed(r.bar()), ["format-bold"]);
    // A keyboard user in the toolbar keeps focus on the same button after a toggle.
    r.focus.on = r.bar().querySelector(".format-italic");
    click(r.document, r.focus.on);
    assert.ok(f.last && f.last.className === "format-italic" && r.bar().contains(f.last), "refocused in the new toolbar");
    assert.equal(f.last.getAttribute("tabindex"), "0");
  } finally { f.restore(); }
  keyWith(r.document, t, { key: "Enter" });
  assert.deepEqual(noToken(lastText(r)).styles, [{ start: 8, length: 4, style: "bold" }, { start: 8, length: 4, style: "italic" }]);
});

test("touch_toolbar_sits_above_the_selection_and_flips_below", () => {
  const r = fmtChat("hello world");
  const view = r.document.defaultView;
  const proto = view.HTMLElement.prototype;
  const own = Object.prototype.hasOwnProperty.call(proto, "getBoundingClientRect");
  const orig = proto.getBoundingClientRect;
  const rect = (left, top, width, height) => ({ left, top, width, height, right: left + width, bottom: top + height, x: left, y: top });
  const boxes = { composer: rect(0, 680, 380, 95), "compose-input": rect(60, 700, 260, 44), "format-toolbar": rect(0, 0, 240, 54) };
  proto.getBoundingClientRect = function () { return boxes[this.className] ?? rect(0, 0, 0, 0); };
  let line = rect(100, 711, 60, 18);
  const asked = [];
  const origRange = r.document.createRange;
  r.document.createRange = () => ({
    setStart: (n, o) => asked.push(["start", n.data, o]), setEnd: (n, o) => asked.push(["end", n.data, o]),
    getClientRects: () => [line],
  });
  try {
    r.sel(6, 11);
    const bar = r.bar();
    assert.deepEqual(asked, [["start", "hello world", 6], ["end", "hello world", 11]], "a Range over the mirror's text");
    // Above: 711 - 54 - 8 = 649 (from the input's top 700); centred at 130 - 120 = 10 (from its left 60).
    assert.equal(bar.style.getPropertyValue("--fmt-y"), "-51px");
    assert.equal(bar.style.getPropertyValue("--fmt-x"), "-50px");
    // No room above (a line at the window's top, as a tall draft scrolled up): below the line.
    boxes["compose-input"] = rect(60, 20, 260, 160);
    line = rect(300, 40, 70, 18);
    r.sel(0, 5);
    // 40 + 18 + 8 = 66 (from 20); centred x 335 - 120 = 215, clamped to the composer's 380 - 240 = 140.
    assert.equal(r.bar().style.getPropertyValue("--fmt-y"), "46px");
    assert.equal(r.bar().style.getPropertyValue("--fmt-x"), "80px");
    // Exactly enough room (54 + 8 above the line): above.
    line = rect(100, 62, 60, 18);
    r.sel(0, 4);
    assert.equal(r.bar().style.getPropertyValue("--fmt-y"), "-20px");
  } finally {
    if (own) proto.getBoundingClientRect = orig; else delete proto.getBoundingClientRect;
    r.document.createRange = origRange;
  }
});

// ---- Task 6 fix round 1: Escape order, focus, the bar's own presses, line rects ----

test("one_escape_leaves_an_edit_or_reply_with_the_toolbar_shown", () => {
  const r = fmtChat("");
  r.h.apply({ t: "messages", convId: CONV.id, append: true, items: [{ ...mine({ body: "old words" }), convId: CONV.id }] });
  // An edit: one Escape leaves it (as before), and the toolbar goes with the composer's text.
  click(r.document, r.document.querySelector(".msg-actions"));
  click(r.document, menuItems(r.document).find((i) => i.textContent === "Edit"));
  r.focus.on = ta(r.document);
  r.sel(0, 3);
  assert.ok(r.bar(), "shown while editing");
  assert.equal(keyWith(r.document, ta(r.document), { key: "Escape" }).defaultPrevented, true);
  assert.equal(r.document.querySelector(".composer .edit-bar") === null, true, "the edit is left");
  assert.equal(ta(r.document).value, "");
  assert.equal(r.bar() === null, true);
  // A reply: one Escape drops it.
  click(r.document, r.document.querySelector(".msg-actions"));
  click(r.document, menuItems(r.document).find((i) => i.textContent === "Reply"));
  r.focus.on = ta(r.document);
  typeIn(r.document, "an answer");
  r.sel(0, 2);
  assert.ok(r.bar());
  keyWith(r.document, ta(r.document), { key: "Escape" });
  assert.equal(r.document.querySelector(".composer .reply-bar") === null, true, "the reply is dropped");
  // The selection is still there: the toolbar stays (Escape was the reply's).
  assert.ok(r.bar());
  // With nothing else to leave, Escape hides the toolbar.
  keyWith(r.document, ta(r.document), { key: "Escape" });
  assert.equal(r.bar() === null, true);
});

test("the_member_list_takes_escape_before_the_toolbar", () => {
  const r = fmtChat("", {}, GROUP);
  r.h.apply({ t: "members", convId: GROUP.id, items: [{ handle: HA, name: "Ana" }, { handle: HB, name: "Bo" }] });
  typeIn(r.document, "@Ana x");
  // A selection right after the "@": the member list (its query before the caret) and the toolbar.
  r.sel(1, 4);
  assert.ok(r.document.querySelector(".mention-list"), "the member list is open");
  assert.ok(r.bar(), "and the toolbar");
  assert.equal(keyWith(r.document, ta(r.document), { key: "Escape" }).defaultPrevented, true);
  assert.equal(r.document.querySelector(".mention-list") === null, true, "Escape closed the list first");
  assert.ok(r.bar(), "the toolbar stays");
  keyWith(r.document, ta(r.document), { key: "Escape" });
  assert.equal(r.bar() === null, true, "then Escape hides the toolbar");
});

test("focus_shows_the_toolbar_and_the_bars_padding_keeps_focus", () => {
  const r = fmtChat("hello world");
  r.focus.on = r.document.body;
  select(r.document, 0, 5);
  r.document.dispatchEvent(new r.document.defaultView.Event("selectionchange"));
  assert.equal(r.bar() === null, true, "not focused");
  r.focus.on = ta(r.document);
  ta(r.document).dispatchEvent(new r.document.defaultView.Event("focus"));
  assert.ok(r.bar(), "focus with a selection shows it");
  // A press on the bar itself (its padding or gaps) takes no focus either.
  for (const type of ["pointerdown", "mousedown"]) {
    const ev = new r.document.defaultView.Event(type, { bubbles: true, cancelable: true });
    r.bar().dispatchEvent(ev);
    assert.equal(ev.defaultPrevented, true, type);
  }
});

test("toolbar_line_skips_zero_width_rects_and_joins_overlapping_ones", () => {
  const r = fmtChat("hello world");
  const view = r.document.defaultView;
  const proto = view.HTMLElement.prototype;
  const own = Object.prototype.hasOwnProperty.call(proto, "getBoundingClientRect");
  const orig = proto.getBoundingClientRect;
  const rect = (left, top, width, height) => ({ left, top, width, height, right: left + width, bottom: top + height, x: left, y: top });
  const boxes = { composer: rect(0, 0, 1000, 800), "compose-input": rect(0, 0, 1000, 800), "format-toolbar": rect(0, 0, 100, 50) };
  proto.getBoundingClientRect = function () { return boxes[this.className] ?? rect(0, 0, 0, 0); };
  const origRange = r.document.createRange;
  // A zero-width rect at the end of the line before a soft wrap, then the line itself in two
  // pieces whose tops differ by 3 px (a bold piece's taller box), then the next line.
  const rects = [rect(500, 200, 0, 18), rect(100, 300, 100, 18), rect(200, 297, 100, 24), rect(100, 330, 400, 18)];
  r.document.createRange = () => ({ setStart() {}, setEnd() {}, getClientRects: () => rects });
  try {
    r.sel(0, 5);
    // The line is [100, 300) wide, from top 297: centred x 200 - 50 = 150; y 297 - 50 - 8 = 239.
    assert.equal(r.bar().style.getPropertyValue("--fmt-x"), "150px");
    assert.equal(r.bar().style.getPropertyValue("--fmt-y"), "239px");
    // Only zero-width rects (a selection of one newline's place): the first one is used.
    rects.splice(0, rects.length, rect(40, 100, 0, 18));
    r.sel(0, 4);
    assert.equal(r.bar().style.getPropertyValue("--fmt-x"), "0px");
    assert.equal(r.bar().style.getPropertyValue("--fmt-y"), "42px");
  } finally {
    if (own) proto.getBoundingClientRect = orig; else delete proto.getBoundingClientRect;
    r.document.createRange = origRange;
  }
});

// ---- audio player (voice notes Task 3) ------------------------------------------

const WAVE = Array.from({ length: 100 }, (_, i) => (i * 53) % 256);
const voiceAtt = (over = {}) => att({
  contentType: "audio/mpeg", fileName: null, size: 52_000, width: 0, height: 0, blurHash: null,
  voice: true, waveform: WAVE, durationMs: 65_000, ...over,
});

/**
 * Fake <audio> elements for `document` (linkedom has no media): each records play/pause
 * calls and fires the listeners the renderer added. `reject(a)` makes play() refuse.
 */
function fakeAudio(document, { reject = () => false } = {}) {
  const made = [];
  const orig = document.createElement.bind(document);
  document.createElement = (tag, ...rest) => {
    if (String(tag).toLowerCase() !== "audio") return orig(tag, ...rest);
    const ls = new Map();
    const a = {
      src: "", preload: "", currentTime: 0, duration: Number.NaN, playbackRate: 1, paused: true, plays: 0, pauses: 0,
      addEventListener(t, fn) { if (!ls.has(t)) ls.set(t, []); ls.get(t).push(fn); },
      fire(t) { for (const fn of ls.get(t) ?? []) fn({ type: t }); },
      play() {
        a.plays += 1;
        if (reject(a)) return Promise.reject(new DOMException("activation expired", "NotAllowedError"));
        a.paused = false;
        a.fire("play");
        return Promise.resolve();
      },
      pause() { a.pauses += 1; if (!a.paused) { a.paused = true; a.fire("pause"); } },
      removeAttribute(k) { if (k === "src") a.src = ""; },
      load() {},
    };
    made.push(a);
    return a;
  };
  return made;
}

const playBtn = (document, i = 0) => document.querySelectorAll(".audio-play")[i];
const audioBytes = (msgId = "m1", index = 0, contentType = "audio/mpeg") =>
  ({ t: "attachment", msgId, index, contentType, bytes: bytes() });

test("player_has_desktops_controls_and_labels", () => {
  const { document } = chatWith([voiceAtt()]);
  const p = document.querySelector(".tile.audio");
  assert.ok(p, "the player in place of the tile");
  assert.ok(p.classList.contains("voice"));
  assert.equal(p.querySelectorAll(".att-preview, .att-box").length, 0, "no image preview");
  assert.equal(p.querySelectorAll(".bar").length, R.AUDIO_BARS);
  assert.equal(R.AUDIO_BARS, 47);
  for (const b of p.querySelectorAll(".bar")) assert.match(b.style.getPropertyValue("--h"), /^\d+(\.\d)?px$/);
  assert.equal(playBtn(document).getAttribute("aria-label"), "Play audio attachment");
  const seek = p.querySelector("input.audio-seek");
  assert.equal(seek.getAttribute("type"), "range");
  assert.equal(seek.getAttribute("min"), "0");
  assert.equal(seek.getAttribute("max"), "1000");
  assert.equal(seek.getAttribute("aria-label"), "Playback time of audio attachment");
  assert.equal(p.querySelector(".audio-time").textContent, Y.formatSize(52_000), "the size before the download (Desktop)");
  assert.equal(p.querySelector(".audio-rate").textContent, "1");
  assert.ok(!p.querySelector(".audio-rate").classList.contains("shown"), "the rate only while playing");
  assert.equal(p.querySelectorAll(".att-name").length, 0, "a voice note shows no file name");
  assert.ok([...p.querySelectorAll("button")].some((b) => b.textContent === "Save"), "Save stays");
  assert.ok([...p.querySelectorAll("button")].some((b) => b.textContent === "Keep"), "Keep stays");
  // The rates cycle as Desktop's; an unknown one restarts the cycle.
  assert.deepEqual([...R.PLAYBACK_RATES], [1, 1.5, 2, 0.5]);
  let r = 1;
  const seen = [];
  for (let i = 0; i < 4; i += 1) { r = R.nextRate(r); seen.push(r); }
  assert.deepEqual(seen, [1.5, 2, 0.5, 1]);
  assert.equal(R.nextRate(3), 1);
  // Desktop's durationToPlaybackText.
  assert.equal(PB.playbackText(3725), "1:02:05");
  assert.equal(PB.playbackText(65), "1:05");
  assert.equal(PB.playbackText(0), "0:00");
  assert.equal(PB.playbackText(3600), "1:00:00");
  assert.equal(PB.playbackText(59.9), "0:59");
  for (const bad of [-1, Number.NaN, Infinity, -Infinity]) assert.equal(PB.playbackText(bad), "");
  // Desktop's waveformToPeaks: means over strides, 0..1.
  assert.deepEqual(R.waveformBars([0, 255, 255, 0], 2), [0.5, 0.5]);
  const bars = R.waveformBars(WAVE, 47);
  assert.equal(bars.length, 47);
  assert.ok(bars.every((v) => v >= 0 && v <= 1));
  assert.deepEqual(R.waveformBars([255], 3), [1, 1, 0], "Desktop's rounding of the stride start");
  assert.deepEqual(R.waveformBars([], 2), [0, 0]);
  // Audio that is no voice note: the file name, as the tile shows it.
  const { document: d2 } = chatWith([voiceAtt({ voice: undefined, fileName: "song.mp3" })]);
  const p2 = d2.querySelector(".tile.audio");
  assert.ok(!p2.classList.contains("voice"));
  assert.equal(p2.querySelector(".att-name").textContent, "song.mp3");
  // AIFF is no audio type (Desktop): the plain tile.
  const { document: d3 } = chatWith([voiceAtt({ contentType: "audio/aiff" })]);
  assert.equal(d3.querySelectorAll(".audio").length, 0);
  // The voice flag on a non-audio type gives no player either.
  const { document: d4 } = chatWith([att({ voice: true })]);
  assert.equal(d4.querySelectorAll(".audio").length, 0);
});

test("first_play_fetches_and_plays_from_a_blob_url", async () => {
  const u = trackUrls();
  try {
    const { h, document, sent, click } = chatWith([voiceAtt()]);
    const audios = fakeAudio(document);
    click(playBtn(document));
    assert.deepEqual(sent.at(-1), { t: "openAttachment", msgId: "m1", index: 0 });
    assert.equal(u.made.length, 0, "no URL before the bytes");
    assert.equal(audios.length, 0);
    assert.match(document.querySelector(".tile.audio .att-meta").textContent, /Loading…/);
    h.apply(audioBytes("m1", 0, "AUDIO/MPEG; x=<script>"));
    assert.equal(u.made.length, 1, "one blob URL");
    assert.equal(u.made[0].blob.type, "audio/mpeg", "the base type only");
    assert.equal(audios.length, 1, "one audio element");
    const a = audios[0];
    assert.equal(a.src, u.made[0].url);
    assert.equal(a.plays, 1, "played on arrival");
    assert.equal(document.querySelectorAll("audio").length, 0, "never in the DOM");
    await settle();
    assert.equal(playBtn(document).getAttribute("aria-label"), "Pause audio attachment");
    // A second copy is not waited for.
    h.apply(audioBytes());
    assert.equal(u.made.length, 1);
    // Time moves: the countdown and the played bars follow, in place (same button).
    const btn = playBtn(document);
    a.currentTime = 20.4;
    a.fire("timeupdate");
    assert.equal(playBtn(document), btn, "no re-render");
    assert.equal(document.querySelector(".audio-time").textContent, "0:44");
    const played = document.querySelectorAll(".bar.played").length;
    assert.equal(played, Math.ceil(47 * 20.4 / 65));
    assert.equal(document.querySelector(".audio-seek").value, String(Math.round(20.4 / 65 * 1000)));
    // Rate: 1 -> 1.5 on the element and the button (shown while playing).
    assert.ok(document.querySelector(".audio-rate").classList.contains("shown"));
    click(document.querySelector(".audio-rate"));
    assert.equal(a.playbackRate, 1.5);
    assert.equal(document.querySelector(".audio-rate").textContent, "1.5");
    // Seek to half.
    const seek = document.querySelector(".audio-seek");
    seek.value = "500";
    seek.dispatchEvent(new (document.defaultView?.Event ?? Event)("input"));
    assert.equal(a.currentTime, 32.5);
    // Pause, then play again without a new request.
    click(playBtn(document));
    assert.equal(a.pauses, 1);
    assert.equal(playBtn(document).getAttribute("aria-label"), "Play audio attachment");
    const asked = sent.filter((x) => x.t === "openAttachment").length;
    click(playBtn(document));
    assert.equal(a.plays, 2);
    assert.equal(sent.filter((x) => x.t === "openAttachment").length, asked);
    // Ended: back to Play, the whole duration again.
    a.paused = true;
    a.fire("ended");
    assert.equal(playBtn(document).getAttribute("aria-label"), "Play audio attachment");
    assert.equal(document.querySelector(".audio-time").textContent, "1:05");
  } finally { u.restore(); }
});

test("only_one_player_plays_at_a_time", async () => {
  const u = trackUrls();
  try {
    const { h, document, click } = chatWith([voiceAtt(), voiceAtt({ index: 1 })]);
    const audios = fakeAudio(document);
    click(playBtn(document, 0));
    h.apply(audioBytes("m1", 0));
    click(playBtn(document, 1));
    h.apply(audioBytes("m1", 1));
    await settle();
    assert.equal(audios.length, 2);
    assert.ok(audios[0].paused, "the first paused when the second started");
    assert.ok(!audios[1].paused);
    assert.equal(playBtn(document, 0).getAttribute("aria-label"), "Play audio attachment");
    assert.equal(playBtn(document, 1).getAttribute("aria-label"), "Pause audio attachment");
  } finally { u.restore(); }
});

test("a_rejected_play_after_download_returns_to_play", async () => {
  const u = trackUrls();
  try {
    const { h, document, sent, click } = chatWith([voiceAtt()]);
    let refuse = true;
    const audios = fakeAudio(document, { reject: () => refuse });
    click(playBtn(document));
    h.apply(audioBytes());
    assert.equal(audios[0].plays, 1);
    await settle();
    assert.equal(playBtn(document).getAttribute("aria-label"), "Play audio attachment", "back to Play");
    assert.equal(u.revoked.length, 0, "the URL is kept");
    assert.equal(audios[0].src, u.made[0].url);
    refuse = false;
    const asked = sent.filter((x) => x.t === "openAttachment").length;
    click(playBtn(document));
    assert.equal(audios[0].plays, 2, "plays at once");
    assert.equal(sent.filter((x) => x.t === "openAttachment").length, asked, "no new request");
    assert.equal(u.made.length, 1, "no new URL");
    await settle();
    assert.equal(playBtn(document).getAttribute("aria-label"), "Pause audio attachment");
  } finally { u.restore(); }
});

test("bytes_for_a_non_audio_type_or_no_waiting_player_are_dropped", () => {
  const u = trackUrls();
  try {
    // Nobody pressed Play.
    let r = chatWith([voiceAtt()]);
    let audios = fakeAudio(r.document);
    r.h.apply(audioBytes());
    // A rate change makes a player, but no request: still nothing waits.
    r.click(r.document.querySelector(".audio-rate"));
    r.h.apply(audioBytes());
    assert.equal(u.made.length, 0);
    // Play pressed, but the bytes come as another type.
    r.click(playBtn(r.document));
    for (const ct of ["image/png", "audio/aiff", "video/mp4", "text/html"]) r.h.apply(audioBytes("m1", 0, ct));
    assert.equal(u.made.length, 0);
    assert.equal(audios.length, 0);
    // Cancelled: no longer waiting.
    r.click(button(r.document, "Cancel"));
    r.h.apply(audioBytes());
    assert.equal(u.made.length, 0);
    // An image tile waiting for its bytes gets audio bytes: dropped, no player.
    r = chatWith([att({ contentType: "image/png" })]);
    audios = fakeAudio(r.document);
    r.click(button(r.document, "Show"));
    r.h.apply(audioBytes());
    assert.equal(u.made.length, 0);
    assert.equal(audios.length, 0);
    // The view's type is no audio type (a voice flag on a PDF): no player, no URL.
    r = chatWith([att({ contentType: "application/pdf", voice: true })]);
    r.h.apply(audioBytes());
    assert.equal(u.made.length, 0);
  } finally { u.restore(); }
});

test("leaving_the_chat_stops_audio_and_revokes_the_url", async () => {
  const u = trackUrls();
  try {
    const playing = async () => {
      const r = chatWith([voiceAtt()]);
      const audios = fakeAudio(r.document);
      r.click(playBtn(r.document));
      r.h.apply(audioBytes());
      await settle();
      assert.ok(!audios[0].paused);
      return { r, a: audios[0], url: u.made.at(-1).url };
    };
    const stopped = ({ a, url }, label) => {
      assert.ok(a.paused, `${label}: paused`);
      assert.equal(a.src, "", `${label}: let go of the URL`);
      assert.ok(u.revoked.includes(url), `${label}: URL revoked`);
    };
    // Chat switch.
    let p = await playing();
    p.r.click(elements(p.r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Max")));
    stopped(p, "switch");
    // A late timeupdate of the dropped element changes nothing.
    p.a.currentTime = 5;
    p.a.fire("timeupdate");
    // Lock.
    p = await playing();
    p.r.click(elements(p.r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lock")));
    stopped(p, "lock");
    // Screen change.
    p = await playing();
    p.r.h.apply({ t: "screen", screen: "pair" });
    stopped(p, "screen");
    // The attachment leaves the view (the message no longer has it).
    p = await playing();
    p.r.h.apply({ t: "messages", convId: CONV.id, append: false, items: [msgWith([])] });
    stopped(p, "pruned");
    // The attachment's type is no longer audio.
    p = await playing();
    p.r.h.apply({ t: "messages", convId: CONV.id, append: false, items: [msgWith([voiceAtt({ contentType: "image/png" })])] });
    stopped(p, "no longer audio");
    // Coming back shows a fresh player (no URL, Play).
    p = await playing();
    p.r.click(elements(p.r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Max")));
    p.r.click(elements(p.r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes("Lena")));
    p.r.h.apply({ t: "messages", convId: CONV.id, append: true, first: true, items: [msgWith([voiceAtt()])] });
    assert.equal(playBtn(p.r.document).getAttribute("aria-label"), "Play audio attachment");
    assert.ok(p.r.document.querySelector(".audio-seek").disabled, "nothing to seek before the bytes");
  } finally { u.restore(); }
});

test("audio_without_a_waveform_draws_no_bars", () => {
  const { document } = chatWith([voiceAtt({ waveform: undefined, durationMs: undefined, voice: undefined, fileName: "a.m4a", contentType: "audio/mp4" })]);
  const p = document.querySelector(".tile.audio");
  assert.ok(p);
  assert.equal(p.querySelectorAll(".bar").length, 0);
  assert.equal(p.querySelectorAll(".audio-bars").length, 0);
  assert.ok(p.querySelector("input.audio-seek"), "a plain seek bar");
  assert.equal(p.querySelector(".audio-time").textContent, Y.formatSize(52_000), "no duration known: the size");
  // The element's duration fills in once the bytes are loaded.
  const u = trackUrls();
  try {
    const r = chatWith([voiceAtt({ waveform: undefined, durationMs: undefined })]);
    const audios = fakeAudio(r.document);
    r.click(playBtn(r.document));
    r.h.apply(audioBytes());
    audios[0].duration = 3725;
    audios[0].fire("loadedmetadata");
    assert.equal(r.document.querySelector(".audio-time").textContent, "1:02:05");
    audios[0].duration = Infinity;
    audios[0].fire("durationchange");
    assert.equal(r.document.querySelector(".audio-time").textContent, Y.formatSize(52_000));
    // Bytes the browser cannot play: the URL goes, the tile says Damaged.
    audios[0].fire("error");
    assert.ok(u.revoked.includes(u.made[0].url));
    assert.match(r.document.querySelector(".tile.audio .att-error").textContent, /Damaged/);
  } finally { u.restore(); }
});

test("player_time_slot_and_rate_follow_desktop", async () => {
  const u = trackUrls();
  try {
    const { h, document, sent, click } = chatWith([voiceAtt()]);
    const audios = fakeAudio(document);
    const time = () => document.querySelector(".audio-time").textContent;
    const rate = () => document.querySelector(".audio-rate");
    // Not downloaded: the size, and the rate button does nothing (MessageAudio `if (active)`).
    assert.equal(time(), "52.0 kB");
    const before = sent.length;
    click(rate());
    assert.equal(sent.length, before);
    assert.equal(rate().textContent, "1");
    // Loading: still the size.
    click(playBtn(document));
    assert.equal(time(), "52.0 kB");
    h.apply(audioBytes());
    await settle();
    assert.equal(time(), "1:05", "downloaded: the countdown");
    assert.ok(rate().classList.contains("shown"));
    click(rate());
    assert.equal(audios[0].playbackRate, 1.5);
    // Paused: hidden again, its rate kept.
    click(playBtn(document));
    assert.ok(!rate().classList.contains("shown"));
    assert.equal(rate().textContent, "1.5");
  } finally { u.restore(); }
  // Under one second, or zero: the size even when downloaded (L341-348).
  for (const durationMs of [900, 0]) {
    const u2 = trackUrls();
    try {
      const r = chatWith([voiceAtt({ durationMs })]);
      fakeAudio(r.document);
      r.click(playBtn(r.document));
      r.h.apply(audioBytes());
      assert.equal(r.document.querySelector(".audio-time").textContent, "52.0 kB", String(durationMs));
    } finally { u2.restore(); }
  }
});

test("seek_keys_move_by_desktops_steps", async () => {
  const u = trackUrls();
  try {
    const { h, document, click } = chatWith([voiceAtt()]);
    const audios = fakeAudio(document);
    const seek = () => document.querySelector(".audio-seek");
    // Before the download nothing moves (no duration to step in).
    const early = new document.defaultView.Event("keydown", { bubbles: true, cancelable: true });
    Object.assign(early, { key: "ArrowRight" });
    seek().dispatchEvent(early);
    assert.equal(audios.length, 0);
    click(playBtn(document));
    h.apply(audioBytes());
    await settle();
    const a = audios[0];
    const press = (key) => {
      const ev = new document.defaultView.Event("keydown", { bubbles: true, cancelable: true });
      Object.assign(ev, { key });
      seek().dispatchEvent(ev);
      return ev.defaultPrevented;
    };
    // WaveformScrubber: arrows ±1 s, PageUp/PageDown ±5 s; the player is left-to-right.
    for (const [key, at] of [["ArrowRight", 1], ["ArrowUp", 2], ["PageUp", 7], ["PageDown", 2], ["ArrowLeft", 1],
      ["ArrowDown", 0], ["ArrowDown", 0], ["PageDown", 0]]) {
      assert.equal(press(key), true, key);
      assert.equal(a.currentTime, at, key);
    }
    // Clamped at the end.
    a.currentTime = 64.5;
    a.fire("timeupdate");
    press("PageUp");
    assert.equal(a.currentTime, 65);
    // Other keys stay the range's own.
    for (const key of ["Home", "End", "Enter", "a"]) assert.equal(press(key), false, key);
  } finally { u.restore(); }
});

test("a_drag_on_the_seek_range_is_not_overwritten_by_time_updates", async () => {
  const u = trackUrls();
  try {
    const { h, document, click } = chatWith([voiceAtt()]);
    const audios = fakeAudio(document);
    click(playBtn(document));
    h.apply(audioBytes());
    await settle();
    const seek = document.querySelector(".audio-seek");
    fire(document, seek, "pointerdown");
    seek.value = "800";
    audios[0].currentTime = 6.5;
    audios[0].fire("timeupdate");
    assert.equal(seek.value, "800", "the thumb stays under the pointer");
    assert.equal(document.querySelector(".audio-time").textContent, "0:58", "the time still follows");
    fire(document, seek, "pointerup");
    audios[0].fire("timeupdate");
    assert.equal(seek.value, "100");
  } finally { u.restore(); }
});

test("play_while_loading_asks_again_as_show_does", () => {
  // Every Play while loading asks again (the shell de-duplicates a request in flight), so a
  // request the shell dropped never leaves the tile loading for good (final review M2).
  const u = trackUrls();
  try {
    const { document, sent, click } = chatWith([voiceAtt()]);
    click(playBtn(document));
    click(playBtn(document));
    click(playBtn(document));
    assert.equal(sent.filter((x) => x.t === "openAttachment").length, 3);
    assert.match(document.querySelector(".tile.audio .att-meta").textContent, /Loading…/);
    // After Cancel, Play asks again.
    click(button(document, "Cancel"));
    click(playBtn(document));
    assert.equal(sent.filter((x) => x.t === "openAttachment").length, 4);
  } finally { u.restore(); }
});

test("dropped_audio_bytes_are_zero_filled", () => {
  const u = trackUrls();
  try {
    const r = chatWith([voiceAtt()]);
    const drop = (ct = "audio/mpeg", msgId = "m1") => {
      const buf = new Uint8Array([1, 2, 3]).buffer;
      r.h.apply({ t: "attachment", msgId, index: 0, contentType: ct, bytes: buf });
      return [...new Uint8Array(buf)];
    };
    assert.deepEqual(drop(), [0, 0, 0], "nobody waits");
    r.click(playBtn(r.document));
    assert.deepEqual(drop("image/png"), [0, 0, 0], "the wrong type for a waiting player");
    assert.deepEqual(drop("audio/mpeg", "zz"), [0, 0, 0], "audio for a message not shown");
    assert.equal(u.made.length, 0);
  } finally { u.restore(); }
});

test("wipe_stops_audio_and_revokes_the_url", async () => {
  const u = trackUrls();
  try {
    const r = chatWith([voiceAtt()]);
    const audios = fakeAudio(r.document);
    r.click(playBtn(r.document));
    r.h.apply(audioBytes());
    await settle();
    assert.ok(!audios[0].paused);
    // The shell retires the renderer on lock, stop and unlink: "wipe" comes first.
    r.h.apply({ t: "wipe" });
    assert.ok(audios[0].paused);
    assert.equal(audios[0].src, "");
    assert.ok(u.revoked.includes(u.made[0].url));
  } finally { u.restore(); }
});

test("a_hidden_rate_button_keeps_its_focus_as_desktops_scaled_button", async () => {
  // Desktop scales PlaybackRateButton to 0 in place (PlaybackRateButton.dom.tsx useSpring
  // `scale: visible ? 1 : 0`): still in the DOM and focusable, so focus on it never drops to
  // <body> when a note ends or play() is refused.
  const style = B.RENDERER_SRCDOC.match(/<style>([\s\S]*)<\/style>/)[1];
  const rule = style.match(/\.audio-rate:not\(\.shown\)\s*\{([^}]*)\}/);
  assert.ok(rule, "a rule for the hidden rate button");
  assert.match(rule[1], /transform:\s*scale\(0\)/);
  assert.doesNotMatch(rule[1], /visibility|display|pointer-events/);
  const u = trackUrls();
  try {
    const { h, document, sent, click } = chatWith([voiceAtt()]);
    const audios = fakeAudio(document);
    // Before the load it does nothing (MessageAudio `if (active)`).
    const before = sent.length;
    click(document.querySelector(".audio-rate"));
    assert.equal(sent.length, before);
    assert.equal(audios.length, 0);
    click(playBtn(document));
    h.apply(audioBytes());
    await settle();
    const rate = document.querySelector(".audio-rate");
    assert.ok(rate.classList.contains("shown"));
    audios[0].paused = true;
    audios[0].fire("ended");
    // Hidden in place: the same node, never `hidden` or disabled (a focused one keeps focus;
    // tabindex/aria-hidden for an unfocused one: a_hidden_rate_button_is_no_tab_stop_…).
    assert.equal(document.querySelector(".audio-rate"), rate);
    assert.ok(!rate.classList.contains("shown"));
    assert.ok(!rate.hidden && !rate.disabled);
    assert.ok(document.body.contains(rate));
  } finally { u.restore(); }
});

test("a_hidden_rate_button_is_no_tab_stop_or_announcement_unless_it_has_focus", async () => {
  const u = trackUrls();
  try {
    const { h, document, click } = chatWith([voiceAtt()]);
    const audios = fakeAudio(document);
    const rate = () => document.querySelector(".audio-rate");
    const hiddenAttrs = (b) => b.getAttribute("tabindex") === "-1" && b.getAttribute("aria-hidden") === "true";
    const noAttrs = (b) => !b.hasAttribute("tabindex") && !b.hasAttribute("aria-hidden");
    // Idle: hidden, not focusable, not announced.
    assert.ok(hiddenAttrs(rate()), "idle");
    click(playBtn(document));
    h.apply(audioBytes());
    await settle();
    // Shown while playing: neither attribute.
    assert.ok(rate().classList.contains("shown"));
    assert.ok(noAttrs(rate()), "playing");
    // Paused (not focused): hidden again.
    click(playBtn(document));
    assert.ok(hiddenAttrs(rate()), "paused");
    click(playBtn(document));
    await settle();
    assert.ok(noAttrs(rate()), "playing again");
    // Focused when the note ends: it keeps focus (no attributes) until it loses it.
    const b = rate();
    Object.defineProperty(document, "activeElement", { configurable: true, get: () => b });
    try {
      audios[0].paused = true;
      audios[0].fire("ended");
      assert.ok(!b.classList.contains("shown"));
      assert.ok(noAttrs(b), "focused: still a focusable, announced button");
    } finally { delete document.activeElement; }
    fire(document, b, "blur");
    assert.ok(hiddenAttrs(b), "after blur");
    // A blur while shown changes nothing.
    click(playBtn(document));
    await settle();
    fire(document, rate(), "blur");
    assert.ok(noAttrs(rate()));
  } finally { u.restore(); }
});

/** A settable document.activeElement whose focus() moves it and fires "focus" (linkedom has neither). */
function focusModel(document) {
  let active = null;
  Object.defineProperty(document, "activeElement", { configurable: true, get: () => active });
  const proto = document.defaultView.HTMLElement.prototype;
  const had = Object.getOwnPropertyDescriptor(proto, "focus");
  proto.focus = function () { active = this; fire(document, this, "focus"); };
  return {
    set: (e) => { active = e; },
    restore: () => {
      delete document.activeElement;
      if (had) Object.defineProperty(proto, "focus", had); else delete proto.focus;
    },
  };
}

test("a_focused_rate_button_stays_unhidden_through_re_render_and_window_blur", async () => {
  const u = trackUrls();
  const r = chatWith([voiceAtt()]);
  const f = focusModel(r.document);
  try {
    const { h, document, click } = r;
    const audios = fakeAudio(document);
    const rate = () => document.querySelector(".audio-rate");
    const noAttrs = (b) => !b.hasAttribute("tabindex") && !b.hasAttribute("aria-hidden");
    click(playBtn(document));
    h.apply(audioBytes());
    await settle();
    const b = rate();
    f.set(b);
    audios[0].paused = true;
    audios[0].fire("ended");
    assert.ok(noAttrs(b), "focused when it hid");
    // (b) The window or frame loses focus: blur fires, but the button is still the active
    // element; coming back fires focus. It never gets aria-hidden.
    fire(document, b, "blur");
    assert.ok(noAttrs(b), "window blur");
    fire(document, b, "focus");
    assert.ok(noAttrs(b), "window focus");
    // (a) A full re-render (Keep) restores focus to the new button: it has no attributes.
    click(button(document, "Keep"));
    const fresh = rate();
    assert.notEqual(fresh, b, "re-rendered");
    assert.equal(document.activeElement, fresh, "focus restored to the new rate button");
    assert.ok(!fresh.classList.contains("shown"));
    assert.ok(noAttrs(fresh), "the restored button is not hidden from focus or readers");
    // Focus moves on: now it leaves the tab order.
    f.set(playBtn(document));
    fire(document, fresh, "blur");
    assert.equal(fresh.getAttribute("tabindex"), "-1");
    assert.equal(fresh.getAttribute("aria-hidden"), "true");
  } finally { f.restore(); u.restore(); }
});

// ---- voice notes (Task 5): the Send slot the shell's mic covers -------------------------------

test("renderer_offers_the_slot_only_for_an_empty_composer", async () => {
  const slots = (sent) => sent.filter((a) => a.t === "voiceSlot");
  const r = actionChat([rich({ id: "a.1", ts: Date.now(), body: "hello", canReact: true }), mine()]);
  const send = () => r.document.querySelector(".composer .send");
  const yes = { t: "voiceSlot", convId: CONV.id, show: true };
  const no = { t: "voiceSlot", convId: CONV.id, show: false };
  assert.deepEqual(slots(r.sent).at(-1), yes, "an empty composer offers the slot");
  assert.ok(send().classList.contains("slot"), "Send keeps its box but is not shown");
  // Typing takes it back; only changes are posted.
  typeIn(r.document, "hi");
  assert.deepEqual(slots(r.sent).at(-1), no);
  assert.ok(!send().classList.contains("slot"));
  const n = slots(r.sent).length;
  typeIn(r.document, "hi there");
  assert.equal(slots(r.sent).length, n, "no repeat while it stays taken");
  typeIn(r.document, "");
  assert.deepEqual(slots(r.sent).at(-1), yes);
  // A reply: offered with the reply target (R6).
  click(r.document, actionsBtn(r.document, "hello"));
  assert.deepEqual(slots(r.sent).at(-1), no, "an overlay (the menu) is open");
  click(r.document, menuItems(r.document).find((i) => i.textContent === "Reply"));
  assert.deepEqual(slots(r.sent).at(-1), { ...yes, replyTo: "a.1" });
  // The strip closed without a send: the reply stays; after a send it is done.
  r.h.apply({ t: "voiceState", state: "open", sent: false });
  r.h.apply({ t: "voiceState", state: "idle", sent: false });
  assert.equal(r.document.querySelector(".compose-bar").hidden, false, "still replying");
  r.h.apply({ t: "voiceState", state: "idle", sent: true });
  assert.equal(r.document.querySelector(".compose-bar").hidden, true, "the reply bar is gone");
  assert.deepEqual(slots(r.sent).at(-1), yes);
  // An edit takes it, as long as it lasts.
  click(r.document, actionsBtn(r.document, "my text"));
  click(r.document, menuItems(r.document).find((i) => i.textContent === "Edit"));
  assert.deepEqual(slots(r.sent).at(-1), no);
  key(r.document, ta(r.document), "Escape");
  assert.deepEqual(slots(r.sent).at(-1), yes);
  // Another chat: the old one's slot is taken back first, then the new one's offered.
  const before = slots(r.sent).length;
  r.click(elements(r.document.body).find((e) => e.tagName === "BUTTON" && e.textContent.includes(CONV2.title)));
  assert.deepEqual(slots(r.sent).slice(before), [no, { t: "voiceSlot", convId: CONV2.id, show: true }]);
  // A group that may not send has no slot.
  const g = actionChat([], GROUP);
  assert.deepEqual(slots(g.sent).at(-1), { t: "voiceSlot", convId: GROUP.id, show: true });
  g.h.apply({ t: "conversations", items: [{ ...GROUP, sendState: "loading" }] });
  assert.deepEqual(slots(g.sent).at(-1), { t: "voiceSlot", convId: GROUP.id, show: false }, "no composer, no slot");

  // Drafts take the slot.
  const d = draftChat();
  d.click(d.row("Lena"));
  assert.deepEqual(slots(d.sent()).at(-1), { t: "voiceSlot", convId: "aci:1", show: true });
  d.paste([fileOf("IMG_1.jpg", JPEG_FILE())]);
  await settle();
  assert.deepEqual(slots(d.sent()).at(-1), { t: "voiceSlot", convId: "aci:1", show: false });
  d.click([...d.draftEls()[0].querySelectorAll("button")].find((b) => /^Remove /.test(b.getAttribute("aria-label") ?? "")));
  await settle();
  assert.equal(d.draftEls().length, 0);
  assert.deepEqual(slots(d.sent()).at(-1), { t: "voiceSlot", convId: "aci:1", show: true });
  // Off the chats screen (a lock): taken back.
  d.h.apply({ t: "screen", screen: "pair" });
  assert.deepEqual(slots(d.sent()).at(-1), { t: "voiceSlot", convId: "aci:1", show: false });
});

// Fix round 1, the Retry check: the shell's voice note never was in the renderer's queue, so the
// renderer has no copy of it; the core's retry needs the file again (retryOf + bytes). A stored
// failed voice note offers Remove only, never a Retry that could not work.
test("a_failed_voice_note_offers_remove_and_no_retry", () => {
  const r = sendChat();
  r.h.apply({ t: "messages", convId: "aci:1", append: true, items: [failedMsg({ attachments: [voiceAtt()] })] });
  assert.equal(r.btn("Retry"), undefined, "no Retry: there is no copy to send again");
  assert.ok(r.btn("Remove"), "Remove is offered");
  assert.ok(r.document.querySelector(".audio-player, .audio-track"), "the player still shows the stored note");
  // The shell's voice send's events never reach the renderer, so no queue copy can appear.
  r.h.apply({ t: "attachmentSendFailed", convId: "aci:1", error: "network", notSaved: false });
  assert.equal(r.btn("Retry"), undefined);
});

// ---- voice notes, final review fixes ------------------------------------------------------------

test("unclaimed_image_bytes_and_blob_copied_bytes_are_zero_filled", async () => {
  // Final review M1: every attachment buffer the renderer gets is zero-filled once it is not
  // needed: unclaimed (nothing waits, a wrong type), and right after new Blob() copied it.
  const u = trackUrls();
  try {
    const r = chatWith([att({ contentType: "image/png" })]);
    const send = (ct = "image/png", msgId = "m1") => {
      const buf = new Uint8Array([1, 2, 3]).buffer;
      r.h.apply({ t: "attachment", msgId, index: 0, contentType: ct, bytes: buf });
      return [...new Uint8Array(buf)];
    };
    assert.deepEqual(send(), [0, 0, 0], "nobody waits");
    r.click(button(r.document, "Show"));
    assert.deepEqual(send("text/html"), [0, 0, 0], "a type this renderer does not decode");
    assert.deepEqual(send("image/png", "zz"), [0, 0, 0], "a message not shown");
    assert.equal(u.made.length, 0);
    // Taken: the Blob holds its own copy, and the transferred buffer is zero-filled.
    assert.deepEqual(send(), [0, 0, 0], "taken, then zero-filled");
    assert.equal(u.made.length, 1);
    assert.deepEqual([...new Uint8Array(await u.made[0].blob.arrayBuffer())], [1, 2, 3], "the Blob's copy");
  } finally { u.restore(); }
});

test("audio_bytes_a_player_takes_are_zero_filled_after_the_blob_copy", async () => {
  const u = trackUrls();
  try {
    const { h, document, click } = chatWith([voiceAtt()]);
    fakeAudio(document);
    click(playBtn(document));
    const buf = new Uint8Array([1, 2, 3]).buffer;
    h.apply({ t: "attachment", msgId: "m1", index: 0, contentType: "audio/mpeg", bytes: buf });
    assert.equal(u.made.length, 1, "taken");
    assert.deepEqual([...new Uint8Array(buf)], [0, 0, 0]);
    assert.deepEqual([...new Uint8Array(await u.made[0].blob.arrayBuffer())], [1, 2, 3], "the Blob's copy");
  } finally { u.restore(); }
});

test("play_cancel_play_recovers_when_the_cancelled_answer_comes", async () => {
  // Final review M2: Play, Cancel, Play again before the shell freed its request (it drops the
  // second ask), then the worker's "cancelled" answer: a further Play asks again, as Show does.
  const u = trackUrls();
  try {
    const { h, document, sent, click } = chatWith([voiceAtt()]);
    const audios = fakeAudio(document);
    const asks = () => sent.filter((x) => x.t === "openAttachment").length;
    click(playBtn(document));
    click(button(document, "Cancel"));
    click(playBtn(document));
    assert.equal(asks(), 2);
    h.apply({ t: "attachmentError", msgId: "m1", index: 0, code: "cancelled" });
    assert.match(document.querySelector(".tile.audio .att-meta").textContent, /Loading…/, "still loading");
    click(playBtn(document));
    assert.equal(asks(), 3, "Play asks again while loading");
    h.apply(audioBytes());
    assert.equal(audios.length, 1);
    assert.equal(audios[0].plays, 1, "and plays when the bytes come");
  } finally { u.restore(); }
});

// ---- Pinned chats (facts 7.8): "Pinned" / "Chats" headers and the pinned order ----

const PIN_C3 = { id: "aci:3", kind: "direct", title: "Ola", lastTs: 4, unread: 0, autoKeep: false };
const PIN_G = { id: "g:" + "cd".repeat(32), kind: "group", title: "Crew", lastTs: 5, unread: 0, autoKeep: false, sendState: "ok" };

/** The chat list's children top-down: "# text" for a header, the row's name otherwise. */
const listItems = (document) => [...document.querySelector("nav.list").children].map((e) =>
  e.tagName === "H2" ? "# " + e.textContent : e.classList.contains("conv") ? e.querySelector(".name").textContent : "? " + e.textContent);

function pinRenderer(items) {
  const r = rendererWithPort();
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items, complete: true });
  return r;
}

test("pinned_headers_and_order", () => {
  const plain = pinRenderer([CONV, CONV2, NTS, PIN_C3]);
  const before = [...plain.document.querySelectorAll(".conv")].map((b) => b.outerHTML);
  const { document } = pinRenderer([{ ...CONV, pinned: 1 }, CONV2, { ...NTS, pinned: 0 }, PIN_C3]);
  assert.deepEqual(listItems(document), ["# Pinned", "Note to Self", "Lena", "# Chats", "Ola", "Max"]);
  for (const h of document.querySelectorAll("nav.list > h2")) assert.ok(h.className === "list-head");
  assert.ok(document.querySelector('[data-icon="pin"]') === null, "no pin glyph");
  // Rows render exactly as without pins (Desktop and Android header mode draw no glyph).
  const after = [...document.querySelectorAll(".conv")].map((b) => b.outerHTML);
  assert.deepEqual([...after].sort(), [...before].sort());
});

test("no_pins_no_headers", () => {
  const { document } = pinRenderer([CONV, CONV2, NTS, PIN_C3]);
  assert.ok(document.querySelector(".list-head") === null);
  assert.deepEqual(listItems(document), ["Ola", "Note to Self", "Max", "Lena"]);
});

test("all_pinned_no_chats_header", () => {
  const { document } = pinRenderer([{ ...CONV, pinned: 1 }, { ...CONV2, pinned: 0 }]);
  assert.deepEqual(listItems(document), ["# Pinned", "Max", "Lena"]);
});

test("headers_count_only_listed_chats", () => {
  // Removed (deleted on the phone and unpinned, or a dropped placeholder): no headers.
  const r = pinRenderer([{ ...CONV, pinned: 0 }, CONV2]);
  r.h.apply({ t: "conversationRemoved", convId: CONV.id });
  assert.ok(r.document.querySelector(".list-head") === null);
  assert.deepEqual(listItems(r.document), ["Max"]);
  // The open chat removed on the phone stays open but leaves the list: no headers either.
  const o = pinRenderer([{ ...CONV, pinned: 0 }, CONV2]);
  o.click(rowOf(o.document, "Lena"));
  o.h.apply({ t: "conversationRemoved", convId: CONV.id });
  assert.ok(o.document.querySelector(".list-head") === null);
  assert.deepEqual(listItems(o.document), ["Max"]);
});

test("search_shows_no_headers", () => {
  const { document } = pinRenderer([{ ...CONV, pinned: 0 }, CONV2, { ...PIN_C3, title: "Lara" }]);
  const search = document.querySelector("input.search");
  search.value = "l";
  search.dispatchEvent(new document.defaultView.Event("input"));
  assert.ok(document.querySelector(".list-head") === null);
  assert.deepEqual(listItems(document), ["Lara", "Lena"]);
  search.value = "";
  search.dispatchEvent(new document.defaultView.Event("input"));
  assert.deepEqual(listItems(document), ["# Pinned", "Lena", "# Chats", "Lara", "Max"]);
});

test("placeholder_row_is_listed_pinned", () => {
  const ph = { id: "aci:9", kind: "direct", title: "Pia", lastTs: 0, unread: 0, autoKeep: false, pinned: 0 };
  const { document, sent, click } = pinRenderer([CONV, ph]);
  assert.deepEqual(listItems(document), ["# Pinned", "Pia", "# Chats", "Lena"]);
  const row = rowOf(document, "Pia");
  assert.ok(row.querySelector(".time").textContent === "", "no time");
  assert.ok(row.querySelector(".badge") === null, "no badge");
  click(row);
  assert.ok(sent.some((a) => a.t === "openConversation" && a.id === ph.id));
});

test("five_pins_are_all_listed", () => {
  const items = [4, 2, 0, 3, 1].map((p) => ({ id: "aci:p" + p, kind: "direct", title: "P" + p, lastTs: 10 - p, unread: 0, autoKeep: false, pinned: p }));
  const { document } = pinRenderer([...items, CONV]);
  assert.deepEqual(listItems(document), ["# Pinned", "P0", "P1", "P2", "P3", "P4", "# Chats", "Lena"]);
});

test("unpin_update_removes_the_headers", () => {
  const r = pinRenderer([{ ...CONV, pinned: 0 }, CONV2, PIN_C3]);
  assert.deepEqual(listItems(r.document), ["# Pinned", "Lena", "# Chats", "Ola", "Max"]);
  r.h.apply({ t: "conversations", items: [CONV] });
  assert.ok(r.document.querySelector(".list-head") === null);
  assert.deepEqual(listItems(r.document), ["Ola", "Max", "Lena"]);
});

test("duplicate_pin_index_is_stable", () => {
  const { document } = pinRenderer([{ ...CONV2, pinned: 0 }, { ...CONV, pinned: 0 }, PIN_C3]);
  assert.deepEqual(listItems(document), ["# Pinned", "Lena", "Max", "# Chats", "Ola"]);
});

test("list_head_is_text", async () => {
  installDom();
  const X = await import("../build/renderer/texts.js");
  // Desktop icu:LeftPane--pinned / icu:LeftPane--chats, verbatim (facts 7.8).
  assert.deepEqual({ ...X.LIST_HEAD_TEXT }, { pinned: "Pinned", chats: "Chats" });
  assert.ok(Object.isFrozen(X.LIST_HEAD_TEXT));
  for (const text of [X.LIST_HEAD_TEXT.pinned, "<b>x</b>"]) {
    const h = R.renderListHead(text, document);
    assert.ok(h.tagName === "H2" && h.className === "list-head");
    // One inner span (it carries the ellipsis: a flex container's text cannot) with one text node.
    assert.ok(h.childNodes.length === 1 && h.firstChild.tagName === "SPAN" && h.firstChild.className === "list-head-text");
    const span = h.firstChild;
    assert.ok(span.childNodes.length === 1 && span.firstChild.nodeType === 3, "a single text node");
    assert.ok(span.attributes.length === 1, "no attribute but the class");
    assert.ok(h.textContent === text);
  }
  const input = [{ ...CONV2, pinned: 1 }, CONV, { ...PIN_G, pinned: 0 }, PIN_C3];
  const copy = [...input];
  const { pinned, rest } = R.splitPinned(input);
  assert.deepEqual(pinned.map((c) => c.id), [PIN_G.id, CONV2.id]);
  assert.deepEqual(rest.map((c) => c.id), [CONV.id, PIN_C3.id]);
  assert.ok(input.length === copy.length && input.every((c, i) => c === copy[i]), "input not mutated");
});

test("split_pinned_takes_only_integer_indexes", () => {
  // Defence in depth: the boundary admits only 0..31 integers, but a non-integer never pins here.
  const odd = [null, 1.5, NaN, Infinity, "0", true, {}].map((p, i) => ({ ...CONV, id: "aci:o" + i, pinned: p }));
  const { pinned, rest } = R.splitPinned([...odd, { ...CONV2, pinned: 3 }]);
  assert.deepEqual(pinned.map((c) => c.id), [CONV2.id]);
  assert.deepEqual(rest.map((c) => c.id), odd.map((c) => c.id));
});

test("pictures_are_asked_pinned_first", () => {
  // 60 chats; the oldest one pinned: past MAX_PICTURE_IDS by time, but drawn first.
  const items = Array.from({ length: 60 }, (_, i) => ({ id: "aci:q" + i, kind: "direct", title: "Q" + i, lastTs: i + 1, unread: 0, autoKeep: false }));
  items[0] = { ...items[0], pinned: 0 };
  const { sent } = pinRenderer(items);
  const ids = lastPictures(sent).ids;
  assert.ok(ids.length === 50 && ids[0] === "aci:q0" && ids[1] === "aci:q59", JSON.stringify(ids.slice(0, 3)));
});

// ---- typing indicators (Task 4) ---------------------------------------------------------------

const TYPING_ALT = "Typing animation for this chat";
const typers = (n) => Array.from({ length: n }, (_, i) => `0a1b2c3d-4e5f-4a6b-8c7d-${String(i).padStart(12, "0")}`);
const clsOf = (e) => (e.getAttribute("class") ?? "").split(/\s+/).filter(Boolean);

test("typing_animation_has_three_dots_and_the_desktop_title", () => {
  const { document } = installDom();
  for (const variant of ["bubble", "row"]) {
    const a = R.renderTypingAnimation(variant, document);
    assert.ok(a.tagName === "DIV");
    assert.deepEqual(clsOf(a), variant === "row" ? ["typing-anim", "bare"] : ["typing-anim"]);
    assert.ok(a.getAttribute("title") === TYPING_ALT, variant);
    assert.ok(a.getAttribute("aria-label") === TYPING_ALT, variant);
    assert.ok(a.getAttribute("role") === "img", variant);
    assert.deepEqual([...a.children].map((c) => c.getAttribute("class")), ["dot", "spacer", "dot second", "spacer", "dot third"]);
    assert.ok(a.textContent === "", "no text");
  }
});

test("typing_bubble_group_shows_three_avatars_and_overflow", () => {
  const { document } = installDom();
  const s = typers(5);
  const names = new Map([[s[2], "Cleo"], [s[3], "dora"], [s[0], "Ana"]]);
  const b = R.renderTypingBubble("group", s, names, document);
  assert.deepEqual(clsOf(b), ["msg", "in", "typing"]);
  const avs = [...b.querySelectorAll(".av:not(.typing-more)")];
  assert.ok(avs.length === 3, "three avatars");
  // Desktop's DOM (TypingBubble L206-238), shown right to left by row-reverse: the spacer, the
  // "+N", then the newest three in arrival order. On screen: newest leftmost, ..., "+N" by the bubble.
  const box = b.querySelector(".typing-avs");
  // The phone's (CSS-only, `data-layout`): Android's "+(n−2)" with the two newest avatars
  // (ConversationTypingView.java L105-108); the third avatar and Desktop's "+N" are not drawn there.
  assert.deepEqual([...box.children].map((e) => e.getAttribute("class")),
    ["typing-spacer", "av typing-more", "av typing-more phone", R.avatarClass(s[2]) + " not-phone", ...[s[3], s[4]].map((x) => R.avatarClass(x))]);
  const phone = box.querySelector(".typing-more.phone");
  assert.ok(phone.textContent === "+3" && phone.getAttribute("aria-label") === "3 others are typing.");
  assert.ok(phone.getAttribute("role") === "img");
  assert.deepEqual(avs.map((a) => a.textContent), ["C", "D", ""], "the initial of a known name, else blank");
  for (const a of avs) assert.ok(a.getAttribute("aria-hidden") === "true");
  const over = b.querySelector(".av.typing-more");
  assert.ok(over && over.tagName === "SPAN");
  assert.ok(over.textContent === "+2");
  assert.ok(over.getAttribute("aria-label") === "2 others are typing.");
  // Then the bubble with the animation, last.
  const bubble = b.lastElementChild;
  assert.deepEqual(clsOf(bubble), ["bubble"]);
  assert.ok(bubble.children.length === 1 && bubble.firstElementChild.getAttribute("class") === "typing-anim");
  // One extra: the singular copy.
  const four = R.renderTypingBubble("group", typers(4), new Map(), document);
  const one = four.querySelector(".av.typing-more");
  assert.ok(one.textContent === "+1");
  assert.ok(one.getAttribute("aria-label") === "1 other is typing.");
  assert.ok(four.querySelector(".typing-more.phone").textContent === "+2");
  assert.ok(four.querySelectorAll(".not-phone").length === 1);
  // Three or fewer: no overflow.
  const three = R.renderTypingBubble("group", typers(3), new Map(), document);
  assert.ok(three.querySelector(".typing-more") === null);
  assert.ok(three.querySelector(".not-phone") === null, "three or fewer: all of them on the phone too");
  assert.ok(three.querySelectorAll(".av").length === 3);
  const two = R.renderTypingBubble("group", typers(2), new Map(), document);
  assert.ok(two.querySelectorAll(".av").length === 2);
  // A direct chat: no avatars at all.
  const direct = R.renderTypingBubble("direct", typers(1), names, document);
  assert.ok(direct.querySelector(".av") === null);
  assert.ok(direct.querySelector(".bubble > .typing-anim") !== null);
});

test("row_shows_the_animation_instead_of_the_kind", () => {
  const { document } = installDom();
  for (const c of [CONV, { id: "g:abc", kind: "group", title: "Crew", lastTs: 1, unread: 0, autoKeep: false, sendState: "ok" }]) {
    const plain = R.renderConversationRow(c, false, () => {}, document);
    assert.ok(plain.querySelector(".kind") !== null && plain.querySelector(".typing-anim") === null);
    const row = R.renderConversationRow(c, false, () => {}, document, null, () => {}, true);
    assert.ok(row.querySelector(".kind") === null, c.title);
    const anim = row.querySelector(".col > .row > .typing-anim.bare");
    assert.ok(anim !== null, c.title);
    assert.ok(anim.getAttribute("title") === TYPING_ALT);
  }
  // The unread badge stays beside it.
  const unread = R.renderConversationRow({ ...CONV, unread: 3 }, false, () => {}, document, null, () => {}, true);
  const line = unread.querySelectorAll(".col > .row")[1];
  assert.deepEqual([...line.children].map((e) => e.getAttribute("class")), ["typing-anim bare", "badge"]);
  // Note to Self: typing never applies (no second line to replace).
  const nts = R.renderConversationRow({ ...CONV, noteToSelf: true }, false, () => {}, document, null, () => {}, true);
  assert.ok(nts.querySelector(".typing-anim") === null);
});

test("blocked_row_keeps_its_line", () => {
  // The rows the renderer knows that Desktop draws with their own line before typing
  // (ConversationListItem L136-149): a group invite (sendState "pending", Desktop's message
  // request). Blocked chats and direct message requests never get a typing update (the core drops them).
  const { document } = installDom();
  const invite = { id: "g:inv", kind: "group", title: "Invite", lastTs: 1, unread: 0, autoKeep: false, sendState: "pending" };
  const row = R.renderConversationRow(invite, false, () => {}, document, null, () => {}, true);
  assert.ok(row.querySelector(".typing-anim") === null);
  assert.ok(row.querySelector(".kind")?.textContent === "Group");
});

test("typing_dom_has_no_html_sinks", () => {
  const { document } = installDom();
  const ok = new Set(["class", "title", "aria-label", "aria-hidden", "role"]);
  for (const p of XSS_PAYLOADS) {
    const s = [p, ...typers(4)];
    const b = R.renderTypingBubble("group", s, new Map([[p, p], [s[4], p], [s[3], p]]), document);
    const els = elements(b);
    assert.deepEqual(els.filter((e) => e.tagName !== "DIV" && e.tagName !== "SPAN").map((e) => e.tagName), [], p);
    for (const e of els) for (const a of e.getAttributeNames()) assert.ok(ok.has(a), `${p}: attribute ${a}`);
    // A name shows only as its initial, as text; the sender id only inside a fixed class name.
    assert.ok(!b.textContent.includes("<"), p);
    for (const av of b.querySelectorAll(".av:not(.typing-more)")) assert.ok([...av.textContent].length <= 1, p);
  }
  const src = readFileSync(new URL("../src/renderer/render.ts", import.meta.url), "utf8");
  assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML/.test(src));
});

/** The open chat of a renderer with a fake port; `sent` collects its actions. */
function typingRenderer(convs, open) {
  const { document, window } = installDom();
  const parent = {};
  let onMsg = null;
  const h = M.startRenderer({ parent, addEventListener: (_t, fn) => { onMsg = fn; } }, document);
  const sent = [];
  onMsg({ source: parent, ports: [{ postMessage: (a) => sent.push(a) }] });
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: convs });
  const click = (e) => e.dispatchEvent(new window.Event("click"));
  const rowOf = (title) => [...document.querySelectorAll(".conv")].find((e) => e.querySelector(".name")?.textContent === title);
  const r = { h, document, sent, click, rowOf, open: (title) => click(rowOf(title)) };
  if (open) r.open(open);
  return r;
}
const ANA = { id: "aci:ana", kind: "direct", title: "Ana", lastTs: 2, unread: 0, autoKeep: false };
const CREW = { id: "g:crew", kind: "group", title: "Crew", lastTs: 1, unread: 0, autoKeep: false, sendState: "ok" };
const typingMsgs = (s) => [
  { id: "s1.1", convId: CREW.id, sender: s[0], ts: 1, body: "hi", outgoing: false, status: "received", attachments: [], senderName: "Sam" },
  { id: "s2.1", convId: CREW.id, sender: s[1], ts: 2, body: "yo", outgoing: false, status: "received", attachments: [], senderName: "Tia" },
];
const bubbleOf = (document) => document.querySelector(".messages > .msg.in.typing");

test("renderer_shows_typing_in_the_row_and_the_open_chat", () => {
  const s = typers(5);
  const r = typingRenderer([ANA, CREW], "Crew");
  r.h.apply({ t: "messages", convId: CREW.id, append: true, first: true, items: typingMsgs(s) });
  assert.ok(bubbleOf(r.document) === null);
  r.h.apply({ t: "typing", convId: ANA.id, sender: s[0], on: true });
  for (const x of s) r.h.apply({ t: "typing", convId: CREW.id, sender: x, on: true });
  for (const t of ["Ana", "Crew"]) {
    assert.ok(r.rowOf(t).querySelector(".typing-anim.bare") !== null, t);
    assert.ok(r.rowOf(t).querySelector(".kind") === null, t);
  }
  const sec = r.document.querySelector(".messages");
  const b = bubbleOf(r.document);
  assert.ok(b !== null && sec.lastElementChild === b, "the bubble is the last child");
  assert.ok(b.querySelectorAll(".av:not(.typing-more)").length === 3);
  assert.ok(b.querySelector(".typing-more").textContent === "+2");
  // Names from the loaded messages: s1 is Sam, s2 Tia; the newest three are s5, s4, s3 (no names).
  r.h.apply({ t: "typing", convId: CREW.id, sender: s[4], on: false });
  r.h.apply({ t: "typing", convId: CREW.id, sender: s[3], on: false });
  r.h.apply({ t: "typing", convId: CREW.id, sender: s[2], on: false });
  assert.deepEqual([...bubbleOf(r.document).querySelectorAll(".av")].map((a) => a.textContent), ["S", "T"]);
  // A new message keeps the bubble last.
  r.h.apply({ t: "messages", convId: CREW.id, append: true, items: [{ ...typingMsgs(s)[0], id: "s1.2", ts: 3 }] });
  assert.ok(sec.lastElementChild === bubbleOf(r.document));
  // All off: gone everywhere.
  r.h.apply({ t: "typing", convId: CREW.id, sender: s[0], on: false });
  r.h.apply({ t: "typing", convId: CREW.id, sender: s[1], on: false });
  r.h.apply({ t: "typing", convId: ANA.id, sender: s[0], on: false });
  assert.ok(bubbleOf(r.document) === null);
  assert.ok(r.document.querySelector(".typing-anim") === null);
  assert.ok(r.rowOf("Ana").querySelector(".kind") !== null);
  // Typing never sends anything (no markRead, no notification path).
  assert.deepEqual(r.sent.filter((a) => a.t === "markRead" && a.convId === ANA.id), []);
});

test("renderer_typing_is_bounded", () => {
  const P_ = P;
  const many = Array.from({ length: P_.MAX_TYPING_CHATS + 1 }, (_, i) => ({ id: "c" + i, kind: "direct", title: "Chat " + i, lastTs: i, unread: 0, autoKeep: false }));
  const r = typingRenderer([...many, CREW]);
  const s = typers(P_.MAX_TYPERS_PER_CHAT + 1);
  for (const x of s) r.h.apply({ t: "typing", convId: CREW.id, sender: x, on: true });
  r.open("Crew");
  // 32 kept: 3 avatars and "+29"; the 33rd was dropped.
  assert.ok(bubbleOf(r.document).querySelector(".typing-more").textContent === "+" + (P_.MAX_TYPERS_PER_CHAT - 3));
  // A STARTED storm from one typer keeps one entry.
  for (let i = 0; i < 100; i++) r.h.apply({ t: "typing", convId: CREW.id, sender: s[0], on: true });
  assert.ok(bubbleOf(r.document).querySelector(".typing-more").textContent === "+" + (P_.MAX_TYPERS_PER_CHAT - 3));
  // At most 64 chats: Crew plus 63 more; the 65th chat is dropped.
  for (const c of many) r.h.apply({ t: "typing", convId: c.id, sender: s[0], on: true });
  assert.ok(r.document.querySelectorAll(".conv .typing-anim").length === P_.MAX_TYPING_CHATS);
  // Off frees a slot.
  r.h.apply({ t: "typing", convId: "c0", sender: s[0], on: false });
  r.h.apply({ t: "typing", convId: "c" + P_.MAX_TYPING_CHATS, sender: s[0], on: true });
  assert.ok(r.rowOf("Chat " + P_.MAX_TYPING_CHATS).querySelector(".typing-anim") !== null);
});

test("bubble_shows_again_on_return", () => {
  const s = typers(1);
  const r = typingRenderer([ANA, CREW], "Ana");
  r.h.apply({ t: "messages", convId: ANA.id, append: true, first: true, items: [] });
  r.h.apply({ t: "typing", convId: ANA.id, sender: s[0], on: true });
  assert.ok(bubbleOf(r.document) !== null);
  assert.ok(bubbleOf(r.document).querySelector(".av") === null, "direct: no avatars");
  r.open("Crew");
  r.h.apply({ t: "messages", convId: CREW.id, append: true, first: true, items: [] });
  assert.ok(bubbleOf(r.document) === null, "not in the other chat");
  assert.ok(r.rowOf("Ana").querySelector(".typing-anim.bare") !== null, "the left chat's row keeps it");
  r.open("Ana");
  r.h.apply({ t: "messages", convId: ANA.id, append: true, first: true, items: [] });
  assert.ok(bubbleOf(r.document) !== null, "back: the bubble is there");
});

test("lock_clears_typing_in_the_renderer", () => {
  const s = typers(2);
  const r = typingRenderer([ANA, CREW], "Crew");
  r.h.apply({ t: "typing", convId: ANA.id, sender: s[0], on: true });
  r.h.apply({ t: "typing", convId: CREW.id, sender: s[1], on: true });
  assert.ok(r.document.querySelectorAll(".typing-anim").length === 3);
  r.h.apply({ t: "screen", screen: "pair" });
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [ANA, CREW] });
  r.open("Crew");
  assert.ok(r.document.querySelector(".typing-anim") === null);
  // Removed chats drop their typers too.
  r.h.apply({ t: "typing", convId: ANA.id, sender: s[0], on: true });
  r.h.apply({ t: "conversationRemoved", convId: ANA.id });
  r.h.apply({ t: "conversations", items: [ANA] });
  assert.ok(r.rowOf("Ana").querySelector(".typing-anim") === null);
});

test("error_notes_go_before_the_typing_bubble", () => {
  // Final review M6: who types stays last; a note of the open chat goes before the bubble.
  const s = typers(1);
  const r = typingRenderer([ANA, CREW], "Ana");
  r.h.apply({ t: "messages", convId: ANA.id, append: true, first: true, items: [] });
  r.h.apply({ t: "typing", convId: ANA.id, sender: s[0], on: true });
  const section = r.document.querySelector(".messages");
  assert.ok(section.lastElementChild === bubbleOf(r.document));
  r.h.apply({ t: "error", where: "send", code: "failed", message: "network error" });
  assert.ok(section.lastElementChild === bubbleOf(r.document), "the bubble stays last");
  const note = bubbleOf(r.document).previousElementSibling;
  assert.ok(note.classList.contains("note") && note.textContent === "Message not sent: network error");
  // Without a bubble, the note goes last as before.
  r.h.apply({ t: "typing", convId: ANA.id, sender: s[0], on: false });
  assert.ok(bubbleOf(r.document) === null);
  r.h.apply({ t: "error", where: "send", code: "failed", message: "again" });
  assert.ok(section.lastElementChild.textContent === "Message not sent: again");
});

test("composer_reports_each_change_and_only_where_it_may_send", () => {
  // Final review M4/M5: the renderer reports each change of the draft, as Desktop's editor calls
  // onEditorStateChange on each one (CompositionInput L693-710); the shell runs Desktop's 100 ms
  // draft debounce and 300 ms throttle on them, and the core decides what is sent.
  const INVITE = { id: "g:inv", kind: "group", title: "Invite", lastTs: 0, unread: 0, autoKeep: false, sendState: "pending" };
  const SELF = { id: "aci:self", kind: "direct", title: "x", lastTs: 0, unread: 0, autoKeep: false, noteToSelf: true };
  const r = typingRenderer([ANA, CREW, INVITE, SELF], "Ana");
  const comp = () => r.sent.filter((a) => a.t === "composing");
  const type = (text) => typeIn(r.document, text);
  const has = { t: "composing", convId: ANA.id, hasText: true };
  const empty = { t: "composing", convId: ANA.id, hasText: false };
  type("h");
  type("he");
  type("hel");
  assert.deepEqual(comp(), [has, has, has], "each change, no time throttle here");
  type("");
  type("");
  assert.deepEqual(comp().slice(3), [empty], "empty once per change to empty");
  type("x");
  assert.equal(comp().length, 5);
  // While editing our message: reported too (Desktop passes onEditorStateChange while editing,
  // CompositionArea L1415, and its draft path never checks draftEditMessage).
  r.h.apply({ t: "messages", convId: ANA.id, append: true, first: true, items: [mine({ convId: ANA.id })] });
  type("");
  const n = comp().length;
  key(r.document, ta(r.document), "ArrowUp");
  assert.ok(r.document.querySelector(".compose-bar").hidden === false, "the edit bar shows");
  assert.ok(ta(r.document).value === "my text", "editing our message");
  type("my text!");
  assert.deepEqual(comp().slice(n), [has], "reported while editing");
  // A chat that may not send, and Note to Self: nothing.
  r.open("Invite");
  assert.ok(ta(r.document) === null, "an invite has no composer");
  r.open("Note to Self");
  assert.ok(ta(r.document) !== null, "Note to Self has a composer");
  const m = comp().length;
  type("hi");
  type("");
  assert.equal(comp().length, m, "nothing for Note to Self");
});

test("composer_reports_raw_changes_as_desktops_draft_check", () => {
  // Desktop's saveDraft (composer.preload L1697-1722 @2ad75a9): a change of the raw (untrimmed)
  // draft counts; whitespace only counts as empty and is reported once, on the change to empty.
  // The report is exactly {t, convId, hasText}.
  const r = typingRenderer([ANA, CREW], "Ana");
  const comp = () => r.sent.filter((a) => a.t === "composing");
  typeIn(r.document, "  ");
  assert.equal(comp().length, 0, "whitespace only: no text, nothing reported");
  typeIn(r.document, "hi");
  typeIn(r.document, "hi ");
  typeIn(r.document, "hi ");
  typeIn(r.document, "hi!");
  assert.equal(comp().length, 3, "a trailing space is a change; the same value again is none");
  for (const x of comp()) assert.deepEqual(x, { t: "composing", convId: ANA.id, hasText: true });
  typeIn(r.document, " \n\t ");
  assert.deepEqual(comp()[3], { t: "composing", convId: ANA.id, hasText: false }, "whitespace only is empty");
  typeIn(r.document, "   ");
  assert.equal(comp().length, 4, "empty once");
});

test("the_same_text_after_a_send_is_reported_again", () => {
  // Re-review 4: a send empties the composer without an input event; the renderer's last-seen
  // draft follows it, so typing the same short text again is a change.
  const r = typingRenderer([ANA, CREW], "Ana");
  const comp = () => r.sent.filter((a) => a.t === "composing");
  typeIn(r.document, "k");
  key(r.document, ta(r.document), "Enter");
  assert.equal(r.sent.filter((a) => a.t === "sendText").length, 1, "sent");
  assert.equal(ta(r.document).value, "");
  const n = comp().length;
  typeIn(r.document, "k");
  assert.deepEqual(comp().slice(n), [{ t: "composing", convId: ANA.id, hasText: true }], "reported again");
});

test("a_change_after_an_emoji_insert_is_reported", () => {
  // Re-review 4: an emoji written by the picker is the renderer's last-seen draft, so a Backspace
  // back to the text before it is a change.
  const r = typingRenderer([ANA, CREW], "Ana");
  const comp = () => r.sent.filter((a) => a.t === "composing");
  typeIn(r.document, "hi");
  click(r.document, emojiButton(r.document));
  click(r.document, cellOf(r.document, FIRE));
  assert.equal(ta(r.document).value, "hi" + FIRE, "inserted");
  const n = comp().length;
  typeIn(r.document, "hi");
  assert.deepEqual(comp().slice(n), [{ t: "composing", convId: ANA.id, hasText: true }], "the Backspace is reported");
});

test("composing_reports_carry_nothing_derived_from_the_text", () => {
  // Regression (re-review 2: a hash of the draft let the shell recover it): the reports depend
  // only on the edit pattern, never on what the draft says. The same text in two renderers, and
  // two different texts with the same edits, give identical reports.
  const run = (texts) => {
    const r = typingRenderer([ANA, CREW], "Ana");
    for (const t of texts) typeIn(r.document, t);
    return r.sent.filter((a) => a.t === "composing");
  };
  const one = run(["h", "he", "hel", "hell", "hello", ""]);
  const two = run(["h", "he", "hel", "hell", "hello", ""]);
  const other = run(["x", "xy", "xyz", "q", "qwert", " "]);
  assert.ok(one.length === 6, JSON.stringify(one));
  assert.deepEqual(two, one, "the same text in another renderer: the same reports");
  assert.deepEqual(other, one, "other texts with the same edits: the same reports");
  for (const w of ["hel", "hello"]) assert.ok(!JSON.stringify(one).includes(w), "no text: " + w);
});

test("typing_redraw_keeps_a_focused_row_focused", () => {
  const s = typers(1);
  const r = typingRenderer([ANA, CREW]);
  const t = trackFocus(r.document);
  try {
    const old = r.rowOf("Crew");
    Object.defineProperty(r.document, "activeElement", { get: () => old, configurable: true });
    r.h.apply({ t: "typing", convId: ANA.id, sender: s[0], on: true });
    const now = r.rowOf("Crew");
    assert.ok(now !== old, "the rows were drawn anew");
    assert.ok(t.last === now, "the focused row's new node takes the focus");
  } finally {
    t.restore();
  }
});

// ---- call notices (Task 6) ---------------------------------------------------------------------

const DIRECT_RING = { convId: CONV.id, kind: "audio", seq: 1 };
const callAttrs = new Set(["class", "title", "aria-label", "aria-hidden", "role", "type", "dir"]);

test("bar_shows_desktops_text_decline_and_the_hint_without_sound", () => {
  const { document } = installDom();
  let declined = 0;
  const bar = R.renderCallBar(DIRECT_RING, CONV, null, () => { declined++; }, document);
  assert.ok(bar.getAttribute("class") === "call-bar" && bar.getAttribute("role") === "status");
  const inner = bar.firstElementChild;
  assert.ok(inner.getAttribute("class") === "call-bar-inner");
  assert.ok(inner.querySelector(".av.call-av") !== null, "the ringing chat's avatar");
  assert.ok(bar.querySelector(".call-title").textContent === "Lena");
  assert.ok(bar.querySelector(".call-text").textContent === "Incoming voice call");
  assert.ok(bar.querySelector(".call-hint").textContent === "Answer on your phone");
  const btn = bar.querySelector("button.call-decline");
  assert.ok(btn.getAttribute("aria-label") === "Decline" && btn.getAttribute("title") === "Decline");
  assert.ok(btn.getAttribute("type") === "button");
  assert.ok(btn.querySelector("svg[data-icon=phone-down]").getAttribute("aria-hidden") === "true");
  assert.ok(btn.querySelector(".call-decline-label").textContent === "Decline", "the phone layout's label (CSS shows it)");
  click(document, btn);
  assert.equal(declined, 1);
  // No sound or media of any kind, no focus taken.
  assert.ok(bar.querySelector("audio, video, source, iframe, object, embed") === null);
  assert.ok(document.activeElement !== btn);
  // A video ring, and the group texts by how many others ring (Desktop's five strings).
  const video = R.renderCallBar({ convId: CONV.id, kind: "video" }, CONV, null, () => {}, document);
  assert.ok(video.querySelector(".call-text").textContent === "Incoming video call");
  const g = (others, othersCount) => R.renderCallBar({ convId: GROUP.id, kind: "group", ringerName: "Ann", others, othersCount },
    GROUP, null, () => {}, document).querySelector(".call-text").textContent;
  assert.ok(g([], 0) === "Ann is calling you");
  assert.ok(g(["Bo"], 1) === "Ann is calling you and Bo");
  assert.ok(g(["Bo", "Cy"], 2) === "Ann is calling you, Bo, and Cy");
  assert.ok(g(["Bo", "Cy"], 3) === "Ann is calling you, Bo, Cy, and 1 other");
  assert.ok(g(["Bo", "Cy"], 4) === "Ann is calling you, Bo, Cy, and 2 others");
  assert.ok(g(["Bo", "Cy"], 1000) === "Ann is calling you, Bo, Cy, and 998 others");
  // Names and titles are text only: no HTML sink, no unexpected attribute.
  for (const p of XSS_PAYLOADS) {
    const b = R.renderCallBar({ convId: GROUP.id, kind: "group", ringerName: p, others: [p, p], othersCount: 5 },
      { ...GROUP, title: p }, null, () => {}, document);
    const els = elements(b);
    assert.deepEqual(els.filter((e) => !["DIV", "SPAN", "BUTTON", "SVG", "PATH"].includes(e.tagName.toUpperCase())).map((e) => e.tagName), [], p);
    for (const e of els) {
      if (["SVG", "PATH"].includes(e.tagName.toUpperCase())) continue;
      for (const a of e.getAttributeNames()) assert.ok(callAttrs.has(a), `${p}: attribute ${a}`);
    }
    assert.ok(b.querySelector(".call-text").textContent.includes("is calling you"), p);
  }
  // pickRing: the first direct ring, else the first group ring (Desktop getRingingCall).
  const gr = { convId: GROUP.id, kind: "group", ringerName: "Ann", others: [], othersCount: 0, seq: 2 };
  assert.ok(R.pickRing([]) === null);
  assert.deepEqual(R.pickRing([gr, DIRECT_RING, { convId: CONV2.id, kind: "video" }]), DIRECT_RING);
  assert.deepEqual(R.pickRing([gr, { ...gr, convId: "g:x" }]), gr);
});

/** A chats renderer (`layout` mode) with CONV, CONV2 and GROUP; `sent` collects its actions. */
function callRenderer(mode = "desktop") {
  const { document, window } = installDom();
  const parent = {};
  let onMsg = null;
  const h = M.startRenderer({ parent, addEventListener: (t, fn) => { if (t === "message") onMsg = fn; } }, document);
  const sent = [];
  onMsg({ source: parent, ports: [{ postMessage: (a) => sent.push(a) }] });
  h.apply({ t: "layout", mode, touch: mode !== "desktop" });
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [CONV, CONV2, GROUP] });
  const rowOf = (title) => [...document.querySelectorAll(".conv")].find((e) => e.querySelector(".name")?.textContent === title);
  const bar = () => document.querySelector(".call-bar");
  const declines = () => sent.filter((a) => a.t === "declineCall");
  return { h, document, window, sent, rowOf, bar, declines, open: (title) => click(document, rowOf(title)) };
}

test("one_bar_for_the_whole_app", () => {
  // R14: one bar at the top level of the chats screen, whatever chat is open (or none).
  for (const mode of ["desktop", "tablet", "phone"]) {
    const r = callRenderer(mode);
    const d = r.document;
    const ring2 = { convId: CONV2.id, kind: "video", seq: 3 };
    const tf = trackFocus(d);
    try {
      r.h.apply({ t: "ringing", calls: [ring2] });
      assert.ok(tf.last === null, mode + ": the bar takes no focus when it appears");
    } finally {
      tf.restore();
    }
    assert.ok(r.bar() !== null, mode + ": no chat open (the phone's chat list)");
    const slot = r.bar().parentElement;
    assert.ok(slot.getAttribute("class") === "call-slot" && slot.parentElement === d.querySelector(".chats"), mode);
    assert.ok(r.bar().closest(".side") === null && r.bar().closest(".pane") === null, mode + ": outside the panes");
    assert.ok(r.bar().querySelector(".call-title").textContent === "Max");
    // Chat A open: the bar still shows B's ring.
    r.open("Lena");
    r.h.apply({ t: "messages", convId: CONV.id, append: true, first: true, items: [] });
    assert.ok(r.bar()?.querySelector(".call-title").textContent === "Max", mode + ": with another chat open");
    // The bar takes no back level.
    assert.ok(!r.sent.some((a) => a.t === "navPush" && a.level !== "chat"), mode);
  }
  const r = callRenderer();
  const d = r.document;
  const g = { convId: GROUP.id, kind: "group", ringerName: "Ann", others: [], othersCount: 0, seq: 2 };
  r.h.apply({ t: "ringing", calls: [g, DIRECT_RING] });
  assert.ok(r.bar().querySelector(".call-title").textContent === "Lena", "pickRing: the direct ring first");
  r.h.apply({ t: "ringing", calls: [g] });
  assert.ok(r.bar().querySelector(".call-title").textContent === "Team", "then the group's");
  assert.ok(r.bar().querySelector(".call-text").textContent === "Ann is calling you");
  // A click declines the shown ring once; the button stays disabled until the next update.
  click(d, r.bar().querySelector(".call-decline"));
  click(d, r.bar().querySelector(".call-decline"));
  assert.deepEqual(r.declines(), [{ t: "declineCall", convId: GROUP.id }]);
  assert.ok(r.bar().querySelector(".call-decline").disabled);
  // A failure re-enables it and says so in the chats screen's status region (fix round 2, I1).
  r.open("Lena");
  r.h.apply({ t: "messages", convId: CONV.id, append: true, first: true, items: [] });
  r.h.apply({ t: "declineFailed", convId: GROUP.id, code: "send failed" });
  assert.ok(!r.bar().querySelector(".call-decline").disabled);
  assert.ok(d.querySelector("body > .call-status").textContent === "An error has occurred");
  // Alt+Shift+D (not macOS) with the composer focused declines the shown ring (and is swallowed).
  r.h.apply({ t: "ringing", calls: [g, DIRECT_RING] });
  const ta = d.querySelector(".composer textarea");
  ta.focus();
  const ev = keyWith(d, ta, { key: "D", altKey: true, shiftKey: true });
  assert.ok(ev.defaultPrevented);
  assert.deepEqual(r.declines().at(-1), { t: "declineCall", convId: CONV.id });
  keyWith(d, ta, { key: "d", altKey: true, shiftKey: true }); // disabled while in flight: nothing
  assert.equal(r.declines().length, 2);
  r.h.apply({ t: "ringing", calls: [g] });
  keyWith(d, ta, { key: "d", altKey: true, shiftKey: true });
  assert.deepEqual(r.declines().at(-1), { t: "declineCall", convId: GROUP.id });
  // Other combinations do nothing; with no ring, Alt+Shift+D does nothing either.
  keyWith(d, ta, { key: "d", altKey: true });
  keyWith(d, ta, { key: "x", altKey: true, shiftKey: true });
  r.h.apply({ t: "ringing", calls: [] });
  assert.ok(r.bar() === null, "no ring: no bar");
  const quiet = keyWith(d, ta, { key: "D", altKey: true, shiftKey: true });
  assert.ok(!quiet.defaultPrevented);
  assert.equal(r.declines().length, 3);
  // A title change redraws it; a lock clears it.
  r.h.apply({ t: "ringing", calls: [DIRECT_RING] });
  r.h.apply({ t: "conversations", items: [{ ...CONV, title: "Lena B" }] });
  assert.ok(r.bar().querySelector(".call-title").textContent === "Lena B");
  r.h.apply({ t: "screen", screen: "pair" });
  r.h.apply({ t: "screen", screen: "chats" });
  r.h.apply({ t: "conversations", items: [CONV, CONV2, GROUP] });
  assert.ok(r.bar() === null, "a lock leaves no bar");
  // Rings outside the chats screen are ignored.
  r.h.apply({ t: "screen", screen: "link" });
  r.h.apply({ t: "ringing", calls: [DIRECT_RING] });
  assert.ok(d.querySelector(".call-bar") === null);
});

test("ringing_rows_get_the_marker_and_lose_it_when_it_ends", () => {
  const { document } = installDom();
  // The marker leads the second line, before the dots or the kind; never in Note to Self.
  const row = R.renderConversationRow(CONV, false, () => {}, document, null, () => {}, false, true);
  const line = row.querySelectorAll(".col > .row")[1];
  assert.deepEqual([...line.children].map((e) => e.getAttribute("class")), ["call-marker", "kind"]);
  const m = line.firstElementChild;
  assert.ok(m.getAttribute("aria-label") === "Incoming call" && m.getAttribute("role") === "img");
  assert.ok(m.querySelector("svg").getAttribute("aria-hidden") === "true");
  const typing = R.renderConversationRow({ ...CONV, unread: 2 }, false, () => {}, document, null, () => {}, true, true);
  assert.deepEqual([...typing.querySelectorAll(".col > .row")[1].children].map((e) => e.getAttribute("class")),
    ["call-marker", "typing-anim bare", "badge"]);
  const nts = R.renderConversationRow({ ...CONV, noteToSelf: true }, false, () => {}, document, null, () => {}, false, true);
  assert.ok(nts.querySelector(".call-marker") === null);
  assert.ok(R.renderConversationRow(CONV, false, () => {}, document).querySelector(".call-marker") === null);
  // In the renderer: every ringing chat's row, and gone when its ring ends.
  const r = callRenderer();
  const g = { convId: GROUP.id, kind: "group", ringerName: "Ann", others: [], othersCount: 0, seq: 2 };
  r.h.apply({ t: "ringing", calls: [DIRECT_RING, g] });
  for (const t of ["Lena", "Team"]) assert.ok(r.rowOf(t).querySelector(".call-marker") !== null, t);
  assert.ok(r.rowOf("Max").querySelector(".call-marker") === null);
  // A focused row keeps the focus through the redraw (rings come unasked).
  const tf = trackFocus(r.document);
  try {
    const old = r.rowOf("Max");
    Object.defineProperty(r.document, "activeElement", { get: () => old, configurable: true });
    r.h.apply({ t: "ringing", calls: [g] });
    assert.ok(r.rowOf("Max") !== old && tf.last === r.rowOf("Max"), "the focused row's new node takes the focus");
  } finally {
    tf.restore();
    delete r.document.activeElement;
  }
  assert.ok(r.rowOf("Lena").querySelector(".call-marker") === null);
  assert.ok(r.rowOf("Team").querySelector(".call-marker") !== null);
  r.h.apply({ t: "ringing", calls: [] });
  assert.ok(r.document.querySelector(".call-marker") === null);
  // Rings never touch the unread badge or send anything but a Decline.
  assert.ok(r.document.querySelector(".badge") === null);
  assert.deepEqual(r.sent.filter((a) => a.t === "markRead"), []);
});

test("call_lines_read_like_desktop_and_take_no_actions", () => {
  const want = [
    // direct: [video, incoming, status] -> text (Desktop getDirectCallNotificationText)
    [false, true, "pending", "Incoming voice call"], [true, true, "pending", "Incoming video call"],
    [false, false, "pending", "Outgoing voice call"], [true, false, "pending", "Outgoing video call"],
    [false, true, "accepted", "Incoming voice call"], [true, true, "accepted", "Incoming video call"],
    [false, false, "accepted", "Outgoing voice call"], [true, false, "accepted", "Outgoing video call"],
    [false, true, "declined", "Declined voice call"], [true, true, "declined", "Declined video call"],
    [false, false, "declined", "Unanswered voice call"], [true, false, "declined", "Unanswered video call"],
    [false, true, "missed", "Missed voice call"], [true, true, "missed", "Missed video call"],
    [false, false, "missed", "Unanswered voice call"], [true, false, "missed", "Unanswered video call"],
  ];
  const { document } = installDom();
  for (const [video, incoming, status, text] of want) {
    const call = { group: false, video, incoming, status };
    const line = R.renderCallLine(rich({ ts: 1, status: "read", call }), 1, document);
    assert.ok(line.querySelector(".call-line-text").textContent === text, JSON.stringify(call));
    assert.ok(line.classList.contains("missed") === (status === "missed" || status === "declined"), JSON.stringify(call));
    assert.ok(line.querySelector(`svg[data-icon^=${video ? "video" : "phone"}]`) !== null);
  }
  // group (plan R3): started texts for ringing, started, joined; ended texts otherwise.
  const groupWant = [
    [true, "ringing", "Bo", "Bo started a video call"], [true, "started", undefined, "A video call was started"],
    [true, "joined", "Bo", "Bo started a video call"], [false, "started", undefined, "You started a video call"],
    [false, "ringing", undefined, "You started a video call"], [false, "joined", undefined, "You started a video call"],
    [true, "missed", "Bo", "Missed video call"], [false, "missed", undefined, "Missed video call"],
    [true, "declined", undefined, "Declined video call"], [true, "accepted", "Bo", "Incoming video call"],
    [false, "accepted", undefined, "Outgoing video call"],
  ];
  for (const [incoming, status, creatorName, text] of groupWant) {
    const call = { group: true, video: true, incoming, status, ...(creatorName ? { creatorName } : {}) };
    const line = R.renderCallLine(rich({ convId: GROUP.id, status: "read", call }), 1, document);
    assert.ok(line.querySelector(".call-line-text").textContent === text, JSON.stringify(call));
    assert.ok(line.querySelector("svg[data-icon^=video]") !== null);
  }
  // A hostile creator name is text.
  for (const p of XSS_PAYLOADS) {
    const line = R.renderCallLine(rich({ convId: GROUP.id, status: "read", call: { group: true, video: true, incoming: true, status: "started", creatorName: p } }), 1, document);
    assert.deepEqual(elements(line).filter((e) => !["DIV", "SPAN", "SVG", "PATH", "RECT"].includes(e.tagName.toUpperCase())).map((e) => e.tagName), [], p);
    assert.ok(line.textContent.includes("started a video call"));
  }
  // In the timeline: a line, not a bubble; no "…" menu, reactions, swipe reply or long press,
  // also on an incoming line (the UI otherwise offers a reaction on every incoming live message).
  const line = rich({ id: "p.5", ts: Date.now(), body: "", status: "read", call: { group: false, video: false, incoming: true, status: "missed" } });
  const after = rich({ id: "a.6", ts: Date.now() + 1, body: "after" });
  const t = touchChat([line, after]);
  const d = t.document;
  const node = d.querySelector(".messages .call-line");
  assert.ok(node !== null && node.querySelector(".call-line-text").textContent === "Missed voice call");
  assert.ok(node.closest(".msg") === null && node.querySelector(".bubble, .msg-actions, .actions, button") === null);
  pointer(node, "pointerdown", { x: 100, y: 10 });
  t.fire();
  assert.ok(sheetOf(d) === null, "long press does nothing");
  pointer(node, "pointerup", { x: 100, y: 10 });
  swipe(node, [[140, 10], [200, 10]]);
  assert.ok(replyBar(d) === null, "no swipe reply");
  click(d, node);
  assert.deepEqual(t.sent.filter((a) => ["react", "edit", "delete", "retry", "sendText"].includes(a.t)), []);
  // The ordinary message after it still takes its actions.
  const msgAfter = msgNode(d, "after");
  pointer(msgAfter, "pointerdown", { x: 100, y: 10 });
  t.fire();
  assert.ok(sheetOf(d) !== null, "an ordinary message's sheet still opens");
  // Desktop: the "…" menu (desktop layout) offers nothing on a line either.
  const desk = touchChat([line], { mode: "desktop", touch: false });
  assert.ok(desk.document.querySelector(".call-line button") === null);
  assert.ok(desk.document.querySelector(".messages .msg-line") === null);
});

/** callRenderer with a platform (`navigator.platform`) for the shortcut. */
function callRendererOn(platform, mode = "desktop") {
  const { document } = installDom();
  const parent = {};
  let onMsg = null;
  const h = M.startRenderer({ parent, navigator: { platform }, addEventListener: (t, fn) => { if (t === "message") onMsg = fn; } }, document);
  const sent = [];
  onMsg({ source: parent, ports: [{ postMessage: (a) => sent.push(a) }] });
  h.apply({ t: "layout", mode, touch: mode !== "desktop" });
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [CONV, CONV2, GROUP] });
  return { h, document, sent, declines: () => sent.filter((a) => a.t === "declineCall"), bar: () => document.querySelector(".call-bar") };
}

test("decline_shortcut_is_desktops_exactly", () => {
  // Fix round 1 (M1): Desktop's getControlOrAltKey (useKeyboardShortcuts.dom.tsx L11-13):
  // Control+Shift+D on macOS, Alt+Shift+D elsewhere; tinykeys matches the modifiers exactly.
  const cases = [
    ["MacIntel", { ctrlKey: true, shiftKey: true }, true],
    ["MacIntel", { altKey: true, shiftKey: true }, false],
    ["MacIntel", { ctrlKey: true, shiftKey: true, metaKey: true }, false],
    ["MacIntel", { ctrlKey: true, shiftKey: true, altKey: true }, false],
    ["Linux x86_64", { altKey: true, shiftKey: true }, true],
    ["Win32", { altKey: true, shiftKey: true }, true],
    ["Win32", { ctrlKey: true, shiftKey: true }, false],
    ["Win32", { altKey: true, shiftKey: true, ctrlKey: true }, false],
    ["Win32", { altKey: true, shiftKey: true, metaKey: true }, false],
    ["Win32", { altKey: true }, false],
  ];
  for (const [platform, mods, fires] of cases) {
    const r = callRendererOn(platform);
    r.h.apply({ t: "ringing", calls: [DIRECT_RING] });
    const ev = keyWith(r.document, r.document.body, { key: "D", code: "KeyD", ...mods });
    assert.equal(r.declines().length, fires ? 1 : 0, `${platform} ${JSON.stringify(mods)}`);
    assert.equal(ev.defaultPrevented, fires, `${platform} ${JSON.stringify(mods)}`);
  }
  // Option changes e.key on macOS keyboards; the physical key still counts (tinykeys matches code too).
  const r = callRendererOn("Linux x86_64");
  r.h.apply({ t: "ringing", calls: [DIRECT_RING] });
  keyWith(r.document, r.document.body, { key: "∂", code: "KeyD", altKey: true, shiftKey: true });
  assert.equal(r.declines().length, 1);
});

test("decline_error_shows_in_the_chats_status_region", () => {
  // Fix round 2 (I1, re-ruling): the core ends the ring before it sends the decline, so the
  // renderer gets the list without the chat first, then declineFailed. A live region that exists
  // from the start, at the chats level beside the call slot (outside .pane), says it for any
  // known chat, whether or not it still rings: no chat open, a chat open, the phone list.
  for (const [mode, open] of [["desktop", null], ["desktop", "Max"], ["tablet", null], ["phone", null], ["phone", "Max"]]) {
    const label = `${mode}, ${open ?? "no chat"} open`;
    const r = callRenderer(mode);
    const d = r.document;
    const region = d.querySelector("body > .call-status");
    assert.ok(region !== null, label + ": the region exists before any ring");
    assert.ok(region.getAttribute("aria-live") === "polite" && region.getAttribute("role") === "status", label);
    assert.ok(region.textContent === "", label);
    assert.ok(region.closest(".pane") === null && region.closest(".side") === null, label + ": outside the panes");
    // Final review 3: outside the app root (inert under a dialog), right after it.
    assert.ok(region.previousElementSibling === d.querySelector(".app"), label + ": after the app root");
    if (open) {
      r.open(open);
      r.h.apply({ t: "messages", convId: CONV2.id, append: true, first: true, items: [] });
    }
    r.h.apply({ t: "ringing", calls: [DIRECT_RING] });
    click(d, r.bar().querySelector(".call-decline"));
    // The real order: the ring ends (the core takes it before sending), then the failure.
    r.h.apply({ t: "ringing", calls: [] });
    assert.ok(r.bar() === null, label + ": the bar is gone");
    r.h.apply({ t: "declineFailed", convId: CONV.id, code: "send failed" });
    assert.ok(d.querySelector("body > .call-status") === region, label + ": the same node (announced, not inserted)");
    assert.ok(region.textContent === "An error has occurred", label);
    assert.ok(region.children.length === 0, label + ": text only");
    // The next Decline clears it.
    r.h.apply({ t: "ringing", calls: [DIRECT_RING] });
    assert.ok(region.textContent === "An error has occurred", label + ": a new ring alone keeps it");
    click(d, r.bar().querySelector(".call-decline"));
    assert.ok(region.textContent === "", label + ": cleared by the next Decline");
  }
  // A failure while the ring is still listed (an early "locked") shows too and re-enables the button.
  const r = callRenderer();
  r.h.apply({ t: "ringing", calls: [DIRECT_RING] });
  click(r.document, r.bar().querySelector(".call-decline"));
  r.h.apply({ t: "declineFailed", convId: CONV.id, code: "locked" });
  assert.ok(r.document.querySelector(".call-status").textContent === "An error has occurred");
  assert.ok(!r.bar().querySelector(".call-decline").disabled);
  // Not for an unknown chat, and the bar itself carries no error line.
  const u = callRenderer();
  u.h.apply({ t: "declineFailed", convId: "aci:unknown", code: "send failed" });
  assert.ok(u.document.querySelector(".call-status").textContent === "");
  assert.ok(r.bar().querySelector(".call-error") === null);
});

test("decline_status_clears_after_the_toast_time", () => {
  // With timers (a browser): filled on the next tick (a repeat is announced again), emptied
  // after the toast's time, as the chat's toast.
  const { document } = installDom();
  const parent = {};
  let onMsg = null;
  const timers = [];
  const h = M.startRenderer({ parent, addEventListener: (t, fn) => { if (t === "message") onMsg = fn; },
    setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
    clearTimeout: (id) => { if (timers[id - 1]) timers[id - 1].fn = null; } }, document);
  onMsg({ source: parent, ports: [{ postMessage: () => {} }] });
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [CONV] });
  const run = (ms) => { for (const t of timers.filter((x) => x.fn && x.ms === ms)) { const f = t.fn; t.fn = null; f(); } };
  const region = document.querySelector(".call-status");
  h.apply({ t: "declineFailed", convId: CONV.id, code: "send failed" });
  assert.ok(region.textContent === "", "not before the tick");
  run(0);
  assert.ok(region.textContent === "An error has occurred");
  const toastMs = timers.filter((x) => x.fn).map((x) => x.ms);
  assert.deepEqual(toastMs, [4000]);
  run(4000);
  assert.ok(region.textContent === "", "cleared after the toast time");
});

test("a_new_ringing_list_keeps_an_in_flight_decline", () => {
  // Fix round 1 (M6): another chat's ring changing does not re-enable the pressed Decline, so no
  // second decline (and no spurious "no call") can go while the first is in flight.
  const r = callRenderer();
  const g = { convId: GROUP.id, kind: "group", ringerName: "Ann", others: [], othersCount: 0, seq: 2 };
  r.h.apply({ t: "ringing", calls: [DIRECT_RING] });
  click(r.document, r.bar().querySelector(".call-decline"));
  r.h.apply({ t: "ringing", calls: [DIRECT_RING, g] });
  assert.ok(r.bar().querySelector(".call-decline").disabled, "still in flight");
  click(r.document, r.bar().querySelector(".call-decline"));
  assert.equal(r.declines().length, 1);
  // Its ring ends: the bar moves to the next ring, enabled.
  r.h.apply({ t: "ringing", calls: [g] });
  assert.ok(!r.bar().querySelector(".call-decline").disabled);
  // Its chat rings again later: a new ring, enabled.
  r.h.apply({ t: "ringing", calls: [g, { ...DIRECT_RING, seq: 5 }] });
  assert.ok(!r.bar().querySelector(".call-decline").disabled);
});

test("a_second_ring_in_the_same_chat_can_be_declined", () => {
  // Final review M3: after a Decline the core rings the chat's older ring (two members ringing
  // one group); the worker numbers it anew, so the chat's ring changed and Decline works again.
  for (const mode of ["desktop", "phone"]) {
    const r = callRenderer(mode);
    const first = { convId: GROUP.id, kind: "group", ringerName: "Ann", others: [], othersCount: 0, seq: 1 };
    const second = { ...first, ringerName: "Bo", seq: 2 };
    r.h.apply({ t: "ringing", calls: [first] });
    r.h.apply({ t: "ringing", calls: [second] });
    click(r.document, r.bar().querySelector(".call-decline"));
    assert.ok(r.bar().querySelector(".call-decline").disabled, mode + ": in flight");
    // The declined ring ends; the older one rings on, the same view under a new number.
    r.h.apply({ t: "ringing", calls: [{ ...first, seq: 3 }] });
    const btn = r.bar().querySelector(".call-decline");
    assert.ok(!btn.disabled, mode + ": the chat's ring changed: Decline works again");
    click(r.document, btn);
    assert.deepEqual(r.declines(), [{ t: "declineCall", convId: GROUP.id }, { t: "declineCall", convId: GROUP.id }], mode);
    // The same list again (the same number): still in flight.
    r.h.apply({ t: "ringing", calls: [{ ...first, seq: 3 }] });
    assert.ok(r.bar().querySelector(".call-decline").disabled, mode + ": the same ring stays pressed");
  }
});

test("a_no_call_decline_failure_shows_nothing", () => {
  // Final review M4: the caller hung up between the list and the core's take; the call is over,
  // so nothing is said (Desktop shows nothing). The other codes still say "An error has occurred".
  const r = callRenderer();
  const region = r.document.querySelector("body > .call-status");
  r.h.apply({ t: "ringing", calls: [DIRECT_RING] });
  click(r.document, r.bar().querySelector(".call-decline"));
  r.h.apply({ t: "ringing", calls: [] });
  r.h.apply({ t: "declineFailed", convId: CONV.id, code: "no call" });
  assert.ok(region.textContent === "", "the status region stays empty");
  assert.ok(r.bar() === null);
  // Still listed (an early "no call"): nothing said, and the button works again.
  r.h.apply({ t: "ringing", calls: [{ ...DIRECT_RING, seq: 2 }] });
  click(r.document, r.bar().querySelector(".call-decline"));
  r.h.apply({ t: "declineFailed", convId: CONV.id, code: "no call" });
  assert.ok(region.textContent === "");
  assert.ok(!r.bar().querySelector(".call-decline").disabled);
  // An earlier error's text is not left standing by a later "no call" either.
  r.h.apply({ t: "declineFailed", convId: CONV.id, code: "send failed" });
  assert.ok(region.textContent === "An error has occurred");
  click(r.document, r.bar().querySelector(".call-decline"));
  r.h.apply({ t: "declineFailed", convId: CONV.id, code: "no call" });
  assert.ok(region.textContent === "");
});

test("the_phone_card_can_be_dismissed_and_a_new_ring_shows_it_again", () => {
  // Final review M5: Android's heads-up call card can be swiped away while it keeps ringing. On
  // phone the card has a close control ("Close") and swipes up; either hides the card only: the
  // ring, its row marker and the Decline path stay, nothing is sent, no back level is taken.
  const r = callRenderer("phone");
  const d = r.document;
  const g = { convId: GROUP.id, kind: "group", ringerName: "Ann", others: [], othersCount: 0, seq: 2 };
  r.h.apply({ t: "ringing", calls: [DIRECT_RING] });
  const close = r.bar().querySelector("button.call-dismiss");
  assert.ok(close !== null, "a close control");
  assert.ok(close.getAttribute("aria-label") === "Close" && close.getAttribute("title") === "Close");
  assert.ok(close.getAttribute("type") === "button");
  assert.ok(close.querySelector("svg").getAttribute("aria-hidden") === "true");
  const before = r.sent.length;
  click(d, close);
  assert.ok(r.bar() === null, "the card is hidden");
  assert.ok(r.rowOf("Lena").querySelector(".call-marker") !== null, "the row marker stays");
  assert.deepEqual(r.sent.slice(before), [], "nothing sent, no back level");
  // The same ring (the same list, a title change): still hidden.
  r.h.apply({ t: "ringing", calls: [DIRECT_RING] });
  r.h.apply({ t: "conversations", items: [{ ...CONV, title: "Lena B" }, CONV2, GROUP] });
  assert.ok(r.bar() === null, "the same ring stays dismissed");
  // A new ring in another chat shows the card again, with that ring.
  r.h.apply({ t: "ringing", calls: [DIRECT_RING, g] });
  assert.ok(r.bar()?.querySelector(".call-title").textContent === "Team", "a new ring: the card again");
  // Swipe up dismisses it too; a short or downward move does not.
  const inner = () => r.bar().querySelector(".call-bar-inner");
  const drag = (node, y1, { id = 1 } = {}) => {
    pointer(node, "pointerdown", { x: 100, y: 60, id });
    pointer(node, "pointermove", { x: 100, y: y1, id });
    pointer(node, "pointerup", { x: 100, y: y1, id });
  };
  drag(inner(), 50);
  assert.ok(r.bar() !== null, "a short move keeps it");
  drag(inner(), 120, { id: 2 });
  assert.ok(r.bar() !== null, "a downward move keeps it");
  // A swipe that starts on the Decline neither dismisses nor declines.
  drag(r.bar().querySelector(".call-decline"), 0, { id: 3 });
  assert.ok(r.bar() !== null);
  drag(inner(), 0, { id: 4 });
  assert.ok(r.bar() === null, "swiped up: hidden");
  assert.ok(r.rowOf("Team").querySelector(".call-marker") !== null, "its marker stays");
  assert.deepEqual(r.declines(), [], "dismissing is no Decline");
  // The same chat's next ring (a new number) shows the card again.
  r.h.apply({ t: "ringing", calls: [DIRECT_RING, { ...g, seq: 3 }] });
  assert.ok(r.bar()?.querySelector(".call-title").textContent === "Team");
  // A ring that ended and rings again later is new too.
  click(d, r.bar().querySelector(".call-dismiss"));
  r.h.apply({ t: "ringing", calls: [] });
  r.h.apply({ t: "ringing", calls: [{ ...DIRECT_RING, seq: 4 }] });
  assert.ok(r.bar()?.querySelector(".call-title").textContent === "Lena B");
  // The Decline still works on a shown card.
  click(d, r.bar().querySelector(".call-decline"));
  assert.deepEqual(r.declines(), [{ t: "declineCall", convId: CONV.id }]);
});

test("closing_a_phone_card_focuses_the_next_close_never_a_decline", () => {
  // Final re-review NB2: a Close hands the focus to the next card's Close (a second activation
  // dismisses again, never declines a caller); with no card left, to the dismissed ring's row,
  // or with a chat open (the list inert) to its ← as opening a chat does. A redraw keeps a
  // focused Decline or Close on its own control; a swipe with the focus elsewhere moves nothing.
  const r = callRenderer("phone");
  const d = r.document;
  const g = { convId: GROUP.id, kind: "group", ringerName: "Ann", others: [], othersCount: 0, seq: 2 };
  const tf = trackFocus(d);
  Object.defineProperty(d, "activeElement", { configurable: true, get: () => tf.last ?? d.body });
  try {
    const close = () => r.bar().querySelector(".call-dismiss");
    const decline = () => r.bar().querySelector(".call-decline");
    r.h.apply({ t: "ringing", calls: [DIRECT_RING, g] });
    close().focus();
    click(d, close());
    assert.ok(r.bar()?.querySelector(".call-title").textContent === "Team", "the next card");
    assert.ok(tf.last === close(), "the next card's Close has the focus");
    assert.ok(tf.last !== decline());
    click(d, close());
    assert.ok(r.bar() === null);
    assert.ok(tf.last === r.rowOf("Team"), "no card left: the dismissed ring's row");
    assert.deepEqual(r.declines(), [], "nothing declined");
    // A redraw (a title change) keeps a focused Decline, or a focused Close, on its control.
    r.h.apply({ t: "ringing", calls: [{ ...DIRECT_RING, seq: 4 }, { ...g, seq: 3 }] });
    assert.ok(r.bar().querySelector(".call-title").textContent === "Lena");
    decline().focus();
    r.h.apply({ t: "conversations", items: [{ ...CONV, title: "Lena B" }, CONV2, GROUP] });
    assert.ok(tf.last === decline(), "Decline keeps the focus");
    close().focus();
    r.h.apply({ t: "conversations", items: [{ ...CONV, title: "Lena C" }, CONV2, GROUP] });
    assert.ok(tf.last === close(), "Close keeps the focus");
    // A dismiss with the focused Decline (a swipe): the next card's Close, not its Decline.
    decline().focus();
    const inner = r.bar().querySelector(".call-bar-inner");
    pointer(inner, "pointerdown", { x: 100, y: 60, id: 1 });
    pointer(inner, "pointerup", { x: 100, y: 0, id: 1 });
    assert.ok(r.bar()?.querySelector(".call-title").textContent === "Team");
    assert.ok(tf.last === close(), "swiped with Decline focused: the next card's Close");
    // A swipe with the focus outside the card moves nothing.
    const row = r.rowOf("Max");
    row.focus();
    pointer(r.bar().querySelector(".call-bar-inner"), "pointerdown", { x: 100, y: 60, id: 2 });
    pointer(r.bar().querySelector(".call-bar-inner"), "pointerup", { x: 100, y: 0, id: 2 });
    assert.ok(r.bar() === null);
    assert.ok(tf.last === row, "the focus stays where it was");
    // A chat open on phone (the list is inert): the last Close hands the focus to its ←.
    r.open("Max");
    r.h.apply({ t: "ringing", calls: [{ ...DIRECT_RING, seq: 9 }] });
    close().focus();
    click(d, close());
    assert.ok(r.bar() === null);
    assert.ok(tf.last === d.querySelector(".nav-back"), "the open chat's ←");
    assert.deepEqual(r.declines(), []);
  } finally {
    delete d.activeElement;
    tf.restore();
  }
});

test("widening_from_phone_with_a_focused_close_never_focuses_the_decline", () => {
  // Off phone the Close control is display:none (renderer.css), so a redraw there hands it no
  // focus. A focused Close must not move to the Decline either: after a rotation or a resize the
  // next Enter would decline that caller. It moves nowhere.
  const r = callRenderer("phone");
  const d = r.document;
  const g = { convId: GROUP.id, kind: "group", ringerName: "Ann", others: [], othersCount: 0, seq: 2 };
  const tf = trackFocus(d);
  Object.defineProperty(d, "activeElement", { configurable: true, get: () => tf.last ?? d.body });
  try {
    const close = () => r.bar().querySelector(".call-dismiss");
    const decline = () => r.bar().querySelector(".call-decline");
    // The layout switches, then a redraw (a title change).
    r.h.apply({ t: "ringing", calls: [DIRECT_RING] });
    close().focus();
    r.h.apply({ t: "layout", mode: "desktop", touch: false });
    r.h.apply({ t: "conversations", items: [{ ...CONV, title: "Lena B" }, CONV2, GROUP] });
    assert.ok(tf.last !== decline(), "a later redraw: never the Decline");
    assert.ok(tf.last !== close(), "nor the hidden Close");
    // The switch itself redraws: the dismissed card comes back while the next one's Close has focus.
    r.h.apply({ t: "layout", mode: "phone", touch: true });
    r.h.apply({ t: "ringing", calls: [{ ...DIRECT_RING, seq: 4 }, g] });
    close().focus();
    click(d, close());
    assert.ok(r.bar()?.querySelector(".call-title").textContent === "Team");
    assert.ok(tf.last === close());
    r.h.apply({ t: "layout", mode: "tablet", touch: true });
    assert.ok(r.bar()?.querySelector(".call-title").textContent === "Lena B", "the dismissed card is back");
    assert.ok(tf.last !== decline(), "the layout redraw: never the Decline");
    assert.ok(tf.last !== close(), "nor the hidden Close");
    assert.deepEqual(r.declines(), []);
  } finally {
    delete d.activeElement;
    tf.restore();
  }
});

test("desktop_and_tablet_bars_are_not_dismissed", () => {
  // Desktop behaviour is unchanged: no dismissing (the control is hidden by the CSS, and a click
  // or swipe there does nothing); a card dismissed on phone shows again on a wider layout.
  for (const mode of ["desktop", "tablet"]) {
    const r = callRenderer(mode);
    r.h.apply({ t: "ringing", calls: [DIRECT_RING] });
    click(r.document, r.bar().querySelector(".call-dismiss"));
    const inner = r.bar().querySelector(".call-bar-inner");
    pointer(inner, "pointerdown", { x: 100, y: 60 });
    pointer(inner, "pointermove", { x: 100, y: 0 });
    pointer(inner, "pointerup", { x: 100, y: 0 });
    assert.ok(r.bar() !== null, mode);
  }
  const r = callRenderer("phone");
  r.h.apply({ t: "ringing", calls: [DIRECT_RING] });
  click(r.document, r.bar().querySelector(".call-dismiss"));
  assert.ok(r.bar() === null);
  r.h.apply({ t: "layout", mode: "tablet", touch: true });
  assert.ok(r.bar() !== null, "tablet shows the bar");
  r.h.apply({ t: "layout", mode: "phone", touch: true });
  assert.ok(r.bar() === null, "back on phone: still dismissed");
});

// ---- pin from signal-web Task 6: the chat list's row menu (Desktop's context menu; Android's
// long-press popup on the phone) ----

const rowMenuOf = (document) => document.querySelector(".row-menu");
const rowMenuBox = (document) => rowMenuOf(document)?.querySelector("[role=menu]") ?? null;
const rowMenuItem = (document) => rowMenuOf(document)?.querySelector("[role=menuitem]") ?? null;
const rowMenuLabels = (document) => [...(rowMenuOf(document)?.querySelectorAll("[role=menuitem]") ?? [])].map((b) => b.textContent);
const listRow = (document, title) => [...document.querySelectorAll("button.conv")].find((e) => e.textContent.includes(title));
/** A contextmenu event on `node` (a right click at x,y; a keyboard one at 0,0 or button -1). */
function contextMenu(node, { x = 0, y = 0, button = 2 } = {}) {
  const ev = new node.ownerDocument.defaultView.Event("contextmenu", { bubbles: true, cancelable: true });
  Object.assign(ev, { clientX: x, clientY: y, button });
  node.dispatchEvent(ev);
  return ev;
}
const rect = (left, top, width, height) => ({ left, top, width, height, right: left + width, bottom: top + height, x: left, y: top });

test("desktop_row_right_click_opens_pin_chat_at_the_pointer", () => {
  const r = chatsOnly();
  const d = r.document;
  const f = trackFocus(d);
  try {
    r.h.apply({ t: "conversations", items: [CONV2, FOUR_PINNED[0]] });
    const ev = contextMenu(listRow(d, "Lena"), { x: 40, y: 60 });
    assert.equal(ev.defaultPrevented, true, "the browser's own menu is replaced");
    assert.deepEqual(rowMenuLabels(d), ["Pin chat"]);
    assert.equal(rowMenuBox(d).style.getPropertyValue("--x"), "40px");
    assert.equal(rowMenuBox(d).style.getPropertyValue("--y"), "60px");
    // Desktop's AxoContextMenu.Item symbol="pin" (pin-slash when pinned), before the label.
    assert.equal(rowMenuItem(d).firstChild.nodeName.toLowerCase(), "svg", "Desktop's pin symbol");
    assert.equal(rowMenuItem(d).firstChild.getAttribute("data-icon"), "pin");
    assert.ok(!appOf(d).contains(rowMenuOf(d)) && appOf(d).inert, "a modal over the inert UI");
    assert.ok(f.last === rowMenuItem(d), "focus on the entry");
    assert.deepEqual(navOf(r.sent), [], "no history on desktop");
    r.click(rowMenuItem(d));
    assert.deepEqual(pinsSent(r), [{ t: "pinChat", convId: CONV.id }]);
    assert.ok(rowMenuOf(d) === null, "chosen: closed");
    assert.equal(appOf(d).inert, false);
    // Escape closes it and puts focus back on the row.
    contextMenu(listRow(d, "Max"), { x: 40, y: 60 });
    key(d, rowMenuItem(d), "Escape");
    assert.ok(rowMenuOf(d) === null);
    assert.ok(f.last === listRow(d, "Max"), "focus back on the row");
    // A click outside closes it; nothing is sent.
    contextMenu(listRow(d, "Max"), { x: 40, y: 60 });
    r.click(rowMenuOf(d));
    assert.ok(rowMenuOf(d) === null);
    assert.equal(pinsSent(r).length, 1);
    // A pinned row unpins.
    contextMenu(listRow(d, "P0"), { x: 5, y: 5 });
    assert.deepEqual(rowMenuLabels(d), ["Unpin chat"]);
    assert.equal(rowMenuItem(d).firstChild.getAttribute("data-icon"), "unpin", "pin-slash");
    r.click(rowMenuItem(d));
    assert.deepEqual(pinsSent(r).at(-1), { t: "unpinChat", convId: "aci:p0" });
    // Search results get it too (Desktop and Android offer pin there).
    const search = d.querySelector("input.search");
    search.value = "Ma";
    search.dispatchEvent(new d.defaultView.Event("input"));
    assert.deepEqual([...d.querySelectorAll("button.conv")].map((b) => b.querySelector(".name").textContent), ["Max"]);
    contextMenu(listRow(d, "Max"), { x: 40, y: 60 });
    assert.deepEqual(rowMenuLabels(d), ["Pin chat"]);
    r.click(rowMenuItem(d));
    assert.deepEqual(pinsSent(r).at(-1), { t: "pinChat", convId: CONV2.id });
    // Outside a row: the browser's menu is left alone on desktop.
    const off = contextMenu(d.querySelector(".side-head"), { x: 5, y: 5 });
    assert.equal(off.defaultPrevented, false);
    assert.ok(rowMenuOf(d) === null);
  } finally { f.restore(); }
});

test("keyboard_context_menu_anchors_to_the_row", () => {
  for (const mode of ["desktop", "tablet"]) {
    const r = chatsOnly();
    const d = r.document;
    r.h.apply({ t: "layout", mode, touch: mode !== "desktop" });
    const row = listRow(d, "Lena");
    row.getBoundingClientRect = () => rect(16, 120, 344, 68);
    // The ContextMenu key or Shift+F10: no pointer position.
    const ev = contextMenu(row, { x: 0, y: 0 });
    assert.equal(ev.defaultPrevented, true, mode);
    assert.deepEqual(rowMenuLabels(d), ["Pin chat"], mode);
    assert.equal(rowMenuBox(d).style.getPropertyValue("--x"), "16px", mode);
    assert.equal(rowMenuBox(d).style.getPropertyValue("--y"), "188px", mode + ": under the row");
    key(d, rowMenuItem(d), "Escape");
    // button -1 (a synthetic keyboard menu) with a position: still the row's.
    contextMenu(row, { x: 300, y: 300, button: -1 });
    assert.equal(rowMenuBox(d).style.getPropertyValue("--x"), "16px", mode);
    assert.equal(rowMenuBox(d).style.getPropertyValue("--y"), "188px", mode);
    key(d, rowMenuItem(d), "Escape");
  }
});

test("row_menu_is_clamped_inside_the_window", () => {
  const { document, window } = installDom();
  const parent = {};
  let onMsg = null;
  const win = { parent, addEventListener: (t, fn) => { if (t === "message") onMsg = fn; }, innerWidth: 800, innerHeight: 600 };
  const h = M.startRenderer(win, document);
  const sent = [];
  onMsg({ source: parent, ports: [{ postMessage: (a) => sent.push(a) }] });
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items: [CONV] });
  const proto = window.HTMLElement.prototype;
  const had = Object.prototype.hasOwnProperty.call(proto, "getBoundingClientRect");
  const orig = proto.getBoundingClientRect;
  proto.getBoundingClientRect = function () { return this.getAttribute("role") === "menu" ? rect(0, 0, 200, 50) : rect(0, 0, 0, 0); };
  try {
    contextMenu(listRow(document, "Lena"), { x: 790, y: 590 });
    assert.equal(rowMenuBox(document).style.getPropertyValue("--x"), "592px", "800 - 200 - 8");
    assert.equal(rowMenuBox(document).style.getPropertyValue("--y"), "542px", "600 - 50 - 8");
  } finally { if (had) proto.getBoundingClientRect = orig; else delete proto.getBoundingClientRect; }
});

test("phone_long_press_opens_androids_popup", () => {
  const r = touchChat();
  const d = r.document;
  r.h.apply({ t: "navLevel", level: "list" });
  r.sent.length = 0;
  const row = r.row("Max");
  row.getBoundingClientRect = () => rect(0, 100, 380, 72);
  pointer(row, "pointerdown", { x: 100, y: 130 });
  assert.ok(rowMenuOf(d) === null, "nothing before the timer");
  r.fire();
  assert.deepEqual(rowMenuLabels(d), ["Pin"], "Android's string");
  const item = rowMenuItem(d);
  assert.equal(item.childNodes.length, 2);
  assert.equal(item.firstChild.nodeName.toLowerCase(), "svg", "the pin icon before the label");
  assert.equal(item.firstChild.getAttribute("data-icon"), "pin");
  assert.equal(item.firstChild.getAttribute("aria-hidden"), "true");
  // Anchored to the row, 12 px in from its start and 12 px under it (SignalContextMenu offsets).
  assert.equal(rowMenuBox(d).style.getPropertyValue("--x"), "12px");
  assert.equal(rowMenuBox(d).style.getPropertyValue("--y"), "184px");
  assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "sheet" }]);
  // The release's click is swallowed: the chat does not open, the popup stays.
  pointer(row, "pointerup", { x: 100, y: 130 });
  click(d, row);
  assert.deepEqual(sentOf(r, "openConversation"), [], "the chat does not open");
  assert.ok(rowMenuOf(d), "still open after the release");
  r.run(100);
  click(d, rowMenuItem(d));
  assert.deepEqual(pinsSent(r), [{ t: "pinChat", convId: CONV2.id }]);
  assert.ok(rowMenuOf(d) === null);
  assert.deepEqual(navOf(r.sent), [{ t: "navPush", level: "sheet" }, { t: "navBack" }]);
  // A pinned row: Unpin with the pin-slash icon.
  r.h.apply({ t: "conversations", items: [{ ...GROUP, pinned: 0 }] });
  pointer(r.row("Team"), "pointerdown", { x: 100, y: 130, id: 2 });
  r.fire();
  assert.deepEqual(rowMenuLabels(d), ["Unpin"]);
  assert.equal(rowMenuItem(d).firstChild.getAttribute("data-icon"), "unpin");
  pointer(r.row("Team"), "pointerup", { x: 100, y: 130, id: 2 });
  r.run(100);
  click(d, rowMenuItem(d));
  assert.deepEqual(pinsSent(r).at(-1), { t: "unpinChat", convId: GROUP.id });
  // A move past MOVE_SLOP_PX before the timer (a scroll): no popup.
  pointer(r.row("Max"), "pointerdown", { x: 100, y: 130, id: 3 });
  pointer(r.row("Max"), "pointermove", { x: 100, y: 141, id: 3 });
  assert.equal(r.live(), 0, "the timer is gone");
  r.fire();
  assert.ok(rowMenuOf(d) === null, "no popup");
  pointer(r.row("Max"), "pointerup", { x: 100, y: 141, id: 3 });
  // Android's own contextmenu during the press (before our timer): one popup only.
  pointer(r.row("Max"), "pointerdown", { x: 100, y: 130, id: 4 });
  const cm = contextMenu(r.row("Max"), { x: 100, y: 130 });
  assert.equal(cm.defaultPrevented, true);
  r.fire();
  assert.equal(d.querySelectorAll(".row-menu").length, 1, "one popup");
  pointer(r.row("Max"), "pointerup", { x: 100, y: 130, id: 4 });
  click(d, r.row("Max"));
  assert.deepEqual(sentOf(r, "openConversation"), [], "its release's click is swallowed too");
});

test("row_menu_limit_and_note_to_self", () => {
  const r = chatsOnly();
  const d = r.document;
  r.h.apply({ t: "conversations", items: [NTS, GROUP] });
  for (const title of ["Note to Self", "Team"]) {
    contextMenu(listRow(d, title), { x: 40, y: 60 });
    assert.deepEqual(rowMenuLabels(d), ["Pin chat"], title);
    key(d, rowMenuItem(d), "Escape");
  }
  // Four pinned: the limit toast, nothing sent.
  r.h.apply({ t: "conversations", items: FOUR_PINNED });
  contextMenu(listRow(d, "Team"), { x: 40, y: 60 });
  r.click(rowMenuItem(d));
  assert.deepEqual(pinsSent(r), [], "nothing sent");
  assert.ok(rowMenuOf(d) === null);
  assert.ok(callStatusOf(d).textContent === "You can only pin up to 4 chats");
  // The limit counts listed pins only: a pinned chat removed on the phone while open (not
  // listed) plus three listed pins still lets a fourth be pinned (Task 5 M1).
  r.click(listRow(d, "P0"));
  r.h.apply({ t: "conversationRemoved", convId: "aci:p0" });
  assert.ok(listRow(d, "P0") === undefined, "not listed");
  contextMenu(listRow(d, "Team"), { x: 40, y: 60 });
  r.click(rowMenuItem(d));
  assert.deepEqual(pinsSent(r), [{ t: "pinChat", convId: GROUP.id }]);
  // In flight: the same pending map as the header; the entry is disabled and sends nothing.
  contextMenu(listRow(d, "Team"), { x: 40, y: 60 });
  assert.equal(rowMenuItem(d).getAttribute("aria-disabled"), "true");
  r.click(rowMenuItem(d));
  assert.equal(pinsSent(r).length, 1, "nothing more sent");
  assert.ok(rowMenuOf(d), "a disabled entry leaves the menu open");
  // The answer (pinned) comes while it is open: the entry follows.
  r.h.apply({ t: "conversations", items: [{ ...GROUP, pinned: 3 }] });
  assert.deepEqual(rowMenuLabels(d), ["Unpin chat"]);
  assert.equal(rowMenuItem(d).hasAttribute("aria-disabled"), false);
});

test("row_menu_closes_on_lock_screen_change_and_row_removal", () => {
  const r = chatsOnly();
  const d = r.document;
  const f = trackFocus(d);
  try {
    r.h.apply({ t: "conversations", items: [CONV2] });
    const reopen = () => {
      contextMenu(listRow(d, "Max"), { x: 40, y: 60 });
      assert.ok(rowMenuOf(d), "open");
    };
    const closed = (why) => {
      assert.ok(rowMenuOf(d) === null, why);
      assert.equal(d.querySelectorAll(".row-menu").length, 0, why);
    };
    // Lock (revokeAll).
    reopen();
    r.h.apply({ t: "wipe" });
    closed("wipe");
    // A screen change.
    r.h.apply({ t: "screen", screen: "chats" });
    r.h.apply({ t: "conversations", items: [CONV, CONV2] });
    reopen();
    r.h.apply({ t: "screen", screen: "pair" });
    closed("screen change");
    r.h.apply({ t: "screen", screen: "chats" });
    r.h.apply({ t: "conversations", items: [CONV, CONV2] });
    // A layout change.
    reopen();
    r.h.apply({ t: "layout", mode: "tablet", touch: true });
    closed("layout change");
    assert.equal(appOf(d).inert, false);
    r.h.apply({ t: "layout", mode: "desktop", touch: false });
    // A refresh that keeps the chat: open, on the redrawn row (Escape focuses its new node).
    reopen();
    const before = listRow(d, "Max");
    r.h.apply({ t: "conversations", items: [{ ...CONV2, lastTs: 9 }] });
    assert.ok(listRow(d, "Max") !== before, "redrawn");
    assert.ok(rowMenuOf(d), "still open");
    key(d, rowMenuItem(d), "Escape");
    assert.ok(f.last === listRow(d, "Max"), "focus on the current row");
    // The chat is deleted on the phone: closed, focus not restored.
    reopen();
    f.last = null;
    r.h.apply({ t: "conversationRemoved", convId: CONV2.id });
    closed("row removed");
    assert.equal(appOf(d).inert, false);
    assert.ok(f.last === null, "no focus moved");
    assert.deepEqual(pinsSent(r), []);
  } finally { f.restore(); }
});

test("android_contextmenu_after_the_long_press_keeps_the_popup", () => {
  // Android's own long-press contextmenu can come right after our timer opened the popup: it hits
  // the layer now under the finger, is prevented and closes nothing.
  const r = touchChat();
  const d = r.document;
  r.h.apply({ t: "navLevel", level: "list" });
  pointer(r.row("Max"), "pointerdown", { x: 100, y: 130 });
  r.fire();
  assert.ok(rowMenuOf(d));
  const cm = contextMenu(rowMenuOf(d), { x: 100, y: 130 });
  assert.equal(cm.defaultPrevented, true);
  assert.ok(rowMenuOf(d), "still open");
  assert.equal(d.querySelectorAll(".row-menu").length, 1);
});

// ---- Task 6 fix round 1 ----

/** A chats screen in `mode` with a window of `innerWidth` x `innerHeight`; `resize()` fires its resize listeners. */
function sizedChats({ mode = "desktop", innerWidth = 800, innerHeight = 600, items = [CONV, CONV2] } = {}) {
  const { document, window } = installDom();
  const parent = {};
  let onMsg = null;
  const resizers = [];
  const win = {
    parent, innerWidth, innerHeight,
    addEventListener: (t, fn) => { if (t === "message") onMsg = fn; if (t === "resize") resizers.push(fn); },
  };
  const h = M.startRenderer(win, document);
  const sent = [];
  onMsg({ source: parent, ports: [{ postMessage: (a) => sent.push(a) }] });
  h.apply({ t: "layout", mode, touch: mode !== "desktop" });
  h.apply({ t: "screen", screen: "chats" });
  h.apply({ t: "conversations", items });
  return { h, document, window, win, sent, resize: () => resizers.forEach((fn) => fn(new window.Event("resize"))) };
}
/** Boxes by element: the menu box `menu`, any other element `other` (row rects are set per row). */
function withRects(window, menu, run) {
  const proto = window.HTMLElement.prototype;
  const had = Object.prototype.hasOwnProperty.call(proto, "getBoundingClientRect");
  const orig = proto.getBoundingClientRect;
  proto.getBoundingClientRect = function () { return this.getAttribute("role") === "menu" ? menu : rect(0, 0, 0, 0); };
  try { run(); } finally { if (had) proto.getBoundingClientRect = orig; else delete proto.getBoundingClientRect; }
}

test("back_closes_the_row_menu", () => {
  for (const mode of ["phone", "tablet"]) {
    const r = touchChat(undefined, { mode });
    const d = r.document;
    const f = trackFocus(d);
    try {
      r.h.apply({ t: "navLevel", level: "list" });
      pointer(r.row("Max"), "pointerdown", { x: 100, y: 130 });
      r.fire();
      pointer(r.row("Max"), "pointerup", { x: 100, y: 130 });
      assert.ok(rowMenuOf(d), mode);
      r.sent.length = 0;
      // Android's back: the shell's history already moved to the list.
      r.h.apply({ t: "navLevel", level: "list" });
      assert.ok(rowMenuOf(d) === null, mode + ": back closes it");
      assert.equal(appOf(d).inert, false, mode);
      assert.ok(f.last === r.row("Max"), mode + ": focus back on the row");
      assert.deepEqual(navOf(r.sent), [], mode + ": nothing pushed again");
    } finally { f.restore(); }
  }
});

test("header_pin_entry_has_desktops_icon", () => {
  for (const layout of ["desktop", "tablet"]) {
    const r = phoneChat({ layout });
    const d = r.document;
    r.click(chatOverflow(d));
    const item = menuItem(d, "Pin chat");
    assert.equal(item.firstChild.nodeName.toLowerCase(), "svg", layout);
    assert.equal(item.firstChild.getAttribute("data-icon"), "pin", layout);
    assert.equal(item.firstChild.getAttribute("aria-hidden"), "true", layout);
    // The core's pin while the menu is open: the label and the symbol follow.
    r.h.apply({ t: "conversations", items: [{ ...CONV, pinned: 0 }] });
    const un = menuItem(d, "Unpin chat");
    assert.ok(un === item, layout + ": the same entry");
    assert.equal(un.firstChild.getAttribute("data-icon"), "unpin", layout);
    assert.equal(un.querySelectorAll("svg").length, 1, layout);
  }
});

test("release_click_focuses_the_row_menus_entry", () => {
  const r = touchChat();
  const d = r.document;
  r.h.apply({ t: "navLevel", level: "list" });
  pointer(r.row("Max"), "pointerdown", { x: 100, y: 130 });
  r.fire();
  const f = trackFocus(d);
  try {
    // Chrome's compat mousedown focuses the layer (tabindex -1); the release and its click put it back.
    rowMenuOf(d).focus();
    assert.ok(f.last === rowMenuOf(d));
    pointer(r.row("Max"), "pointerup", { x: 100, y: 130 });
    click(d, rowMenuOf(d));
    assert.ok(rowMenuOf(d), "the swallowed click closes nothing");
    assert.ok(f.last === rowMenuItem(d), "focus on the entry");
  } finally { f.restore(); }
});

test("desktop_right_click_outside_closes_the_row_menu", () => {
  const r = chatsOnly();
  const d = r.document;
  const f = trackFocus(d);
  try {
    contextMenu(listRow(d, "Lena"), { x: 40, y: 60 });
    const cm = contextMenu(rowMenuOf(d), { x: 400, y: 300 });
    assert.equal(cm.defaultPrevented, true);
    assert.ok(rowMenuOf(d) === null, "closed");
    assert.ok(f.last === listRow(d, "Lena"), "focus back on the row");
  } finally { f.restore(); }
});

test("resize_places_the_row_menu_again", () => {
  const r = sizedChats();
  withRects(r.window, rect(0, 0, 200, 50), () => {
    contextMenu(listRow(r.document, "Lena"), { x: 790, y: 590 });
    assert.equal(rowMenuBox(r.document).style.getPropertyValue("--x"), "592px");
    r.win.innerWidth = 400;
    r.win.innerHeight = 300;
    r.resize();
    assert.ok(rowMenuOf(r.document), "still open");
    assert.equal(rowMenuBox(r.document).style.getPropertyValue("--x"), "192px", "400 - 200 - 8");
    assert.equal(rowMenuBox(r.document).style.getPropertyValue("--y"), "242px", "300 - 50 - 8");
  });
});

test("phone_popup_goes_above_the_row_or_centres_on_it", () => {
  // SignalContextMenu.show: under the row; above it when the window has no room under it; else centred.
  const r = sizedChats({ mode: "phone", innerWidth: 380, innerHeight: 600 });
  const d = r.document;
  withRects(r.window, rect(0, 0, 200, 50), () => {
    listRow(d, "Max").getBoundingClientRect = () => rect(0, 100, 380, 72);
    contextMenu(listRow(d, "Max"), { x: 100, y: 130 });
    assert.equal(rowMenuBox(d).style.getPropertyValue("--y"), "184px", "under the row");
    key(d, rowMenuItem(d), "Escape");
    listRow(d, "Max").getBoundingClientRect = () => rect(0, 520, 380, 72);
    contextMenu(listRow(d, "Max"), { x: 100, y: 550 });
    assert.equal(rowMenuBox(d).style.getPropertyValue("--y"), "458px", "above: 520 - 50 - 12");
    assert.equal(rowMenuBox(d).style.getPropertyValue("--x"), "12px");
    key(d, rowMenuItem(d), "Escape");
    listRow(d, "Max").getBoundingClientRect = () => rect(0, 20, 380, 560);
    contextMenu(listRow(d, "Max"), { x: 100, y: 300 });
    assert.equal(rowMenuBox(d).style.getPropertyValue("--y"), "275px", "centred: (20 + 580) / 2 - 25");
  });
});

test("phone_row_is_drawn_selected_while_its_popup_shows", () => {
  const r = touchChat();
  const d = r.document;
  r.h.apply({ t: "navLevel", level: "list" });
  pointer(r.row("Max"), "pointerdown", { x: 100, y: 130 });
  r.fire();
  pointer(r.row("Max"), "pointerup", { x: 100, y: 130 });
  assert.ok(r.row("Max").hasAttribute("data-menu-open"), "Android's setSelected");
  assert.equal(r.row("Lena").hasAttribute("data-menu-open"), false);
  // A redraw draws a new row: still selected.
  const before = r.row("Max");
  r.h.apply({ t: "conversations", items: [{ ...CONV2, lastTs: 9 }] });
  assert.ok(r.row("Max") !== before);
  assert.ok(r.row("Max").hasAttribute("data-menu-open"), "re-applied after a redraw");
  key(d, rowMenuItem(d), "Escape");
  assert.equal(r.row("Max").hasAttribute("data-menu-open"), false, "cleared on close");
  // Desktop draws no selection.
  const t = chatsOnly();
  contextMenu(listRow(t.document, "Lena"), { x: 40, y: 60 });
  assert.equal(listRow(t.document, "Lena").hasAttribute("data-menu-open"), false);
});
