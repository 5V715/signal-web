// SPDX-License-Identifier: AGPL-3.0-only
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  parseRendererAction, parseWorkerEvent, parseViewUpdate, parseShellCommand, parseCoreHistoryImported,
  parseCoreHistoryStatus, parseCoreMediaBacklog, parseCoreLoadAnswer, parseCoreMediaLoadStatus, LIMITS, MAX_ATTACHMENT_BYTES,
  parseCoreReactionNotify, parseCoreNotificationText, NOTIFY_CONTENTS, parseConversation, MAX_PINNED,
  parseCoreTyping, COMPOSING_MS, MAX_TYPERS_PER_CHAT, MAX_TYPING_CHATS,
  parseMessage, parseCoreCallRinging, parseCoreCallRingEnded, MAX_RINGS, PIN_ERRORS, PIN_LIMIT,
} from "../build/protocol.js";
import { XSS_PAYLOADS } from "./xss-corpus.mjs";
import { readFileSync } from "node:fs";

const conv = { id: "aci:1", kind: "direct", title: "Lena", lastTs: 5, unread: 2, autoKeep: false };
const msg = { id: "a.1", convId: "aci:1", sender: "a", ts: 1, body: "hi", outgoing: false, status: "received", attachments: [] };
const att = {
  index: 0, contentType: "image/jpeg", fileName: "a.jpg", size: 1234, width: 640, height: 480,
  blurHash: "LEHV6nWB2yk8", caption: null, kept: false,
};
const messages = (items) => ({ t: "messages", convId: "aci:1", items, append: true });

test("valid_actions_are_accepted_and_stripped", () => {
  assert.deepEqual(parseRendererAction({ t: "openConversation", id: "c", extra: 1 }), { t: "openConversation", id: "c" });
  assert.deepEqual(parseRendererAction({ t: "sendText", convId: "c", text: "x" }), { t: "sendText", convId: "c", text: "x" });
  assert.deepEqual(parseRendererAction({ t: "loadMore", convId: "c", before: 10 }), { t: "loadMore", convId: "c", before: 10 });
  assert.deepEqual(parseRendererAction({ t: "openLink", url: "https://a.b/" }), { t: "openLink", url: "https://a.b/" });
  assert.deepEqual(parseRendererAction({ t: "retryPair", x: 1 }), { t: "retryPair" });
  assert.deepEqual(parseRendererAction({ t: "startLinking" }), { t: "startLinking" });
  assert.deepEqual(parseRendererAction({ t: "startLinking", deviceName: "My PC" }), { t: "startLinking", deviceName: "My PC" });
  assert.deepEqual(parseRendererAction({ t: "lock" }), { t: "lock" });
  assert.deepEqual(parseRendererAction({ t: "confirmSas", sas: "123456" }), { t: "confirmSas" });
  assert.deepEqual(parseRendererAction({ t: "cancelPairing", x: 1 }), { t: "cancelPairing" });
});

test("sas_decision_actions_are_strict", () => {
  for (const bad of [{ t: "confirmsas" }, { t: "confirmSas " }, { t: "ConfirmSas" }, { t: "cancel" },
    Object.create({ t: "confirmSas" }), { t: ["confirmSas"] }]) {
    assert.equal(parseRendererAction(bad), null, JSON.stringify(bad));
    assert.equal(parseShellCommand(bad), null, JSON.stringify(bad));
  }
  assert.deepEqual(parseShellCommand({ t: "confirmSas", y: 2 }), { t: "confirmSas" });
  assert.deepEqual(parseShellCommand({ t: "cancelPairing" }), { t: "cancelPairing" });
  // Prototype keys are not own fields.
  const o = Object.create({ extra: 1 });
  o.t = "confirmSas";
  assert.deepEqual(parseRendererAction(o), { t: "confirmSas" });
});

test("invalid_actions_are_dropped", () => {
  const bad = [
    null, undefined, 0, "openConversation", [], [{ t: "lock" }], {}, { t: "nope" }, { t: "__proto__" },
    { t: "toString" }, { t: "constructor" },
    { t: "openConversation" }, { t: "openConversation", id: 5 }, { t: "openConversation", id: "" },
    { t: "openConversation", id: "x".repeat(LIMITS.id + 1) },
    { t: "sendText", convId: "c" }, { t: "sendText", convId: "c", text: "" }, { t: "sendText", convId: "c", text: 1 },
    { t: "sendText", convId: "c", text: "x".repeat(LIMITS.sendText + 1) },
    { t: "loadMore", convId: "c", before: -1 }, { t: "loadMore", convId: "c", before: 1.5 },
    { t: "loadMore", convId: "c", before: Number.NaN }, { t: "loadMore", convId: "c", before: "1" },
    { t: "loadMore", convId: "c", before: 2 ** 60 },
    { t: "openLink" }, { t: "openLink", url: "" }, { t: "openLink", url: "x".repeat(LIMITS.url + 1) },
    { t: "submitPassphrase", value: "pw" }, // no passphrase flow any more
    { t: "startLinking", deviceName: 3 }, { t: "startLinking", deviceName: "x".repeat(LIMITS.deviceName + 1) },
    Object.create({ t: "lock" }), // inherited discriminant
  ];
  for (const b of bad) assert.equal(parseRendererAction(b), null, JSON.stringify(b));
});

test("worker_events_validate", () => {
  assert.deepEqual(parseWorkerEvent({ t: "state", state: "chats" }), { t: "state", state: "chats" });
  assert.deepEqual(parseWorkerEvent({ t: "conversations", items: [conv] }), { t: "conversations", items: [conv] });
  assert.deepEqual(parseWorkerEvent({ t: "messages", convId: "aci:1", items: [msg], append: true }),
    { t: "messages", convId: "aci:1", items: [msg], append: true });
  // An update of a stored message (never an addition) keeps its flag, and only `true` is one.
  assert.deepEqual(parseWorkerEvent({ t: "messages", convId: "aci:1", items: [msg], append: true, update: true }),
    { t: "messages", convId: "aci:1", items: [msg], append: true, update: true });
  const qr = { t: "qr", size: 21, modules: Array.from({ length: 21 }, () => Array(21).fill(false)) };
  assert.deepEqual(parseWorkerEvent(qr), qr);
  assert.deepEqual(parseWorkerEvent({ t: "unlinked" }), { t: "unlinked" });
  assert.deepEqual(parseWorkerEvent({ t: "state", state: "pair" }), { t: "state", state: "pair" });
  assert.deepEqual(parseWorkerEvent({ ...qr, t: "pairOffer" }), { ...qr, t: "pairOffer" });
  assert.deepEqual(parseWorkerEvent({ t: "pairSas", sas: "012345", x: 1 }), { t: "pairSas", sas: "012345" });
  assert.deepEqual(parseWorkerEvent({ t: "pairState", state: "pairing" }), { t: "pairState", state: "pairing" });
  assert.deepEqual(parseWorkerEvent({ t: "pairState", state: "awaitingApproval", reason: "x" }),
    { t: "pairState", state: "awaitingApproval" });
  for (const reason of ["terminated", "denied", "locked", "failed", "wrongApp"]) {
    assert.deepEqual(parseWorkerEvent({ t: "pairState", state: "closed", reason }), { t: "pairState", state: "closed", reason });
  }

  const bad = [
    { t: "state", state: "otherTab" }, { t: "state", state: "integrityAlert" }, { t: "screen", screen: "chats" },
    { t: "conversations", items: [{ ...conv, kind: "evil" }] }, { t: "conversations", items: "x" },
    { t: "conversations", items: [{ ...conv, lastTs: -1 }] },
    { t: "messages", convId: "aci:1", items: [{ ...msg, status: "x" }], append: true },
    { t: "messages", convId: "aci:1", items: [msg] },
    { t: "messages", convId: "aci:1", items: [{ ...msg, convId: "other" }], append: true },
    ...[false, 1, 0, "true", null, {}, []].map((update) => ({ t: "messages", convId: "aci:1", items: [msg], append: true, update })),
    { t: "qr", size: 21, modules: [[true]] },
    { t: "qr", size: 21, modules: Array.from({ length: 21 }, () => Array(21).fill(1)) },
    { t: "qr", size: 400, modules: [] },
    { t: "error", where: "x", code: "failed", message: "m" },
    { t: "error", where: "unlock", code: "failed", message: "m" }, { t: "error", where: "link", code: "badPassphrase", message: "m" },
    { t: "state", state: "unlock" }, { t: "state", state: "create" },
    { t: "pairOffer", size: 21, modules: [[true]] },
    ...["", "12345", "1234567", "12345a", "１２３４５６", " 12345", "12345\n", 123456, null].map((sas) => ({ t: "pairSas", sas })),
    { t: "pairState", state: "active" }, { t: "pairState", state: "closed" }, { t: "pairState", state: "closed", reason: "<b>x</b>" },
    { t: "pairState", state: "evil" },
    ...["wrong app", "WrongApp", "wrongapp", "wrongApp ", ["wrongApp"]].map((reason) => ({ t: "pairState", state: "closed", reason })),
  ];
  for (const b of bad) assert.equal(parseWorkerEvent(b), null, JSON.stringify(b).slice(0, 80));
});

test("view_updates_validate", () => {
  assert.deepEqual(parseViewUpdate({ t: "screen", screen: "integrityAlert" }), { t: "screen", screen: "integrityAlert" });
  const SIG = "ab12cd34ef56" + "0".repeat(52);
  assert.deepEqual(parseViewUpdate({ t: "release", version: 3, channel: "release", signer: SIG }), { t: "release", version: 3, channel: "release", signer: SIG });
  assert.deepEqual(parseViewUpdate({ t: "release", version: 0, channel: "ci-ephemeral", signer: SIG }), { t: "release", version: 0, channel: "ci-ephemeral", signer: SIG });
  assert.equal(parseViewUpdate({ t: "release", version: 3, signer: SIG }), null, "a release without a channel is dropped");
  assert.equal(parseViewUpdate({ t: "release", version: 3, channel: "release" }), null, "a release without a signer is dropped");
  assert.equal(parseViewUpdate({ t: "release", version: 3, channel: "release", signer: "XYZ" }), null);
  assert.equal(parseViewUpdate({ t: "release", version: 3, channel: "beta", signer: SIG }), null);
  assert.deepEqual(parseViewUpdate({ t: "buildRefused", kind: "failed" }), { t: "buildRefused", kind: "failed" });
  assert.deepEqual(parseViewUpdate({ t: "buildRefused", kind: "mismatch", channel: "release", signer: SIG }), { t: "buildRefused", kind: "mismatch", channel: "release", signer: SIG });
  assert.equal(parseViewUpdate({ t: "buildRefused" }), null, "the reason is required");
  assert.equal(parseViewUpdate({ t: "buildRefused", kind: "mismatch", channel: "release" }), null);
  assert.equal(parseViewUpdate({ t: "buildRefused", kind: "mismatch", channel: "x", signer: SIG }), null);
  assert.equal(parseViewUpdate({ t: "buildRefused", kind: "other" }), null);
  assert.deepEqual(parseViewUpdate({ t: "screen", screen: "pair" }), { t: "screen", screen: "pair" });
  assert.equal(parseViewUpdate({ t: "screen", screen: "evil" }), null);
  assert.equal(parseViewUpdate({ t: "screen", screen: "unlock" }), null);
  assert.equal(parseViewUpdate({ t: "screen", screen: "create" }), null);
  assert.deepEqual(parseViewUpdate({ t: "pairSas", sas: "654321" }), { t: "pairSas", sas: "654321" });
  assert.equal(parseViewUpdate({ t: "pairSas", sas: "65432a" }), null);
  assert.equal(parseViewUpdate({ t: "state", state: "chats" }), null);
  assert.equal(parseViewUpdate({ t: "unlinked" }), null);
  assert.deepEqual(parseViewUpdate({ t: "notice", notice: "unlinked", x: 1 }), { t: "notice", notice: "unlinked" });
  assert.equal(parseViewUpdate({ t: "notice", notice: "<b>any text</b>" }), null);
  assert.equal(parseWorkerEvent({ t: "notice", notice: "unlinked" }), null, "only the shell issues notices");
});

test("shell_commands_validate", () => {
  assert.deepEqual(parseShellCommand({ t: "pair", x: 1 }), { t: "pair" });
  assert.equal(parseShellCommand({ t: "unlock", passphrase: "p", create: false }), null);
  assert.deepEqual(parseShellCommand({ t: "startLinking", deviceName: "d", withHistory: true, historyDays: 45 }),
    { t: "startLinking", deviceName: "d", withHistory: true, historyDays: 45 });
  assert.equal(parseShellCommand({ t: "startLinking", deviceName: "d", historyDays: 45 }), null, "withHistory is required");
  assert.equal(parseShellCommand({ t: "startLinking", deviceName: "d", withHistory: true }), null, "historyDays is required");
  assert.equal(parseShellCommand({ t: "unlock", passphrase: "p" }), null);
  assert.equal(parseShellCommand({ t: "openLink", url: "https://x/" }), null);
});

test("attachments_validate", () => {
  // Valid: metadata only, unknown fields (key material included) stripped.
  const two = [att, { ...att, index: 1, fileName: null, blurHash: null, caption: "x", kept: true }];
  const withAtt = { ...msg, attachments: two };
  assert.deepEqual(parseWorkerEvent(messages([withAtt])), messages([withAtt]));
  const leaky = { ...att, key: "AAAA", digest: "BBBB", cdnKey: "k", cdnId: 7, cdnNumber: 3 };
  assert.deepEqual(parseWorkerEvent(messages([{ ...msg, attachments: [leaky] }])), messages([{ ...msg, attachments: [att] }]));
  assert.deepEqual(parseViewUpdate(messages([withAtt])), messages([withAtt]));
  const max = Array.from({ length: LIMITS.attachments }, (_, i) => ({ ...att, index: i }));
  assert.equal(parseWorkerEvent(messages([{ ...msg, attachments: max }])).items[0].attachments.length, 32);
  assert.deepEqual(parseWorkerEvent({ t: "conversations", items: [{ ...conv, autoKeep: true }] }),
    { t: "conversations", items: [{ ...conv, autoKeep: true }] });

  // A blurHash over the core's 64 characters is dropped (null), not the message.
  assert.equal(LIMITS.blurHash, 64);
  const bh = (v) => parseWorkerEvent(messages([{ ...msg, attachments: [{ ...att, blurHash: v }] }])).items[0].attachments[0].blurHash;
  assert.equal(bh("h".repeat(64)), "h".repeat(64));
  assert.equal(bh("😀".repeat(64)), "😀".repeat(64), "counted in characters, as the core does");
  assert.equal(bh("h".repeat(65)), null);
  assert.equal(bh("x".repeat(LIMITS.title + 1)), null);
  assert.equal(parseViewUpdate(messages([{ ...msg, attachments: [{ ...att, blurHash: "h".repeat(65) }] }])).items[0].attachments[0].blurHash, null);

  // Oversized.
  const long = "x".repeat(LIMITS.title + 1);
  const oversized = [
    [...max, { ...att, index: 32 }],
    [{ ...att, contentType: long }], [{ ...att, fileName: long }],
    [{ ...att, caption: long }], [{ ...att, size: 2 ** 53 }], [{ ...att, width: Number.MAX_VALUE }],
  ];
  // Junk.
  const junk = [
    "x", {}, { 0: att, length: 1 }, null, 3, [null], ["att"], [[att]], [{}],
    [{ ...att, index: -1 }], [{ ...att, index: 1.5 }], [{ ...att, index: "0" }],
    [{ ...att, size: -1 }], [{ ...att, width: Number.NaN }], [{ ...att, height: Infinity }],
    [{ ...att, contentType: 5 }], [{ ...att, contentType: undefined }], [{ ...att, fileName: 5 }],
    [{ ...att, blurHash: {} }], [{ ...att, caption: ["c"] }], [{ ...att, kept: "true" }], [{ ...att, kept: 1 }],
    [Object.create(att)],
  ];
  for (const a of [...oversized, ...junk]) {
    const m = { ...msg, attachments: a };
    assert.equal(parseWorkerEvent(messages([m])), null, JSON.stringify(a).slice(0, 80));
    assert.equal(parseViewUpdate(messages([m])), null, JSON.stringify(a).slice(0, 80));
  }
  const { attachments: _a, ...noAtt } = msg;
  assert.equal(parseWorkerEvent(messages([noAtt])), null, "attachments are required");
  const { autoKeep: _k, ...noKeep } = conv;
  for (const c of [noKeep, { ...conv, autoKeep: "no" }, { ...conv, autoKeep: 0 }, { ...conv, autoKeep: null }]) {
    assert.equal(parseWorkerEvent({ t: "conversations", items: [c] }), null, JSON.stringify(c));
  }
});

test("note_to_self_flag_is_exactly_true_on_a_direct_chat", () => {
  // Our own conversation (facts 6.16): the core flags it `noteToSelf: true`.
  const mine = { ...conv, title: "Note to Self", noteToSelf: true };
  assert.deepEqual(parseWorkerEvent({ t: "conversations", items: [mine] }), { t: "conversations", items: [mine] });
  assert.deepEqual(parseConversation(mine), mine);
  // Absent: no key added.
  assert.equal(Object.hasOwn(parseConversation(conv), "noteToSelf"), false);
  for (const v of [false, 1, "true", null, {}, undefined]) {
    assert.equal(parseConversation({ ...conv, noteToSelf: v }), null, String(v));
  }
  // Never on a group.
  const group = { ...conv, id: "g:" + "ab".repeat(32), kind: "group", sendState: "ok" };
  assert.ok(parseConversation(group));
  assert.equal(parseConversation({ ...group, noteToSelf: true }), null);
});

test("conversation_pinned_is_an_index_0_to_31", () => {
  // The pin index the core sets (facts 7.8): an integer below MAX_PINNED, on any kind.
  assert.equal(MAX_PINNED, 32);
  const group = { ...conv, id: "g:" + "ab".repeat(32), kind: "group", sendState: "ok" };
  const mine = { ...conv, title: "Note to Self", noteToSelf: true };
  for (const c of [conv, group, mine]) {
    for (const pinned of [0, 3, 31]) {
      const got = parseConversation({ ...c, pinned });
      assert.deepEqual(got, { ...c, pinned }, `${c.kind} ${pinned}`);
      assert.equal(Object.hasOwn(got, "pinned"), true);
    }
    // Absent stays absent.
    assert.equal(Object.hasOwn(parseConversation(c), "pinned"), false);
    for (const pinned of [-1, 32, 1.5, "0", null, true, Number.NaN, Infinity, -0, undefined, {}, [0]]) {
      assert.equal(parseConversation({ ...c, pinned }), null, `${c.kind} ${String(pinned)}`);
    }
    // Only an own data property.
    const getter = { ...c };
    Object.defineProperty(getter, "pinned", { get: () => 0, enumerable: true });
    assert.equal(parseConversation(getter), null);
    // An inherited index is not read: the conversation parses as unpinned.
    const inherited = Object.assign(Object.create({ pinned: 0 }), c);
    assert.equal(inherited.pinned, 0);
    assert.deepEqual(parseConversation(inherited), c);
    // Nor is an inherited bad one: it does not reject the conversation either.
    assert.deepEqual(parseConversation(Object.assign(Object.create({ pinned: 40 }), c)), c);
  }
  // One bad item rejects the whole list.
  assert.deepEqual(parseWorkerEvent({ t: "conversations", items: [{ ...conv, pinned: 1 }] }),
    { t: "conversations", items: [{ ...conv, pinned: 1 }] });
  assert.equal(parseWorkerEvent({ t: "conversations", items: [{ ...conv, pinned: 1 }, { ...group, pinned: 32 }] }), null);
});

const CODES = ["gone", "network", "damaged", "tooLarge", "notFound", "capReached"];

test("attachment_actions_and_commands_validate", () => {
  for (const t of ["openAttachment", "keepAttachment", "unkeepAttachment", "saveAttachment"]) {
    assert.deepEqual(parseRendererAction({ t, msgId: "a.1", index: 0, x: 1 }), { t, msgId: "a.1", index: 0 });
    assert.deepEqual(parseRendererAction({ t, msgId: "a.1", index: 31 }), { t, msgId: "a.1", index: 31 });
    for (const bad of [{ t }, { t, msgId: "a.1" }, { t, msgId: "", index: 0 }, { t, msgId: 1, index: 0 },
      { t, msgId: "x".repeat(LIMITS.id + 1), index: 0 }, { t, msgId: "a.1", index: 32 }, { t, msgId: "a.1", index: -1 },
      { t, msgId: "a.1", index: 1.5 }, { t, msgId: "a.1", index: "0" }, { t, msgId: "a.1", index: Number.NaN }]) {
      assert.equal(parseRendererAction(bad), null, JSON.stringify(bad));
    }
  }
  // Saving is per attachment only (owner ruling 2026-12-22): no whole-message request.
  for (const bad of [{ t: "saveMessage", msgId: "a.1" }, { t: "saveMessage", msgId: "a.1", index: 0 }]) {
    assert.equal(parseRendererAction(bad), null, JSON.stringify(bad));
    assert.equal(parseShellCommand(bad), null, JSON.stringify(bad));
  }
  assert.deepEqual(parseRendererAction({ t: "setAutoKeep", convId: "c", on: true }), { t: "setAutoKeep", convId: "c", on: true });
  assert.deepEqual(parseRendererAction({ t: "setAutoKeep", convId: "c", on: false }), { t: "setAutoKeep", convId: "c", on: false });
  for (const bad of [{ t: "setAutoKeep", convId: "c" }, { t: "setAutoKeep", convId: "c", on: 1 }, { t: "setAutoKeep", on: true },
    { t: "setAutoKeep", convId: "x".repeat(LIMITS.id + 1), on: true }]) {
    assert.equal(parseRendererAction(bad), null, JSON.stringify(bad));
  }

  // Shell commands: no saveAttachment; a save is an open with purpose "save".
  for (const purpose of ["view", "save"]) {
    assert.deepEqual(parseShellCommand({ t: "openAttachment", msgId: "a.1", index: 2, purpose, seq: 3 }),
      { t: "openAttachment", msgId: "a.1", index: 2, purpose, seq: 3 });
  }
  // The request number: required, a safe integer >= 0, and nothing else beside it.
  for (const seq of [undefined, -1, 1.5, "3", null, Number.MAX_SAFE_INTEGER + 1]) {
    assert.equal(parseShellCommand({ t: "openAttachment", msgId: "a.1", index: 2, purpose: "view", ...(seq === undefined ? {} : { seq }) }), null, String(seq));
  }
  assert.equal(parseShellCommand({ t: "openAttachment", msgId: "a.1", index: 2, purpose: "view", seq: 3, x: 1 }), null);
  for (const t of ["keepAttachment", "unkeepAttachment"]) {
    assert.deepEqual(parseShellCommand({ t, msgId: "a.1", index: 3 }), { t, msgId: "a.1", index: 3 });
    assert.equal(parseShellCommand({ t, msgId: "a.1", index: 32 }), null);
  }
  assert.deepEqual(parseShellCommand({ t: "setAutoKeep", convId: "c", on: true }), { t: "setAutoKeep", convId: "c", on: true });
  for (const bad of [{ t: "saveAttachment", msgId: "a.1", index: 0 }, { t: "openAttachment", msgId: "a.1", index: 0 },
    { t: "openAttachment", msgId: "a.1", index: 0, purpose: "print" }, { t: "openAttachment", msgId: "a.1", index: 99, purpose: "view" },
    { t: "setAutoKeep", convId: "c", on: "yes" }]) {
    assert.equal(parseShellCommand(bad), null, JSON.stringify(bad));
  }
});

test("attachment_events_validate", () => {
  const bytes = new ArrayBuffer(4);
  const view = { t: "attachment", msgId: "a.1", index: 1, contentType: "image/png", bytes };
  // Worker -> shell carries the purpose; shell -> renderer does not.
  for (const purpose of ["view", "save"]) {
    const e = parseWorkerEvent({ ...view, purpose, seq: 5 });
    assert.deepEqual(e, { ...view, purpose, seq: 5 });
    assert.equal(e.bytes, bytes, "the buffer itself, not a copy");
    assert.equal(parseWorkerEvent({ ...view, purpose, seq: 5, x: 1 }), null, "nothing else");
    for (const seq of [-1, 1.5, "5", null]) assert.equal(parseWorkerEvent({ ...view, purpose, seq }), null, String(seq));
  }
  assert.equal(parseWorkerEvent(view), null, "the worker names the purpose");
  assert.equal(parseWorkerEvent({ ...view, purpose: "view" }), null, "and the request");
  const u = parseViewUpdate({ ...view, purpose: "save" });
  assert.deepEqual(u, view);
  assert.equal(u.bytes, bytes);
  assert.deepEqual(parseViewUpdate({ ...view, bytes: new ArrayBuffer(0) }), { ...view, bytes: new ArrayBuffer(0) });
  assert.deepEqual(parseViewUpdate({ ...view, contentType: "x".repeat(255) }).contentType.length, 255);

  for (const code of CODES) {
    const e = { t: "attachmentError", msgId: "a.1", index: 0, code };
    assert.deepEqual(parseWorkerEvent({ ...e, message: "m" }), e);
    assert.deepEqual(parseViewUpdate(e), e);
  }
  assert.deepEqual(parseWorkerEvent({ t: "keepCapReached", x: 1 }), { t: "keepCapReached" });
  assert.deepEqual(parseViewUpdate({ t: "keepCapReached" }), { t: "keepCapReached" });

  const notBuffers = [new Uint8Array(4), new DataView(new ArrayBuffer(4)), [1, 2], "AAAA", null, undefined, {},
    { byteLength: 4 }, Buffer.from("ab"), new SharedArrayBuffer(4), new Blob(["x"])];
  const bad = [
    // bytes not an ArrayBuffer
    ...notBuffers.map((b) => ({ ...view, purpose: "view", seq: 1, seq: 1, bytes: b })),
    // oversized
    { ...view, purpose: "view", seq: 1, bytes: new ArrayBuffer(MAX_ATTACHMENT_BYTES + 1) },
    { ...view, purpose: "view", seq: 1, contentType: "x".repeat(256) },
    { ...view, purpose: "view", seq: 1, msgId: "x".repeat(LIMITS.id + 1) },
    { ...view, purpose: "view", seq: 1, index: 32 },
    // junk
    { ...view, purpose: "view", seq: 1, msgId: "" }, { ...view, purpose: "view", seq: 1, contentType: 3 },
    { ...view, purpose: "view", seq: 1, index: -1 }, { ...view, purpose: "view", seq: 1, index: "1" },
    // unknown code
    ...["", "failed", "Gone", "gone ", "<b>x</b>", 1, null, ["gone"]].map((code) => ({ t: "attachmentError", msgId: "a.1", index: 0, code })),
    { t: "attachmentError", msgId: "a.1", code: "gone" }, { t: "attachmentError", index: 0, code: "gone" },
  ];
  for (const b of bad) {
    assert.equal(parseWorkerEvent(b), null, String(b.code ?? b.bytes?.constructor?.name ?? b.bytes));
    const { purpose: _p, seq: _s, ...v } = b;
    assert.equal(parseViewUpdate(v), null, String(b.code ?? b.bytes?.constructor?.name ?? b.bytes));
  }
  const inherited = Object.create({ bytes });
  Object.assign(inherited, { t: "attachment", msgId: "a.1", index: 0, contentType: "image/png" });
  assert.equal(parseViewUpdate(inherited), null, "an inherited buffer is not an own field");
  const fields = { t: "attachment", msgId: "a.1", index: 0, contentType: "image/png", purpose: "view", seq: 1 };
  const getter = Object.defineProperty({ ...fields }, "bytes", { get: () => bytes, enumerable: true });
  assert.equal(parseViewUpdate(getter), null, "a buffer behind a getter is not read");
  assert.equal(parseWorkerEvent(getter), null);
  const inheritedW = Object.assign(Object.create({ bytes }), fields);
  assert.equal(parseWorkerEvent(inheritedW), null, "an inherited buffer is not an own field");
  const proxied = new Proxy(new ArrayBuffer(4), {});
  assert.equal(parseViewUpdate({ ...fields, bytes: proxied }), null, "a Proxy is not an ArrayBuffer");
  assert.equal(parseWorkerEvent({ ...fields, bytes: proxied }), null);
  const fake = Object.create(ArrayBuffer.prototype);
  assert.equal(parseViewUpdate({ ...fields, bytes: fake }), null, "an ArrayBuffer-shaped object is not one");
  assert.ok(MAX_ATTACHMENT_BYTES === 100 * 1024 * 1024);
  const at = (n) => ({ ...fields, bytes: new ArrayBuffer(n) });
  assert.notEqual(parseWorkerEvent(at(60 * 1024 * 1024)), null, "60 MiB passes");
  assert.notEqual(parseViewUpdate(at(60 * 1024 * 1024)), null, "60 MiB passes");
  assert.notEqual(parseWorkerEvent(at(MAX_ATTACHMENT_BYTES)), null, "exactly 100 MiB passes");
  assert.equal(parseWorkerEvent(at(MAX_ATTACHMENT_BYTES + 1)), null, "100 MiB + 1 is rejected");
});

test("notify_messages_validate", () => {
  for (const on of [true, false]) {
    assert.deepEqual(parseShellCommand({ t: "setNotify", on }), { t: "setNotify", on });
    assert.deepEqual(parseWorkerEvent({ t: "notifySetting", on }), { t: "notifySetting", on });
  }
  const junk = ["true", "", 1, 0, null, undefined, ["on"], { on: true }];
  for (const v of junk) {
    assert.equal(parseShellCommand({ t: "setNotify", on: v }), null, String(v));
    assert.equal(parseWorkerEvent({ t: "notifySetting", on: v }), null, String(v));
  }
  // Missing, extra and inherited keys; accessors; the wrong direction.
  assert.equal(parseShellCommand({ t: "setNotify" }), null);
  assert.equal(parseWorkerEvent({ t: "notifySetting" }), null);
  assert.equal(parseShellCommand({ t: "setNotify", on: true, x: 1 }), null, "extra key");
  assert.equal(parseWorkerEvent({ t: "notifySetting", on: true, x: 1 }), null, "extra key");
  assert.equal(parseShellCommand({ t: "setNotify", on: true, setting: true }), null, "extra key");
  assert.equal(parseShellCommand(Object.assign(Object.create({ on: true }), { t: "setNotify" })), null, "inherited on");
  assert.equal(parseWorkerEvent(Object.assign(Object.create({ on: true }), { t: "notifySetting" })), null, "inherited on");
  assert.equal(parseShellCommand({ t: "setNotify", get on() { return true; } }), null, "accessor");
  assert.equal(parseWorkerEvent({ t: "notifySetting", get on() { return true; } }), null, "accessor");
  assert.equal(parseWorkerEvent({ t: "setNotify", on: true }), null, "a command is not an event");
  assert.equal(parseShellCommand({ t: "notifySetting", on: true }), null, "an event is not a command");
});

test("notify_view_messages_validate", () => {
  for (const on of [true, false]) {
    assert.deepEqual(parseRendererAction({ t: "setNotify", on }), { t: "setNotify", on });
    assert.deepEqual(parseViewUpdate({ t: "notifySetting", on }), { t: "notifySetting", on });
  }
  assert.deepEqual(parseViewUpdate({ t: "notifyBlocked" }), { t: "notifyBlocked" });
  assert.deepEqual(parseViewUpdate({ t: "notifyUnsupported" }), { t: "notifyUnsupported" });
  assert.equal(parseViewUpdate({ t: "notifyUnsupported", text: "x" }), null, "extra key");
  assert.equal(parseWorkerEvent({ t: "notifyUnsupported" }), null, "shell-issued only");
  assert.equal(parseRendererAction({ t: "notifyUnsupported" }), null);
  assert.deepEqual(parseViewUpdate({ t: "openChat", convId: "aci:1" }), { t: "openChat", convId: "aci:1" });
  for (const v of ["true", "", 1, 0, null, undefined, ["on"], { on: true }]) {
    assert.equal(parseRendererAction({ t: "setNotify", on: v }), null, String(v));
    assert.equal(parseViewUpdate({ t: "notifySetting", on: v }), null, String(v));
  }
  for (const v of ["", 1, null, undefined, ["c"], "x".repeat(LIMITS.id + 1)]) {
    assert.equal(parseViewUpdate({ t: "openChat", convId: v }), null, String(v));
  }
  // Missing, extra, inherited and accessor keys.
  assert.equal(parseRendererAction({ t: "setNotify" }), null);
  assert.equal(parseRendererAction({ t: "setNotify", on: true, x: 1 }), null, "extra key");
  assert.equal(parseViewUpdate({ t: "notifySetting", on: true, x: 1 }), null, "extra key");
  assert.equal(parseViewUpdate({ t: "notifyBlocked", text: "x" }), null, "extra key");
  assert.equal(parseViewUpdate({ t: "openChat", convId: "c", text: "x" }), null, "extra key");
  assert.equal(parseRendererAction(Object.assign(Object.create({ on: true }), { t: "setNotify" })), null, "inherited on");
  assert.equal(parseViewUpdate(Object.assign(Object.create({ convId: "c" }), { t: "openChat" })), null, "inherited convId");
  assert.equal(parseRendererAction({ t: "setNotify", get on() { return true; } }), null, "accessor");
  assert.equal(parseViewUpdate({ t: "openChat", get convId() { return "c"; } }), null, "accessor");
  // Shell-issued only: the worker cannot send them, the renderer cannot claim them.
  for (const u of [{ t: "notifyBlocked" }, { t: "openChat", convId: "c" }]) {
    assert.equal(parseWorkerEvent(u), null, u.t);
    assert.equal(parseRendererAction(u), null, u.t);
  }
  assert.equal(parseRendererAction({ t: "notifySetting", on: true }), null);
});

test("incoming_event_validates", () => {
  assert.deepEqual(parseWorkerEvent({ t: "incoming", convId: "aci:1" }), { t: "incoming", convId: "aci:1" });
  for (const v of ["", 1, null, undefined, ["c"], "x".repeat(LIMITS.id + 1)]) {
    assert.equal(parseWorkerEvent({ t: "incoming", convId: v }), null, String(v));
  }
  assert.equal(parseWorkerEvent({ t: "incoming" }), null);
  assert.equal(parseWorkerEvent({ t: "incoming", convId: "c", body: "hi" }), null, "extra key");
  assert.equal(parseWorkerEvent(Object.assign(Object.create({ convId: "c" }), { t: "incoming" })), null, "inherited");
  assert.equal(parseWorkerEvent({ t: "incoming", get convId() { return "c"; } }), null, "accessor");
  // Worker -> shell only: never a view update or a renderer action.
  assert.equal(parseViewUpdate({ t: "incoming", convId: "c" }), null);
  assert.equal(parseRendererAction({ t: "incoming", convId: "c" }), null);
});

test("theme_messages_validate", () => {
  const MODES = ["light", "dark"];
  const junk = ["system", "", "System", "DARK", "dark ", "auto", "<b>dark</b>", 1, null, undefined, ["dark"], { dark: true }];
  for (const mode of MODES) {
    assert.deepEqual(parseRendererAction({ t: "setTheme", mode, x: 1 }), { t: "setTheme", mode });
    assert.deepEqual(parseShellCommand({ t: "setTheme", mode, x: 1 }), { t: "setTheme", mode });
    assert.deepEqual(parseWorkerEvent({ t: "themeSetting", setting: mode, x: 1 }), { t: "themeSetting", setting: mode });
    assert.deepEqual(parseViewUpdate({ t: "theme", mode, setting: "system", x: 1 }), { t: "theme", mode });
  }
  for (const v of junk) {
    assert.equal(parseRendererAction({ t: "setTheme", mode: v }), null, String(v));
    assert.equal(parseShellCommand({ t: "setTheme", mode: v }), null, String(v));
    assert.equal(parseWorkerEvent({ t: "themeSetting", setting: v }), null, String(v));
    assert.equal(parseViewUpdate({ t: "theme", mode: v }), null, String(v));
  }
  assert.equal(parseRendererAction({ t: "setTheme" }), null);
  assert.equal(parseViewUpdate({ t: "theme" }), null);
  assert.equal(parseRendererAction(Object.assign(Object.create({ mode: "dark" }), { t: "setTheme" })), null, "inherited mode");
  assert.equal(parseViewUpdate(Object.assign(Object.create({ mode: "dark" }), { t: "theme" })), null, "inherited mode");
  // The worker reports the stored setting only; the shell alone issues "theme" view updates.
  assert.equal(parseWorkerEvent({ t: "theme", mode: "dark" }), null);
  assert.equal(parseViewUpdate({ t: "themeSetting", setting: "dark" }), null);
  assert.equal(parseRendererAction({ t: "theme", mode: "dark" }), null);
});

test("layout_update_is_validated_exactly", () => {
  assert.deepEqual(parseViewUpdate({ t: "layout", mode: "phone", touch: true }), { t: "layout", mode: "phone", touch: true });
  for (const mode of ["phone", "tablet"]) for (const touch of [true, false]) {
    assert.deepEqual(parseViewUpdate({ t: "layout", mode, touch }), { t: "layout", mode, touch });
  }
  assert.deepEqual(parseViewUpdate({ t: "layout", mode: "desktop", touch: false }), { t: "layout", mode: "desktop", touch: false });
  for (const bad of [{ t: "layout", mode: "watch", touch: false }, { t: "layout", mode: "phone" },
    { t: "layout", mode: "phone", touch: 1 }, { t: "layout", mode: "desktop", touch: true },
    { t: "layout", mode: "phone", touch: false, convId: "x" }, { t: "layout", touch: false },
    { t: "layout", mode: "Phone", touch: false }]) assert.equal(parseViewUpdate(bad), null, JSON.stringify(bad));
  assert.equal(parseViewUpdate(Object.assign(Object.create({ touch: true }), { t: "layout", mode: "phone" })), null, "inherited touch");
  // The shell alone issues it: no worker event or renderer action of that name.
  assert.equal(parseWorkerEvent({ t: "layout", mode: "phone", touch: true }), null);
  assert.equal(parseRendererAction({ t: "layout", mode: "phone", touch: true }), null);
});

test("close_conversation_carries_nothing", () => {
  assert.deepEqual(parseRendererAction({ t: "closeConversation" }), { t: "closeConversation" });
  assert.deepEqual(parseShellCommand({ t: "closeConversation" }), { t: "closeConversation" });
  for (const bad of [{ t: "closeConversation", id: "aci:1" }, { t: "closeConversation", convId: "aci:1" },
    { t: "closeConversation", x: 1 }]) {
    assert.equal(parseRendererAction(bad), null, JSON.stringify(bad));
    assert.equal(parseShellCommand(bad), null, JSON.stringify(bad));
  }
  // Not a worker event or a view update.
  assert.equal(parseWorkerEvent({ t: "closeConversation" }), null);
  assert.equal(parseViewUpdate({ t: "closeConversation" }), null);
});

// ---- history import, reset, read, cancel: strict shapes ----

const hp = (over = {}) => ({ t: "historyProgress", phase: "importing", done: 3, total: 5, detail: null, ...over });

test("history_progress_is_parsed_strictly", () => {
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    assert.deepEqual(parse(hp()), hp());
    for (const phase of ["waiting", "downloading", "verifying", "importing", "done", "failed"]) {
      assert.deepEqual(parse(hp({ phase })), hp({ phase }));
    }
    for (const detail of ["no_history", "relink", "expired", "unverified", "too_large", "partial"]) {
      assert.deepEqual(parse(hp({ phase: "failed", detail })), hp({ phase: "failed", detail }));
    }
    const missing = (k) => { const o = hp(); delete o[k]; return o; };
    for (const bad of [
      hp({ extra: 1 }), hp({ message: "free text" }), missing("phase"), missing("done"), missing("total"), missing("detail"),
      hp({ phase: "Done" }), hp({ phase: "stopped" }), hp({ detail: "other" }), hp({ detail: "" }), hp({ detail: "tooLarge" }), hp({ detail: "TOO_LARGE" }), hp({ detail: "Partial" }), hp({ detail: undefined }),
      hp({ done: -1 }), hp({ done: 1.5 }), hp({ total: "5" }), hp({ total: 2 ** 60 }),
    ]) assert.equal(parse(bad), null, JSON.stringify(bad));
    const sym = hp();
    sym[Symbol("x")] = 1;
    assert.equal(parse(sym), null, "symbol keys are extra fields too");
    const inherited = Object.create({ detail: null });
    Object.assign(inherited, { t: "historyProgress", phase: "done", done: 1, total: 1 });
    assert.equal(parse(inherited), null, "inherited fields do not count");
    const getter = { t: "historyProgress", phase: "done", done: 1, total: 1, get detail() { return null; } };
    assert.equal(parse(getter), null, "accessors are refused");
  }
});

test("message_removed_and_history_action_are_parsed_strictly", () => {
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    const mr = { t: "messageRemoved", convId: "aci:1", messageId: "a.1" };
    assert.deepEqual(parse(mr), mr);
    for (const bad of [{ ...mr, extra: 1 }, { t: "messageRemoved", convId: "aci:1" }, { t: "messageRemoved", messageId: "a.1" },
      { ...mr, messageId: "" }, { ...mr, convId: 5 }, { ...mr, messageId: "x".repeat(LIMITS.id + 1) }]) {
      assert.equal(parse(bad), null, JSON.stringify(bad));
    }
    for (const action of ["skip", "stop"]) {
      for (const ok of [true, false]) assert.deepEqual(parse({ t: "historyAction", action, ok }), { t: "historyAction", action, ok });
    }
    for (const bad of [{ t: "historyAction", action: "skip" }, { t: "historyAction", action: "skip", ok: 1 },
      { t: "historyAction", action: "reset", ok: true }, { t: "historyAction", action: "skip", ok: true, why: "x" }]) {
      assert.equal(parse(bad), null, JSON.stringify(bad));
    }
  }
});

test("history_halted_is_parsed_strictly", () => {
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    assert.deepEqual(parse({ t: "historyHalted" }), { t: "historyHalted" });
    const sym = { t: "historyHalted" };
    sym[Symbol("x")] = 1;
    const getter = { get t() { return "historyHalted"; } };
    for (const bad of [{ t: "historyHalted", why: "x" }, { t: "historyHalted", ok: true }, sym, getter]) {
      assert.equal(parse(bad), null, String(JSON.stringify(bad)));
    }
  }
  // Worker-to-renderer only: never a command or a renderer action.
  assert.equal(parseShellCommand({ t: "historyHalted" }), null);
  assert.equal(parseRendererAction({ t: "historyHalted" }), null);
});

test("core_history_status_is_parsed_strictly", () => {
  const p = (phase, over = {}) => ({ phase, done: 1, total: 2, detail: null, ...over });
  assert.deepEqual(parseCoreHistoryStatus({ running: false, progress: null }), { running: false, phase: null });
  for (const phase of ["waiting", "downloading", "verifying", "importing", "done", "failed"]) {
    assert.deepEqual(parseCoreHistoryStatus({ running: true, progress: p(phase) }), { running: true, phase });
  }
  assert.deepEqual(parseCoreHistoryStatus({ running: false, progress: p("failed", { detail: "too_large" }) }),
    { running: false, phase: "failed" });
  const sym = { running: false, progress: null };
  sym[Symbol("x")] = 1;
  const symInner = p("importing");
  symInner[Symbol("x")] = 1;
  const inherited = Object.create({ running: true });
  inherited.progress = null;
  const getter = { get running() { return true; }, progress: null };
  const innerGetter = { running: true, progress: { ...p("importing"), get done() { return 1; } } };
  const inheritedInner = Object.assign(Object.create({ detail: null }), { phase: "importing", done: 1, total: 2 });
  for (const bad of [
    null, "x", [], {}, { running: true }, { progress: null }, { running: 1, progress: null },
    { running: true, progress: null, extra: 1 }, { running: true, progress: "importing" },
    { running: true, progress: [] }, { running: true, progress: p("paused") },
    { running: true, progress: p("importing", { extra: 1 }) }, { running: true, progress: { phase: "importing", done: 1, total: 2 } },
    { running: true, progress: p("importing", { done: -1 }) }, { running: true, progress: p("importing", { done: "1" }) },
    { running: true, progress: p("failed", { detail: "boom" }) }, { running: true, progress: p("importing", { t: "historyProgress" }) },
    sym, { running: true, progress: symInner }, inherited, getter, innerGetter, { running: true, progress: inheritedInner },
  ]) assert.equal(parseCoreHistoryStatus(bad), null, String(JSON.stringify(bad)).slice(0, 100));
});

test("reset_outcome_is_a_worker_event_only", () => {
  assert.deepEqual(parseWorkerEvent({ t: "reset", ok: true }), { t: "reset", ok: true });
  assert.deepEqual(parseWorkerEvent({ t: "reset", ok: false }), { t: "reset", ok: false });
  for (const bad of [{ t: "reset" }, { t: "reset", ok: "yes" }, { t: "reset", ok: true, error: "x" }]) {
    assert.equal(parseWorkerEvent(bad), null, JSON.stringify(bad));
  }
  assert.equal(parseViewUpdate({ t: "reset", ok: true }), null);
  for (const n of ["reset", "resetFailed", "unlinked"]) assert.deepEqual(parseViewUpdate({ t: "notice", notice: n }), { t: "notice", notice: n });
});

test("new_attachment_codes_are_accepted", () => {
  for (const code of ["unavailable", "cancelled"]) {
    const e = { t: "attachmentError", msgId: "a.1", index: 0, code };
    assert.deepEqual(parseWorkerEvent(e), e);
    assert.deepEqual(parseViewUpdate(e), e);
  }
});

test("new_renderer_actions_are_strict", () => {
  for (const t of ["skipHistory", "stopHistory", "resetData"]) {
    assert.deepEqual(parseRendererAction({ t }), { t });
    assert.equal(parseRendererAction({ t, x: 1 }), null, t);
  }
  // The renderer never carries the confirmation text: the shell's dialog does.
  assert.equal(parseRendererAction({ t: "resetData", confirm: "RESET" }), null);
  assert.deepEqual(parseRendererAction({ t: "markRead", convId: "c" }), { t: "markRead", convId: "c" });
  for (const bad of [{ t: "markRead" }, { t: "markRead", convId: "" }, { t: "markRead", convId: "c", all: true },
    { t: "markRead", convId: "x".repeat(LIMITS.id + 1) }]) assert.equal(parseRendererAction(bad), null, JSON.stringify(bad));
  const ca = { t: "cancelAttachment", msgId: "a.1", index: 3 };
  assert.deepEqual(parseRendererAction(ca), ca);
  for (const bad of [{ ...ca, extra: 1 }, { t: "cancelAttachment", msgId: "a.1" }, { ...ca, index: LIMITS.attachments },
    { ...ca, index: -1 }, { ...ca, msgId: "" }]) assert.equal(parseRendererAction(bad), null, JSON.stringify(bad));
  assert.deepEqual(parseRendererAction({ t: "startLinking", withHistory: false }), { t: "startLinking", withHistory: false });
  assert.deepEqual(parseRendererAction({ t: "startLinking", deviceName: "d", withHistory: true }),
    { t: "startLinking", deviceName: "d", withHistory: true });
  assert.equal(parseRendererAction({ t: "startLinking", withHistory: "yes" }), null);
});

test("new_shell_commands_are_strict", () => {
  assert.deepEqual(parseShellCommand({ t: "resetData", confirm: "RESET" }), { t: "resetData", confirm: "RESET" });
  for (const bad of [{ t: "resetData" }, { t: "resetData", confirm: "reset" }, { t: "resetData", confirm: "RESET " },
    { t: "resetData", confirm: " RESET" }, { t: "resetData", confirm: "RESET", x: 1 }, { t: "resetData", confirm: ["RESET"] }]) {
    assert.equal(parseShellCommand(bad), null, JSON.stringify(bad));
  }
  for (const t of ["skipHistory", "stopHistory"]) {
    assert.deepEqual(parseShellCommand({ t }), { t });
    assert.equal(parseShellCommand({ t, x: 1 }), null);
  }
  assert.deepEqual(parseShellCommand({ t: "markRead", convId: "c" }), { t: "markRead", convId: "c" });
  assert.equal(parseShellCommand({ t: "markRead", convId: "c", x: 1 }), null);
  assert.deepEqual(parseShellCommand({ t: "cancelAttachment", msgId: "a.1", index: 0 }), { t: "cancelAttachment", msgId: "a.1", index: 0 });
  assert.equal(parseShellCommand({ t: "cancelAttachment", msgId: "a.1", index: 0, purpose: "view" }), null);
  assert.equal(parseShellCommand({ t: "startLinking", deviceName: "d", withHistory: 1 }), null);
});

test("start_linking_is_strict_too", () => {
  // Renderer action: both keys optional, nothing else.
  for (const ok of [{ t: "startLinking" }, { t: "startLinking", withHistory: true }, { t: "startLinking", deviceName: "d" },
    { t: "startLinking", deviceName: "d", withHistory: false }]) assert.deepEqual(parseRendererAction(ok), ok);
  for (const bad of [{ t: "startLinking", extra: 1 }, { t: "startLinking", deviceName: "d", withHistory: true, capabilities: "backup5" },
    { t: "startLinking", withHistory: true, [Symbol("x")]: 1 }]) assert.equal(parseRendererAction(bad), null, String(Object.keys(bad)));
  const getter = { t: "startLinking", get withHistory() { return true; } };
  assert.equal(parseRendererAction(getter), null, "accessor");
  // Shell command: both keys required, nothing else.
  assert.equal(parseShellCommand({ t: "startLinking", deviceName: "d", withHistory: true, historyDays: 45, extra: 1 }), null);
  assert.equal(parseShellCommand({ t: "startLinking", withHistory: true, historyDays: 45 }), null);
  assert.equal(parseShellCommand({ t: "startLinking", deviceName: "d" }), null);
});

const BAD_DAYS = [0, 1, 30, 44, 46, 90, 364, 366, 45.5, -45, "45", "7", NaN, Infinity, true, false, {}, [45], undefined];

test("start_linking_history_days_is_strict", () => {
  // Renderer action: optional, exactly 7 | 45 | 365 | null (null: everything).
  for (const historyDays of [7, 45, 365, null]) {
    const ok = { t: "startLinking", withHistory: true, historyDays };
    assert.deepEqual(parseRendererAction(ok), ok);
    const full = { t: "startLinking", deviceName: "d", withHistory: false, historyDays };
    assert.deepEqual(parseRendererAction(full), full);
  }
  assert.deepEqual(parseRendererAction({ t: "startLinking", historyDays: 7 }), { t: "startLinking", historyDays: 7 });
  for (const historyDays of BAD_DAYS) {
    assert.equal(parseRendererAction({ t: "startLinking", withHistory: true, historyDays }), null, String(historyDays));
  }
  assert.equal(parseRendererAction({ t: "startLinking", get historyDays() { return 45; } }), null, "accessor");
  assert.equal(parseRendererAction({ t: "startLinking", windowDays: 45 }), null, "only the historyDays name");
  // Shell command: required, same values.
  for (const historyDays of [7, 45, 365, null]) {
    const ok = { t: "startLinking", deviceName: "d", withHistory: true, historyDays };
    assert.deepEqual(parseShellCommand(ok), ok);
  }
  for (const historyDays of BAD_DAYS) {
    assert.equal(parseShellCommand({ t: "startLinking", deviceName: "d", withHistory: true, historyDays }), null, String(historyDays));
  }
  assert.equal(parseShellCommand({ t: "startLinking", deviceName: "d", withHistory: true, get historyDays() { return 45; } }), null);
});

test("history_progress_older_count_only_on_done_and_positive", () => {
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    for (const older of [1, 12345, Number.MAX_SAFE_INTEGER]) {
      assert.deepEqual(parse(hp({ phase: "done", older })), hp({ phase: "done", older }));
    }
    assert.deepEqual(parse(hp({ phase: "done" })), hp({ phase: "done" }), "absent: none skipped");
    for (const older of [0, -1, 1.5, "3", null, NaN, Number.MAX_SAFE_INTEGER + 1, true]) {
      assert.equal(parse(hp({ phase: "done", older })), null, String(older));
    }
    for (const phase of ["waiting", "downloading", "verifying", "importing", "failed"]) {
      assert.equal(parse(hp({ phase, older: 3 })), null, phase);
    }
    assert.equal(parse({ t: "historyProgress", phase: "done", done: 1, total: 1, detail: null, get older() { return 2; } }), null);
  }
  const p = (phase, over = {}) => ({ phase, done: 1, total: 2, detail: null, ...over });
  assert.deepEqual(parseCoreHistoryStatus({ running: false, progress: p("done", { older: 9 }) }), { running: false, phase: "done" });
  for (const bad of [p("done", { older: 0 }), p("done", { older: -1 }), p("done", { older: "9" }), p("importing", { older: 9 }),
    p("done", { older: 9, extra: 1 }), { ...p("done"), get older() { return 9; } }]) {
    assert.equal(parseCoreHistoryStatus({ running: false, progress: bad }), null, JSON.stringify(bad));
  }
});

test("core_history_imported_is_parsed_strictly", () => {
  const ok = { type: "historyImported", convIds: ["aci:1", "g:ab"] };
  assert.deepEqual(parseCoreHistoryImported(ok), ["aci:1", "g:ab"]);
  const many = Array.from({ length: LIMITS.messages }, (_, i) => "c" + i);
  assert.deepEqual(parseCoreHistoryImported({ type: "historyImported", convIds: many }), many);
  const sym = { ...ok };
  sym[Symbol("x")] = 1;
  const inherited = Object.create({ convIds: ["a"] });
  inherited.type = "historyImported";
  const getter = { type: "historyImported", get convIds() { return ["a"]; } };
  const sparse = { type: "historyImported", convIds: [, "a"] };
  for (const bad of [
    null, "historyImported", [], {}, { type: "historyImported" }, { convIds: ["a"] },
    { type: "conversationUpdated", convIds: ["a"] }, { ...ok, extra: 1 },
    { type: "historyImported", convIds: "aci:1" }, { type: "historyImported", convIds: [] },
    { type: "historyImported", convIds: [1] }, { type: "historyImported", convIds: [""] },
    { type: "historyImported", convIds: ["x".repeat(LIMITS.id + 1)] },
    { type: "historyImported", convIds: [...many, "one more"] },
    { type: "historyImported", convIds: [null] }, sym, inherited, getter, sparse,
  ]) assert.equal(parseCoreHistoryImported(bad), null, String(JSON.stringify(bad)).slice(0, 80));
});

// ---- media picker ----

const days = (n, f = (i) => ({ daysBack: i + 1, count: i, bytes: i * 100 })) => Array.from({ length: n }, (_, i) => f(i));
const backlog = (over = {}) => ({ t: "mediaBacklog", status: "ready", days: days(45), remainingCapBytes: 1000, maxDays: 45, ...over });
const withSym = (o) => { const c = { ...o }; c[Symbol("x")] = 1; return c; };

test("media_backlog_update_is_parsed_strictly", () => {
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    assert.deepEqual(parse(backlog()), backlog());
    assert.deepEqual(parse(backlog({ days: days(3), maxDays: 3 })), backlog({ days: days(3), maxDays: 3 }));
    for (const status of ["waiting", "failed"]) assert.deepEqual(parse({ t: "mediaBacklog", status }), { t: "mediaBacklog", status });
    const getterRow = days(2);
    Object.defineProperty(getterRow[1], "bytes", { get: () => 5, enumerable: true });
    const holey = days(2);
    delete holey[1];
    for (const bad of [
      { t: "mediaBacklog" }, { t: "mediaBacklog", status: "waitingForServerTime" }, { t: "mediaBacklog", status: "waiting", days: [] },
      backlog({ extra: 1 }), backlog({ maxDays: 46, days: days(46) }), backlog({ maxDays: 0, days: [] }),
      backlog({ maxDays: 44 }), backlog({ days: days(44) }), backlog({ maxDays: "45" }),
      backlog({ remainingCapBytes: -1 }), backlog({ remainingCapBytes: 2 ** 53 }), backlog({ remainingCapBytes: 1.5 }),
      backlog({ days: days(45, (i) => ({ daysBack: 45 - i, count: 0, bytes: 0 })) }), // out of order
      backlog({ days: days(45, (i) => ({ daysBack: i, count: 0, bytes: 0 })) }), // starts at 0
      backlog({ days: days(45, (i) => ({ daysBack: i + 1, count: -1, bytes: 0 })) }),
      backlog({ days: days(45, (i) => ({ daysBack: i + 1, count: 0, bytes: Number.MAX_SAFE_INTEGER + 2 })) }),
      backlog({ days: days(45, (i) => ({ daysBack: i + 1, count: 0, bytes: 0, msgId: "a.1" })) }), // no attachment metadata
      backlog({ days: days(45, (i) => ({ daysBack: i + 1, count: 0 })) }),
      backlog({ days: days(2), maxDays: 2, damaged: 0 }),
      backlog({ days: getterRow, maxDays: 2 }), backlog({ days: holey, maxDays: 2 }), backlog({ days: "x" }),
      withSym(backlog()), withSym({ t: "mediaBacklog", status: "waiting" }),
    ]) assert.equal(parse(bad), null, String(JSON.stringify(bad)).slice(0, 120));
  }
  assert.equal(parseShellCommand(backlog()), null);
});

test("media_load_events_are_parsed_strictly", () => {
  const p = { t: "mediaLoadProgress", done: 1, total: 2, bytesDone: 3, bytesTotal: 4, failed: 1 };
  const done = { t: "mediaLoadDone", kept: 7, failed: 2 };
  const bf = { t: "mediaBackfill", done: 1, total: 3 };
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    assert.deepEqual(parse(p), p);
    assert.deepEqual(parse({ ...p, done: 2 }), { ...p, done: 2 });
    assert.deepEqual(parse(done), done);
    assert.deepEqual(parse(bf), bf);
    for (const state of ["started", "alreadyRunning", "nothingToLoad", "waiting", "failed", "unreadable", "stopped", "stopFailed"]) {
      assert.deepEqual(parse({ t: "mediaLoadState", state }), { t: "mediaLoadState", state });
    }
    for (const bad of [
      { ...p, extra: 1 }, { ...p, done: 3 }, { ...p, failed: -1 }, { ...p, bytesDone: "3" }, { ...p, total: 1.5 },
      { t: "mediaLoadProgress", done: 1, total: 2, bytesDone: 3, bytesTotal: 4 }, withSym(p),
      { ...done, extra: 1 }, { t: "mediaLoadDone", kept: 1 }, { ...done, kept: -1 }, withSym(done),
      { ...bf, messagesDone: 1 }, { t: "mediaBackfill", done: 1 }, { ...bf, total: null },
      { t: "mediaLoadState", state: "running" }, { t: "mediaLoadState", state: "stopped", ok: true }, { t: "mediaLoadState" },
    ]) assert.equal(parse(bad), null, JSON.stringify(bad));
  }
  for (const e of [p, done, bf, { t: "mediaLoadState", state: "stopped" }]) {
    assert.equal(parseShellCommand(e), null);
    assert.equal(parseRendererAction(e), null);
  }
});

test("media_actions_and_commands_are_strict", () => {
  for (const parse of [parseRendererAction, parseShellCommand]) {
    for (const t of ["mediaBacklog", "stopMediaLoad"]) {
      assert.deepEqual(parse({ t }), { t });
      assert.equal(parse({ t, x: 1 }), null, t);
      assert.equal(parse(withSym({ t })), null, t);
    }
    for (const [d, b] of [[1, 0], [45, 0], [12, 2 ** 30], [45, Number.MAX_SAFE_INTEGER]]) {
      assert.deepEqual(parse({ t: "loadMedia", days: d, maxBytes: b }), { t: "loadMedia", days: d, maxBytes: b });
    }
    for (const bad of [
      { t: "loadMedia" }, { t: "loadMedia", days: 1 }, { t: "loadMedia", maxBytes: 1 },
      { t: "loadMedia", days: 0, maxBytes: 1 }, { t: "loadMedia", days: 46, maxBytes: 1 }, { t: "loadMedia", days: 1.5, maxBytes: 1 },
      { t: "loadMedia", days: 2 ** 32 + 1, maxBytes: 1 }, { t: "loadMedia", days: "3", maxBytes: 1 },
      { t: "loadMedia", days: 3, maxBytes: -1 }, { t: "loadMedia", days: 3, maxBytes: 0.5 }, { t: "loadMedia", days: 3, maxBytes: Infinity },
      { t: "loadMedia", days: 3, maxBytes: NaN }, { t: "loadMedia", days: 3, maxBytes: 2 ** 53 },
      { t: "loadMedia", days: 3, maxBytes: 1, convId: "c" }, withSym({ t: "loadMedia", days: 3, maxBytes: 1 }),
      { t: "loadMedia", get days() { return 3; }, maxBytes: 1 },
    ]) assert.equal(parse(bad), null, JSON.stringify(bad));
  }
  assert.equal(LIMITS.mediaDays, 45);
});

test("core_media_answers_are_parsed_strictly", () => {
  const ready = { status: "ready", days: days(45), remainingCapBytes: 1000, maxDays: 45, damaged: 2 };
  // The damaged count stays in the worker.
  assert.deepEqual(parseCoreMediaBacklog(ready), backlog());
  assert.deepEqual(parseCoreMediaBacklog({ status: "waitingForServerTime" }), { t: "mediaBacklog", status: "waiting" });
  for (const bad of [
    null, "x", [], {}, { status: "waiting" }, { status: "waitingForServerTime", extra: 1 }, { status: "ready" },
    { ...ready, extra: 1 }, { ...ready, damaged: undefined }, (() => { const r = { ...ready }; delete r.damaged; return r; })(),
    { ...ready, damaged: -1 }, { ...ready, maxDays: 44 }, { ...ready, days: days(45, (i) => ({ daysBack: i + 1, count: 0, bytes: -1 })) },
    { ...ready, t: "mediaBacklog" }, withSym(ready), withSym({ status: "waitingForServerTime" }),
  ]) assert.equal(parseCoreMediaBacklog(bad), null, String(JSON.stringify(bad)).slice(0, 100));

  assert.equal(parseCoreLoadAnswer({ status: "started", total: 2, bytesTotal: 300 }), "started");
  assert.equal(parseCoreLoadAnswer({ status: "alreadyRunning" }), "alreadyRunning");
  assert.equal(parseCoreLoadAnswer({ status: "nothingToLoad" }), "nothingToLoad");
  assert.equal(parseCoreLoadAnswer({ status: "waitingForServerTime" }), "waiting");
  for (const bad of [
    null, {}, { status: "started" }, { status: "started", total: 2 }, { status: "started", total: -1, bytesTotal: 0 },
    { status: "started", total: 1, bytesTotal: 1, x: 1 }, { status: "alreadyRunning", total: 1 }, { status: "waiting" },
    { status: "failed" }, { status: "stopped" }, withSym({ status: "nothingToLoad" }),
  ]) assert.equal(parseCoreLoadAnswer(bad), null, JSON.stringify(bad));

  const st = { done: 1, total: 2, bytesDone: 3, bytesTotal: 4, failed: 0 };
  assert.equal(parseCoreMediaLoadStatus(null), "none");
  assert.deepEqual(parseCoreMediaLoadStatus(st), { t: "mediaLoadProgress", ...st });
  for (const bad of [
    undefined, "null", [], {}, { ...st, extra: 1 }, { ...st, done: 3 }, { ...st, t: "mediaLoadProgress" },
    { done: 1, total: 2, bytesDone: 3, bytesTotal: 4 }, { ...st, failed: "0" }, withSym(st),
    Object.assign(Object.create({ failed: 0 }), { done: 1, total: 2, bytesDone: 3, bytesTotal: 4 }),
  ]) assert.equal(parseCoreMediaLoadStatus(bad), null, JSON.stringify(bad));
});

test("refresh_group_validates_at_every_hop", () => {
  assert.deepEqual(parseRendererAction({ t: "refreshGroup", convId: "g:abc" }), { t: "refreshGroup", convId: "g:abc" });
  assert.deepEqual(parseShellCommand({ t: "refreshGroup", convId: "g:abc" }), { t: "refreshGroup", convId: "g:abc" });
  for (const bad of [{ t: "refreshGroup" }, { t: "refreshGroup", convId: "" }, { t: "refreshGroup", convId: 1 },
    { t: "refreshGroup", convId: "g:abc", reason: "opened" }, { t: "refreshGroup", convId: "x".repeat(LIMITS.id + 1) }]) {
    assert.equal(parseRendererAction(bad), null, JSON.stringify(bad));
    assert.equal(parseShellCommand(bad), null, JSON.stringify(bad));
  }
});

// ---- group sending (step 3) ----

const gconv = { id: "g:abc", kind: "group", title: "Team", lastTs: 5, unread: 0, autoKeep: false, sendState: "ok" };
const out = { id: "me.5", convId: "g:abc", sender: "me", ts: 5, body: "hi", outgoing: true, status: "sent", attachments: [] };
const convs = (items) => ({ t: "conversations", items });
const gmsgs = (items) => ({ t: "messages", convId: "g:abc", items, append: true });

test("conversations_are_strict_with_a_send_state_for_groups_only", () => {
  for (const s of ["ok", "loading", "unavailable", "not-member", "admins-only", "pending", "ended"]) {
    const c = { ...gconv, sendState: s };
    assert.deepEqual(parseWorkerEvent(convs([c])), convs([c]));
    assert.deepEqual(parseViewUpdate(convs([c])), convs([c]));
  }
  assert.deepEqual(parseViewUpdate(convs([conv])), convs([conv]));
  // The core's timer is accepted and dropped.
  assert.deepEqual(parseWorkerEvent(convs([{ ...gconv, expireTimerS: 60 }])), convs([gconv]));
  assert.deepEqual(parseWorkerEvent(convs([{ ...conv, expireTimerS: null }])), convs([conv]));
  const { sendState: _s, ...noState } = gconv;
  for (const bad of [
    noState, { ...gconv, sendState: "OK" }, { ...gconv, sendState: "admins only" }, { ...gconv, sendState: null },
    { ...conv, sendState: "ok" }, { ...gconv, members: ["x"] }, { ...conv, extra: 1 }, { ...gconv, expireTimerS: "60" },
    Object.assign(Object.create({ sendState: "ok" }), noState),
  ]) {
    assert.equal(parseWorkerEvent(convs([bad])), null, JSON.stringify(bad));
    assert.equal(parseViewUpdate(convs([bad])), null, JSON.stringify(bad));
  }
});

test("messages_are_strict_and_carry_not_delivered_names_only", () => {
  const nd = { ...out, notDelivered: 2, notDeliveredNames: ["Bea", "Unknown member"] };
  assert.deepEqual(parseWorkerEvent(gmsgs([nd])), gmsgs([nd]));
  assert.deepEqual(parseViewUpdate(gmsgs([nd])), gmsgs([nd]));
  assert.deepEqual(parseViewUpdate(gmsgs([out])), gmsgs([out]));
  // More than the cap: exactly LIMITS.notDeliveredNames names, the rest is the count.
  const many = { ...out, notDelivered: 57, notDeliveredNames: Array.from({ length: LIMITS.notDeliveredNames }, () => "Unknown member") };
  assert.deepEqual(parseViewUpdate(gmsgs([many])), gmsgs([many]));
  for (const bad of [
    { ...out, notDelivered: 2 }, { ...out, notDeliveredNames: ["a"] }, { ...out, notDelivered: 0, notDeliveredNames: [] },
    { ...out, notDelivered: 2, notDeliveredNames: ["a"] }, { ...out, notDelivered: 1, notDeliveredNames: ["a", "b"] },
    { ...out, notDelivered: 1, notDeliveredNames: [""] }, { ...out, notDelivered: 1, notDeliveredNames: [1] },
    { ...out, notDelivered: 1, notDeliveredNames: ["x".repeat(LIMITS.memberName + 1)] },
    { ...out, notDelivered: 1.5, notDeliveredNames: ["a"] }, { ...out, notDelivered: "1", notDeliveredNames: ["a"] },
    { ...out, notDelivered: LIMITS.notDelivered + 1, notDeliveredNames: many.notDeliveredNames },
    { ...many, notDeliveredNames: [...many.notDeliveredNames, "one more"] },
    { ...out, outgoing: false, notDelivered: 1, notDeliveredNames: ["a"] },
    { ...out, notDeliveredIds: ["11111111-2222-4333-8444-555555555555"] }, { ...out, extra: 1 },
  ]) {
    assert.equal(parseWorkerEvent(gmsgs([bad])), null, JSON.stringify(bad));
    assert.equal(parseViewUpdate(gmsgs([bad])), null, JSON.stringify(bad));
  }
});

test("retry_group_send_and_retry_done_validate_at_every_hop", () => {
  const a = { t: "retryGroupSend", convId: "g:abc", messageId: "me.5" };
  assert.deepEqual(parseRendererAction(a), a);
  assert.deepEqual(parseShellCommand(a), a);
  const d = { t: "retryDone", convId: "g:abc", messageId: "me.5" };
  assert.deepEqual(parseWorkerEvent(d), d);
  assert.deepEqual(parseViewUpdate(d), d);
  for (const t of ["retryGroupSend", "retryDone"]) {
    for (const bad of [{ t }, { t, convId: "g:abc" }, { t, messageId: "me.5" }, { t, convId: "g:abc", messageId: "" },
      { t, convId: 1, messageId: "me.5" }, { t, convId: "g:abc", messageId: "me.5", extra: 1 },
      { t, convId: "g:abc", messageId: "x".repeat(LIMITS.id + 1) }]) {
      for (const p of [parseRendererAction, parseShellCommand, parseWorkerEvent, parseViewUpdate]) {
        assert.equal(p(bad), null, `${p.name} ${JSON.stringify(bad)}`);
      }
    }
  }
  // Commands never come back as events and vice versa.
  assert.equal(parseWorkerEvent(a), null);
  assert.equal(parseShellCommand(d), null);
});

test("send_refusal_error_codes_cross_with_an_empty_message", () => {
  for (const code of ["not-member", "admins-only", "pending", "ended"]) {
    const e = { t: "error", where: "send", code, message: "" };
    assert.deepEqual(parseWorkerEvent(e), e);
    assert.deepEqual(parseViewUpdate(e), e);
  }
  assert.equal(parseViewUpdate({ t: "error", where: "send", code: "not a member", message: "" }), null);
});

test("error_updates_are_strict_and_refusals_only_for_sends", () => {
  const ok = { t: "error", where: "core", code: "failed", message: "x" };
  assert.deepEqual(parseViewUpdate(ok), ok);
  assert.deepEqual(parseWorkerEvent(ok), ok);
  for (const bad of [
    { ...ok, extra: 1 }, { t: "error", where: "core", code: "failed" },
    { t: "error", where: "core", code: "not-member", message: "" },
    { t: "error", where: "link", code: "ended", message: "" },
    { t: "error", where: "send", code: "pending", message: "not empty" },
    Object.assign(Object.create({ message: "" }), { t: "error", where: "send", code: "ended" }),
  ]) {
    assert.equal(parseViewUpdate(bad), null, JSON.stringify(bad));
    assert.equal(parseWorkerEvent(bad), null, JSON.stringify(bad));
  }
});

// ---- Attachment sends ----

const sendAtt = (over = {}) => ({
  t: "sendAttachment", convId: "aci:1", bytes: new ArrayBuffer(8), fileName: "a.pdf", width: 0, height: 0,
  caption: null, retryOf: null, ...over,
});

test("send_attachment_command_is_strict", async () => {
  const { MAX_SEND_ATTACHMENT_BYTES } = await import("../build/protocol.js");
  // The largest file whose encrypted size fits the 100 MiB upload cap.
  assert.equal(MAX_SEND_ATTACHMENT_BYTES, 102_224_512);
  const ok = sendAtt();
  const p = parseShellCommand(ok);
  assert.deepEqual(Object.keys(p).sort(), ["bytes", "caption", "convId", "fileName", "height", "retryOf", "t", "width"]);
  assert.equal(p.bytes, ok.bytes, "the same buffer (transferred, never copied)");
  for (const good of [
    sendAtt({ fileName: null, caption: "hi", retryOf: "me.5", width: 65535, height: 1 }),
    sendAtt({ fileName: "é".repeat(127) }), // 254 UTF-8 bytes
    sendAtt({ fileName: "x".repeat(255) }),
    sendAtt({ caption: "x".repeat(LIMITS.sendText) }),
    sendAtt({ bytes: new ArrayBuffer(1) }),
  ]) assert.ok(parseShellCommand(good), JSON.stringify({ ...good, bytes: good.bytes.byteLength }));
  const big = new ArrayBuffer(MAX_SEND_ATTACHMENT_BYTES + 1);
  const max = new ArrayBuffer(MAX_SEND_ATTACHMENT_BYTES);
  assert.ok(parseShellCommand(sendAtt({ bytes: max })), "the cap itself");
  const noKey = (k) => { const o = sendAtt(); delete o[k]; return o; };
  for (const [why, bad] of [
    ["oversized buffer", sendAtt({ bytes: big })],
    ["empty buffer", sendAtt({ bytes: new ArrayBuffer(0) })],
    ["typed array, not ArrayBuffer", sendAtt({ bytes: new Uint8Array(8) })],
    ["view", sendAtt({ bytes: new DataView(new ArrayBuffer(8)) })],
    ["plain object", sendAtt({ bytes: { byteLength: 8 } })],
    ["array", sendAtt({ bytes: [1, 2] })],
    ["shared buffer", sendAtt({ bytes: new SharedArrayBuffer(8) })],
    ["extra key", sendAtt({ contentType: "image/png" })],
    ["fractional width", sendAtt({ width: 1.5 })],
    ["fractional height", sendAtt({ height: 0.1 })],
    ["negative width", sendAtt({ width: -1 })],
    ["width too big", sendAtt({ width: 65536 })],
    ["NaN height", sendAtt({ height: NaN })],
    ["string width", sendAtt({ width: "1" })],
    ["file name too long", sendAtt({ fileName: "x".repeat(256) })],
    ["file name too long in UTF-8", sendAtt({ fileName: "é".repeat(128) })],
    ["empty file name", sendAtt({ fileName: "" })],
    ["file name not a string", sendAtt({ fileName: 1 })],
    ["caption too long", sendAtt({ caption: "x".repeat(LIMITS.sendText + 1) })],
    ["empty caption", sendAtt({ caption: "" })],
    ["bad retryOf", sendAtt({ retryOf: "" })],
    ["retryOf too long", sendAtt({ retryOf: "x".repeat(LIMITS.id + 1) })],
    ["no convId", sendAtt({ convId: "" })],
    ["missing fileName", noKey("fileName")],
    ["missing caption", noKey("caption")],
    ["missing retryOf", noKey("retryOf")],
    ["missing width", noKey("width")],
  ]) assert.equal(parseShellCommand(bad), null, why);
  // An accessor is never read.
  const sneaky = sendAtt();
  Object.defineProperty(sneaky, "width", { get: () => 1, enumerable: true });
  assert.equal(parseShellCommand(sneaky), null);
});

test("cancel_attachment_send_command_is_strict", () => {
  assert.deepEqual(parseShellCommand({ t: "cancelAttachmentSend", convId: "c" }), { t: "cancelAttachmentSend", convId: "c" });
  for (const bad of [{ t: "cancelAttachmentSend" }, { t: "cancelAttachmentSend", convId: "" },
    { t: "cancelAttachmentSend", convId: "c", index: 0 }, { t: "cancelAttachmentSend", convId: 1 }]) {
    assert.equal(parseShellCommand(bad), null, JSON.stringify(bad));
  }
  // The download cancel keeps its own shape.
  assert.equal(parseShellCommand({ t: "cancelAttachment", convId: "c" }), null);
});

test("renderer_send_attachment_action_is_strict", async () => {
  const { MAX_SEND_ATTACHMENT_BYTES } = await import("../build/protocol.js");
  const ok = sendAtt({ caption: "hi", retryOf: "me.5", width: 640, height: 480 });
  const p = parseRendererAction(ok);
  assert.deepEqual(Object.keys(p).sort(), ["bytes", "caption", "convId", "fileName", "height", "retryOf", "t", "width"]);
  assert.equal(p.bytes, ok.bytes, "the same buffer (transferred, never copied)");
  assert.deepEqual({ ...p, bytes: null }, { ...ok, bytes: null });
  for (const good of [
    sendAtt({ fileName: null }), sendAtt({ fileName: "x".repeat(255) }), sendAtt({ caption: "x".repeat(LIMITS.sendText) }),
    sendAtt({ bytes: new ArrayBuffer(1) }), sendAtt({ bytes: new ArrayBuffer(MAX_SEND_ATTACHMENT_BYTES) }),
    sendAtt({ width: 65535, height: 65535 }),
  ]) assert.ok(parseRendererAction(good), JSON.stringify({ ...good, bytes: good.bytes.byteLength }));
  const getterBytes = sendAtt();
  Object.defineProperty(getterBytes, "bytes", { get: () => new ArrayBuffer(8), enumerable: true });
  const inherited = Object.assign(Object.create({ caption: null }), sendAtt());
  delete inherited.caption;
  const noKey = (k) => { const o = sendAtt(); delete o[k]; return o; };
  for (const [why, bad] of [
    ["typed array", sendAtt({ bytes: new Uint8Array(8) })],
    ["DataView", sendAtt({ bytes: new DataView(new ArrayBuffer(8)) })],
    ["SharedArrayBuffer", sendAtt({ bytes: new SharedArrayBuffer(8) })],
    ["plain object", sendAtt({ bytes: { byteLength: 8 } })],
    ["0 bytes", sendAtt({ bytes: new ArrayBuffer(0) })],
    ["over the cap", sendAtt({ bytes: new ArrayBuffer(MAX_SEND_ATTACHMENT_BYTES + 1) })],
    ["extra key", sendAtt({ contentType: "image/png" })],
    ["getter-only bytes", getterBytes],
    ["fractional width", sendAtt({ width: 1.5 })],
    ["negative width", sendAtt({ width: -1 })],
    ["width out of range", sendAtt({ width: 65536 })],
    ["height out of range", sendAtt({ height: 65536 })],
    ["file name over 255 UTF-8 bytes", sendAtt({ fileName: "é".repeat(128) })],
    ["file name over 255 chars", sendAtt({ fileName: "x".repeat(256) })],
    ["empty file name", sendAtt({ fileName: "" })],
    ["caption over LIMITS.sendText", sendAtt({ caption: "x".repeat(LIMITS.sendText + 1) })],
    ["empty caption", sendAtt({ caption: "" })],
    ["empty retryOf", sendAtt({ retryOf: "" })],
    ["retryOf too long", sendAtt({ retryOf: "x".repeat(LIMITS.id + 1) })],
    ["no convId", sendAtt({ convId: "" })],
    ["convId too long", sendAtt({ convId: "x".repeat(LIMITS.id + 1) })],
    ["inherited caption", inherited],
    ["missing retryOf", noKey("retryOf")],
  ]) assert.equal(parseRendererAction(bad), null, why);
  // A wholly inherited message is nothing.
  assert.equal(parseRendererAction(Object.create(sendAtt())), null);
});

test("renderer_cancel_and_remove_actions_are_strict", () => {
  assert.deepEqual(parseRendererAction({ t: "cancelAttachmentSend", convId: "c" }), { t: "cancelAttachmentSend", convId: "c" });
  for (const bad of [{ t: "cancelAttachmentSend" }, { t: "cancelAttachmentSend", convId: "" },
    { t: "cancelAttachmentSend", convId: "c", index: 0 }, { t: "cancelAttachmentSend", convId: 1 },
    { t: "cancelAttachmentSend", convId: "x".repeat(LIMITS.id + 1) }, Object.create({ t: "cancelAttachmentSend", convId: "c" })]) {
    assert.equal(parseRendererAction(bad), null, JSON.stringify(bad));
  }
  const rm = { t: "removeFailedMessage", convId: "c", messageId: "me.5" };
  for (const parse of [parseRendererAction, parseShellCommand]) {
    assert.deepEqual(parse(rm), rm);
    const getter = { t: "removeFailedMessage", convId: "c" };
    Object.defineProperty(getter, "messageId", { get: () => "me.5", enumerable: true });
    for (const bad of [{ ...rm, x: 1 }, { ...rm, messageId: "" }, { ...rm, convId: "" }, { t: "removeFailedMessage", convId: "c" },
      { ...rm, messageId: 5 }, { ...rm, messageId: "x".repeat(LIMITS.id + 1) }, getter, Object.create(rm)]) {
      assert.equal(parse(bad), null, JSON.stringify(bad));
    }
  }
  // Not a worker event or a view update.
  assert.equal(parseWorkerEvent(rm), null);
  assert.equal(parseViewUpdate(rm), null);
});

test("attachment_send_started_event_is_strict_and_forwarded", () => {
  const ev = { t: "attachmentSendStarted", convId: "aci:1", messageId: "me.9" };
  assert.deepEqual(parseWorkerEvent(ev), ev);
  assert.deepEqual(parseViewUpdate(ev), ev);
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    for (const bad of [{ ...ev, x: 1 }, { ...ev, messageId: "" }, { ...ev, convId: "" }, { t: "attachmentSendStarted", convId: "c" },
      { ...ev, messageId: 9 }, { ...ev, messageId: "x".repeat(LIMITS.id + 1) }, Object.create(ev)]) {
      assert.equal(parse(bad), null, JSON.stringify(bad));
    }
  }
});

test("send_events_reach_the_renderer_with_exactly_their_fields", async () => {
  const { ATTACHMENT_SEND_ERRORS } = await import("../build/protocol.js");
  const evs = [
    { t: "attachmentSendStarted", convId: "aci:1", messageId: "me.9" },
    { t: "attachmentProgress", convId: "aci:1", sent: 10, total: 100 },
    { t: "attachmentSendDone", convId: "aci:1", notSaved: true },
    ...ATTACHMENT_SEND_ERRORS.map((error) => ({ t: "attachmentSendFailed", convId: "aci:1", error, notSaved: false })),
  ];
  for (const ev of evs) assert.deepEqual(parseViewUpdate(ev), ev, ev.t);
  for (const bad of [
    { t: "attachmentSendFailed", convId: "aci:1", error: "upload: https://cdn2.signal.org/x", notSaved: false },
    { t: "attachmentSendFailed", convId: "aci:1", error: "Network", notSaved: false },
    { t: "attachmentSendFailed", convId: "aci:1", error: "network", notSaved: false, message: "x" },
    { t: "attachmentProgress", convId: "aci:1", sent: 101, total: 100 },
    { t: "attachmentSendDone", convId: "aci:1", notSaved: false, persistError: "disk" },
  ]) assert.equal(parseViewUpdate(bad), null, JSON.stringify(bad));
});

test("attachment_progress_event_is_strict_and_forwarded", () => {
  const ev = { t: "attachmentProgress", convId: "aci:1", sent: 10, total: 100 };
  assert.deepEqual(parseWorkerEvent(ev), ev);
  assert.deepEqual(parseWorkerEvent({ ...ev, sent: 100 }), { ...ev, sent: 100 });
  for (const bad of [{ ...ev, x: 1 }, { ...ev, sent: 101 }, { ...ev, sent: -1 }, { ...ev, sent: 1.5 }, { ...ev, total: 0 },
    { ...ev, total: 100 * 1024 * 1024 + 1 }, { ...ev, convId: "" }, { t: "attachmentProgress", convId: "c", sent: 1 }]) {
    assert.equal(parseWorkerEvent(bad), null, JSON.stringify(bad));
  }
  // Forwarded to the renderer with exactly these fields.
  assert.deepEqual(parseViewUpdate(ev), ev);
});

test("message_not_kept_accepts_exactly_its_two_reasons", () => {
  const out = { ...msg, outgoing: true, status: "sent", attachments: [att] };
  for (const reason of ["full", "noCopy"]) {
    assert.deepEqual(parseWorkerEvent(messages([{ ...out, notKept: reason }])).items[0].notKept, reason);
  }
  assert.equal(Object.hasOwn(parseWorkerEvent(messages([out])).items[0], "notKept"), false);
  for (const bad of ["", "nocopy", "Full", "none", null, 1, true]) {
    assert.equal(parseWorkerEvent(messages([{ ...out, notKept: bad }])), null, String(bad));
  }
  // Only on our own messages.
  assert.equal(parseWorkerEvent(messages([{ ...msg, attachments: [att], notKept: "full" }])), null);
});

test("attachment_send_done_and_failed_events_are_strict_and_forwarded", async () => {
  const { ATTACHMENT_SEND_ERRORS } = await import("../build/protocol.js");
  const done = { t: "attachmentSendDone", convId: "aci:1", notSaved: false };
  assert.deepEqual(parseWorkerEvent(done), done);
  assert.deepEqual(parseWorkerEvent({ ...done, notSaved: true }), { ...done, notSaved: true });
  for (const bad of [{ ...done, x: 1 }, { t: "attachmentSendDone" }, { ...done, convId: "" }, { ...done, convId: 1 },
    { t: "attachmentSendDone", convId: "aci:1" }, { ...done, notSaved: "disk full" }, { ...done, notSaved: 1 },
    { ...done, persistError: "x" }]) {
    assert.equal(parseWorkerEvent(bad), null, JSON.stringify(bad));
  }
  const failed = { t: "attachmentSendFailed", convId: "aci:1", error: "network", notSaved: false };
  for (const error of ATTACHMENT_SEND_ERRORS) {
    assert.deepEqual(parseWorkerEvent({ ...failed, error }), { ...failed, error });
  }
  for (const want of ["network", "locked", "identity changed", "send failed", "too-large", "cancelled"]) {
    assert.ok(ATTACHMENT_SEND_ERRORS.includes(want), want);
  }
  for (const bad of [{ ...failed, x: 1 }, { ...failed, error: "upload: upload failed" }, { ...failed, error: "" },
    { ...failed, error: "network; the failed message could not be saved" }, { ...failed, notSaved: "no" },
    { t: "attachmentSendFailed", convId: "aci:1", error: "network" }, { ...failed, convId: "" }]) {
    assert.equal(parseWorkerEvent(bad), null, JSON.stringify(bad));
  }
  assert.deepEqual(parseViewUpdate(done), done);
  assert.deepEqual(parseViewUpdate(failed), failed);
});

test("rejected_send_buffer_reads_only_own_data", async () => {
  const { rejectedSendBuffer } = await import("../build/protocol.js");
  const b = new ArrayBuffer(4);
  assert.equal(rejectedSendBuffer({ t: "sendAttachment", bytes: b, extra: 1 }), b);
  // A typed array or DataView: its underlying ArrayBuffer (brand-checked getters, M14).
  const u8 = new Uint8Array(b, 1, 2);
  assert.equal(rejectedSendBuffer({ t: "sendAttachment", bytes: u8 }), b);
  assert.equal(rejectedSendBuffer({ t: "sendAttachment", bytes: new DataView(b) }), b);
  const f64 = new Float64Array(1);
  assert.equal(rejectedSendBuffer({ t: "sendAttachment", bytes: f64 }), f64.buffer);
  assert.equal(rejectedSendBuffer({ t: "sendAttachment", bytes: new SharedArrayBuffer(4) }), null);
  assert.equal(rejectedSendBuffer({ t: "sendAttachment", bytes: new Uint8Array(new SharedArrayBuffer(4)) }), null, "a shared buffer is not one");
  // Something that only looks like a view: no getter of it is called.
  let looked = false;
  const fake = Object.create(Uint8Array.prototype);
  Object.defineProperty(fake, "buffer", { get: () => { looked = true; return b; } });
  assert.equal(rejectedSendBuffer({ t: "sendAttachment", bytes: fake }), null);
  assert.equal(rejectedSendBuffer({ t: "sendAttachment", bytes: { buffer: b } }), null);
  assert.equal(looked, false);
  assert.equal(rejectedSendBuffer({ t: "openAttachment", bytes: b }), null);
  assert.equal(rejectedSendBuffer(Object.create({ t: "sendAttachment", bytes: b })), null);
  const o = { t: "sendAttachment" };
  let read = false;
  Object.defineProperty(o, "bytes", { get: () => { read = true; return b; } });
  assert.equal(rejectedSendBuffer(o), null);
  assert.equal(read, false);
});

test("wipe_view_update_is_strict_and_shell_only", () => {
  assert.deepEqual(parseViewUpdate({ t: "wipe" }), { t: "wipe" });
  assert.equal(parseViewUpdate({ t: "wipe", x: 1 }), null, "no fields");
  const getter = { t: "wipe" };
  Object.defineProperty(getter, "x", { get: () => 1, enumerable: true });
  assert.equal(parseViewUpdate(getter), null, "no accessor properties");
  assert.deepEqual(parseViewUpdate(Object.assign(Object.create({ x: 1 }), { t: "wipe" })), { t: "wipe" }, "inherited keys are ignored");
  // Only the shell makes it: a worker event or a renderer action named "wipe" is dropped.
  assert.equal(parseWorkerEvent({ t: "wipe" }), null);
  assert.equal(parseRendererAction({ t: "wipe" }), null);
});

test("remove_error_is_its_own_where_with_fixed_texts_only", () => {
  for (const message of ["This message can't be removed.", "This message is busy. Try again in a moment."]) {
    const e = { t: "error", where: "remove", code: "failed", message };
    assert.deepEqual(parseViewUpdate(e), e);
    assert.deepEqual(parseWorkerEvent(e), e);
  }
  for (const bad of [
    { t: "error", where: "remove", code: "failed", message: "secret-plan.pdf" },
    { t: "error", where: "remove", code: "failed", message: "" },
    { t: "error", where: "remove", code: "ended", message: "" },
    { t: "error", where: "remove", code: "failed", message: "This message can't be removed.", x: 1 },
    { t: "error", where: "remove", code: "failed" },
    { t: "error", where: "removed", code: "failed", message: "This message can't be removed." },
  ]) {
    assert.equal(parseViewUpdate(bad), null, JSON.stringify(bad));
    assert.equal(parseWorkerEvent(bad), null, JSON.stringify(bad));
  }
});

test("pictures_request_is_strict_at_both_hops", () => {
  for (const parse of [parseRendererAction, parseShellCommand]) {
    const ids = Array.from({ length: 50 }, (_, i) => "aci:" + i);
    assert.deepEqual(parse({ t: "pictures", ids, open: true }), { t: "pictures", ids, open: true });
    assert.deepEqual(parse({ t: "pictures", ids, open: false }), { t: "pictures", ids, open: false });
    assert.deepEqual(parse({ t: "pictures", ids: [], open: false }), { t: "pictures", ids: [], open: false });
    assert.deepEqual(parse({ t: "pictures", ids: ["x".repeat(LIMITS.id)], open: false }), { t: "pictures", ids: ["x".repeat(LIMITS.id)], open: false });
    const holey = ["a", "b"];
    delete holey[0];
    const getter = ["a"];
    Object.defineProperty(getter, 0, { get: () => "a", enumerable: true });
    const bad = [
      { t: "pictures", ids: [...ids, "aci:50"], open: false }, // 51 ids
      { t: "pictures", ids: ["a", "b", "a"], open: false }, // a duplicate
      { t: "pictures", ids: ["a", 1], open: false }, // a non-string
      { t: "pictures", ids: ["a", null], open: false },
      { t: "pictures", ids: [""], open: false },
      { t: "pictures", ids: ["x".repeat(LIMITS.id + 1)], open: false },
      { t: "pictures", ids: ["a"], x: 1, open: false }, // an extra key
      { t: "pictures" },
      { t: "pictures", ids: ["a"] }, // no open flag
      { t: "pictures", ids: ["a"], open: 1 }, // a non-boolean open
      { t: "pictures", ids: ["a"], open: "true" },
      { t: "pictures", ids: ["a"], open: null },
      { t: "pictures", ids: [], open: true }, // open with no first id
      { t: "pictures", ids: "a", open: false },
      { t: "pictures", ids: { 0: "a", length: 1 } },
      { t: "pictures", ids: holey, open: false },
      { t: "pictures", ids: getter, open: false },
      withSym({ t: "pictures", ids: ["a"], open: false }),
      Object.defineProperty({ t: "pictures" }, "ids", { get: () => ["a"], enumerable: true }),
      Object.assign(Object.create({ ids: ["a"] }), { t: "pictures" }),
    ];
    for (const b of bad) assert.equal(parse(b), null, String(b.ids?.length ?? b.ids));
  }
  // The answer is never an action or a command.
  assert.equal(parseRendererAction({ t: "picture", convId: "a", bytes: null }), null);
  assert.equal(parseShellCommand({ t: "picture", convId: "a", bytes: null }), null);
});

test("picture_update_is_strict_at_both_hops", () => {
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    const bytes = new ArrayBuffer(3);
    const e = parse({ t: "picture", convId: "aci:1", bytes });
    assert.deepEqual(e, { t: "picture", convId: "aci:1", bytes });
    assert.equal(e.bytes, bytes, "the buffer itself, not a copy");
    assert.deepEqual(parse({ t: "picture", convId: "aci:1", bytes: null }), { t: "picture", convId: "aci:1", bytes: null });
    assert.notEqual(parse({ t: "picture", convId: "a", bytes: new ArrayBuffer(524_288) }), null, "exactly 512 KiB passes");
    assert.notEqual(parse({ t: "picture", convId: "a", bytes: new ArrayBuffer(1) }), null, "one byte passes");
    const fields = { t: "picture", convId: "aci:1" };
    const bad = [
      { ...fields, bytes: new ArrayBuffer(524_289) }, // oversize
      { ...fields, bytes: new ArrayBuffer(0) }, // empty
      { ...fields, bytes: new Uint8Array(4) }, // a typed array
      { ...fields, bytes: new DataView(new ArrayBuffer(4)) },
      { ...fields, bytes: new SharedArrayBuffer(4) },
      { ...fields, bytes: new Proxy(new ArrayBuffer(4), {}) },
      { ...fields, bytes: Object.create(ArrayBuffer.prototype) },
      { ...fields, bytes: { byteLength: 4 } },
      { ...fields, bytes: [1, 2] },
      { ...fields, bytes: undefined },
      { ...fields },
      { ...fields, bytes: null, x: 1 }, // an extra key
      { ...fields, bytes: null, contentType: "image/png" },
      { t: "picture", convId: "", bytes: null },
      { t: "picture", convId: "x".repeat(LIMITS.id + 1), bytes: null },
      { t: "picture", convId: 1, bytes: null },
      { t: "picture", bytes: null },
      withSym({ ...fields, bytes: null }),
      Object.defineProperty({ ...fields }, "bytes", { get: () => new ArrayBuffer(2), enumerable: true }),
      Object.assign(Object.create({ bytes: new ArrayBuffer(2) }), fields),
    ];
    for (const b of bad) assert.equal(parse(b), null, String(b.bytes?.constructor?.name ?? b.bytes ?? b.convId));
  }
});

test("sender_name_only_on_incoming_group_messages_of_1_to_512_code_units", () => {
  const inc = { ...out, id: "a.1", sender: "a", outgoing: false, status: "received", senderName: "Bea" };
  assert.deepEqual(parseWorkerEvent(gmsgs([inc])), gmsgs([inc]));
  assert.deepEqual(parseViewUpdate(gmsgs([inc])), gmsgs([inc]));
  const long = { ...inc, senderName: "x".repeat(LIMITS.memberName) };
  assert.deepEqual(parseViewUpdate(gmsgs([long])), gmsgs([long]));
  const plain = { ...inc };
  delete plain.senderName;
  assert.deepEqual(parseViewUpdate(gmsgs([plain])), gmsgs([plain]), "absent stays absent");
  const direct = { t: "messages", convId: "aci:1", append: true, items: [{ ...inc, convId: "aci:1" }] };
  for (const bad of [
    gmsgs([{ ...inc, outgoing: true, status: "sent" }]), direct,
    gmsgs([{ ...inc, senderName: "" }]), gmsgs([{ ...inc, senderName: "x".repeat(LIMITS.memberName + 1) }]),
    gmsgs([{ ...inc, senderName: 5 }]), gmsgs([{ ...inc, senderName: null }]), gmsgs([{ ...inc, senderName: ["Bea"] }]),
  ]) {
    assert.equal(parseWorkerEvent(bad), null, JSON.stringify(bad));
    assert.equal(parseViewUpdate(bad), null, JSON.stringify(bad));
  }
});

test("edited_and_deleted_are_optional_and_only_true", () => {
  const edited = { ...out, edited: true };
  assert.deepEqual(parseWorkerEvent(gmsgs([edited])), gmsgs([edited]));
  assert.deepEqual(parseViewUpdate(gmsgs([edited])), gmsgs([edited]));
  const del = { ...out, body: "", deleted: true };
  assert.deepEqual(parseWorkerEvent(gmsgs([del])), gmsgs([del]));
  assert.deepEqual(parseViewUpdate(gmsgs([del])), gmsgs([del]));
  const plain = parseViewUpdate(gmsgs([out]));
  assert.ok(!("edited" in plain.items[0]) && !("deleted" in plain.items[0]), "absent stays absent");
  const att = { index: 0, contentType: "image/png", fileName: null, size: 1, width: 1, height: 1, blurHash: null, caption: null, kept: false };
  for (const bad of [
    { ...out, edited: false }, { ...out, deleted: false }, { ...out, edited: 1 }, { ...out, deleted: "true" },
    { ...out, edited: null }, { ...out, deleted: [true] },
    { ...out, deleted: true }, // body "hi"
    { ...out, body: "", deleted: true, attachments: [att] },
    { ...out, body: "", edited: true, deleted: true }, // a tombstone is never edited
  ]) {
    assert.equal(parseWorkerEvent(gmsgs([bad])), null, JSON.stringify(bad));
    assert.equal(parseViewUpdate(gmsgs([bad])), null, JSON.stringify(bad));
  }
});

// ---- replies, mentions and spoilers (PR 2, Task 4) ------------------------------------------

const dm = { ...msg, body: "hi \uFFFC and secret" };
const mention = { start: 3, length: 1, kind: "mention", name: "Bea" };
const spoiler = { start: 9, length: 6, kind: "spoiler" };
const quote = { authorName: "Bea", text: "the original", state: "normal" };
const both = (m) => [parseWorkerEvent(messages([m])), parseViewUpdate(messages([m]))];

test("ranges_and_quote_are_accepted_as_the_core_sends_them", () => {
  const full = {
    ...dm, ranges: [mention, spoiler],
    quote: { ...quote, ranges: [{ start: 0, length: 3, kind: "spoiler" }], attachment: "file", fileName: "a.pdf", targetId: "b.7" },
  };
  for (const p of both(full)) assert.deepEqual(p, messages([full]));
  const variants = [
    { ...quote, state: "not_found" }, { ...quote, state: "deleted" }, { ...quote, text: "", attachment: "photo" },
    { ...quote, attachment: "video" }, { ...quote, attachment: "gif" }, { ...quote, attachment: "voice" },
    { ...quote, attachment: "audio" }, { ...quote, attachment: "file" }, { ...quote, text: "", giftBadge: true },
    { ...quote, groupName: "Team" }, { ...quote, groupName: "" }, { ...quote, state: "not_found", groupMissing: true },
    { ...quote, text: "", authorName: "You" }, { ...quote, text: "x".repeat(LIMITS.quoteText) },
  ];
  for (const q of variants) {
    for (const p of both({ ...msg, quote: q })) assert.deepEqual(p, messages([{ ...msg, quote: q }]), JSON.stringify(q));
  }
  const plain = parseViewUpdate(messages([msg])).items[0];
  assert.ok(!("ranges" in plain) && !("quote" in plain), "absent stays absent");
});

test("ranges_accept_the_four_styles_and_cap_each_kind", () => {
  const body = "x".repeat(600);
  const styled = ["bold", "italic", "strikethrough", "monospace"].map((kind, i) => ({ start: i, length: 3, kind }));
  const m = { ...msg, body, ranges: styled };
  for (const p of both(m)) assert.deepEqual(p, messages([m]));
  for (const p of both({ ...msg, quote: { ...quote, ranges: styled } })) assert.ok(p, "in a quote too");
  // A style carries no name; an unknown kind is malformed.
  for (const ranges of [[{ start: 0, length: 1, kind: "underline" }], [{ start: 0, length: 1, kind: "bold", name: "Bea" }],
    [{ start: 0, length: 1, kind: "Bold" }]]) {
    for (const p of both({ ...m, ranges })) assert.equal(p, null, JSON.stringify(ranges));
  }
  // At most LIMITS.ranges of each kind, every kind at once.
  const many = (kind, n) => Array.from({ length: n }, (_, i) => kind === "mention"
    ? { start: i, length: 1, kind, name: "Bea" } : { start: 2 * i, length: 1, kind });
  for (const p of both({ ...m, ranges: many("italic", LIMITS.ranges + 1) })) assert.equal(p, null, "251 italic");
  const full = ["mention", "spoiler", "bold", "italic", "strikethrough", "monospace"].flatMap((k) => many(k, LIMITS.ranges));
  const p = parseViewUpdate(messages([{ ...m, ranges: full }]));
  assert.ok(p, "250 of each of six kinds");
  for (const k of ["spoiler", "bold", "italic", "strikethrough", "monospace"]) {
    assert.equal(p.items[0].ranges.filter((r) => r.kind === k).length, LIMITS.ranges, k);
  }
  assert.equal(parseViewUpdate(messages([{ ...m, ranges: [...full, many("bold", 1)[0]] }])), null, "one more");
  // The core's rules apply per style: clamped, merged within a style, apart across styles,
  // widened over a split surrogate pair.
  const parsed = (ranges, text) => parseViewUpdate(messages([{ ...msg, body: text, ranges }])).items[0].ranges;
  assert.deepEqual(parsed([{ start: 2, length: 99, kind: "bold" }, { start: 0, length: 3, kind: "bold" },
    { start: 1, length: 1, kind: "italic" }, { start: 5, length: 0, kind: "monospace" }], "abcdef"),
  [{ start: 0, length: 6, kind: "bold" }, { start: 1, length: 1, kind: "italic" }]);
  assert.deepEqual(parsed([{ start: 0, length: 2, kind: "bold" }, { start: 2, length: 2, kind: "bold" }], "abcd"),
    [{ start: 0, length: 2, kind: "bold" }, { start: 2, length: 2, kind: "bold" }], "touching: apart");
  assert.deepEqual(parsed([{ start: 2, length: 1, kind: "strikethrough" }], "a\u{1F600}b"),
    [{ start: 1, length: 2, kind: "strikethrough" }]);
});

test("malformed_ranges_and_quotes_reject_the_message", () => {
  const sym = Object.assign({}, mention, { [Symbol("x")]: 1 });
  const getter = Object.defineProperty({ start: 3, length: 1, kind: "mention" }, "name", { get: () => "Bea", enumerable: true });
  const badRanges = [
    [], "x", null, [null], [[]], [{ ...mention, kind: "bold" }], [{ ...mention, kind: "MENTION" }],
    [{ ...spoiler, name: "Bea" }], [{ start: 3, length: 1, kind: "mention" }], [{ ...mention, name: "" }],
    [{ ...mention, name: "x".repeat(LIMITS.memberName + 1) }], [{ ...mention, name: 5 }], [{ ...mention, name: null }],
    [{ ...mention, start: 1.5 }], [{ ...mention, length: -1 }], [{ ...mention, start: "3" }], [{ ...mention, start: 2 ** 53 }],
    [{ ...spoiler, length: null }], [{ length: 1, kind: "spoiler" }], [{ ...spoiler, extra: 1 }], [sym], [getter],
    Array.from({ length: 251 }, () => ({ ...spoiler })), Array.from({ length: 2 * LIMITS.ranges + 1 }, () => ({ ...mention })),
  ];
  for (const ranges of badRanges) {
    for (const p of both({ ...dm, ranges })) assert.equal(p, null, JSON.stringify(ranges));
    for (const p of both({ ...msg, quote: { ...quote, ranges } })) assert.equal(p, null, `quote ${JSON.stringify(ranges)}`);
  }
  const badQuotes = [
    null, "q", [], { text: "x", state: "normal" }, { authorName: "Bea", state: "normal" }, { authorName: "Bea", text: "x" },
    { ...quote, authorName: "" }, { ...quote, authorName: "x".repeat(LIMITS.memberName + 1) }, { ...quote, text: 1 },
    { ...quote, text: "x".repeat(LIMITS.quoteText + 1) }, { ...quote, state: "notFound" }, { ...quote, state: "gone" },
    { ...quote, attachment: "sticker" }, { ...quote, attachment: null }, { ...quote, fileName: "a.pdf" },
    { ...quote, attachment: "photo", fileName: "a.jpg" }, { ...quote, attachment: "file", fileName: "" },
    { ...quote, attachment: "file", fileName: "x".repeat(LIMITS.quoteFileName + 1) },
    { ...quote, giftBadge: false }, { ...quote, giftBadge: true }, { ...quote, text: "", giftBadge: true, attachment: "photo" },
    { ...quote, targetId: "" }, { ...quote, targetId: 7 }, { ...quote, targetId: "x".repeat(LIMITS.id + 1) },
    { ...quote, state: "not_found", targetId: "b.7" }, { ...quote, state: "deleted", targetId: "b.7" },
    { ...quote, groupName: "Team", targetId: "b.7" }, { ...quote, groupName: 5 },
    { ...quote, groupMissing: false }, { ...quote, state: "not_found", groupMissing: true, groupName: "Team" },
    { ...quote, groupMissing: true, targetId: "b.7" }, { ...quote, extra: 1 },
    Object.assign(Object.create({ authorName: "Bea" }), { text: "x", state: "normal" }),
  ];
  for (const q of badQuotes) for (const p of both({ ...msg, quote: q })) assert.equal(p, null, JSON.stringify(q));
});

test("a_deleted_message_never_carries_a_quote_or_ranges", () => {
  const del = { ...msg, body: "", deleted: true };
  for (const bad of [{ ...del, quote }, { ...del, ranges: [{ start: 0, length: 1, kind: "spoiler" }] }]) {
    for (const p of both(bad)) assert.equal(p, null, JSON.stringify(bad));
  }
});

test("semantically_invalid_ranges_are_dropped_and_the_message_kept", () => {
  const body = dm.body; // "hi \uFFFC and secret", 15 code units
  const parsed = (ranges, text = body) => {
    const p = parseViewUpdate(messages([{ ...dm, body: text, ranges }]));
    assert.ok(p, JSON.stringify(ranges));
    // Re-parsing the parser's output gives the same (the worker's output crosses the shell).
    assert.deepEqual(parseViewUpdate(p), p);
    return p.items[0].ranges;
  };
  // Mentions: strict (out of range, empty, overlapping a kept mention: dropped).
  assert.equal(parsed([{ ...mention, start: 15 }]), undefined, "past the end: dropped, key absent");
  assert.equal(parsed([{ ...mention, start: 14, length: 2 }]), undefined, "runs past the end");
  assert.equal(parsed([{ ...mention, length: 0 }]), undefined, "empty");
  assert.deepEqual(parsed([{ ...mention, start: 3, length: 2 }, mention]), [{ ...mention, start: 3, length: 2 }],
    "ties: the longer first, the overlapping one dropped");
  assert.deepEqual(parsed([{ ...mention, start: 7 }, mention]), [mention, { ...mention, start: 7 }], "sorted by start");
  // Spoilers: clamped to the text (never fail open), dropped only when empty.
  assert.deepEqual(parsed([{ start: 9, length: 100, kind: "spoiler" }]), [spoiler]);
  assert.equal(parsed([{ start: 15, length: 4, kind: "spoiler" }]), undefined);
  assert.equal(parsed([{ start: 3, length: 0, kind: "spoiler" }]), undefined);
  assert.deepEqual(parsed([spoiler, { start: 12, length: 2, kind: "spoiler" }]), [spoiler], "nested spoiler merged");
  // Overlapping spoilers merge into their union (as the core; stricter than Desktop): no covered
  // text is ever shown uncovered. Touching ones stay apart.
  assert.deepEqual(parsed([{ start: 5, length: 6, kind: "spoiler" }, spoiler]), [{ start: 5, length: 10, kind: "spoiler" }],
    "partial overlap merged");
  assert.deepEqual(parsed([{ start: 7, length: 3, kind: "spoiler" }, { start: 5, length: 3, kind: "spoiler" }, spoiler]),
    [{ start: 5, length: 10, kind: "spoiler" }], "a chain merged");
  assert.deepEqual(parsed([{ start: 5, length: 4, kind: "spoiler" }, spoiler]),
    [{ start: 5, length: 4, kind: "spoiler" }, spoiler], "touching: apart");
  // A spoiler may cover a mention (different kinds overlap legally).
  assert.deepEqual(parsed([mention, { start: 0, length: 99, kind: "spoiler" }]), [{ start: 0, length: 15, kind: "spoiler" }, mention]);
  // Surrogate pairs: a mention boundary inside one is dropped; a spoiler widens to cover it.
  const emoji = "a\u{1F600}b"; // a, high, low, b
  assert.equal(parsed([{ ...mention, start: 2, length: 1 }], emoji), undefined);
  assert.equal(parsed([{ ...mention, start: 1, length: 1 }], emoji), undefined);
  assert.deepEqual(parsed([{ start: 2, length: 1, kind: "spoiler" }], emoji), [{ start: 1, length: 2, kind: "spoiler" }]);
  assert.deepEqual(parsed([{ start: 0, length: 2, kind: "spoiler" }], emoji), [{ start: 0, length: 3, kind: "spoiler" }]);
  // Quote ranges are checked against the quote's text.
  const q = parseViewUpdate(messages([{ ...msg, quote: { ...quote, ranges: [{ ...mention, start: 20 }, { start: 4, length: 50, kind: "spoiler" }] } }]));
  assert.deepEqual(q.items[0].quote.ranges, [{ start: 4, length: 8, kind: "spoiler" }]);
});

// ---- reactions (PR 3, Task 4) ---------------------------------------------------------------

// As the core sends them (core/src/model.rs ReactionsView): four groups, so `more` is set.
const reactions = {
  chips: [
    { emoji: "\u2764\uFE0F", count: 2, mine: true },
    { emoji: "\u{1F44D}", count: 1, mine: false, name: "Bea" },
    { emoji: "\u{1F602}", count: 1, mine: false, name: "Max" },
    { emoji: "\u{1F91D}", count: 1, mine: false, name: "Kai" },
  ],
  by: [
    { name: "Kai", emoji: "\u{1F91D}", group: 3 },
    { name: "You", emoji: "\u2764\uFE0F", group: 0 },
    { name: "Max", emoji: "\u{1F602}", group: 2 },
    { name: "Bea", emoji: "\u{1F44D}", group: 1 },
    { name: "Unknown member", emoji: "\u2764\uFE0F", group: 0 },
  ],
  tabs: [0, 1, 2, 3],
  more: { count: 2, mine: false },
};
const one = { chips: [{ emoji: "\u{1F44D}", count: 1, mine: true }], by: [{ name: "You", emoji: "\u{1F44D}", group: 0 }], tabs: [0] };

test("reactions_are_accepted_as_the_core_sends_them", () => {
  for (const r of [reactions, one,
    { chips: [{ emoji: "\u{1F44D}", count: 1, mine: false, name: "x".repeat(LIMITS.memberName) }], by: [{ name: "Bea", emoji: "\u{1F44D}\u{1F3FD}", group: 0 }], tabs: [0] },
    // Three groups: no `more`; tabs in the viewer's order.
    { chips: reactions.chips.slice(0, 3), by: reactions.by.filter((b) => b.group < 3), tabs: [2, 0, 1] },
    { chips: [{ emoji: "\u{1F468}\u200D\u{1F469}\u200D\u{1F467}", count: 2, mine: false }],
      by: [{ name: "A", emoji: "\u{1F468}\u200D\u{1F469}\u200D\u{1F467}", group: 0 }, { name: "B", emoji: "\u{1F468}\u200D\u{1F469}\u200D\u{1F467}", group: 0 }], tabs: [0] },
  ]) {
    for (const p of both({ ...msg, reactions: r })) assert.deepEqual(p, messages([{ ...msg, reactions: r }]), JSON.stringify(r));
    for (const p of both({ ...msg, outgoing: true, status: "sent", reactions: r })) assert.ok(p, "outgoing too");
  }
  assert.ok(!("reactions" in parseViewUpdate(messages([msg])).items[0]), "absent stays absent");
  // Edge emoji: a keycap, a tag-sequence flag (England), one at the 64-unit bound.
  const england = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
  const at64 = "\u{1F468}\u200D".repeat(20) + "\u{1F468}\u{1F3FD}";
  assert.equal(at64.length, LIMITS.emoji);
  for (const e of ["#\uFE0F\u20E3", england, at64]) {
    const r = { chips: [{ emoji: e, count: 1, mine: true }], by: [{ name: "You", emoji: e, group: 0 }], tabs: [0] };
    for (const p of both({ ...msg, reactions: r })) assert.deepEqual(p, messages([{ ...msg, reactions: r }]), JSON.stringify(e));
  }
  // The bound: LIMITS.reactions reactors.
  const n = LIMITS.reactions;
  const big = { chips: [{ emoji: "\u{1F44D}", count: n, mine: false }], by: Array.from({ length: n }, () => ({ name: "A", emoji: "\u{1F44D}", group: 0 })), tabs: [0] };
  for (const p of both({ ...msg, reactions: big })) assert.ok(p, "at the bound");
  assert.equal(LIMITS.reactions, 1001);
  assert.equal(LIMITS.emoji, 64);
});

test("malformed_reactions_reject_the_message", () => {
  const c = reactions.chips;
  const R = (over) => ({ ...reactions, ...over });
  const chip0 = (over) => R({ chips: [{ ...c[0], ...over }, ...c.slice(1)] });
  const getter = Object.defineProperty({ count: 1, mine: true }, "emoji", { get: () => "\u{1F44D}", enumerable: true });
  const n = LIMITS.reactions + 1;
  const bad = [
    null, [], "r", {}, { ...reactions, extra: 1 }, { chips: c, by: reactions.by, more: reactions.more },
    { chips: c, tabs: reactions.tabs, more: reactions.more }, { by: reactions.by, tabs: reactions.tabs },
    // Empty: the core leaves the key out instead.
    { chips: [], by: [], tabs: [] },
    // Chips: shape, emoji bounds and text, counts >= 1, mine a boolean.
    R({ chips: "x" }), R({ chips: [null, ...c.slice(1)] }), chip0({ extra: 1 }), chip0({ emoji: "" }),
    chip0({ emoji: "x".repeat(LIMITS.emoji + 1) }), chip0({ emoji: 5 }), chip0({ emoji: "\u202E\u2764" }),
    chip0({ emoji: "\u2764\n" }), chip0({ emoji: "\u2764 " }), chip0({ emoji: "\u0000" }), chip0({ emoji: "\u2066\u{1F44D}\u2069" }),
    chip0({ count: 0 }), chip0({ count: -1 }), chip0({ count: 1.5 }), chip0({ count: "2" }), chip0({ count: n }),
    chip0({ mine: 1 }), chip0({ mine: null }), chip0({ mine: "true" }),
    // `name` only for one other person, and then always.
    chip0({ name: "Bea" }), R({ chips: [c[0], { ...c[1], name: undefined }, c[2], c[3]] }),
    R({ chips: [c[0], (({ name, ...x }) => x)(c[1]), c[2], c[3]] }),
    R({ chips: [c[0], { ...c[1], name: "" }, c[2], c[3]] }), R({ chips: [c[0], { ...c[1], name: "x".repeat(LIMITS.memberName + 1) }, c[2], c[3]] }),
    R({ chips: [c[0], { ...c[1], name: 7 }, c[2], c[3]] }), R({ chips: [c[0], { ...c[1], mine: true }, c[2], c[3]] }),
    { ...one, chips: [{ ...one.chips[0], count: 2, mine: false, name: "Bea" }], by: [one.by[0], one.by[0]] },
    R({ chips: [getter, ...c.slice(1)] }),
    // Rows: shape, bounds, group inside chips, as many rows per group as its count.
    R({ by: "x" }), R({ by: [] }), R({ by: [...reactions.by.slice(1), { ...reactions.by[0], group: 4 }] }),
    R({ by: [...reactions.by.slice(1), { ...reactions.by[0], group: -1 }] }), R({ by: [...reactions.by.slice(1), { ...reactions.by[0], group: "3" }] }),
    R({ by: [...reactions.by.slice(1), { ...reactions.by[0], group: 1.5 }] }), R({ by: [...reactions.by.slice(1), { ...reactions.by[0], name: "" }] }),
    R({ by: [...reactions.by.slice(1), { ...reactions.by[0], name: "x".repeat(LIMITS.memberName + 1) }] }),
    R({ by: [...reactions.by.slice(1), { ...reactions.by[0], emoji: "" }] }), R({ by: [...reactions.by.slice(1), { ...reactions.by[0], emoji: "a\u202Eb" }] }),
    R({ by: [...reactions.by.slice(1), { ...reactions.by[0], extra: 1 }] }), R({ by: [...reactions.by.slice(1), (({ group, ...x }) => x)(reactions.by[0])] }),
    R({ by: [...reactions.by, { name: "Z", emoji: "\u{1F44D}", group: 1 }] }), R({ by: reactions.by.slice(1) }),
    R({ by: [...reactions.by.slice(1), { ...reactions.by[0], group: 0 }] }),
    // Tabs: a permutation of the chip indices.
    R({ tabs: [0, 1, 2] }), R({ tabs: [0, 1, 2, 3, 0] }), R({ tabs: [0, 1, 1, 3] }), R({ tabs: [0, 1, 2, 4] }),
    R({ tabs: [0, 1, 2, -3] }), R({ tabs: [0, 1, 2, "3"] }), R({ tabs: [0, 1, 2, 3.5] }), R({ tabs: "0123" }), R({ tabs: [] }),
    // `more`: exactly with more than three groups, for chips[2..].
    (({ more, ...x }) => x)(reactions), { ...one, more: { count: 1, mine: true } },
    R({ more: { count: 3, mine: false } }), R({ more: { count: 2, mine: true } }), R({ more: { count: 0, mine: false } }),
    R({ more: { count: 2 } }), R({ more: { count: 2, mine: false, extra: 1 } }), R({ more: { count: "2", mine: false } }), R({ more: null }),
    // Over the bound.
    { chips: [{ emoji: "\u{1F44D}", count: n, mine: false }], by: Array.from({ length: n }, () => ({ name: "A", emoji: "\u{1F44D}", group: 0 })), tabs: [0] },
    Object.assign(Object.create({ chips: c }), { by: reactions.by, tabs: reactions.tabs, more: reactions.more }),
  ];
  for (const r of bad) for (const p of both({ ...msg, reactions: r })) assert.equal(p, null, JSON.stringify(r));
});

test("a_deleted_message_never_carries_reactions", () => {
  const del = { ...msg, body: "", deleted: true };
  for (const p of both(del)) assert.ok(p, "a plain tombstone");
  for (const p of both({ ...del, reactions: one })) assert.equal(p, null);
});

// ---- send actions (replies, mentions, reactions, edits, deletes) ----------------------------

const H1 = "0123456789abcdef0123456789abcdef";
const H2 = "fedcba9876543210fedcba9876543210";
const OBJ = "\uFFFC";

test("send_text_takes_a_reply_target_and_mentions_on_both_hops", () => {
  const base = { t: "sendText", convId: "g:1", text: `hi ${OBJ} and ${OBJ}` };
  const full = { ...base, replyTo: "a.1", mentions: [{ start: 3, length: 1, member: H1 }, { start: 9, length: 1, member: H2 }] };
  for (const parse of [parseRendererAction, parseShellCommand]) {
    assert.deepEqual(parse(base), base);
    assert.deepEqual(parse(full), full);
    assert.deepEqual(parse({ ...base, replyTo: "a.1" }), { ...base, replyTo: "a.1" });
    assert.deepEqual(parse({ ...base, mentions: [full.mentions[1]] }), { ...base, mentions: [full.mentions[1]] });
    const out = parse(full);
    assert.notEqual(out.mentions[0], full.mentions[0], "fresh objects");
    for (const bad of [
      { ...base, extra: 1 },
      { ...base, replyTo: "" }, { ...base, replyTo: null }, { ...base, replyTo: 1 }, { ...base, replyTo: "x".repeat(LIMITS.id + 1) },
      { ...base, mentions: [] }, { ...base, mentions: null }, { ...base, mentions: {} },
      // Not over a U+FFFC, past the text, length other than 1, repeated, malformed handle, extra key.
      { ...base, mentions: [{ start: 0, length: 1, member: H1 }] },
      { ...base, mentions: [{ start: 99, length: 1, member: H1 }] },
      { ...base, mentions: [{ start: 3, length: 2, member: H1 }] },
      { ...base, mentions: [{ start: 3, length: 0, member: H1 }] },
      { ...base, mentions: [{ start: 3, length: 1, member: H1 }, { start: 3, length: 1, member: H2 }] },
      { ...base, mentions: [{ start: 3, length: 1, member: H1.toUpperCase() }] },
      { ...base, mentions: [{ start: 3, length: 1, member: H1 + "0" }] },
      { ...base, mentions: [{ start: 3, length: 1, member: "aci:1" }] },
      { ...base, mentions: [{ start: 3, length: 1, member: H1, aci: "x" }] },
      { ...base, mentions: [{ start: -1, length: 1, member: H1 }] },
      { ...base, mentions: [{ start: 3.5, length: 1, member: H1 }] },
      { ...base, mentions: [{ start: "3", length: 1, member: H1 }] },
      { ...base, mentions: [{ length: 1, member: H1 }] },
    ]) assert.equal(parse(bad), null, JSON.stringify(bad));
  }
  // At most LIMITS.mentions (250, the core's MAX_RANGES) mentions.
  assert.equal(LIMITS.mentions, 250);
  const many = (n) => ({ t: "sendText", convId: "g:1", text: OBJ.repeat(n), mentions: Array.from({ length: n }, (_, i) => ({ start: i, length: 1, member: H1 })) });
  assert.equal(parseRendererAction(many(250)).mentions.length, 250);
  assert.equal(parseRendererAction(many(251)), null);
  assert.equal(parseShellCommand(many(251)), null);
});

test("send_attachment_takes_a_reply_target_and_caption_mentions", () => {
  const bytes = new ArrayBuffer(4);
  const base = { t: "sendAttachment", convId: "g:1", bytes, fileName: null, width: 0, height: 0, caption: `${OBJ} look`, retryOf: null };
  const full = { ...base, replyTo: "a.1", mentions: [{ start: 0, length: 1, member: H1 }] };
  for (const parse of [parseRendererAction, parseShellCommand]) {
    assert.deepEqual(parse(base), base);
    assert.deepEqual(parse(full), full);
    for (const bad of [
      { ...full, caption: null },
      { ...full, mentions: [{ start: 1, length: 1, member: H1 }] },
      { ...full, retryOf: "me.1" },
      { ...base, retryOf: "me.1", replyTo: "a.1" },
      { ...base, replyTo: "" },
      { ...base, mentions: [] },
    ]) assert.equal(parse(bad), null, JSON.stringify({ ...bad, bytes: undefined }));
  }
});

test("styles_are_validated_exactly_at_both_hops", async () => {
  const { STYLE_KINDS } = await import("../build/protocol.js");
  assert.deepEqual([...STYLE_KINDS], ["bold", "italic", "spoiler", "strikethrough", "monospace"]);
  const b = (start, length, style = "bold") => ({ start, length, style });
  const send = { t: "sendText", convId: "g:1", text: "hi there" };
  const edit = { t: "edit", convId: "g:1", msgId: "me.1", text: "hi there" };
  const att = { t: "sendAttachment", convId: "g:1", bytes: new ArrayBuffer(4), fileName: null, width: 0, height: 0, caption: "hi there", retryOf: null };
  const all = STYLE_KINDS.map((style, i) => b(i, 2, style));
  for (const parse of [parseRendererAction, parseShellCommand]) {
    for (const base of [send, edit, att]) {
      const ok = { ...base, styles: [b(0, 2)] };
      assert.deepEqual(parse(ok), ok);
      // Every style; different styles may overlap; one style may touch itself (adjacent, not overlapping).
      assert.deepEqual(parse({ ...base, styles: all }), { ...base, styles: all });
      assert.deepEqual(parse({ ...base, styles: [b(0, 2), b(2, 6)] }), { ...base, styles: [b(0, 2), b(2, 6)] });
      assert.deepEqual(parse({ ...base, styles: [b(0, 8)] }), { ...base, styles: [b(0, 8)] });
      const out = parse(ok);
      assert.notEqual(out.styles[0], ok.styles[0], "fresh objects");
      for (const bad of [
        ...(base === edit ? [] : [{ ...base, styles: [] }]), { ...base, styles: null }, { ...base, styles: {} }, { ...base, styles: "[]" },
        { ...base, styles: [b(0, 2, "underline")] },
        { ...base, styles: [b(0, 2, "mention")] },
        { ...base, styles: [b(0, 0)] },
        { ...base, styles: [b(7, 2)] },
        { ...base, styles: [b(9, 1)] },
        { ...base, styles: [b(-1, 2)] },
        { ...base, styles: [b(0.5, 2)] },
        { ...base, styles: [b(0, "2")] },
        { ...base, styles: [{ ...b(0, 2), extra: 1 }] },
        { ...base, styles: [{ start: 0, length: 2 }] },
        { ...base, styles: [b(0, 3, "italic"), b(2, 2, "italic")] },
        { ...base, styles: [b(2, 2, "italic"), b(0, 4, "italic")] },
        { ...base, styles: [b(0, 2), b(0, 2)] },
        { ...base, styles: [null] },
      ]) assert.equal(parse(bad), null, JSON.stringify({ ...bad, bytes: undefined }));
    }
    // An edit may say "no styles" explicitly (an empty list: the renderer's spoiler guard decides);
    // a send never carries an empty list.
    assert.deepEqual(parse({ ...edit, styles: [] }), { ...edit, styles: [] });
    assert.equal(parse({ ...send, styles: [] }), null);
    assert.equal(parse({ ...att, styles: [] }), null);
    // At most LIMITS.ranges per style; 250 of each of the five may cross.
    const text = "x".repeat(251);
    const many = (n, style = "bold") => Array.from({ length: n }, (_, i) => b(i, 1, style));
    assert.equal(parse({ ...send, text, styles: many(250) }).styles.length, 250);
    assert.equal(parse({ ...send, text, styles: many(251) }), null);
    const five = STYLE_KINDS.flatMap((s) => many(250, s));
    assert.equal(parse({ ...send, text, styles: five }).styles.length, 1250);
    assert.equal(parse({ ...send, text, styles: [...five, b(250, 1, "italic")] }), null);
    // Captions only: never without a caption, never with a retry.
    assert.equal(parse({ ...att, caption: null, styles: [b(0, 2)] }), null);
    assert.equal(parse({ ...att, retryOf: "me.1", styles: [b(0, 2)] }), null);
  }
});

test("action_commands_are_strict_on_both_hops", async () => {
  const { DEFAULT_REACTIONS } = await import("../build/protocol.js");
  assert.deepEqual([...DEFAULT_REACTIONS], ["\u2764\uFE0F", "\u{1F44D}", "\u{1F44E}", "\u{1F602}", "\u{1F62E}", "\u{1F622}"]);
  const ok = [
    ...DEFAULT_REACTIONS.map((emoji) => ({ t: "react", convId: "g:1", msgId: "a.1", emoji, remove: false })),
    // A removal names our current emoji, which may be any (the core checks it is ours).
    { t: "react", convId: "g:1", msgId: "a.1", emoji: "\u{1F525}", remove: true },
    { t: "react", convId: "g:1", msgId: "a.1", emoji: "\u{1F44D}\u{1F3FD}", remove: true },
    { t: "edit", convId: "g:1", msgId: "me.1", text: "new" },
    { t: "edit", convId: "g:1", msgId: "me.1", text: `hi ${OBJ}`, mentions: [{ start: 3, length: 1, member: H1 }] },
    // Kept ranges of the newest version (the core copies its own range at `from`).
    { t: "edit", convId: "g:1", msgId: "me.1", text: `hi ${OBJ} x`, keep: [{ start: 3, from: 3 }, { start: 5, from: 4 }] },
    { t: "edit", convId: "g:1", msgId: "me.1", text: `hi ${OBJ}`, mentions: [{ start: 3, length: 1, member: H1 }], keep: [{ start: 0, from: 0 }] },
    { t: "delete", convId: "g:1", msgId: "me.1" },
    { t: "retry", convId: "g:1", msgId: "me.1" },
    { t: "members", convId: "g:1" },
  ];
  for (const parse of [parseRendererAction, parseShellCommand]) {
    for (const a of ok) assert.deepEqual(parse(a), a, JSON.stringify(a));
    for (const bad of [
      // A new reaction is an emoji of the table (facts 6.14); "❤" without U+FE0F is not Desktop's heart.
      { t: "react", convId: "g:1", msgId: "a.1", emoji: "\u2764", remove: false },
      { t: "react", convId: "g:1", msgId: "a.1", emoji: "\u{1F525}\u{1F525}", remove: false },
      { t: "react", convId: "g:1", msgId: "a.1", emoji: "", remove: true },
      { t: "react", convId: "g:1", msgId: "a.1", emoji: "a b", remove: true },
      { t: "react", convId: "g:1", msgId: "a.1", emoji: "\u202E", remove: true },
      { t: "react", convId: "g:1", msgId: "a.1", emoji: "x".repeat(LIMITS.emoji + 1), remove: true },
      { t: "react", convId: "g:1", msgId: "a.1", emoji: "\u{1F44D}", remove: "no" },
      { t: "react", convId: "g:1", msgId: "a.1", emoji: "\u{1F44D}" },
      { t: "react", convId: "g:1", msgId: "", emoji: "\u{1F44D}", remove: false },
      { t: "react", convId: "g:1", msgId: "a.1", emoji: "\u{1F44D}", remove: false, x: 1 },
      { t: "react", msgId: "a.1", emoji: "\u{1F44D}", remove: false },
      { t: "edit", convId: "g:1", msgId: "me.1", text: "" },
      { t: "edit", convId: "g:1", msgId: "me.1", text: "x".repeat(LIMITS.sendText + 1) },
      { t: "edit", convId: "g:1", msgId: "me.1", text: "x", mentions: [{ start: 0, length: 1, member: H1 }] },
      { t: "edit", convId: "g:1", msgId: "me.1", text: "x", replyTo: "a.1" },
      { t: "edit", convId: "g:1", msgId: "me.1", text: "x", keep: [] },
      { t: "edit", convId: "g:1", msgId: "me.1", text: "x", keep: [{ start: 0 }] },
      { t: "edit", convId: "g:1", msgId: "me.1", text: "x", keep: [{ start: 0, from: 0, kind: "spoiler" }] },
      { t: "edit", convId: "g:1", msgId: "me.1", text: "x", keep: [{ start: 1, from: 0 }] },
      { t: "edit", convId: "g:1", msgId: "me.1", text: "xy", keep: [{ start: 0, from: 0 }, { start: 1, from: 0 }] },
      { t: "edit", convId: "g:1", msgId: "me.1", text: "xy", keep: [{ start: 0, from: 0 }, { start: 0, from: 1 }] },
      { t: "edit", convId: "g:1", msgId: "me.1", text: "x", keep: [{ start: -1, from: 0 }] },
      { t: "edit", convId: "g:1", msgId: "me.1", text: "x", keep: [{ start: 0, from: 0.5 }] },
      { t: "edit", convId: "g:1", msgId: "me.1", text: "x".repeat(300), keep: Array.from({ length: 251 }, (_, i) => ({ start: i, from: i })) },
      { t: "edit", convId: "g:1", text: "x" },
      { t: "delete", convId: "g:1", msgId: "me.1", forEveryone: true },
      { t: "delete", convId: "g:1", msgId: "x".repeat(LIMITS.id + 1) },
      { t: "delete", convId: "", msgId: "me.1" },
      { t: "retry", convId: "g:1" },
      { t: "retry", convId: "g:1", msgId: 5 },
      { t: "members", convId: "g:1", all: true },
      { t: "members" },
    ]) assert.equal(parse(bad), null, JSON.stringify(bad));
  }
});

test("action_answers_and_members_are_strict_and_forwarded", async () => {
  const { ACTION_ERRORS } = await import("../build/protocol.js");
  const done = { t: "actionDone", action: "react", convId: "g:1", msgId: "a.1", status: "sent" };
  const ok = [
    done, { ...done, status: "queued" },
    ...["react", "edit", "delete", "retry"].map((action) => ({ ...done, action })),
    ...ACTION_ERRORS.map((error) => ({ t: "actionFailed", action: "edit", convId: "g:1", msgId: "me.1", error })),
    { t: "members", convId: "g:1", items: [] },
    { t: "members", convId: "g:1", items: [{ handle: H1, name: "Ana" }, { handle: H2, name: "Unknown member" }] },
    // A failed listing: no items, so the shell keeps the handles it has.
    { t: "members", convId: "g:1", failed: true },
  ];
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    for (const e of ok) assert.deepEqual(parse(e), e, JSON.stringify(e));
    for (const bad of [
      { ...done, x: 1 }, { ...done, status: "failed" }, { ...done, action: "send" }, { ...done, msgId: "" },
      { t: "actionFailed", action: "edit", convId: "g:1", msgId: "me.1", error: "protocol error: too old" },
      { t: "actionFailed", action: "edit", convId: "g:1", msgId: "me.1", error: "Too old" },
      { t: "actionFailed", action: "edit", convId: "g:1", msgId: "me.1" },
      { t: "members", convId: "g:1", items: [{ handle: H1, name: "" }] },
      { t: "members", convId: "g:1", items: [{ handle: "aci:x", name: "Ana" }] },
      { t: "members", convId: "g:1", items: [{ handle: H1, name: "Ana", aci: "x" }] },
      { t: "members", convId: "g:1", items: [{ handle: H1, name: "x".repeat(LIMITS.memberName + 1) }] },
      { t: "members", convId: "g:1", items: [{ handle: H1, name: "Ana" }, { handle: H1, name: "Bo" }] },
      { t: "members", convId: "g:1", items: null },
      { t: "members", convId: "g:1", items: [], x: 1 },
      { t: "members", convId: "g:1", items: [], failed: true },
      { t: "members", convId: "g:1", failed: false },
      { t: "members", convId: "g:1", failed: 1 },
      { t: "members", convId: "g:1" },
    ]) assert.equal(parse(bad), null, JSON.stringify(bad));
  }
  // At most LIMITS.members (the core's MAX_LIST_ENTRIES) members.
  assert.equal(LIMITS.members, 1001);
  const hex = (i) => i.toString(16).padStart(32, "0");
  const big = (n) => ({ t: "members", convId: "g:1", items: Array.from({ length: n }, (_, i) => ({ handle: hex(i), name: "M" })) });
  assert.equal(parseWorkerEvent(big(1001)).items.length, 1001);
  assert.equal(parseWorkerEvent(big(1002)), null);
});

test("failed_edit_and_delete_flags_are_booleans_where_they_apply", () => {
  const own = { ...msg, id: "me.1", outgoing: true, status: "sent" };
  const ef = { ...own, edited: true, editFailed: true };
  const df = { ...own, body: "", deleted: true, deleteFailed: true };
  assert.equal(parseWorkerEvent(messages([ef])).items[0].editFailed, true);
  assert.equal(parseWorkerEvent(messages([df])).items[0].deleteFailed, true);
  assert.equal(parseViewUpdate(messages([ef])).items[0].editFailed, true);
  assert.equal(parseViewUpdate(messages([df])).items[0].deleteFailed, true);
  const plain = parseWorkerEvent(messages([own])).items[0];
  assert.ok(!Object.hasOwn(plain, "editFailed") && !Object.hasOwn(plain, "deleteFailed"));
  for (const bad of [
    { ...ef, editFailed: false }, { ...ef, editFailed: 1766000000000 }, { ...df, deleteFailed: false },
    { ...df, deleteFailed: 1766000000000 },
    // Only on our own edited live message / our own tombstone.
    { ...own, editFailed: true }, { ...ef, outgoing: false, status: "received" },
    { ...own, deleteFailed: true }, { ...df, outgoing: false, status: "received" },
    { ...df, editFailed: true },
  ]) assert.equal(parseWorkerEvent(messages([bad])), null, JSON.stringify(bad));
});

test("edit_any_time_and_edit_ranges_are_strict", () => {
  const own = { ...msg, id: "me.1", body: "hi \uFFFC bold", outgoing: true, status: "sent", canEdit: true };
  const ranges = [{ start: 3, length: 1, kind: "mention" }, { start: 5, length: 4, kind: "bold" }, { start: 5, length: 4, kind: "spoiler" }];
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    const m = parse(messages([{ ...own, editAnyTime: true, editRanges: ranges }])).items[0];
    assert.equal(m.editAnyTime, true);
    assert.deepEqual(m.editRanges, ranges);
  }
  for (const kind of ["italic", "strikethrough", "monospace"]) {
    assert.ok(parseWorkerEvent(messages([{ ...own, editRanges: [{ start: 0, length: 1, kind }] }])), kind);
  }
  for (const bad of [
    { ...own, editAnyTime: false }, { ...own, editAnyTime: 1 }, { ...own, canEdit: undefined, editAnyTime: true },
    { ...own, editRanges: [] }, { ...own, editRanges: [{ start: 0, length: 0, kind: "bold" }] },
    { ...own, editRanges: [{ start: 10, length: 4, kind: "bold" }] }, // past the body
    { ...own, editRanges: [{ start: 0, length: 1, kind: "underline" }] },
    { ...own, editRanges: [{ start: 0, length: 1, kind: "mention", name: "Ana" }] },
    { ...own, editRanges: [{ start: 0, length: 1, kind: "mention", aci: "x" }] },
    { ...own, canEdit: undefined, editRanges: ranges },
    // More distinct starts than the core's MAX_EDIT_STARTS (it then sends no canEdit, no editRanges).
    { ...own, body: "x".repeat(600), editRanges: Array.from({ length: LIMITS.editStarts + 1 }, (_, i) => ({ start: i, length: 1, kind: "bold" })) },
    // More entries than six kinds at each start.
    { ...own, editRanges: Array.from({ length: 6 * LIMITS.editStarts + 1 }, () => ({ start: 0, length: 1, kind: "bold" })) },
  ]) {
    for (const k of Object.keys(bad)) if (bad[k] === undefined) delete bad[k];
    assert.equal(parseWorkerEvent(messages([bad])), null, JSON.stringify(bad));
  }
});

test("edit_ranges_bound_matches_the_core_and_a_big_message_keeps_the_page", async () => {
  const { readFile } = await import("node:fs/promises");
  const src = await readFile(new URL("../../core/src/model.rs", import.meta.url), "utf8");
  const ranges = Number(/pub const MAX_RANGES: usize = (\d+);/.exec(src)?.[1]);
  assert.match(src, /pub const MAX_EDIT_STARTS: usize = MAX_RANGES;/);
  assert.equal(LIMITS.editStarts, ranges, "the parser's bound is the core's");
  // Exactly at the bound: 250 starts with two kinds each parse.
  const body = "ab".repeat(250);
  const er = Array.from({ length: 250 }, (_, i) => [{ start: 2 * i, length: 1, kind: "bold" }, { start: 2 * i, length: 1, kind: "italic" }]).flat();
  const own = { ...msg, id: "me.1", body, outgoing: true, status: "sent", canEdit: true, editRanges: er };
  assert.equal(parseWorkerEvent(messages([own])).items[0].editRanges.length, 500);
  // Over it the core sends neither: such a message (no canEdit) does not break the page.
  const big = { ...msg, id: "me.2", body: "ab".repeat(251), outgoing: true, status: "sent", canReact: true, canDelete: true };
  assert.equal(parseWorkerEvent(messages([own, big])).items.length, 2);
});

test("action_flags_are_true_only_on_our_own_live_messages", () => {
  const own = { ...msg, id: "me.1", outgoing: true, status: "sent" };
  const all = { ...own, canReact: true, canEdit: true, canDelete: true };
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    const m = parse(messages([all])).items[0];
    assert.deepEqual([m.canReact, m.canEdit, m.canDelete], [true, true, true]);
    const plain = parse(messages([own])).items[0];
    assert.ok(!["canReact", "canEdit", "canDelete"].some((k) => Object.hasOwn(plain, k)));
  }
  for (const k of ["canReact", "canEdit", "canDelete"]) {
    for (const bad of [
      { ...own, [k]: false }, { ...own, [k]: 1 }, { ...own, [k]: "true" },
      // Only our own messages, never a tombstone.
      { ...msg, [k]: true }, { ...own, body: "", deleted: true, [k]: true },
    ]) assert.equal(parseWorkerEvent(messages([bad])), null, JSON.stringify(bad));
  }
});

test("protocol_lists_match_the_core", async () => {
  // The UI's parser accepts exactly the core's fixed texts: read from the Rust source.
  const { readFile } = await import("node:fs/promises");
  const root = new URL("../../core/src/", import.meta.url);
  const src = (await readFile(new URL("client.rs", root), "utf8")) + (await readFile(new URL("client/actions.rs", root), "utf8"));
  const consts = new Map([...src.matchAll(/pub const (ERR_[A-Z_]+): &str = "([^"]*)";/g)].map((m) => [m[1], m[2]]));
  const unesc = (s) => s.replace(/\\u\{([0-9A-Fa-f]+)\}/g, (_, h) => String.fromCodePoint(parseInt(h, 16)));
  const array = (name) => {
    const m = new RegExp(`pub const ${name}: \\[&str; (\\d+)\\] = \\[([^\\]]*)\\];`).exec(src);
    assert.ok(m, name);
    const items = m[2].split(",").map((s) => s.trim()).filter((s) => s && !s.startsWith("//")).map((s) => {
      if (s.startsWith("\"")) return unesc(s.slice(1, -1));
      assert.ok(consts.has(s), s);
      return consts.get(s);
    });
    assert.equal(items.length, Number(m[1]), name);
    return items;
  };
  const P = await import("../build/protocol.js");
  assert.deepEqual([...P.ACTION_ERRORS], array("ACTION_ERRORS"));
  assert.deepEqual([...P.DEFAULT_REACTIONS], array("DEFAULT_REACTIONS"));
  // The text-send failures that cross as they are: each one a protocol refusal the core makes
  // (a perr / CoreError::Protocol literal or an ERR_ constant), outside its tests.
  const { readdir } = await import("node:fs/promises");
  const files = (await readdir(root, { recursive: true })).filter((f) => f.endsWith(".rs") && !/(^|\/)tests?(\/|\.rs$)|_tests?\.rs$/.test(f));
  let all = "";
  for (const f of files) all += await readFile(new URL(f, root), "utf8");
  const made = new Set([
    ...[...all.matchAll(/(?:perr|CoreError::Protocol)\(\s*"([^"]+)"/g)].map((m) => m[1]),
    ...[...all.matchAll(/pub(?:\(crate\))? const ERR_[A-Z_]+: &str = "([^"]*)";/g)].map((m) => m[1]),
  ]);
  const W = await import("../build/worker-logic.js");
  assert.ok(W.SEND_FAILURE_TEXTS.length > 0);
  assert.equal(new Set(W.SEND_FAILURE_TEXTS).size, W.SEND_FAILURE_TEXTS.length, "no duplicates");
  for (const t of W.SEND_FAILURE_TEXTS) assert.ok(made.has(t), `the core refuses with "${t}"`);
  // The attachment list plus the wasm layer's own "bad dimensions" (order free).
  assert.deepEqual([...P.ATTACHMENT_SEND_ERRORS].sort(), [...array("ATTACHMENT_SEND_ERRORS"), "bad dimensions"].sort());
});

test("loading_marker_parses_strictly_at_both_hops", () => {
  // `complete: true` closes the stored chat list's load (possibly empty); absent or exactly `true`.
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    assert.deepEqual(parse({ t: "conversations", items: [], complete: true }), { t: "conversations", items: [], complete: true });
    assert.deepEqual(parse({ t: "conversations", items: [conv] }), { t: "conversations", items: [conv] });
    for (const v of [false, 1, "true", null]) assert.equal(parse({ t: "conversations", items: [], complete: v }), null, String(v));
    // An empty page (the answer to opening an empty chat) is a valid addition.
    assert.deepEqual(parse(messages([])), messages([]));
    // `first: true` marks the answer to openConversation: absent or exactly `true`, only on an
    // addition (never on an update or an older page).
    assert.deepEqual(parse({ ...messages([]), first: true }), { ...messages([]), first: true });
    assert.deepEqual(parse({ ...messages([msg]), first: true }), { ...messages([msg]), first: true });
    for (const v of [false, 1, "true", null]) assert.equal(parse({ ...messages([]), first: v }), null, String(v));
    assert.equal(parse({ ...messages([msg]), first: true, update: true }), null);
    assert.equal(parse({ ...messages([msg]), append: false, first: true }), null);
  }
});

test("core_failed_comes_from_the_shell_only", () => {
  assert.deepEqual(parseViewUpdate({ t: "coreFailed" }), { t: "coreFailed" });
  assert.equal(parseViewUpdate({ t: "coreFailed", message: "x" }), null);
  assert.equal(parseWorkerEvent({ t: "coreFailed" }), null, "a worker cannot raise it");
});

test("lock_failed_is_worker_to_shell_only", () => {
  assert.deepEqual(parseWorkerEvent({ t: "lockFailed" }), { t: "lockFailed" });
  assert.equal(parseWorkerEvent({ t: "lockFailed", why: "x" }), null);
  assert.equal(parseViewUpdate({ t: "lockFailed" }), null, "never reaches the renderer");
});

test("locking_is_worker_to_shell_only", () => {
  // Task 2 fix round 4 (e): the worker is about to lock its client (any path); the shell
  // clears the screen and arms its grace.
  assert.deepEqual(parseWorkerEvent({ t: "locking" }), { t: "locking" });
  assert.equal(parseWorkerEvent({ t: "locking", why: "x" }), null);
  assert.equal(parseViewUpdate({ t: "locking" }), null, "never reaches the renderer");
});

// ---- startup-speed Task 3: pending outgoing texts ------------------------------------------
const TOKEN = "0123456789abcdef0123456789abcdef";

test("send_text_token_is_opaque_bounded_and_strict_at_both_hops", () => {
  const a = { t: "sendText", convId: "c", text: "x", token: TOKEN };
  for (const parse of [parseRendererAction, parseShellCommand]) {
    assert.deepEqual(parse(a), a);
    assert.deepEqual(parse({ ...a, replyTo: "a.1", mentions: [{ start: 0, length: 1, member: TOKEN }], text: "\uFFFC" }),
      { ...a, replyTo: "a.1", mentions: [{ start: 0, length: 1, member: TOKEN }], text: "\uFFFC" });
    // Without a token as before.
    assert.deepEqual(parse({ t: "sendText", convId: "c", text: "x" }), { t: "sendText", convId: "c", text: "x" });
    for (const bad of ["", TOKEN.toUpperCase(), TOKEN.slice(1), TOKEN + "0", "g".repeat(32), 1, null, true, [TOKEN]]) {
      assert.equal(parse({ ...a, token: bad }), null, JSON.stringify(bad));
    }
  }
});

test("text_send_answers_are_strict_and_reach_the_renderer", () => {
  const done = { t: "textSendDone", convId: "aci:1", token: TOKEN };
  const failed = { t: "textSendFailed", convId: "aci:1", token: TOKEN, code: "failed", message: "send failed" };
  const refused = { ...failed, code: "not-member", message: "" };
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    assert.deepEqual(parse(done), done);
    assert.deepEqual(parse(failed), failed);
    assert.deepEqual(parse(refused), refused);
    for (const bad of [{ ...done, x: 1 }, { ...done, token: "x" }, { ...done, token: TOKEN.toUpperCase() }, { ...done, convId: "" },
      { t: "textSendDone", convId: "aci:1" }, { ...done, messageId: "a.1" },
      { ...failed, code: "nope" }, { ...failed, message: 1 }, { ...failed, token: undefined }, { ...refused, message: "x" },
      { ...failed, message: "x".repeat(LIMITS.message + 1) }, { t: "textSendFailed", convId: "aci:1", token: TOKEN, code: "failed" }]) {
      assert.equal(parse(bad), null, JSON.stringify(bad));
    }
  }
});

test("text_send_answers_carry_only_our_own_stored_message_of_that_chat", () => {
  const ours = { ...msg, id: "me.1", sender: "me", outgoing: true, status: "sent" };
  const done = { t: "textSendDone", convId: "aci:1", token: TOKEN, message: ours };
  const rec = { ...ours, status: "failed" };
  const failed = { t: "textSendFailed", convId: "aci:1", token: TOKEN, code: "failed", message: "network error", record: rec };
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    assert.deepEqual(parse(done), done);
    assert.deepEqual(parse(failed), failed);
    for (const bad of [{ ...done, message: msg }, { ...done, message: { ...ours, convId: "aci:2" } }, { ...done, message: "x" },
      { ...failed, record: ours }, { ...failed, record: msg }, { ...failed, record: { ...rec, convId: "aci:2" } },
      { ...failed, code: "not-member", message: "", record: rec }]) {
      assert.equal(parse(bad), null, JSON.stringify(bad));
    }
  }
});

test("a_failed_answer_may_say_its_record_was_shown_already", () => {
  const f = { t: "textSendFailed", convId: "aci:1", token: TOKEN, code: "failed", message: "network error", recordShown: true };
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    assert.deepEqual(parse(f), f);
    for (const bad of [{ ...f, recordShown: false }, { ...f, recordShown: 1 }, { ...f, code: "ended", message: "" },
      { ...f, record: { ...msg, id: "me.1", outgoing: true, status: "failed" } }]) {
      assert.equal(parse(bad), null, JSON.stringify(bad));
    }
  }
});

// ---- Task 4: the notification content setting (facts 6.13) --------------------------------

test("notify_content_messages_are_strict_enums_at_every_hop", () => {
  assert.deepEqual([...NOTIFY_CONTENTS], ["count", "name", "message"], "Desktop's stored values");
  for (const content of NOTIFY_CONTENTS) {
    assert.deepEqual(parseRendererAction({ t: "setNotifyContent", content }), { t: "setNotifyContent", content });
    assert.deepEqual(parseShellCommand({ t: "setNotifyContent", content }), { t: "setNotifyContent", content });
    assert.deepEqual(parseWorkerEvent({ t: "notifyContent", content }), { t: "notifyContent", content });
    assert.deepEqual(parseViewUpdate({ t: "notifyContent", content }), { t: "notifyContent", content });
  }
  for (const v of ["", "Count", "off", "nameAndMessage", "message ", 1, null, undefined, ["name"], { toString: () => "name" }]) {
    assert.equal(parseRendererAction({ t: "setNotifyContent", content: v }), null, String(v));
    assert.equal(parseShellCommand({ t: "setNotifyContent", content: v }), null, String(v));
    assert.equal(parseWorkerEvent({ t: "notifyContent", content: v }), null, String(v));
    assert.equal(parseViewUpdate({ t: "notifyContent", content: v }), null, String(v));
  }
  // The renderer sends the value only: no text, no extra key.
  assert.equal(parseRendererAction({ t: "setNotifyContent", content: "name", title: "x" }), null);
  assert.equal(parseShellCommand({ t: "setNotifyContent", content: "name", x: 1 }), null);
  assert.equal(parseWorkerEvent({ t: "notifyContent", content: "name", x: 1 }), null);
  assert.equal(parseRendererAction(Object.assign(Object.create({ content: "name" }), { t: "setNotifyContent" })), null, "inherited");
  // Never the other direction.
  assert.equal(parseRendererAction({ t: "notifyContent", content: "name" }), null);
  assert.equal(parseViewUpdate({ t: "setNotifyContent", content: "name" }), null);
});

test("name_and_content_shows_text_per_desktop_rules", () => {
  // incoming may carry the message id and the core's title and body (worker -> shell only).
  const full = { t: "incoming", convId: "c", msgId: "a.1", title: "Bob", body: "hi" };
  assert.deepEqual(parseWorkerEvent(full), full);
  assert.deepEqual(parseWorkerEvent({ t: "incoming", convId: "c", msgId: "a.1" }), { t: "incoming", convId: "c", msgId: "a.1" });
  // Title and body together, bounded; an empty body is Desktop's empty text.
  assert.deepEqual(parseWorkerEvent({ ...full, body: "" }), { ...full, body: "" });
  assert.equal(parseWorkerEvent({ t: "incoming", convId: "c", msgId: "a.1", title: "Bob" }), null, "no body");
  assert.equal(parseWorkerEvent({ t: "incoming", convId: "c", msgId: "a.1", body: "hi" }), null, "no title");
  assert.equal(parseWorkerEvent({ t: "incoming", convId: "c", title: "Bob", body: "hi" }), null, "text needs the id");
  assert.equal(parseWorkerEvent({ ...full, title: "" }), null, "empty title");
  assert.equal(parseWorkerEvent({ ...full, title: "x".repeat(LIMITS.notifyTitle + 1) }), null);
  assert.equal(parseWorkerEvent({ ...full, body: "x".repeat(LIMITS.notifyBody + 1) }), null);
  assert.deepEqual(parseWorkerEvent({ ...full, title: "x".repeat(LIMITS.notifyTitle), body: "y".repeat(LIMITS.notifyBody) }).t, "incoming");
  assert.equal(parseWorkerEvent({ ...full, msgId: "" }), null);
  assert.equal(parseWorkerEvent({ ...full, icon: "x" }), null, "extra key");
  assert.equal(parseViewUpdate(full), null, "never to the renderer");
  // The core's answer: exactly title and body, or null.
  assert.deepEqual(parseCoreNotificationText(JSON.stringify({ title: "Bob", body: "hi" })), { title: "Bob", body: "hi" });
  for (const bad of [null, undefined, "", "{}", "[]", "null", JSON.stringify({ title: "Bob" }), JSON.stringify({ title: "Bob", body: "hi", x: 1 }),
    JSON.stringify({ title: "", body: "hi" }), JSON.stringify({ title: 1, body: "hi" }), JSON.stringify({ title: "x".repeat(LIMITS.notifyTitle + 1), body: "" }), "{bad"]) {
    assert.equal(parseCoreNotificationText(bad), null, String(bad));
  }
});

test("reaction_notifications_follow_the_setting", () => {
  // reactionNotify names the conversation and our message only.
  assert.deepEqual(parseCoreReactionNotify({ type: "reactionNotify", convId: "g:1", messageId: "me.5" }), { convId: "g:1", messageId: "me.5" });
  for (const bad of [
    { type: "reactionNotify", convId: "g:1" },
    { type: "reactionNotify", convId: "g:1", messageId: "" },
    { type: "reactionNotify", convId: "g:1", messageId: 5 },
    { type: "reactionNotify", convId: "g:1", messageId: "x".repeat(LIMITS.id + 1) },
    { type: "reactionNotify", convId: "g:1", messageId: "m", reactor: "aci" },
    { type: "reactionNotify", messageId: "m" },
  ]) assert.equal(parseCoreReactionNotify(bad), null, JSON.stringify(bad));
});

test("protocol_rejects_non_table_emoji", async () => {
  const { allTableEmoji } = await import("../build/emoji-set.js");
  const all = allTableEmoji();
  const react = (emoji, remove = false) => ({ t: "react", convId: "g:1", msgId: "a.1", emoji, remove });
  for (const parse of [parseRendererAction, parseShellCommand]) {
    // Any emoji of the core's table: parents, one-tone and two-tone variants (Desktop's "More").
    for (const e of ["\u{1F525}", "\u{1F44D}\u{1F3FD}", "\u{1FAF1}\u{1F3FB}\u200D\u{1FAF2}\u{1F3FF}", "\u{1F1E9}\u{1F1EA}", all[0], all[all.length - 1]]) {
      assert.deepEqual(parse(react(e)), react(e), JSON.stringify(e));
    }
    for (const e of all) assert.ok(parse(react(e)), JSON.stringify(e));
    // Anything else is refused for a new reaction: text, a heart without its selector, two
    // emoji, a stray tone, an emoji with a space, a bidi control.
    for (const e of ["\u2764", "lol", "a", "\u{1F44D}\u{1F44D}", "\u{1F3FD}", "\u{1F44D} ", "\u202E", "\u{1F44D}\u200D", "constructor", "__proto__"]) {
      assert.equal(parse(react(e)), null, JSON.stringify(e));
    }
    // A removal still names ours, whatever it is (the core checks it is ours).
    assert.deepEqual(parse(react("\u2764", true)), react("\u2764", true));
  }
});

test("emoji_prefs_messages_are_strict", async () => {
  const { LIMITS } = await import("../build/protocol.js");
  assert.equal(LIMITS.emojiRecents, 32);
  for (const parse of [parseRendererAction, parseShellCommand]) {
    assert.deepEqual(parse({ t: "useEmoji", emoji: "\u{1F44D}\u{1F3FD}" }), { t: "useEmoji", emoji: "\u{1F44D}\u{1F3FD}" });
    for (const tone of [0, 1, 2, 3, 4, 5]) assert.deepEqual(parse({ t: "setSkinTone", tone }), { t: "setSkinTone", tone });
    for (const bad of [
      { t: "useEmoji", emoji: "\u2764" }, { t: "useEmoji", emoji: "lol" }, { t: "useEmoji" }, { t: "useEmoji", emoji: "\u{1F44D}", x: 1 },
      { t: "useEmoji", emoji: ["\u{1F44D}"] },
      { t: "setSkinTone", tone: 6 }, { t: "setSkinTone", tone: -1 }, { t: "setSkinTone", tone: 1.5 }, { t: "setSkinTone", tone: "1" },
      { t: "setSkinTone", tone: null }, { t: "setSkinTone" }, { t: "setSkinTone", tone: 1, x: 1 },
    ]) assert.equal(parse(bad), null, JSON.stringify(bad));
  }
  const many = ["\u{1F600}", "\u{1F603}", "\u{1F604}", "\u{1F601}", "\u{1F606}", "\u{1F605}", "\u{1F923}", "\u{1F602}",
    "\u{1F642}", "\u{1F643}", "\u{1FAE0}", "\u{1F609}", "\u{1F60A}", "\u{1F607}", "\u{1F970}", "\u{1F60D}", "\u{1F929}",
    "\u{1F618}", "\u{1F617}", "\u263A\uFE0F", "\u{1F61A}", "\u{1F619}", "\u{1F972}", "\u{1F60B}", "\u{1F61B}", "\u{1F61C}",
    "\u{1F92A}", "\u{1F61D}", "\u{1F911}", "\u{1F917}", "\u{1F92D}", "\u{1FAE2}", "\u{1FAE3}"];
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    const ok = [
      { t: "emojiPrefs", skinTone: null, recents: [] },
      { t: "emojiPrefs", skinTone: 0, recents: ["\u{1F44D}", "\u2764\uFE0F"] },
      { t: "emojiPrefs", skinTone: 5, recents: many.slice(0, 32) },
    ];
    for (const e of ok) assert.deepEqual(parse(e), e, JSON.stringify(e));
    for (const bad of [
      { t: "emojiPrefs", skinTone: null, recents: many },
      { t: "emojiPrefs", skinTone: 6, recents: [] },
      { t: "emojiPrefs", skinTone: "1F3FB", recents: [] },
      { t: "emojiPrefs", recents: [] },
      { t: "emojiPrefs", skinTone: null },
      { t: "emojiPrefs", skinTone: null, recents: "\u{1F44D}" },
      // Parents of the table only, each once: a variant, text or a repeat is refused.
      { t: "emojiPrefs", skinTone: null, recents: ["\u{1F44D}\u{1F3FD}"] },
      { t: "emojiPrefs", skinTone: null, recents: ["\u2764"] },
      { t: "emojiPrefs", skinTone: null, recents: ["\u{1F44D}", "\u{1F44D}"] },
      { t: "emojiPrefs", skinTone: null, recents: [5] },
      { t: "emojiPrefs", skinTone: null, recents: [], x: 1 },
    ]) assert.equal(parse(bad), null, JSON.stringify(bad));
  }
});

test("worker_attachment_errors_carry_an_optional_strict_purpose", () => {
  const base = { t: "attachmentError", msgId: "a.1", index: 0, code: "gone" };
  assert.deepEqual(parseWorkerEvent(base), base, "a keep's error: no purpose");
  for (const purpose of ["view", "save"]) assert.deepEqual(parseWorkerEvent({ ...base, purpose, seq: 2 }), { ...base, purpose, seq: 2 });
  for (const bad of [{ ...base, purpose: "print", seq: 2 }, { ...base, purpose: null, seq: 2 }, { ...base, purpose: "save", seq: 2, x: 1 },
    { ...base, purpose: ["save"], seq: 2 }, { ...base, purpose: "save" }, { ...base, purpose: "save", seq: -2 }, { ...base, purpose: "save", seq: "2" }]) {
    assert.equal(parseWorkerEvent(bad), null, JSON.stringify(bad));
  }
  // The renderer never sees a purpose.
  assert.deepEqual(parseViewUpdate({ ...base, purpose: "save" }), base);
  // keepDone: the shell's only (strict), never the renderer's.
  assert.deepEqual(parseWorkerEvent({ t: "keepDone", msgId: "a.1", index: 0 }), { t: "keepDone", msgId: "a.1", index: 0 });
  for (const bad of [{ t: "keepDone", msgId: "a.1" }, { t: "keepDone", msgId: "a.1", index: 0, x: 1 }, { t: "keepDone", msgId: "a.1", index: 99 }]) {
    assert.equal(parseWorkerEvent(bad), null, JSON.stringify(bad));
  }
  assert.equal(parseViewUpdate({ t: "keepDone", msgId: "a.1", index: 0 }), null);
});

test("a_late_reset_answer_is_strict", () => {
  assert.deepEqual(parseWorkerEvent({ t: "reset", ok: true }), { t: "reset", ok: true });
  assert.deepEqual(parseWorkerEvent({ t: "reset", ok: false, late: true }), { t: "reset", ok: false, late: true });
  for (const late of [false, 1, "true", null]) assert.equal(parseWorkerEvent({ t: "reset", ok: true, late }), null, String(late));
  assert.equal(parseWorkerEvent({ t: "reset", ok: true, late: true, x: 1 }), null);
});

test("conversationRemoved_parses_only_known_shape", () => {
  for (const parse of [parseWorkerEvent, parseViewUpdate]) {
    const cr = { t: "conversationRemoved", convId: "aci:1" };
    assert.deepEqual(parse(cr), cr);
    for (const bad of [{ ...cr, extra: 1 }, { ...cr, hidden: true }, { t: "conversationRemoved" }, { ...cr, convId: "" },
      { ...cr, convId: 5 }, { ...cr, convId: "x".repeat(LIMITS.id + 1) }]) {
      assert.equal(parse(bad), null, JSON.stringify(bad));
    }
  }
  // A conversation never carries `hidden` to the renderer.
  for (const hidden of [true, false, null, undefined]) {
    assert.equal(parseViewUpdate({ t: "conversations", items: [{ ...conv, hidden }] }), null, String(hidden));
  }
});

test("nav_messages_carry_only_a_level", () => {
  for (const level of ["chat", "viewer", "sheet"]) {
    assert.deepEqual(parseRendererAction({ t: "navPush", level }), { t: "navPush", level });
  }
  for (const bad of [{ t: "navPush", level: "dialog" }, { t: "navPush", level: "list" }, { t: "navPush", level: "base" },
    { t: "navPush" }, { t: "navPush", level: "chat", id: "aci:1" }, { t: "navPush", level: "Chat" }, { t: "navPush", level: 1 }]) {
    assert.equal(parseRendererAction(bad), null, JSON.stringify(bad));
  }
  assert.equal(parseRendererAction(Object.assign(Object.create({ level: "chat" }), { t: "navPush" })), null, "inherited level");
  assert.deepEqual(parseRendererAction({ t: "navBack" }), { t: "navBack" });
  assert.equal(parseRendererAction({ t: "navBack", level: "chat" }), null);
  assert.equal(parseRendererAction({ t: "navBack", convId: "aci:1" }), null);
  for (const level of ["list", "chat", "viewer", "sheet"]) {
    assert.deepEqual(parseViewUpdate({ t: "navLevel", level }), { t: "navLevel", level });
  }
  for (const bad of [{ t: "navLevel", level: "dialog" }, { t: "navLevel", level: "base" }, { t: "navLevel" },
    { t: "navLevel", level: "chat", n: 2 }]) {
    assert.equal(parseViewUpdate(bad), null, JSON.stringify(bad));
  }
  // Each in its own direction only.
  assert.equal(parseViewUpdate({ t: "navPush", level: "chat" }), null);
  assert.equal(parseViewUpdate({ t: "navBack" }), null);
  assert.equal(parseRendererAction({ t: "navLevel", level: "list" }), null);
  assert.equal(parseWorkerEvent({ t: "navLevel", level: "list" }), null);
  assert.equal(parseShellCommand({ t: "navPush", level: "chat" }), null);
});

test("attachment_view_audio_fields_are_strict", async () => {
  const { isAudioType } = await import("../build/protocol.js");
  const audio = { ...att, contentType: "audio/mpeg", fileName: null, width: 0, height: 0, blurHash: null };
  const one = (a) => parseWorkerEvent(messages([{ ...msg, attachments: [a] }]))?.items[0].attachments[0] ?? null;
  // Accepted: each field alone and all together; absent fields stay absent.
  const wave = Array.from({ length: 100 }, (_, i) => (i * 37) % 256);
  assert.deepEqual(one({ ...audio, voice: true, waveform: wave, durationMs: 65_000 }),
    { ...audio, voice: true, waveform: wave, durationMs: 65_000 });
  assert.deepEqual(one({ ...audio, waveform: [0] }), { ...audio, waveform: [0] });
  assert.deepEqual(one({ ...audio, waveform: [255] }).waveform, [255]);
  assert.equal(one({ ...audio, durationMs: 0 }).durationMs, 0);
  assert.equal(one({ ...audio, durationMs: 86_400_000 }).durationMs, 86_400_000);
  const plain = one(audio);
  for (const k of ["voice", "waveform", "durationMs"]) assert.ok(!Reflect.ownKeys(plain).includes(k), k);
  // Rejected: the whole view (and so the event), as for other bad fields.
  const bad = [
    { waveform: Array(101).fill(1) }, { waveform: [256] }, { waveform: [1.5] }, { waveform: ["a"] }, { waveform: [-1] },
    { waveform: [] }, { waveform: "abc" }, { waveform: null }, { waveform: [Number.NaN] },
    { durationMs: -1 }, { durationMs: 1e9 }, { durationMs: 1.5 }, { durationMs: 86_400_001 }, { durationMs: "5" },
    { durationMs: null }, { durationMs: Infinity }, { durationMs: Number.NaN },
    { voice: false }, { voice: 1 }, { voice: "true" }, { voice: null },
  ];
  for (const b of bad) {
    const m = { ...msg, attachments: [{ ...audio, ...b }] };
    assert.equal(parseWorkerEvent(messages([m])), null, JSON.stringify(b));
    assert.equal(parseViewUpdate(messages([m])), null, JSON.stringify(b));
  }
  // Desktop's audio test (MIME.isAudio): audio/*, but not AIFF; parameters and case ignored.
  for (const t of ["audio/mpeg", "audio/aac", "audio/ogg; codecs=opus", "AUDIO/MP4", "audio/x-m4a"]) assert.ok(isAudioType(t), t);
  for (const t of ["audio/aiff", "audio/x-aiff", "AUDIO/AIFF", "video/mp4", "image/png", "audio", "audio/", "xaudio/mpeg", ""]) {
    assert.ok(!isAudioType(t), t);
  }
});

// ---- Voice notes (Task 5): the slot, the strip's state, the shell's voice send ----

test("voice_messages_are_exact_and_voice_comes_only_from_the_shell", () => {
  // voiceSlot: renderer -> shell, exact keys, replyTo as any send's.
  assert.deepEqual(parseRendererAction({ t: "voiceSlot", convId: "aci:1", show: true }), { t: "voiceSlot", convId: "aci:1", show: true });
  assert.deepEqual(parseRendererAction({ t: "voiceSlot", convId: "aci:1", show: true, replyTo: "a.1" }),
    { t: "voiceSlot", convId: "aci:1", show: true, replyTo: "a.1" });
  assert.deepEqual(parseRendererAction({ t: "voiceSlot", convId: "aci:1", show: false }), { t: "voiceSlot", convId: "aci:1", show: false });
  for (const bad of [
    { t: "voiceSlot", convId: "aci:1", show: true, extra: 1 },
    { t: "voiceSlot", convId: "aci:1", show: "yes" },
    { t: "voiceSlot", convId: "aci:1" },
    { t: "voiceSlot", show: true },
    { t: "voiceSlot", convId: "", show: true },
    { t: "voiceSlot", convId: "aci:1", show: true, replyTo: "" },
    { t: "voiceSlot", convId: "aci:1", show: true, replyTo: 5 },
  ]) assert.equal(parseRendererAction(bad), null, JSON.stringify(bad));
  // voiceState: shell -> renderer, exact; `sent` only with "idle".
  assert.deepEqual(parseViewUpdate({ t: "voiceState", state: "open", sent: false }), { t: "voiceState", state: "open", sent: false });
  assert.deepEqual(parseViewUpdate({ t: "voiceState", state: "idle", sent: true }), { t: "voiceState", state: "idle", sent: true });
  assert.deepEqual(parseViewUpdate({ t: "voiceState", state: "idle", sent: false }), { t: "voiceState", state: "idle", sent: false });
  for (const bad of [
    { t: "voiceState", state: "open", sent: true },
    { t: "voiceState", state: "recording", sent: false },
    { t: "voiceState", state: "idle" },
    { t: "voiceState", state: "idle", sent: 1 },
    { t: "voiceState", state: "idle", sent: false, x: 1 },
  ]) assert.equal(parseViewUpdate(bad), null, JSON.stringify(bad));
  // sendAttachment.voice: the shell's command only; the renderer's action refuses the key.
  const voice = { waveform: [0, 128, 255], durationS: 1.5 };
  const cmd = sendAtt({ fileName: null, voice });
  assert.equal(parseRendererAction(cmd), null, "a renderer never sends a voice note");
  assert.equal(parseRendererAction(sendAtt({ fileName: null, voice: undefined })), null, "not even an undefined voice key");
  const p = parseShellCommand(cmd);
  assert.deepEqual(p.voice, voice);
  assert.equal(p.bytes, cmd.bytes);
  assert.deepEqual(parseShellCommand(sendAtt({ fileName: null, voice, replyTo: "a.1" })).replyTo, "a.1", "a voice note may quote (R6)");
  assert.deepEqual(parseShellCommand(sendAtt({ fileName: null, voice: { waveform: [], durationS: 3601 } })).voice, { waveform: [], durationS: 3601 });
  assert.deepEqual(parseShellCommand(sendAtt({ fileName: null, voice: { waveform: Array(100).fill(7), durationS: 0.01 } })).voice.waveform.length, 100);
  for (const v of [
    { waveform: Array(101).fill(0), durationS: 1 },
    { waveform: [256], durationS: 1 },
    { waveform: [-1], durationS: 1 },
    { waveform: [1.5], durationS: 1 },
    { waveform: ["1"], durationS: 1 },
    { waveform: [0], durationS: 0 },
    { waveform: [0], durationS: -1 },
    { waveform: [0], durationS: 3601.5 },
    { waveform: [0], durationS: Number.NaN },
    { waveform: [0], durationS: Infinity },
    { waveform: [0], durationS: "1" },
    { waveform: [0] },
    { durationS: 1 },
    { waveform: [0], durationS: 1, extra: 1 },
    { waveform: new Uint8Array([0]), durationS: 1 },
    null, [], "x",
  ]) assert.equal(parseShellCommand(sendAtt({ fileName: null, voice: v })), null, JSON.stringify(v));
  // A voice note carries no file name, caption, retry, mentions or styles (the core refuses them too).
  for (const over of [{ fileName: "a.mp3" }, { caption: "hi" }, { retryOf: "me.1" },
    { caption: "\uFFFC x", mentions: [{ start: 0, length: 1, member: "0123456789abcdef0123456789abcdef" }] },
    { caption: "hi", styles: [{ start: 0, length: 2, style: "bold" }] }]) {
    assert.equal(parseShellCommand(sendAtt({ fileName: null, voice, ...over })), null, JSON.stringify(over));
  }
  // The core's code for a refused voice note is a known send error.
  assert.ok(parseWorkerEvent({ t: "attachmentSendFailed", convId: "aci:1", error: "bad voice note", notSaved: false }));
});

// ---- typing indicators (Task 4) ---------------------------------------------------------------

const ACI = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
const coreTyping = (over = {}) => ({ type: "typing", convId: "g:abc", sender: ACI, on: true, ...over });

/** Bad forms of a `{convId, sender, on}` message (`base` is the valid one, with its tag). */
function typingBadForms(base) {
  const getter = { ...base };
  delete getter.sender;
  Object.defineProperty(getter, "sender", { get: () => ACI, enumerable: true });
  const inherited = Object.assign(Object.create({ on: true }), base);
  delete inherited.on;
  return [
    ["extra key", { ...base, extra: 1 }],
    ["on: 1", { ...base, on: 1 }],
    ["on: \"true\"", { ...base, on: "true" }],
    ["uppercase sender", { ...base, sender: ACI.toUpperCase() }],
    ["PNI sender", { ...base, sender: "PNI:" + ACI }],
    ["sender with braces", { ...base, sender: "{" + ACI + "}" }],
    ["sender too short", { ...base, sender: ACI.slice(1) }],
    ["sender not a string", { ...base, sender: 7 }],
    ["empty convId", { ...base, convId: "" }],
    ["over-long convId", { ...base, convId: "a".repeat(LIMITS.id + 1) }],
    ["convId not a string", { ...base, convId: ["g:abc"] }],
    ["missing on", (() => { const o = { ...base }; delete o.on; return o; })()],
    ["inherited on", inherited],
    ["getter sender", getter],
  ];
}

test("parse_core_typing_is_strict", () => {
  assert.deepEqual(parseCoreTyping(coreTyping()), { convId: "g:abc", sender: ACI, on: true });
  assert.deepEqual(parseCoreTyping(coreTyping({ on: false, convId: "a".repeat(LIMITS.id) })),
    { convId: "a".repeat(LIMITS.id), sender: ACI, on: false });
  for (const [label, bad] of typingBadForms(coreTyping())) assert.equal(parseCoreTyping(bad), null, label);
  assert.equal(parseCoreTyping(coreTyping({ type: "typingx" })), null, "another type");
  assert.equal(parseCoreTyping({ convId: "g:abc", sender: ACI, on: true }), null, "no type");
  assert.equal(parseCoreTyping({ ...coreTyping(), [Symbol("x")]: 1 }), null, "a symbol key");
  for (const x of [null, undefined, "typing", 7, [coreTyping()], JSON.stringify(coreTyping())]) assert.equal(parseCoreTyping(x), null);
  // The renderer's bounds and the shell's throttle are the plan's values.
  assert.equal(COMPOSING_MS, 300);
  assert.equal(MAX_TYPERS_PER_CHAT, 32);
  assert.equal(MAX_TYPING_CHATS, 64);
});

test("typing_view_update_and_composing_action_are_strict", () => {
  const upd = { t: "typing", convId: "g:abc", sender: ACI, on: true };
  assert.deepEqual(parseViewUpdate(upd), upd);
  assert.deepEqual(parseWorkerEvent(upd), upd);
  assert.deepEqual(parseViewUpdate({ ...upd, on: false }), { ...upd, on: false });
  for (const [label, bad] of typingBadForms(upd)) {
    assert.equal(parseViewUpdate(bad), null, "view: " + label);
    assert.equal(parseWorkerEvent(bad), null, "worker: " + label);
  }
  // Never in the other direction.
  assert.equal(parseRendererAction(upd), null);
  assert.equal(parseShellCommand(upd), null);
  // Both directions are exactly {t, convId, hasText}: the renderer's report carries nothing
  // else (no revision, no fingerprint, no text), and so does the shell's command to the worker.
  const act = { t: "composing", convId: "g:abc", hasText: true };
  assert.deepEqual(parseRendererAction(act), act);
  assert.deepEqual(parseShellCommand(act), act);
  assert.deepEqual(parseRendererAction({ ...act, hasText: false }), { ...act, hasText: false });
  const inherited = Object.assign(Object.create({ hasText: true }), { t: "composing", convId: "g:abc" });
  const getter = Object.defineProperty({ t: "composing", convId: "g:abc" }, "hasText", { get: () => true, enumerable: true });
  for (const [label, bad] of [
    ["hasText: \"yes\"", { ...act, hasText: "yes" }],
    ["hasText: 1", { ...act, hasText: 1 }],
    ["extra key", { ...act, extra: 1 }],
    ["sender", { ...act, sender: ACI }],
    ["text", { ...act, text: "hi" }],
    ["rev", { ...act, rev: 1 }],
    ["rev: 0", { ...act, rev: 0 }],
    ["fp", { ...act, fp: 1 }],
    ["empty convId", { ...act, convId: "" }],
    ["over-long convId", { ...act, convId: "a".repeat(LIMITS.id + 1) }],
    ["missing hasText", { t: "composing", convId: "g:abc" }],
    ["missing convId", { t: "composing", hasText: true }],
    ["inherited hasText", inherited],
    ["getter hasText", getter],
  ]) {
    assert.equal(parseRendererAction(bad), null, "renderer: " + label);
    assert.equal(parseShellCommand(bad), null, "shell: " + label);
  }
  assert.equal(parseViewUpdate(act), null);
  assert.equal(parseWorkerEvent(act), null);
});

test("xss_corpus_in_typing_fields_is_rejected", () => {
  assert.equal(XSS_PAYLOADS.length, 30);
  for (const p of XSS_PAYLOADS) {
    assert.equal(parseCoreTyping(coreTyping({ sender: p })), null, p);
    assert.equal(parseViewUpdate({ t: "typing", convId: "g:abc", sender: p, on: true }), null, p);
    assert.equal(parseWorkerEvent({ t: "typing", convId: "g:abc", sender: p, on: true }), null, p);
  }
});

// ---- call notices (Task 6) ---------------------------------------------------------------------

const callLine = (call, over = {}) => ({
  id: "p.5", convId: "aci:1", sender: "p", ts: 5, body: "", outgoing: false, status: "read", attachments: [], call, ...over,
});
const groupLine = (call, over = {}) => callLine(call, { convId: "g:abc", senderName: "Ann", ...over });
const audioRing = { convId: "aci:1", kind: "audio", seq: 1 };
const groupRing = { convId: "g:abc", kind: "group", ringerName: "Ann", others: ["Bo", "Cy"], othersCount: 4, seq: 2 };
/** A ring as the core's event carries it: without the worker's `seq`. */
const coreView = ({ seq: _seq, ...r }) => r;

test("call_views_and_rings_are_exact", () => {
  // Lines: every valid status of each kind; creatorName only on an incoming group line.
  for (const status of ["pending", "accepted", "missed", "declined"]) {
    for (const incoming of [true, false]) {
      const call = { group: false, video: true, incoming, status };
      assert.deepEqual(parseMessage(callLine(call)).call, call, status);
    }
  }
  for (const status of ["accepted", "missed", "declined", "ringing", "started", "joined"]) {
    const call = { group: true, video: true, incoming: true, status, creatorName: "Bo" };
    assert.deepEqual(parseMessage(groupLine(call)).call, call, status);
  }
  const direct = { group: false, video: false, incoming: true, status: "missed" };
  for (const [label, bad] of [
    ["a body", callLine(direct, { body: "hi" })],
    ["an attachment", callLine(direct, { attachments: [att] })],
    ["ours", callLine(direct, { outgoing: true })],
    ["not read", callLine(direct, { status: "received" })],
    ["deleted", callLine(direct, { deleted: true })],
    ["edited", callLine(direct, { edited: true })],
    ["reactions", callLine(direct, { reactions })],
    ["a quote", callLine(direct, { quote })],
    ["ranges", callLine(direct, { body: "abc", ranges: [{ start: 0, length: 3, kind: "spoiler" }] })],
    ["canReact", callLine(direct, { canReact: true })],
    ["status busy", callLine({ ...direct, status: "busy" })],
    ["a direct line ringing", callLine({ ...direct, status: "ringing" })],
    ["a group line pending", groupLine({ group: true, video: true, incoming: true, status: "pending" })],
    ["a group line in a direct chat", callLine({ group: true, video: true, incoming: true, status: "missed" })],
    ["a direct line in a group", groupLine(direct)],
    ["a call id", callLine({ ...direct, callId: "42" })],
    ["a creator on a direct line", callLine({ ...direct, creatorName: "Bo" })],
    ["a creator on an outgoing group line", groupLine({ group: true, video: true, incoming: false, status: "started", creatorName: "Bo" })],
    ["an empty creator", groupLine({ group: true, video: true, incoming: true, status: "started", creatorName: "" })],
    ["a long creator", groupLine({ group: true, video: true, incoming: true, status: "started", creatorName: "x".repeat(LIMITS.memberName + 1) })],
    ["incoming not a boolean", callLine({ ...direct, incoming: 1 })],
    ["video missing", callLine({ group: false, incoming: true, status: "missed" })],
    ["call null", callLine(null)],
  ]) assert.equal(parseMessage(bad), null, label);
  // Each of those parts is valid on a message without `call`: the line is what refuses it.
  for (const over of [{ reactions }, { quote }, { body: "abc", ranges: [{ start: 0, length: 3, kind: "spoiler" }] }]) {
    assert.ok(parseMessage({ ...msg, ...over }) !== null, Object.keys(over).join());
  }
  // A message without `call` is unchanged.
  assert.equal(parseMessage(msg).call, undefined);

  // The ringing list: the full list, at most MAX_RINGS, one per chat; group fields on group rings only.
  assert.equal(MAX_RINGS, 16);
  const ringing = (calls) => parseViewUpdate({ t: "ringing", calls });
  assert.deepEqual(ringing([audioRing, groupRing]), { t: "ringing", calls: [audioRing, groupRing] });
  assert.deepEqual(ringing([]), { t: "ringing", calls: [] });
  assert.deepEqual(parseWorkerEvent({ t: "ringing", calls: [groupRing] }), { t: "ringing", calls: [groupRing] });
  const many = Array.from({ length: 17 }, (_, i) => ({ convId: "c" + i, kind: "video", seq: i + 1 }));
  assert.equal(ringing(many.slice(0, 16)).calls.length, 16);
  for (const [label, bad] of [
    ["17 calls", many],
    ["a duplicate chat", [audioRing, { ...audioRing, kind: "video", seq: 3 }]],
    // Final review M3: the worker's opaque ring number, strictly a positive safe integer, one per ring.
    ["no seq", [coreView(audioRing)]],
    ["seq 0", [{ ...audioRing, seq: 0 }]],
    ["a negative seq", [{ ...audioRing, seq: -1 }]],
    ["a fractional seq", [{ ...audioRing, seq: 1.5 }]],
    ["an unsafe seq", [{ ...audioRing, seq: 2 ** 53 }]],
    ["a string seq", [{ ...audioRing, seq: "1" }]],
    ["a group ring without seq", [coreView(groupRing)]],
    ["a duplicate seq", [audioRing, { ...groupRing, seq: audioRing.seq }]],
    ["others of 3", [{ ...groupRing, others: ["Bo", "Cy", "Di"] }]],
    ["too few others", [{ ...groupRing, others: ["Bo"] }]],
    ["ringerName on an audio ring", [{ ...audioRing, ringerName: "Ann" }]],
    ["others on a video ring", [{ convId: "c", kind: "video", others: [], seq: 1 }]],
    ["a group ring without its ringer", [{ convId: "g:abc", kind: "group", others: [], othersCount: 0, seq: 1 }]],
    ["a negative count", [{ ...groupRing, others: [], othersCount: -1 }]],
    ["a fractional count", [{ ...groupRing, othersCount: 2.5 }]],
    ["an empty name", [{ ...groupRing, others: ["", "Cy"] }]],
    ["a long name", [{ ...groupRing, ringerName: "x".repeat(LIMITS.memberName + 1) }]],
    ["kind busy", [{ convId: "c", kind: "busy", seq: 1 }]],
    ["a call id", [{ ...audioRing, callId: "1" }]],
    ["not a list", { 0: audioRing }],
  ]) assert.equal(ringing(bad), null, label);
  assert.equal(parseViewUpdate({ t: "ringing", calls: [], extra: 1 }), null);

  // declineCall: exactly t and convId, renderer to shell and shell to worker.
  assert.deepEqual(parseRendererAction({ t: "declineCall", convId: "aci:1" }), { t: "declineCall", convId: "aci:1" });
  assert.deepEqual(parseShellCommand({ t: "declineCall", convId: "aci:1" }), { t: "declineCall", convId: "aci:1" });
  for (const bad of [{ t: "declineCall", convId: "aci:1", extra: 1 }, { t: "declineCall", convId: "" }, { t: "declineCall" },
    { t: "declineCall", convId: "aci:1", callId: "7" }]) {
    assert.equal(parseRendererAction(bad), null);
    assert.equal(parseShellCommand(bad), null);
  }
  // declineFailed: one of the core's three fixed codes.
  for (const code of ["no call", "locked", "send failed"]) {
    assert.deepEqual(parseWorkerEvent({ t: "declineFailed", convId: "aci:1", code }), { t: "declineFailed", convId: "aci:1", code });
    assert.deepEqual(parseViewUpdate({ t: "declineFailed", convId: "aci:1", code }), { t: "declineFailed", convId: "aci:1", code });
  }
  assert.equal(parseWorkerEvent({ t: "declineFailed", convId: "aci:1", code: "busy" }), null);
  assert.equal(parseWorkerEvent({ t: "declineFailed", convId: "aci:1", code: "locked", why: "x" }), null);

  // The core's events, as the worker reads them.
  const coreRing = (convId, ring, over = {}) => ({ type: "callRinging", convId, ring, ...over });
  const none = { ringerName: null, others: [], othersCount: 0 };
  assert.deepEqual(parseCoreCallRinging(coreRing("aci:1", { kind: "audio", ...none })), coreView(audioRing));
  assert.deepEqual(parseCoreCallRinging(coreRing("aci:1", { kind: "video", ...none })), { convId: "aci:1", kind: "video" });
  assert.deepEqual(parseCoreCallRinging(coreRing("g:abc", { kind: "group", ringerName: "Ann", others: ["Bo", "Cy"], othersCount: 4 })), coreView(groupRing));
  for (const [label, bad] of [
    ["a callId key", coreRing("aci:1", { kind: "audio", ...none }, { callId: "42" })],
    ["a ringId in the ring", coreRing("aci:1", { kind: "audio", ...none, ringId: "1" })],
    ["a seq from the core", coreRing("aci:1", { kind: "audio", ...none, seq: 1 })],
    ["a seq beside the ring", coreRing("aci:1", { kind: "audio", ...none }, { seq: 1 })],
    ["a name on a direct ring", coreRing("aci:1", { kind: "audio", ...none, ringerName: "Ann" })],
    ["others on a direct ring", coreRing("aci:1", { kind: "video", ...none, others: ["Bo"], othersCount: 1 })],
    ["no ringer on a group ring", coreRing("g:abc", { kind: "group", ...none })],
    ["three others", coreRing("g:abc", { kind: "group", ringerName: "Ann", others: ["Bo", "Cy", "Di"], othersCount: 3 })],
    ["a missing key", coreRing("aci:1", { kind: "audio", ringerName: null, others: [] })],
    ["another type", coreRing("aci:1", { kind: "audio", ...none }, { type: "callRingingx" })],
    ["an empty chat", coreRing("", { kind: "audio", ...none })],
  ]) assert.equal(parseCoreCallRinging(bad), null, label);
  assert.equal(parseCoreCallRingEnded({ type: "callRingEnded", convId: "aci:1" }), "aci:1");
  assert.equal(parseCoreCallRingEnded({ type: "callRingEnded", convId: "aci:1", callId: "1" }), null);
  assert.equal(parseCoreCallRingEnded({ type: "callRingEnded" }), null);
  // Names are data: any text passes as text (the renderer draws text nodes only).
  for (const p of XSS_PAYLOADS) {
    assert.deepEqual(ringing([{ ...groupRing, ringerName: p }]).calls[0].ringerName, p);
  }
});

test("the_cores_serialized_call_events_parse", () => {
  // Cross-check (fix round 1): core/src/model.rs `core_call_events_fixture_matches_the_serialization`
  // writes these exactly as the core serializes them; the UI's exact parsers must read every one.
  const events = JSON.parse(readFileSync(new URL("./fixtures/core-call-events.json", import.meta.url), "utf8"));
  const rings = events.filter((e) => e.type === "callRinging");
  assert.equal(rings.length, 4);
  assert.deepEqual(rings.map(parseCoreCallRinging), [
    { convId: rings[0].convId, kind: "audio" },
    { convId: rings[1].convId, kind: "video" },
    { convId: rings[2].convId, kind: "group", ringerName: "Ann", others: ["Bo", "Cy"], othersCount: 4 },
    { convId: rings[3].convId, kind: "group", ringerName: "Ann", others: [], othersCount: 0 },
  ]);
  const ended = events.filter((e) => e.type === "callRingEnded");
  assert.equal(ended.length, 1);
  assert.equal(parseCoreCallRingEnded(ended[0]), ended[0].convId);
  const lines = events.filter((e) => e.type === "messageAdded").map((e) => parseMessage(e.message));
  assert.equal(lines.length, 2);
  assert.deepEqual(lines[0].call, { group: false, video: true, incoming: true, status: "missed" });
  assert.deepEqual(lines[1].call, { group: true, video: true, incoming: true, status: "started", creatorName: "Ann" });
  assert.equal(lines[1].senderName, "Ann");
});

test("loadNewBuild_is_a_fixed_action_without_fields", () => {
  assert.deepEqual(parseRendererAction({ t: "loadNewBuild" }), { t: "loadNewBuild" });
  for (const bad of [{ t: "loadNewBuild", x: 1 }, { t: "loadNewBuild", confirm: true }, { t: "loadNewBuild", channel: "ci-ephemeral" }]) {
    assert.equal(parseRendererAction(bad), null, JSON.stringify(bad));
  }
  assert.equal(parseShellCommand({ t: "loadNewBuild" }), null, "never a worker command");
});

test("pin_actions_and_answers_are_strict", () => {
  // The core's four fixed codes (core client::PIN_ERRORS) and Desktop's default limit.
  assert.deepEqual([...PIN_ERRORS], ["full", "unavailable", "locked", "failed"]);
  assert.equal(PIN_LIMIT, 4);
  // pinChat / unpinChat: exactly t and convId, renderer to shell and shell to worker.
  for (const t of ["pinChat", "unpinChat"]) {
    assert.deepEqual(parseRendererAction({ t, convId: "a" }), { t, convId: "a" }, t);
    assert.deepEqual(parseShellCommand({ t, convId: "a" }), { t, convId: "a" }, t);
    assert.deepEqual(parseRendererAction({ t, convId: "x".repeat(LIMITS.id) }), { t, convId: "x".repeat(LIMITS.id) }, t);
    for (const [label, bad] of [
      ["an extra key", { t, convId: "a", extra: 1 }],
      ["pinned on an action", { t, convId: "a", pinned: true }],
      ["no convId", { t }],
      ["an empty convId", { t, convId: "" }],
      ["an over-long convId", { t, convId: "x".repeat(LIMITS.id + 1) }],
      ["a non-string convId", { t, convId: 1 }],
      ["an accessor convId", Object.defineProperty({ t }, "convId", { get: () => "a", enumerable: true })],
    ]) {
      assert.equal(parseRendererAction(bad), null, `${t}: ${label}`);
      assert.equal(parseShellCommand(bad), null, `${t}: ${label}`);
    }
  }
  // pinFailed: pinned a boolean, code one of PIN_ERRORS, exactly these keys, both hops.
  for (const code of PIN_ERRORS) {
    for (const pinned of [true, false]) {
      const v = { t: "pinFailed", convId: "a", pinned, code };
      assert.deepEqual(parseWorkerEvent(v), v);
      assert.deepEqual(parseViewUpdate(v), v);
    }
  }
  for (const [label, bad] of [
    ["code busy", { t: "pinFailed", convId: "a", pinned: true, code: "busy" }],
    ["pinned 1", { t: "pinFailed", convId: "a", pinned: 1, code: "full" }],
    ["pinned a string", { t: "pinFailed", convId: "a", pinned: "true", code: "full" }],
    ["no pinned", { t: "pinFailed", convId: "a", code: "full" }],
    ["no code", { t: "pinFailed", convId: "a", pinned: true }],
    ["an extra key", { t: "pinFailed", convId: "a", pinned: true, code: "full", why: "x" }],
    ["an empty convId", { t: "pinFailed", convId: "", pinned: true, code: "full" }],
    ["an over-long convId", { t: "pinFailed", convId: "x".repeat(LIMITS.id + 1), pinned: true, code: "full" }],
  ]) {
    assert.equal(parseWorkerEvent(bad), null, label);
    assert.equal(parseViewUpdate(bad), null, label);
  }
  // pinDone (final review 9): exactly "t" and a convId, both hops; never a pin state.
  assert.deepEqual(parseWorkerEvent({ t: "pinDone", convId: "a" }), { t: "pinDone", convId: "a" });
  assert.deepEqual(parseViewUpdate({ t: "pinDone", convId: "a" }), { t: "pinDone", convId: "a" });
  for (const [label, bad] of [
    ["with pinned", { t: "pinDone", convId: "a", pinned: true }],
    ["with pinned false", { t: "pinDone", convId: "a", pinned: false }],
    ["with an index", { t: "pinDone", convId: "a", index: 0 }],
    ["no convId", { t: "pinDone" }],
    ["an empty convId", { t: "pinDone", convId: "" }],
    ["a numeric convId", { t: "pinDone", convId: 1 }],
    ["an over-long convId", { t: "pinDone", convId: "x".repeat(LIMITS.id + 1) }],
    ["an accessor convId", Object.defineProperty({ t: "pinDone" }, "convId", { get: () => "a", enumerable: true })],
  ]) {
    assert.equal(parseWorkerEvent(bad), null, label);
    assert.equal(parseViewUpdate(bad), null, label);
  }
  assert.equal(parseRendererAction({ t: "pinDone", convId: "a" }), null);
  assert.equal(parseShellCommand({ t: "pinDone", convId: "a" }), null);
  // The answer never crosses the other way, nor an action as an answer.
  assert.equal(parseRendererAction({ t: "pinFailed", convId: "a", pinned: true, code: "full" }), null);
  assert.equal(parseShellCommand({ t: "pinFailed", convId: "a", pinned: true, code: "full" }), null);
  assert.equal(parseWorkerEvent({ t: "pinChat", convId: "a" }), null);
  assert.equal(parseViewUpdate({ t: "pinChat", convId: "a" }), null);
});
