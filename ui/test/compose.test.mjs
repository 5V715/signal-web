// SPDX-License-Identifier: AGPL-3.0-only
// renderer/compose.ts: the send queue (globally serial, retry copies, cleanup).
import { test, before } from "node:test";
import assert from "node:assert/strict";

let C, X;
before(async () => {
  C = await import("../build/renderer/compose.js");
  X = await import("../build/renderer/texts.js");
});

const MiB = 1024 * 1024;

/** A buffer of `n` bytes, each `fill`. */
const buf = (n, fill = 7) => new Uint8Array(n).fill(fill).buffer;
const item = (over = {}) => ({ bytes: buf(4), fileName: "a.txt", w: 0, h: 0, caption: null, label: "a.txt", size: 4, ...over });
const allZero = (b) => new Uint8Array(b).every((x) => x === 0);

/** A queue whose posts are collected as { a, t } (action, transfer list). */
function queue() {
  const posts = [];
  const q = new C.SendQueue((a, t) => posts.push({ a, t }));
  const sends = () => posts.filter((p) => p.a.t === "sendAttachment");
  return { q, posts, sends };
}

test("retry_copy_max_is_32_mib", () => {
  assert.equal(C.RETRY_COPY_MAX, 32 * MiB);
});

test("queue_sends_one_at_a_time_in_order_across_conversations", () => {
  // Review Focus 3: three files while one is uploading go out one at a time, in order.
  const { q, sends } = queue();
  q.enqueue("aci:1", [item({ fileName: "first" })]);
  q.enqueue("aci:1", [item({ fileName: "a" }), item({ fileName: "b" }), item({ fileName: "c", caption: "cap" })]);
  q.enqueue("aci:2", [item({ fileName: "other" })]);
  assert.deepEqual(sends().map((p) => p.a.fileName), ["first"], "only one running");
  q.onStarted("aci:1", "me.1");
  q.onProgress("aci:1", 4, 4);
  assert.equal(sends().length, 1, "progress does not start the next");
  q.onDone("aci:1");
  assert.deepEqual(sends().map((p) => p.a.fileName), ["first", "a"]);
  q.onFailed("aci:1", "network");
  assert.deepEqual(sends().map((p) => p.a.fileName), ["first", "a", "b"], "a failure continues the queue");
  q.onDone("aci:1");
  q.onDone("aci:1");
  assert.deepEqual(sends().map((p) => p.a.fileName), ["first", "a", "b", "c", "other"]);
  assert.equal(sends()[3].a.caption, "cap");
  // An event of another conversation does not end the running item.
  q.onDone("aci:1");
  assert.equal(sends().length, 5);
  assert.equal(q.running("aci:2")?.label, "a.txt");
  assert.equal(q.running("aci:1"), null, "running() only for its own conversation");
});

test("send_action_has_exact_fields_and_transfers_the_buffer", () => {
  const { q, posts } = queue();
  const it = item({ fileName: null, w: 640, h: 480, caption: "hi", label: "Photo", size: 4 });
  const original = it.bytes;
  q.enqueue("aci:1", [it]);
  assert.equal(posts.length, 1);
  const { a, t } = posts[0];
  assert.deepEqual(Object.keys(a).sort(), ["bytes", "caption", "convId", "fileName", "height", "retryOf", "t", "width"]);
  assert.deepEqual({ ...a, bytes: undefined }, {
    t: "sendAttachment", convId: "aci:1", bytes: undefined, fileName: null, width: 640, height: 480, caption: "hi", retryOf: null,
  });
  assert.equal(a.bytes, original, "the original buffer is sent");
  assert.deepEqual(t, [original], "and transferred, not copied");
});

test("copy_kept_at_32_mib_and_none_above", () => {
  const { q } = queue();
  q.enqueue("aci:1", [item({ bytes: buf(32 * MiB) }), item({ bytes: buf(32 * MiB + 1) })]);
  q.onStarted("aci:1", "me.1");
  q.onFailed("aci:1", "network");
  assert.equal(q.canRetry("aci:1", "me.1"), true, "32 MiB: copy kept");
  q.onStarted("aci:1", "me.2");
  q.onFailed("aci:1", "network");
  assert.equal(q.canRetry("aci:1", "me.2"), false, "32 MiB + 1: no copy");
  assert.equal(q.failedError("aci:1", "me.1"), "network");
});

test("on_done_zeroes_the_copy", () => {
  const seen = [];
  const { q } = queue();
  const orig = ArrayBuffer.prototype.slice;
  // Capture the copy the queue makes (bytes.slice(0)).
  ArrayBuffer.prototype.slice = function (...args) { const c = orig.apply(this, args); seen.push(c); return c; };
  try {
    q.enqueue("aci:1", [item({ bytes: buf(16) })]);
  } finally {
    ArrayBuffer.prototype.slice = orig;
  }
  assert.equal(seen.length, 1, "one copy made");
  assert.ok(!allZero(seen[0]));
  q.onStarted("aci:1", "me.1");
  q.onDone("aci:1");
  assert.ok(allZero(seen[0]), "copy zero-filled");
  assert.equal(q.canRetry("aci:1", "me.1"), false);
  assert.equal(q.running("aci:1"), null);
});

test("upload_in_progress_requeues_from_the_copy_and_never_spins", () => {
  const { q, sends } = queue();
  q.enqueue("aci:1", [item({ fileName: "x", bytes: buf(8, 3) }), item({ fileName: "y" })]);
  const first = sends()[0].a.bytes;
  // The shell refused it (another upload holds the slot) and wiped the buffer.
  new Uint8Array(first).fill(0);
  q.onFailed("aci:1", "upload in progress");
  assert.equal(sends().length, 1, "not resent at once");
  assert.equal(q.running("aci:1"), null);
  assert.equal(q.canRetry("aci:1", "me.1"), false, "nothing shown as failed");
  // The foreign upload ends: the refused item goes again, first, with its bytes back.
  q.onDone("aci:9");
  assert.deepEqual(sends().map((p) => p.a.fileName), ["x", "x"]);
  const again = sends()[1].a.bytes;
  assert.notEqual(again, first);
  assert.deepEqual([...new Uint8Array(again)], new Array(8).fill(3), "bytes recreated from the copy");
  q.onDone("aci:1");
  assert.deepEqual(sends().map((p) => p.a.fileName), ["x", "x", "y"], "nothing lost");
});

test("upload_in_progress_waits_for_next_enqueue_too", () => {
  const { q, sends } = queue();
  q.enqueue("aci:1", [item({ fileName: "x" })]);
  q.onFailed("aci:1", "upload in progress");
  assert.equal(sends().length, 1);
  q.enqueue("aci:2", [item({ fileName: "z" })]);
  assert.deepEqual(sends().map((p) => p.a.fileName), ["x", "x"], "the refused item first, then z waits");
  q.onDone("aci:1");
  assert.deepEqual(sends().map((p) => p.a.fileName), ["x", "x", "z"]);
});

test("upload_in_progress_without_copy_fails_with_attach_again", () => {
  const { q, sends } = queue();
  q.enqueue("aci:1", [item({ fileName: "big", bytes: buf(32 * MiB + 1) }), item({ fileName: "next" })]);
  const r = q.onFailed("aci:1", "upload in progress");
  assert.deepEqual(r, { convId: "aci:1", messageId: null, note: "Not sent. Attach the file again to resend." });
  assert.equal(sends().length, 1, "no spin");
  q.onFailed("aci:7", "network");
  assert.deepEqual(sends().map((p) => p.a.fileName), ["big", "next"], "the big one is gone, the next goes");
});

test("cancelled_keeps_the_copy_for_retry", () => {
  const { q } = queue();
  q.enqueue("aci:1", [item()]);
  q.onStarted("aci:1", "me.1");
  const r = q.onFailed("aci:1", "cancelled");
  assert.deepEqual(r, { convId: "aci:1", messageId: "me.1", note: null });
  assert.equal(q.canRetry("aci:1", "me.1"), true);
  assert.equal(q.failedError("aci:1", "me.1"), "cancelled");
});

test("failure_before_started_gives_a_note", () => {
  const { q } = queue();
  q.enqueue("aci:1", [item()]);
  const r = q.onFailed("aci:1", "too-large");
  assert.deepEqual(r, { convId: "aci:1", messageId: null, note: "Not sent: This file is too large to send." });
});

test("progress_and_done_without_started_are_tolerated", () => {
  const { q, sends } = queue();
  q.enqueue("aci:1", [item({ label: "Photo", size: 4 }), item({ fileName: "b" })]);
  q.onProgress("aci:1", 2, 9);
  assert.deepEqual(q.running("aci:1"), { messageId: null, sent: 2, total: 9, label: "Photo", size: 4 });
  q.onDone("aci:1");
  assert.equal(sends().length, 2, "done handled normally");
});

test("retry_sends_retry_of_with_a_fresh_buffer", () => {
  const { q, sends } = queue();
  q.enqueue("aci:1", [item({ bytes: buf(8, 5), caption: "c", w: 3, h: 2 })]);
  const first = sends()[0].a.bytes;
  q.onStarted("aci:1", "me.1");
  q.onFailed("aci:1", "network");
  assert.equal(q.retry("aci:2", "me.1"), false, "only for its own conversation");
  assert.equal(q.retry("aci:1", "me.1"), true);
  assert.equal(q.pending("aci:1", "me.1"), true);
  assert.equal(q.canRetry("aci:1", "me.1"), false, "no second retry while one runs");
  const r = sends()[1];
  assert.equal(r.a.retryOf, "me.1");
  assert.equal(r.a.caption, "c");
  assert.equal(r.a.width, 3);
  assert.notEqual(r.a.bytes, first, "a fresh buffer");
  assert.deepEqual(r.t, [r.a.bytes]);
  assert.deepEqual([...new Uint8Array(r.a.bytes)], new Array(8).fill(5));
  assert.equal(q.running("aci:1").messageId, "me.1", "the retried message is the running one");
  // It fails again: still retryable from its new copy.
  q.onFailed("aci:1", "network");
  assert.equal(q.canRetry("aci:1", "me.1"), true);
  assert.equal(q.pending("aci:1", "me.1"), false);
  assert.equal(q.retry("aci:1", "me.1"), true);
  assert.notEqual(sends()[2].a.bytes, r.a.bytes);
});

test("retry_waits_behind_a_running_upload", () => {
  const { q, sends } = queue();
  q.enqueue("aci:1", [item({ fileName: "a" })]);
  q.onStarted("aci:1", "me.1");
  q.onFailed("aci:1", "network");
  q.enqueue("aci:2", [item({ fileName: "b" })]);
  assert.equal(q.retry("aci:1", "me.1"), true);
  assert.equal(sends().length, 2, "the retry waits");
  assert.equal(q.pending("aci:1", "me.1"), true);
  q.onDone("aci:2");
  assert.equal(sends()[2].a.retryOf, "me.1");
});

test("drop_copies_and_clear_all_zero_everything", () => {
  // Review Focus 2.
  const made = [];
  const orig = ArrayBuffer.prototype.slice;
  ArrayBuffer.prototype.slice = function (...args) { const c = orig.apply(this, args); made.push(c); return c; };
  const { q } = queue();
  let queued;
  try {
    q.enqueue("aci:1", [item({ bytes: buf(8) })]);
    q.onStarted("aci:1", "me.1");
    q.onFailed("aci:1", "network"); // failed copy kept
    q.enqueue("aci:1", [item({ bytes: buf(8) })]); // running copy
    queued = item({ bytes: buf(8) });
    q.enqueue("aci:2", [queued]);
  } finally {
    ArrayBuffer.prototype.slice = orig;
  }
  assert.equal(made.length, 2);
  q.dropCopies();
  assert.ok(made.every(allZero), "every copy zero-filled on chat switch");
  assert.equal(q.canRetry("aci:1", "me.1"), false);
  assert.ok(!allZero(queued.bytes), "the queue itself survives a chat switch (R6)");
  assert.ok(q.running("aci:1"), "the running upload survives too");
  q.clearAll();
  assert.ok(allZero(queued.bytes), "lock: queued bytes zero-filled");
  assert.equal(q.running("aci:1"), null);
  assert.equal(q.waiting("aci:2"), 0);
  // Late events of the dropped upload change nothing.
  q.onDone("aci:1");
  q.onProgress("aci:1", 1, 2);
  assert.equal(q.running("aci:1"), null);
});

test("forget_zeroes_a_removed_messages_copy", () => {
  const made = [];
  const orig = ArrayBuffer.prototype.slice;
  ArrayBuffer.prototype.slice = function (...args) { const c = orig.apply(this, args); made.push(c); return c; };
  const { q } = queue();
  try {
    q.enqueue("aci:1", [item({ bytes: buf(8) })]);
  } finally {
    ArrayBuffer.prototype.slice = orig;
  }
  q.onStarted("aci:1", "me.1");
  q.onFailed("aci:1", "network");
  q.forget("aci:1", "me.1");
  assert.ok(allZero(made[0]));
  assert.equal(q.canRetry("aci:1", "me.1"), false);
});

test("waiting_counts_queued_items_of_a_conversation", () => {
  const { q } = queue();
  q.enqueue("aci:1", [item(), item(), item()]);
  q.enqueue("aci:2", [item()]);
  assert.equal(q.waiting("aci:1"), 2, "the running one is not waiting");
  assert.equal(q.waiting("aci:2"), 1);
});

test("send_error_text_is_fixed_per_code", () => {
  assert.equal(X.sendErrorText("network"), "No connection. Try again.");
  assert.equal(X.sendErrorText("too-large"), "This file is too large to send.");
  assert.equal(X.sendErrorText("identity changed"), "Safety number changed. Check it, then try again.");
  assert.equal(X.sendErrorText("locked"), "Unlock to send.");
  assert.equal(X.sendErrorText("not-member"), "You're not a member of this group.");
  assert.equal(X.sendErrorText("admins-only"), "Only admins can send messages.");
  assert.equal(X.sendErrorText("pending"), "Accept the invite on your phone to send messages.");
  assert.equal(X.sendErrorText("ended"), "This group has ended.");
  assert.equal(X.sendErrorText("send failed"), "Couldn't send. Try again.");
  assert.equal(X.sendErrorText("bad dimensions"), "Couldn't send. Try again.");
  assert.equal(X.sendErrorText("cancelled"), "");
});

test("copies_are_per_conversation", () => {
  const { q } = queue();
  q.enqueue("aci:1", [item()]);
  q.onStarted("aci:1", "me.1");
  q.onFailed("aci:1", "network");
  assert.equal(q.canRetry("aci:2", "me.1"), false, "the same id in another chat is another message");
  q.forget("aci:2", "me.1");
  assert.equal(q.canRetry("aci:1", "me.1"), true);
});

test("enqueue_refuses_what_the_shell_parser_refuses_and_wipes_it", async () => {
  const P = await import("../build/protocol.js");
  const big = new ArrayBuffer(P.MAX_SEND_ATTACHMENT_BYTES + 1);
  new Uint8Array(big)[0] = 1;
  const typed = new Uint8Array(8).fill(4);
  const view = new DataView(new Uint8Array(8).fill(4).buffer);
  const cases = [
    ["typed array", item({ bytes: typed })],
    ["data view", item({ bytes: view })],
    ["empty buffer", item({ bytes: new ArrayBuffer(0) })],
    ["oversize buffer", item({ bytes: big })],
    ["not a buffer", item({ bytes: { byteLength: 4 } })],
    ["negative width", item({ w: -1 })],
    ["fractional height", item({ h: 1.5 })],
    ["width over max", item({ w: P.MAX_DIMENSION + 1 })],
    ["height not a number", item({ h: "3" })],
    ["file name over 255 UTF-8 bytes", item({ fileName: "é".repeat(128) })],
    ["empty file name", item({ fileName: "" })],
    ["caption too long", item({ caption: "x".repeat(P.LIMITS.sendText + 1) })],
    ["empty caption", item({ caption: "" })],
  ];
  for (const [why, bad] of cases) {
    const { q, sends } = queue();
    const good = item({ fileName: "ok" });
    const refused = q.enqueue("aci:1", [bad, good]);
    assert.equal(refused, 1, why);
    assert.deepEqual(sends().map((p) => p.a.fileName), ["ok"], `${why}: refused, the queue moves on`);
    const b = bad.bytes;
    const under = ArrayBuffer.isView(b) ? b.buffer : b instanceof ArrayBuffer ? b : null;
    if (under) assert.ok(allZero(under), `${why}: wiped`);
  }
  // The edges pass.
  const { q, sends } = queue();
  assert.equal(q.enqueue("aci:1", [item({ fileName: "é".repeat(127) + "a", w: P.MAX_DIMENSION, h: 0,
    caption: "x".repeat(P.LIMITS.sendText) })]), 0);
  assert.equal(sends().length, 1);
});

test("send_field_predicates_are_shared_with_the_parser", async () => {
  const P = await import("../build/protocol.js");
  assert.equal(P.isSendBuffer(new ArrayBuffer(1)), true);
  assert.equal(P.isSendBuffer(new ArrayBuffer(0)), false);
  assert.equal(P.isSendBuffer(new Uint8Array(1)), false);
  assert.equal(P.isSendDimension(0), true);
  assert.equal(P.isSendDimension(P.MAX_DIMENSION), true);
  assert.equal(P.isSendDimension(-1), false);
  assert.equal(P.isSendFileName(null), true);
  assert.equal(P.isSendFileName("é".repeat(128)), false);
  assert.equal(P.isSendCaption(null), true);
  assert.equal(P.isSendCaption(""), false);
});

test("queued_items_of_a_left_chat_get_no_copy", () => {
  const made = [];
  const orig = ArrayBuffer.prototype.slice;
  const { q, sends } = queue();
  ArrayBuffer.prototype.slice = function (...args) { const c = orig.apply(this, args); made.push(c); return c; };
  try {
    q.enqueue("aci:9", [item({ fileName: "run" })]); // running, copy made
    q.enqueue("aci:1", [item({ fileName: "left" })]);
    q.enqueue("aci:2", [item({ fileName: "other" })]);
    assert.equal(made.length, 1);
    q.dropCopies("aci:1");
    q.onStarted("aci:9", "me.0");
    q.onDone("aci:9");
    assert.equal(sends().at(-1).a.fileName, "left");
    assert.equal(made.length, 1, "no slice for an item of the chat that was left");
    q.onStarted("aci:1", "me.1");
    q.onFailed("aci:1", "network");
    assert.equal(q.canRetry("aci:1", "me.1"), false, "so no Retry: attach again");
    assert.equal(sends().at(-1).a.fileName, "other");
    assert.equal(made.length, 2, "items of other chats still get their copy");
  } finally {
    ArrayBuffer.prototype.slice = orig;
  }
});

test("compose_does_not_import_the_dom_builders", async () => {
  const { readFileSync } = await import("node:fs");
  const src = readFileSync(new URL("../src/renderer/compose.ts", import.meta.url), "utf8");
  assert.ok(!/from "\.\/render\.js"/.test(src), "compose.ts takes its texts from texts.ts");
  assert.ok(/from "\.\/texts\.js"/.test(src));
  assert.equal(X.SEND_STATE_TEXT.ended, "This group has ended.");
  assert.equal(X.NOT_KEPT_TEXT.full, "Not kept on this device (storage full). Available for about 45 days.");
  assert.equal(X.ATTACH_AGAIN_TEXT, "Not sent. Attach the file again to resend.");
});

// ---- Drafts (Task 5) ----------------------------------------------------------------
const ascii = (s) => [...s].map((c) => c.charCodeAt(0));
/** A minimal JPEG the metadata check accepts: SOI, APP0 JFIF, SOS, `pad` bytes, EOI. */
const cleanJpeg = (pad = 16) =>
  new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 7, ...ascii("JFIF\0"), 0xff, 0xda, 0, 2, ...new Array(pad).fill(7), 0xff, 0xd9]).buffer;
const JPEG_IN = () => new Uint8Array([0xff, 0xd8, 0xff, 0xe1, 1, 2, 3, 4, 5, 6]).buffer;
const HEIC_IN = () => new Uint8Array([0, 0, 0, 24, ...ascii("ftypheic"), 0, 0, 0, 0, ...ascii("mif1heic")]).buffer;
const GIF_IN = () => new Uint8Array([...ascii("GIF89a"), 1, 0, 1, 0, 0, 0, 0]).buffer;
const ZIP_IN = () => new Uint8Array([0x50, 0x4b, 0x03, 0x04, 9, 9, 9, 9]).buffer;

/** A file for Drafts.add whose read() returns `b` (kept so a test can check it is wiped). */
const file = (name, b, size = b.byteLength) => {
  const f = { name, size, reads: 0, buf: b, async read() { f.reads++; return b; } };
  return f;
};

/** A fake codec: decode gives `dims` (or null), encode a clean JPEG/PNG; calls are recorded. */
function codec({ dims = { w: 6000, h: 4000 }, decodeNull = false, gate = null } = {}) {
  const calls = { decode: [], encode: [], closed: 0 };
  return {
    calls,
    async decode(bytes) {
      calls.decode.push(new Uint8Array(bytes).slice());
      if (gate) await gate.promise;
      if (decodeNull) return null;
      return { ...dims, close() { calls.closed++; } };
    },
    async encode(_img, w, h, type, q) {
      calls.encode.push({ w, h, type, q });
      return cleanJpeg();
    },
  };
}

/** Fake object URLs: `made` (url, blob) and `revoked`. */
function urls() {
  const made = [];
  const revoked = [];
  let n = 0;
  return { made, revoked, create(blob) { const u = `blob:t/${++n}`; made.push({ url: u, blob }); return u; }, revoke(u) { revoked.push(u); } };
}

function gate() {
  let open;
  const promise = new Promise((r) => { open = r; });
  return { promise, open };
}

const drafts = (c = codec(), u = urls()) => ({ d: new C.Drafts(c, u), c, u });

test("drafts_refusals_in_order", async () => {
  const MAX = (await import("../build/protocol.js")).MAX_SEND_ATTACHMENT_BYTES;
  const { d } = drafts();
  const eleven = Array.from({ length: 11 }, (_, i) => file(`f${i}.zip`, ZIP_IN()));
  assert.equal(await d.add("aci:1", eleven), "At most 10 files at a time.");
  assert.equal(d.list("aci:1").length, 0, "adds none");
  assert.equal(eleven.some((f) => f.reads > 0), false, "reads none");
  assert.equal(X.DRAFT_TEXT.tooMany, "At most 10 files at a time.");
  // Count is checked first, then size, then empty.
  const big = file("big.bin", ZIP_IN(), MAX + 1);
  const empty = file("e.txt", new ArrayBuffer(0));
  assert.equal(await d.add("aci:1", [empty, big]), "Files up to 102.2 MB can be sent.");
  assert.equal(d.list("aci:1").length, 0);
  assert.equal(await d.add("aci:1", [empty]), "This file is empty.");
  assert.equal(await d.add("aci:1", [file("ok.zip", ZIP_IN(), MAX)]), null, "exactly the cap is fine");
  // Existing drafts count towards the ten.
  assert.equal(await d.add("aci:1", Array.from({ length: 10 }, () => file("x.zip", ZIP_IN()))), "At most 10 files at a time.");
  assert.equal(await d.add("aci:1", Array.from({ length: 9 }, () => file("x.zip", ZIP_IN()))), null);
  assert.equal(d.list("aci:1").length, 10);
});

test("drafts_bytes_shorter_or_longer_than_declared_are_refused_and_wiped", async () => {
  const MAX = (await import("../build/protocol.js")).MAX_SEND_ATTACHMENT_BYTES;
  const { d } = drafts();
  const lying = file("a.zip", new ArrayBuffer(0), 5);
  assert.equal(await d.add("aci:1", [lying]), "This file is empty.");
  const unreadable = { name: "u.zip", size: 3, async read() { throw new Error("gone"); } };
  assert.equal(await d.add("aci:1", [unreadable]), "This file can't be read.");
  assert.equal(d.list("aci:1").length, 0);
  // A buffer over the cap despite a small declared size is refused and zero-filled.
  const fake = file("o.zip", new ArrayBuffer(MAX + 1), 4);
  new Uint8Array(fake.buf).fill(5, 0, 64);
  assert.equal(await d.add("aci:1", [fake]), "Files up to 102.2 MB can be sent.");
  assert.ok(allZero(fake.buf.slice(0, 64)), "wiped");
  assert.equal(d.list("aci:1").length, 0);
});

test("drafts_photo_is_cleaned_and_set_quality_recleans_from_the_original", async () => {
  const { d, c, u } = drafts();
  const f = file("IMG_1.jpg", JPEG_IN());
  assert.equal(await d.add("aci:1", [f]), null);
  const [p] = d.list("aci:1");
  assert.equal(p.kind.kind, "photo");
  assert.equal(p.state, "ready");
  assert.equal(p.quality, "standard");
  assert.deepEqual(c.calls.encode.at(-1), { w: 1600, h: 1066, type: "image/jpeg", q: 0.7 });
  assert.deepEqual([p.w, p.h], [1600, 1066]);
  assert.deepEqual(new Uint8Array(p.bytes), new Uint8Array(cleanJpeg()), "bytes are the cleaned output");
  assert.equal(p.url, u.made[0].url);
  assert.equal(u.made[0].blob.type, "image/jpeg");
  assert.ok(!allZero(f.buf), "the original is kept for re-cleaning");
  assert.deepEqual(c.calls.decode[0], new Uint8Array(JPEG_IN()), "cleanPhoto got a copy of the original");
  const cleaned = p.bytes;
  await d.setQuality(p.id, "high");
  const [q] = d.list("aci:1");
  assert.equal(q.quality, "high");
  assert.equal(q.state, "ready");
  assert.deepEqual(c.calls.encode.at(-1), { w: 4096, h: 2730, type: "image/jpeg", q: 0.75 });
  assert.deepEqual(c.calls.decode[1], new Uint8Array(JPEG_IN()), "re-cleaned from the full original");
  assert.ok(allZero(cleaned), "the previous output is zero-filled");
  assert.deepEqual(u.revoked, [u.made[0].url], "the previous preview URL is revoked");
  assert.equal(q.url, u.made[1].url);
  // A file draft has no quality to set.
  await d.add("aci:1", [file("a.zip", ZIP_IN())]);
  const fileDraft = d.list("aci:1")[1];
  await d.setQuality(fileDraft.id, "high");
  assert.equal(d.list("aci:1")[1].quality, "standard");
});

test("drafts_blocked_heic_is_never_taken", async () => {
  const { d, u } = drafts(codec({ decodeNull: true }));
  const heic = file("IMG.HEIC", HEIC_IN());
  await d.add("aci:1", [heic, file("a.zip", ZIP_IN())]);
  const [h, z] = d.list("aci:1");
  assert.equal(h.state, "blocked");
  assert.equal(h.bytes, null);
  assert.equal(h.url, null);
  assert.ok(allZero(heic.buf), "a blocked photo's original is zero-filled");
  assert.equal(z.state, "ready");
  const out = d.take("aci:1", null);
  assert.deepEqual(out.map((o) => o.fileName), ["a.zip"]);
  assert.deepEqual(d.list("aci:1").map((x) => x.id), [h.id], "the blocked draft stays until removed");
  assert.deepEqual(d.take("aci:1", "hi"), [], "a blocked draft alone is never taken");
  d.remove(h.id);
  assert.equal(d.list("aci:1").length, 0);
  assert.equal(u.made.length, 0);
});

test("drafts_take_keeps_order_caption_on_last_and_revokes_urls", async () => {
  // Review Focus 1: the preview's object URL is revoked once the photo is taken.
  const { d, u } = drafts(codec({ dims: { w: 640, h: 480 } }));
  await d.add("aci:1", [file("IMG_2.jpg", JPEG_IN()), file("anim.gif", GIF_IN()), file("report.zip", ZIP_IN())]);
  const before = d.list("aci:1");
  assert.equal(u.made.length, 2, "photo and decoded GIF have previews");
  assert.equal(u.made[1].blob.type, "image/gif");
  const out = d.take("aci:1", "look at these");
  assert.deepEqual(out.map((o) => [o.fileName, o.label, o.caption, o.w, o.h]), [
    [null, "Photo", null, 640, 480],
    [null, "anim.gif", null, 640, 480],
    ["report.zip", "report.zip", "look at these", 0, 0],
  ]);
  assert.equal(out[0].bytes, before[0].bytes, "the cleaned buffer is handed over, not copied");
  assert.equal(out[2].bytes, before[2].bytes);
  assert.equal(out[2].size, 8);
  assert.ok(!allZero(out[0].bytes), "taken bytes are not wiped");
  assert.deepEqual(u.revoked.sort(), u.made.map((m) => m.url).sort(), "every taken draft's URL is revoked");
  assert.equal(d.list("aci:1").length, 0, "the list is empty");
  // A blank caption is no caption.
  await d.add("aci:1", [file("b.zip", ZIP_IN())]);
  assert.equal(d.take("aci:1", "  \n")[0].caption, null);
  assert.deepEqual(d.take("aci:1", "x"), [], "nothing left to take");
});

test("drafts_take_refuses_a_caption_over_the_limit_and_takes_nothing", async () => {
  const { d } = drafts();
  await d.add("aci:1", [file("a.zip", ZIP_IN())]);
  assert.deepEqual(d.take("aci:1", "x".repeat(64 * 1024 + 1)), []);
  assert.equal(d.list("aci:1").length, 1, "nothing taken");
  assert.equal(d.take("aci:1", "x".repeat(64 * 1024)).at(-1).caption.length, 64 * 1024);
  assert.equal(X.DRAFT_TEXT.captionTooLong, "Caption too long.");
});

test("drafts_unchanged_image_gets_decoded_size_or_zero", async () => {
  const c = codec({ dims: { w: 70000, h: 10 } });
  const { d, u } = drafts(c);
  const g = file("a.gif", GIF_IN());
  await d.add("aci:1", [g]);
  const [x] = d.list("aci:1");
  assert.deepEqual([x.kind.kind, x.state, x.w, x.h], ["unchanged", "ready", 65535, 10], "clamped to the dimension rule");
  assert.equal(c.calls.closed, 1, "the decoded image is closed");
  assert.equal(x.bytes, g.buf, "an unchanged file keeps its original bytes");
  assert.ok(!allZero(g.buf), "decoding used a copy");
  assert.equal(u.made.length, 1);
  const bad = drafts(codec({ decodeNull: true }));
  await bad.d.add("aci:1", [file("b.gif", GIF_IN())]);
  const [y] = bad.d.list("aci:1");
  assert.deepEqual([y.state, y.w, y.h, y.url], ["ready", 0, 0, null], "undecodable animation: sent, no preview");
  assert.equal(bad.u.made.length, 0);
  assert.equal(bad.d.take("aci:1", null).length, 1);
});

test("drafts_file_names_are_truncated_to_255_utf8_bytes_on_a_code_point", async () => {
  const P = await import("../build/protocol.js");
  const { d } = drafts();
  const long = "€".repeat(84) + "😀" + "a.zip"; // 252 + 4 + 5 bytes
  await d.add("aci:1", [file(long, ZIP_IN()), file("", ZIP_IN())]);
  const [a, b] = d.take("aci:1", null);
  assert.ok(P.isSendFileName(a.fileName));
  assert.equal(a.fileName, "€".repeat(84), "the emoji does not fit and is not split");
  assert.equal(a.label, long, "the label is the full name");
  assert.equal(b.fileName, null, "an empty name is sent as none");
  assert.equal(b.label, "File");
});

test("drafts_take_while_cleaning_returns_nothing", async () => {
  const g = gate();
  const { d } = drafts(codec({ gate: g }));
  await d.add("aci:1", [file("a.zip", ZIP_IN())]);
  const pending = d.add("aci:1", [file("IMG.jpg", JPEG_IN())]);
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(d.list("aci:1").map((x) => x.state), ["ready", "cleaning"]);
  assert.deepEqual(d.take("aci:1", "hi"), []);
  assert.equal(d.list("aci:1").length, 2, "nothing taken");
  g.open();
  await pending;
  assert.equal(d.take("aci:1", null).length, 2);
});

test("drafts_removed_or_cleared_while_cleaning_wipe_the_late_result", async () => {
  const g = gate();
  const c = codec({ gate: g });
  const { d, u } = drafts(c);
  const f = file("IMG.jpg", JPEG_IN());
  const pending = d.add("aci:1", [f]);
  await new Promise((r) => setImmediate(r));
  d.clear("aci:1");
  g.open();
  await pending;
  assert.equal(d.list("aci:1").length, 0, "not added back");
  assert.equal(u.made.length, 0, "no URL for a dropped draft");
  assert.ok(allZero(f.buf), "the original is zero-filled");
});

test("drafts_clear_revokes_every_url_and_zero_fills_every_buffer", async () => {
  // Review Focus 2: drafts and their originals are wiped on chat switch and lock.
  for (const how of ["clear", "clearAll", "remove"]) {
    const { d, u } = drafts(codec({ dims: { w: 100, h: 100 } }));
    const files = [file("IMG.jpg", JPEG_IN()), file("a.gif", GIF_IN()), file("a.zip", ZIP_IN())];
    await d.add("aci:1", files);
    const other = file("b.zip", ZIP_IN());
    await d.add("aci:2", [other]);
    const held = d.list("aci:1").map((x) => x.bytes);
    if (how === "clear") d.clear("aci:1");
    else if (how === "clearAll") d.clearAll();
    else for (const x of d.list("aci:1")) d.remove(x.id);
    assert.equal(d.list("aci:1").length, 0, how);
    assert.deepEqual(u.revoked.sort(), u.made.map((m) => m.url).sort(), `${how}: every URL revoked`);
    for (const b of held) assert.ok(allZero(b), `${how}: draft bytes zero-filled`);
    for (const f of files) assert.ok(allZero(f.buf), `${how}: originals zero-filled`);
    assert.equal(allZero(other.buf), how === "clearAll", `${how}: other conversation`);
    assert.equal(d.list("aci:2").length, how === "clearAll" ? 0 : 1);
  }
});

// ---- fix round 1: the memory budget, large unchanged previews, refuse when dropped ----
test("drafts_budget_adds_what_fits_in_order_and_refuses_the_rest", async () => {
  const P = await import("../build/protocol.js");
  const MAX = P.MAX_SEND_ATTACHMENT_BYTES;
  assert.equal(C.DRAFT_BUDGET_BYTES, 2 * MAX);
  assert.equal(X.DRAFT_TEXT.overBudget, "Send or remove some files first.");
  assert.equal(X.DRAFT_TEXT.tooLargeTogether, "These files are too large together. Add fewer at a time.");
  // Nothing held: the files that fit (in order) are added, the rest refused, unread (M4).
  // The declared sizes are what is checked first; the fakes read 8 bytes each.
  const d2 = new C.Drafts(codec(), urls());
  const big = [file("a.zip", ZIP_IN(), MAX), file("b.zip", ZIP_IN(), MAX), file("c.zip", ZIP_IN(), 1), file("d.zip", ZIP_IN(), 1)];
  assert.equal(await d2.add("aci:1", big), "These files are too large together. Add fewer at a time.");
  assert.deepEqual(d2.list("aci:1").map((x) => x.name), ["a.zip", "b.zip"], "as many as fit, in order");
  assert.deepEqual(big.map((f) => f.reads), [1, 1, 0, 0], "the refused ones are not read");
  // Something held already (here the queue's MAX): the refusal says to send or remove some first.
  const d = new C.Drafts(codec(), urls(), () => {}, () => MAX);
  assert.equal(await d.add("aci:1", [file("x.zip", ZIP_IN())]), null);
  const more = [file("y.zip", ZIP_IN(), MAX - 16), file("z.zip", ZIP_IN(), 9)];
  assert.equal(await d.add("aci:1", more), "Send or remove some files first.");
  assert.deepEqual(d.list("aci:1").map((x) => x.name), ["x.zip", "y.zip"]);
  assert.equal(more[1].reads, 0);
  // Count, size and empty come first and still refuse the whole batch.
  const { d: d3 } = drafts();
  assert.equal(await d3.add("aci:1", [file("e", new ArrayBuffer(0)), ...big]), "This file is empty.");
  assert.equal(d3.list("aci:1").length, 0);
});

test("drafts_budget_reserves_twice_a_photo_while_it_is_cleaned", async () => {
  const P = await import("../build/protocol.js");
  const MAX = P.MAX_SEND_ATTACHMENT_BYTES;
  const g = gate();
  const c = codec({ gate: g });
  // The queue holds MAX, so one more file of at most MAX can test the edge.
  const d = new C.Drafts(c, urls(), () => {}, () => MAX);
  const photo = JPEG_IN(); // 10 bytes
  const adding = d.add("aci:1", [file("p.jpg", photo)]);
  for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
  assert.equal(c.calls.decode.length, 1, "cleaning has begun");
  // Held: the original (10) plus 2 x 10 for the slice and the codec's Blob copy (M8).
  const room = 2 * MAX - MAX - 30;
  // Raced against a tick: an accepted add would wait behind the gated cleaning.
  const answer = await Promise.race([d.add("aci:2", [file("a.zip", ZIP_IN(), room + 1)]),
    new Promise((r) => setTimeout(() => r("accepted (waits behind the cleaning)"), 20))]);
  assert.equal(answer, "Send or remove some files first.");
  g.open();
  await adding;
  // Cleaned: the reservation is gone (the original and the cleaned output stay).
  const cleaned = d.list("aci:1")[0].bytes.byteLength;
  const after = 2 * MAX - MAX - 10 - 2 * cleaned; // original + output + its preview blob
  assert.equal(await d.add("aci:2", [file("b.zip", ZIP_IN(), after)]), null);
});
test("drafts_budget_counts_held_drafts_and_queued_bytes", async () => {
  const P = await import("../build/protocol.js");
  const MAX = P.MAX_SEND_ATTACHMENT_BYTES;
  let queued = 2 * MAX - 16;
  const d = new C.Drafts(codec(), urls(), () => {}, () => queued);
  assert.equal(await d.add("aci:1", [file("a.zip", ZIP_IN())]), null, "8 bytes fit");
  assert.equal(await d.add("aci:2", [file("b.zip", ZIP_IN())]), null, "16 bytes fit, across conversations");
  assert.equal(await d.add("aci:1", [file("c.zip", ZIP_IN(), 1)]), "Send or remove some files first.", "held drafts count");
  d.clear("aci:2");
  queued = 2 * MAX - 8;
  assert.equal(await d.add("aci:1", [file("c.zip", ZIP_IN(), 1)]), "Send or remove some files first.", "queued bytes count");
  queued = 0;
  assert.equal(await d.add("aci:1", [file("c.zip", ZIP_IN(), 1)]), null);
});

test("drafts_budget_overflow_after_read_is_wiped_and_refused", async () => {
  const P = await import("../build/protocol.js");
  const d = new C.Drafts(codec(), urls(), () => {}, () => 2 * P.MAX_SEND_ATTACHMENT_BYTES - 10);
  const liar = file("l.zip", new Uint8Array(20).fill(5).buffer, 4);
  const ok = file("ok.zip", new Uint8Array(4).fill(5).buffer);
  assert.equal(await d.add("aci:1", [liar, ok]), "Send or remove some files first.");
  assert.ok(allZero(liar.buf), "zero-filled");
  assert.deepEqual(d.list("aci:1").map((x) => x.name), ["ok.zip"], "only that file is refused");
});

test("send_queue_held_bytes_counts_queued_items_and_retry_copies", () => {
  const { q } = queue();
  assert.equal(q.heldBytes(), 0);
  q.enqueue("aci:1", [item({ bytes: buf(4) }), item({ bytes: buf(5) }), item({ bytes: buf(6) })]);
  // 5 + 6 waiting, plus the running send's retry copy (4).
  assert.equal(q.heldBytes(), 15);
  q.onStarted("aci:1", "me.1");
  q.onFailed("aci:1", "network");
  // The kept copy (4) stays; 5 runs now (copy 5) and 6 waits.
  assert.equal(q.heldBytes(), 4 + 5 + 6);
  q.clearAll();
  assert.equal(q.heldBytes(), 0);
});

test("drafts_unchanged_image_over_16_mib_gets_no_preview", async () => {
  const c = codec({ dims: { w: 10, h: 10 } });
  const { d, u } = drafts(c);
  const big = new ArrayBuffer(16 * MiB + 1);
  new Uint8Array(big).set(new Uint8Array(GIF_IN()));
  const at16 = new ArrayBuffer(16 * MiB);
  new Uint8Array(at16).set(new Uint8Array(GIF_IN()));
  await d.add("aci:1", [file("big.gif", big), file("ok.gif", at16)]);
  const [x, y] = d.list("aci:1");
  assert.deepEqual([x.kind.kind, x.state, x.url, x.w, x.h], ["unchanged", "ready", null, 0, 0]);
  assert.equal(c.calls.decode.length, 1, "the large one is not decoded");
  assert.equal(y.url, u.made[0].url, "16 MiB exactly still gets a preview");
  assert.equal(u.made.length, 1);
  assert.equal(C.PREVIEW_MAX_BYTES, 16 * MiB);
});

test("drafts_refusal_of_a_dropped_draft_returns_null_and_wipes", async () => {
  const P = await import("../build/protocol.js");
  const d = new C.Drafts(codec(), urls(), () => {}, () => 2 * P.MAX_SEND_ATTACHMENT_BYTES - 10);
  const g = gate();
  const b = new Uint8Array(20).fill(5).buffer;
  const f = { name: "l.zip", size: 4, async read() { await g.promise; return b; } };
  const pending = d.add("aci:1", [f]);
  await new Promise((r) => setImmediate(r));
  d.clear("aci:1");
  g.open();
  assert.equal(await pending, null, "a draft already dropped reports nothing");
  assert.ok(allZero(b), "its bytes are zero-filled");
});

test("drafts_empty_read_of_a_dropped_draft_returns_null", async () => {
  const { d } = drafts();
  const g = gate();
  const f = { name: "e.zip", size: 4, async read() { await g.promise; return new ArrayBuffer(0); } };
  const pending = d.add("aci:1", [f]);
  await new Promise((r) => setImmediate(r));
  d.clear("aci:1");
  g.open();
  assert.equal(await pending, null);
});

test("drop_waiting_zero_fills_this_chats_waiting_items_only", () => {
  const { q, sends } = queue();
  const run = item({ fileName: "running" });
  const w = [item({ fileName: "w1" }), item({ fileName: "w2" }), item({ fileName: "w3" })];
  const other = item({ fileName: "other" });
  q.enqueue("aci:1", [run, ...w]);
  q.enqueue("aci:2", [other]);
  q.onStarted("aci:1", "me.1");
  assert.equal(q.dropWaiting("aci:1"), 3);
  for (const x of w) assert.ok(allZero(x.bytes), "each waiting item is zero-filled");
  assert.equal(q.waiting("aci:1"), 0);
  assert.equal(q.running("aci:1")?.messageId, "me.1", "the running item is unaffected");
  assert.ok(!allZero(run.bytes));
  assert.equal(q.dropWaiting("aci:1"), 0, "nothing left to drop");
  // The queue continues: the other chat's item goes once the running one ends, nothing of aci:1.
  q.onDone("aci:1");
  assert.deepEqual(sends().map((p) => p.a.fileName), ["running", "other"]);
  assert.ok(!allZero(other.bytes));
  q.onDone("aci:2");
  q.enqueue("aci:1", [item({ fileName: "later" })]);
  assert.deepEqual(sends().map((p) => p.a.fileName), ["running", "other", "later"], "new sends still go");
});

test("a_post_that_returns_false_is_not_posted_and_is_wiped", () => {
  let ok = false;
  const posted = [];
  const q = new C.SendQueue((a) => { if (ok) posted.push(a); return ok; });
  const a = item({ fileName: "a" });
  q.enqueue("aci:1", [a]);
  assert.ok(allZero(a.bytes), "zero-filled");
  assert.equal(q.running("aci:1"), null, "nothing runs (no answer would come)");
  ok = true;
  q.enqueue("aci:1", [item({ fileName: "b" })]);
  assert.deepEqual(posted.map((p) => p.fileName), ["b"]);
});

test("reopened_chat_gets_retry_copies_again_for_its_waiting_items", () => {
  const made = [];
  const orig = ArrayBuffer.prototype.slice;
  const { q, sends } = queue();
  ArrayBuffer.prototype.slice = function (...args) { const c = orig.apply(this, args); made.push(c); return c; };
  try {
    q.enqueue("aci:9", [item({ fileName: "run" })]);
    q.enqueue("aci:1", [item({ fileName: "back" })]);
    q.dropCopies("aci:1"); // left
    q.reopened("aci:1"); // and opened again before it ran (M11)
    q.onStarted("aci:9", "me.0");
    q.onDone("aci:9");
    assert.equal(sends().at(-1).a.fileName, "back");
    assert.equal(made.length, 2, "a copy is made again");
    q.onStarted("aci:1", "me.1");
    q.onFailed("aci:1", "network");
    assert.equal(q.canRetry("aci:1", "me.1"), true);
  } finally {
    ArrayBuffer.prototype.slice = orig;
  }
});

// ---- mentions in the composer (PR 4, Task 5; facts 6.3) ----------------------------------

const OBJ = "\uFFFC";
const HA = "0123456789abcdef0123456789abcdef", HB = "fedcba9876543210fedcba9876543210";

test("mention_query_follows_desktops_trigger", () => {
  assert.deepEqual(C.mentionQuery("hi @"), { at: 3, query: "" });
  assert.deepEqual(C.mentionQuery("@an"), { at: 0, query: "an" });
  assert.deepEqual(C.mentionQuery("(@Zoë-Ann"), { at: 1, query: "Zoë-Ann" });
  assert.equal(C.mentionQuery("mail@an"), null, "not inside a word");
  assert.equal(C.mentionQuery("@an "), null, "a space ends it");
  assert.equal(C.mentionQuery("plain"), null);
});

test("member_search_is_word_prefix_without_case_or_diacritics", () => {
  const members = [{ handle: HA, name: "Ana Lima" }, { handle: HB, name: "Émile" }];
  assert.deepEqual(C.matchMembers(members, "").map((m) => m.name), ["Ana Lima", "Émile"], "all, in order");
  assert.deepEqual(C.matchMembers(members, "li").map((m) => m.name), ["Ana Lima"]);
  assert.deepEqual(C.matchMembers(members, "EMI").map((m) => m.name), ["Émile"]);
  assert.deepEqual(C.matchMembers(members, "ma").map((m) => m.name), [], "not inside a word");
});

test("mentions_build_placeholders_at_utf16_offsets", () => {
  const m = new C.Mentions();
  let v = m.insert("😀 @a", 3, 5, { handle: HA, name: "Ana" });
  assert.deepEqual(v, { value: "😀 @Ana ", caret: 8 });
  v = m.insert(v.value + "and @", v.value.length + 4, v.value.length + 5, { handle: HB, name: "Bo" });
  assert.equal(v.value, "😀 @Ana and @Bo ");
  const { text, mentions } = m.build(v.value + "!");
  assert.deepEqual({ text, mentions }, {
    text: `😀 ${OBJ} and ${OBJ} !`,
    mentions: [{ start: 3, length: 1, member: HA }, { start: 9, length: 1, member: HB }],
  });
});

test("an_edit_inside_a_mention_drops_it_and_text_around_it_shifts_it", () => {
  const m = new C.Mentions();
  const { value } = m.insert("x @", 2, 3, { handle: HA, name: "Ana" });
  assert.equal(value, "x @Ana ");
  // Text typed before it moves it.
  m.sync("yy x @Ana ");
  assert.deepEqual(m.build("yy x @Ana !").mentions, [{ start: 5, length: 1, member: HA }]);
  // A character deleted inside it: it is plain text from then on.
  m.sync("yy x @An !");
  const b = m.build("yy x @An !");
  assert.deepEqual({ text: b.text, mentions: b.mentions }, { text: "yy x @An !", mentions: [] });
  // Text typed right after it keeps it.
  const n = new C.Mentions();
  n.insert("@", 0, 1, { handle: HB, name: "Bo" });
  n.sync("@Bo, ");
  assert.deepEqual(n.build("@Bo, ").mentions, [{ start: 0, length: 1, member: HB }]);
  // Cleared: nothing left.
  n.sync("");
  assert.equal(n.count, 0);
});

test("at_most_250_mentions", () => {
  const m = new C.Mentions();
  let v = "";
  for (let i = 0; i < 251; i++) {
    const r = m.insert(v + "@", v.length, v.length + 1, { handle: HA, name: "A" });
    v = r.value;
  }
  assert.equal(m.count, 250);
  assert.equal(m.build(v).mentions.length, 250);
});

test("typing_right_before_a_mention_keeps_it_when_the_caret_says_where", () => {
  const m = new C.Mentions();
  m.insert("x @", 2, 3, { handle: HA, name: "Ana" });
  // "@" typed at 2, before the mention: by prefix and suffix alone it looks like a change inside it.
  m.sync("x @@Ana ", 3);
  assert.deepEqual(m.build("x @@Ana ").mentions, [{ start: 3, length: 1, member: HA }]);
  assert.equal(m.build("x @@Ana ").text, `x @${OBJ} `);
  // A deletion right before it (Backspace, caret after the deletion).
  m.sync("x @Ana ", 2);
  assert.deepEqual(m.build("x @Ana ").mentions, [{ start: 2, length: 1, member: HA }]);
});

test("an_edit_keeps_its_mentions_by_place_and_sends_its_styles_as_they_follow_the_text", () => {
  const m = new C.Mentions();
  // Body "a \uFFFC secret": a mention at 2 shown as "@Bo", a spoiler at 4.
  m.edit("a @Bo secret", "a \uFFFC secret",
    [{ start: 2, length: 1, kind: "mention" }, { start: 4, length: 6, kind: "spoiler" }],
    [{ at: 2, text: "@Bo", from: 2, length: 1, keep: true }]);
  let b = m.build("A @Bo secret");
  assert.equal(b.text, `A ${OBJ} secret`);
  assert.deepEqual(b.keep, [{ start: 2, from: 2 }], "mentions only (plan R7)");
  assert.deepEqual(b.styles, [{ start: 4, length: 6, style: "spoiler" }]);
  assert.equal(b.lostSpoiler, false);
  assert.equal(b.unchanged, false);
  assert.equal(m.build("a @Bo secret").unchanged, true);
  // One change at a time (the textarea's input events): inside the spoiler, which covers it still.
  m.sync("a @Bo sekret");
  b = m.build("a @Bo sekret");
  assert.deepEqual(b.keep, [{ start: 2, from: 2 }]);
  assert.deepEqual(b.styles, [{ start: 4, length: 6, style: "spoiler" }]);
  assert.equal(b.lostSpoiler, false);
});

test("an_edit_with_more_keeps_than_the_limit_is_refused_not_cut", () => {
  // 251 starts can only come from a forged view (the core lists at most 250); never truncated.
  const n = 251;
  const body = OBJ.repeat(n);
  const ranges = Array.from({ length: n }, (_, i) => ({ start: i, length: 1, kind: "mention" }));
  const shown = Array.from({ length: n }, (_, i) => ({ at: i, text: OBJ, from: i, length: 1, keep: true }));
  const m = new C.Mentions();
  m.edit(body, body, ranges, shown);
  const b = m.build(body + "!");
  assert.equal(b.tooMany, true);
  assert.equal(b.keep.length, n, "nothing dropped silently");
});

// ---- Task 5: emoji inserted into the composer (facts 6.14) ---------------------------------

test("enter_or_tab_inserts_emoji_and_keeps_mentions", () => {
  const m = new C.Mentions();
  // "@Ana :sm|" : the completion replaces ":sm" with 😄 and a space; the mention before it stays.
  let v = m.insert("@", 0, 1, { handle: HA, name: "Ana" });
  v = { value: v.value + ":sm", caret: v.value.length + 3 };
  m.sync(v.value, v.caret);
  let r = m.replace(v.value, 5, 8, "\u{1F604} ");
  assert.deepEqual(r, { value: "@Ana \u{1F604} ", caret: 8 });
  // Text before a mention: an emoji (two UTF-16 units) inserted before it moves it by two.
  const n = new C.Mentions();
  const w = n.insert("x @", 2, 3, { handle: HB, name: "Bo" });
  r = n.replace(w.value, 0, 0, "\u{1F44D}");
  assert.deepEqual(r, { value: "\u{1F44D}x @Bo ", caret: 2 });
  assert.deepEqual(n.build(r.value).mentions, [{ start: 4, length: 1, member: HB }]);
  // A selection over a mention is replaced: the mention is plain text no more, it is gone.
  r = n.replace(r.value, 3, 7, "\u2764\uFE0F");
  assert.equal(r.value, "\u{1F44D}x\u2764\uFE0F ");
  assert.deepEqual(n.build(r.value).mentions, []);
  // In an edit, the kept ranges follow the insertion (the core copies them from `from`).
  const e = new C.Mentions();
  e.edit("a @Bo secret", "a \uFFFC secret",
    [{ start: 2, length: 1, kind: "mention" }, { start: 4, length: 6, kind: "spoiler" }],
    [{ at: 2, text: "@Bo", from: 2, length: 1, keep: true }]);
  r = e.replace("a @Bo secret", 0, 0, "\u{1F600}");
  const b = e.build(r.value);
  assert.equal(b.text, `\u{1F600}a ${OBJ} secret`);
  assert.deepEqual(b.keep, [{ start: 4, from: 2 }]);
  assert.deepEqual(b.styles, [{ start: 6, length: 6, style: "spoiler" }]);
  assert.equal(b.lostSpoiler, false);
});

// ---- text styles, Task 4: the composer's style model (plan R2, R3, R6, R7) ---------------

/** Run `fn` on a fresh `Mentions` holding `value` (as the composer does after typing it). */
const styled = (value) => {
  const s = new C.Mentions();
  s.sync(value);
  return s;
};
const spans = (s) => s.styles.list().map((r) => [r.start, r.end, r.style]);

test("toggle_applies_and_removes_like_desktop", () => {
  const v = "hello world";
  const s = styled(v);
  assert.equal(s.toggleStyle(v, 0, 5, "bold"), true);
  assert.deepEqual(spans(s), [[0, 5, "bold"]]);
  assert.equal(s.styles.isOn("bold", 0, 5), true);
  assert.equal(s.styles.isOn("bold", 0, 11), false, "not on everywhere");
  assert.deepEqual([...s.styles.active(1, 3)], ["bold"]);
  // Off somewhere: applied to the whole selection (isStyleEnabledInSelection / toggleForStyle).
  assert.equal(s.toggleStyle(v, 0, 11, "bold"), true);
  assert.deepEqual(spans(s), [[0, 11, "bold"]]);
  // On everywhere: removed.
  assert.equal(s.toggleStyle(v, 0, 11, "bold"), true);
  assert.deepEqual(spans(s), []);
  // A part removed from a run splits it; other styles overlap freely.
  s.toggleStyle(v, 0, 11, "italic");
  s.toggleStyle(v, 2, 4, "italic");
  s.toggleStyle(v, 3, 8, "spoiler");
  assert.deepEqual(spans(s), [[0, 2, "italic"], [3, 8, "spoiler"], [4, 11, "italic"]]);
  // R4: a collapsed caret or a newline-only selection does nothing.
  const n = styled("a\n\nb");
  assert.equal(n.toggleStyle("a\n\nb", 1, 3, "bold"), false);
  assert.equal(n.toggleStyle("a\n\nb", 2, 2, "bold"), false);
  assert.deepEqual(spans(n), []);
});

test("typing_inside_a_run_joins_it_and_at_its_edges_does_not", () => {
  let v = "say hello now";
  const s = styled(v);
  s.toggleStyle(v, 4, 9, "bold");
  // p == start: before the run, which moves.
  v = "say Xhello now"; s.sync(v, 5);
  assert.deepEqual(spans(s), [[5, 10, "bold"]]);
  // p == end: after it, plain.
  v = "say XhelloY now"; s.sync(v, 11);
  assert.deepEqual(spans(s), [[5, 10, "bold"]]);
  // start < p < end: joins it.
  v = "say XheZlloY now"; s.sync(v, 8);
  assert.deepEqual(spans(s), [[5, 11, "bold"]]);
  // A replaced selection: a deletion, then an insertion at its start (inside: stays bold).
  v = "say XhQoY now"; s.sync(v, 7);
  assert.deepEqual(spans(s), [[5, 8, "bold"]]);
  // Deleting the whole run drops it.
  v = "say XY now"; s.sync(v, 5);
  assert.deepEqual(spans(s), []);
});

test("toggle_snaps_to_code_points", () => {
  const v = "a\u{1F600}b";
  const s = styled(v);
  // [0, 2) ends between the pair's halves: snapped up to 3.
  assert.equal(s.toggleStyle(v, 0, 2, "italic"), true);
  assert.deepEqual(spans(s), [[0, 3, "italic"]]);
  // [2, 4) starts between them: snapped down to 1.
  const t = styled(v);
  t.toggleStyle(v, 2, 4, "bold");
  assert.deepEqual(spans(t), [[1, 4, "bold"]]);
  // A ZWJ emoji: no range of the sent text splits a pair.
  const z = "x\u{1F469}\u200D\u{1F4BB}y";
  const u = styled(z);
  u.toggleStyle(z, 2, 5, "monospace");
  const b = u.build(z);
  for (const r of b.styles) {
    for (const i of [r.start, r.start + r.length]) {
      const lo = b.text.charCodeAt(i);
      assert.ok(!(lo >= 0xdc00 && lo <= 0xdfff), `no split at ${i}`);
    }
  }
  assert.deepEqual(b.styles, [{ start: 1, length: 5, style: "monospace" }]);
});

test("spans_follow_a_composition_that_replaces_a_word", () => {
  const v = "say hello now";
  const s = styled(v);
  s.toggleStyle(v, 4, 9, "bold");
  // GBoard replaces the composed word: one input with the word changed, caret after it.
  s.sync("say hullo now", 9);
  assert.deepEqual(spans(s), [[4, 9, "bold"]]);
  // A longer word composed over it, caret after it: the change is inside, still bold.
  s.sync("say hallooo now", 11);
  assert.deepEqual(spans(s), [[4, 11, "bold"]]);
  assert.deepEqual(s.build("say hallooo now").styles, [{ start: 4, length: 7, style: "bold" }]);
  // Letters composed right at its end are plain (R3), as is a word after a space.
  s.sync("say hallooos now", 12);
  assert.deepEqual(spans(s), [[4, 11, "bold"]]);
  s.sync("say hallooos xnow", 14);
  assert.deepEqual(spans(s), [[4, 11, "bold"]]);
});

test("paste_over_two_runs_clips_both_and_sends_valid_ranges", () => {
  let v = "bold and italic";
  const s = styled(v);
  s.toggleStyle(v, 0, 4, "bold");
  s.toggleStyle(v, 9, 15, "italic");
  // Select [2, 11) ("ld and it") and paste two lines.
  v = "bo" + "one\ntwo" + "alic";
  s.sync(v, 9);
  assert.deepEqual(spans(s), [[0, 2, "bold"], [9, 13, "italic"]], "both clipped; the paste is plain");
  const b = s.build(v);
  assert.deepEqual(b.styles, [{ start: 0, length: 2, style: "bold" }, { start: 9, length: 4, style: "italic" }]);
  for (const r of b.styles) assert.ok(r.length >= 1 && r.start + r.length <= b.text.length);
});

test("build_sends_one_range_per_run_and_counts_a_mention_as_one_unit", () => {
  const s = new C.Mentions();
  const r = s.insert("@", 0, 1, { handle: HA, name: "Ann" });
  const v = r.value + "is here";
  s.sync(v);
  assert.equal(v, "@Ann is here");
  s.toggleStyle(v, 0, 7, "bold");
  const b = s.build(v);
  assert.equal(b.text, `${OBJ} is here`);
  assert.deepEqual(b.styles, [{ start: 0, length: 4, style: "bold" }]);
  // A run from inside the mention ("nn is") snaps to the whole mention (final review I1).
  const t = new C.Mentions();
  t.insert("@", 0, 1, { handle: HA, name: "Ann" });
  t.sync(v);
  t.toggleStyle(v, 2, 7, "italic");
  assert.deepEqual(t.build(v).styles, [{ start: 0, length: 4, style: "italic" }]);
  // Only inside the mention, not over its "@": the whole mention too.
  t.toggleStyle(v, 2, 4, "bold");
  assert.deepEqual(t.build(v).styles, [{ start: 0, length: 1, style: "bold" }, { start: 0, length: 4, style: "italic" }]);
  // R6 still holds for runs that do not come from a toggle: one over the name only covers nothing.
  t.styles.reset([{ start: 2, end: 4, style: "spoiler" }]);
  assert.deepEqual(t.build(v).styles, []);
  // Sorted by start, then the core's style order; two runs of one style that meet at the mention merge.
  const u = new C.Mentions();
  const w = u.insert("ab @", 3, 4, { handle: HB, name: "Bo" }).value + "cd";
  u.sync(w);
  assert.equal(w, "ab @Bo cd");
  u.toggleStyle(w, 0, 2, "strikethrough");
  u.toggleStyle(w, 1, 4, "bold");
  u.toggleStyle(w, 4, 9, "bold");
  u.toggleStyle(w, 0, 9, "italic");
  assert.deepEqual(u.build(w).styles, [
    { start: 0, length: 7, style: "italic" },
    { start: 0, length: 2, style: "strikethrough" },
    { start: 1, length: 6, style: "bold" },
  ].sort((a, b) => a.start - b.start || C_ORDER(a.style) - C_ORDER(b.style)));
  assert.equal(u.build(w).text, `ab ${OBJ} cd`);
  // No styles: none sent.
  assert.deepEqual(styled("plain").build("plain").styles, []);
});
const C_ORDER = (k) => ["bold", "italic", "spoiler", "strikethrough", "monospace"].indexOf(k);

test("edit_keeps_spoiler_and_mention_while_adding_bold", () => {
  const m = new C.Mentions();
  // Body "\uFFFC secret": the mention shown as "@Bo" (composer "@Bo secret"), spoiler over "secret".
  m.edit("@Bo secret", `${OBJ} secret`,
    [{ start: 0, length: 1, kind: "mention" }, { start: 2, length: 6, kind: "spoiler" }],
    [{ at: 0, text: "@Bo", from: 0, length: 1, keep: true }]);
  assert.deepEqual(spans(m), [[4, 10, "spoiler"]]);
  // "X" typed inside the spoiler (out 5), then bold over [5, 8) of the sent text ("Xre").
  const v = "@Bo secXret";
  m.sync(v, 8);
  assert.equal(m.toggleStyle(v, 7, 10, "bold"), true);
  const b = m.build(v);
  assert.equal(b.text, `${OBJ} secXret`);
  assert.deepEqual(b.keep, [{ start: 0, from: 0 }], "mentions only");
  assert.deepEqual(b.styles, [{ start: 2, length: 7, style: "spoiler" }, { start: 5, length: 3, style: "bold" }]);
  assert.equal(b.lostSpoiler, false);
  assert.equal(b.unchanged, false);
  assert.equal(b.tooMany, false);
});

/** A small seeded PRNG (mulberry32): the same sequences on every run. */
function prng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test("edit_never_uncovers_spoiler_text_without_a_toggle", () => {
  // The secret characters are "Ω", which no edit types: each one left must be under a spoiler.
  const body = "a ΩΩΩ b ΩΩ c";
  const ranges = [{ start: 2, length: 3, kind: "spoiler" }, { start: 8, length: 2, kind: "spoiler" }, { start: 0, length: 5, kind: "bold" }];
  const pieces = ["", "x", "yz", "\n", "\u{1F600}", " "];
  for (let seed = 1; seed <= 200; seed++) {
    const rnd = prng(seed);
    const m = new C.Mentions();
    m.edit(body, body, ranges, []);
    let v = body;
    for (let step = 0; step < 12; step++) {
      const a = Math.floor(rnd() * (v.length + 1));
      const b = rnd() < 0.5 ? a : Math.min(v.length, a + Math.floor(rnd() * 4));
      const ins = pieces[Math.floor(rnd() * pieces.length)];
      if (a === b && ins === "") continue;
      v = v.slice(0, a) + ins + v.slice(b);
      m.sync(v, rnd() < 0.7 ? a + ins.length : undefined);
      assert.equal(m.styles.lostSpoiler(), false, `seed ${seed} step ${step}`);
      const runs = m.styles.list().filter((r) => r.style === "spoiler");
      for (let i = 0; i < v.length; i++) {
        if (v[i] === "Ω") assert.ok(runs.some((r) => r.start <= i && i < r.end), `seed ${seed} step ${step}: Ω at ${i} covered`);
      }
      for (const r of m.styles.list()) assert.ok(r.start >= 0 && r.start < r.end && r.end <= v.length);
    }
    const built = m.build(v);
    assert.equal(built.lostSpoiler, false);
    for (const r of built.styles) assert.ok(r.length >= 1 && r.start + r.length <= built.text.length);
  }
  // A toggle-off over part of a spoiler takes those characters out of the shadow: not lost.
  const other = "a ΩΩΩ b ΨΨ c";
  const m = new C.Mentions();
  m.edit(other, other, ranges, []);
  assert.equal(m.toggleStyle(other, 3, 5, "spoiler"), true);
  assert.deepEqual(spans(m).filter((r) => r[2] === "spoiler"), [[2, 3, "spoiler"], [8, 10, "spoiler"]]);
  assert.equal(m.build(other).lostSpoiler, false);
  // The content check allows text the user toggled out (here equal to the other spoiler's text).
  const same = new C.Mentions();
  same.edit(body, body, ranges, []);
  same.toggleStyle(body, 2, 5, "spoiler");
  assert.equal(same.build(body).lostSpoiler, false, "a whole spoiler toggled off");
  // But the same text put elsewhere is not freed: hidden (final review C1) or refused.
  same.sync(body + " ΩΩ", body.length + 3);
  const put = same.build(body + " ΩΩ");
  assert.ok(put.lostSpoiler || spoilered(put, body.length + 1, body.length + 3), JSON.stringify(put));
  // Typed key by key: refused by the content check.
  const keys = new C.Mentions();
  keys.edit(body, body, ranges, []);
  keys.toggleStyle(body, 2, 5, "spoiler");
  keys.sync(body + " ", body.length + 1);
  keys.sync(body + " Ω", body.length + 2);
  keys.sync(body + " ΩΩ", body.length + 3);
  assert.equal(keys.build(body + " ΩΩ").lostSpoiler, true);
  // Fail-closed: a shadow character not under a spoiler is reported.
  const g = new C.StyleSpans();
  g.reset([{ start: 0, end: 2, style: "spoiler" }], [{ start: 0, end: 3 }]);
  assert.equal(g.lostSpoiler(), true);
  g.reset([{ start: 0, end: 3, style: "spoiler" }], [{ start: 0, end: 3 }]);
  assert.equal(g.lostSpoiler(), false);
});

test("an_edit_that_only_changes_styles_is_not_unchanged", () => {
  const body = "teh secret plan";
  const ranges = [{ start: 0, length: 3, kind: "bold" }, { start: 4, length: 6, kind: "spoiler" }, { start: 2, length: 4, kind: "bold" }];
  const m = new C.Mentions();
  m.edit(body, body, ranges, []);
  // Overlapping bolds of the view normalize to one run.
  let b = m.build(body);
  assert.deepEqual(b.styles, [{ start: 0, length: 6, style: "bold" }, { start: 4, length: 6, style: "spoiler" }]);
  assert.equal(b.unchanged, true);
  assert.equal(m.build(body + "  ").unchanged, true, "trimEnd");
  m.toggleStyle(body, 11, 15, "italic");
  b = m.build(body);
  assert.equal(b.unchanged, false);
  assert.deepEqual(b.styles.at(-1), { start: 11, length: 4, style: "italic" });
  m.toggleStyle(body, 11, 15, "italic");
  assert.equal(m.build(body).unchanged, true, "back as it was");
});

test("at_most_250_runs_of_a_style", () => {
  const v = "ab".repeat(251);
  const s = styled(v);
  for (let i = 0; i < 250; i++) assert.equal(s.toggleStyle(v, 2 * i, 2 * i + 1, "bold"), true);
  assert.equal(s.toggleStyle(v, 500, 501, "bold"), false, "a 251st run is refused");
  assert.equal(s.build(v).styles.length, 250);
  // A forged edit view with 251 runs of one style: refused, never cut.
  const m = new C.Mentions();
  m.edit(v, v, Array.from({ length: 251 }, (_, i) => ({ start: 2 * i, length: 1, kind: "bold" })), []);
  const b = m.build(v + "!");
  assert.equal(b.tooMany, true);
  assert.equal(b.styles.length, 251);
});

test("an_edit_sends_a_style_that_starts_at_a_kept_mention_and_keeps_only_the_mention", () => {
  // Task 4 ruling: the core copies only the mention of a keep when styles are sent.
  const m = new C.Mentions();
  m.edit("@Bo is here", `${OBJ} is here`,
    [{ start: 0, length: 1, kind: "mention" }, { start: 0, length: 4, kind: "bold" }],
    [{ at: 0, text: "@Bo", from: 0, length: 1, keep: true }]);
  const b = m.build("@Bo was here");
  assert.equal(b.text, `${OBJ} was here`);
  assert.deepEqual(b.keep, [{ start: 0, from: 0 }]);
  assert.deepEqual(b.styles, [{ start: 0, length: 5, style: "bold" }]);
  m.toggleStyle("@Bo was here", 0, 7, "bold");
  assert.deepEqual(m.build("@Bo was here").styles, [], "toggled off: sent without it");
});

// ---- Task 4 fix round 1: spoiler text deleted and brought back (shadow gaps, content check) ----

const SECRET_BODY = "teh secret plan";
/** An edit of SECRET_BODY with its spoiler over "secret" [4, 10). */
const secretEdit = () => {
  const m = new C.Mentions();
  m.edit(SECRET_BODY, SECRET_BODY, [{ start: 4, length: 6, kind: "spoiler" }], []);
  return m;
};
/** Whether [a, b) of the sent text is under one spoiler range. */
const spoilered = (b, a, e) => b.styles.some((r) => r.style === "spoiler" && r.start <= a && e <= r.start + r.length);
/** Never sent with "secret" uncovered: refused, or every occurrence spoilered. */
function neverUncovered(b, why) {
  if (b.lostSpoiler) return;
  for (let i = b.text.indexOf("secret"); i >= 0; i = b.text.indexOf("secret", i + 1)) {
    assert.ok(spoilered(b, i, i + 6), `${why}: "secret" at ${i} uncovered in ${JSON.stringify(b)}`);
  }
}

test("undo_after_select_all_delete_keeps_the_secret_spoilered", () => {
  const m = secretEdit();
  m.sync("", 0);
  m.sync(SECRET_BODY, 15); // Ctrl+Z: the value comes back in one input
  const b = m.build(SECRET_BODY);
  neverUncovered(b, "undo");
  assert.equal(b.lostSpoiler, false, "sent, spoilered");
  assert.ok(spoilered(b, 4, 10));
});

test("a_deleted_spoiler_word_brought_back_is_spoilered_or_refused", () => {
  // Pasted or undone back in one input: it lands at the gap and joins the spoiler.
  let m = secretEdit();
  m.sync("teh  plan", 4);
  m.sync(SECRET_BODY, 10);
  let b = m.build(SECRET_BODY);
  assert.equal(b.lostSpoiler, false);
  assert.ok(spoilered(b, 4, 10));
  // Typed back letter by letter: the gap moves to the end of each letter (fix round 1b), all hidden.
  m = secretEdit();
  m.sync("teh  plan", 4);
  let v = "teh  plan";
  for (const [i, ch] of [..."secret"].entries()) {
    v = v.slice(0, 4 + i) + ch + v.slice(4 + i);
    m.sync(v, 5 + i);
  }
  assert.equal(v, SECRET_BODY);
  b = m.build(v);
  neverUncovered(b, "retyped");
  assert.equal(b.lostSpoiler, false, "sent");
  assert.deepEqual(b.styles, [{ start: 4, length: 6, style: "spoiler" }]);
  // A change elsewhere ends that gap: typing at the word's end again is plain (R3).
  v = "Teh secret plan";
  m.sync(v, 1);
  v = "Teh secretX plan";
  m.sync(v, 11);
  b = m.build(v);
  assert.deepEqual(b.styles, [{ start: 4, length: 6, style: "spoiler" }], "the gap ended");
  assert.equal(b.lostSpoiler, false);
});

test("a_gap_left_by_deleted_spoiler_text_outlives_changes_elsewhere", () => {
  // Undo safety: the gap where hidden text was deleted stays until text fills it or a toggle-off.
  const m = secretEdit();
  m.sync("teh  plan", 4);
  m.sync("teh  plan!", 10);
  m.sync("teh  plan", 9); // Ctrl+Z of "!"
  m.sync(SECRET_BODY, 10); // Ctrl+Z of the deletion
  const b = m.build(SECRET_BODY);
  assert.deepEqual(b.styles, [{ start: 4, length: 6, style: "spoiler" }]);
  assert.equal(b.lostSpoiler, false);
});

test("backspace_and_retype_the_last_secret_character_stays_spoilered", () => {
  for (const [gone, at] of [["teh secre plan", 9], ["teh ecret plan", 4]]) {
    const m = secretEdit();
    m.sync(gone, at);
    m.sync(SECRET_BODY, at + 1);
    const b = m.build(SECRET_BODY);
    neverUncovered(b, gone);
    assert.equal(b.lostSpoiler, false);
    assert.deepEqual(b.styles, [{ start: 4, length: 6, style: "spoiler" }], gone);
  }
});

test("typing_or_pasting_over_the_spoiler_keeps_what_replaces_it_spoilered", () => {
  // Select "secret" and type "x" (one input: the prefix/suffix diff).
  let m = secretEdit();
  let b = m.build("teh x plan");
  assert.equal(b.lostSpoiler, false);
  assert.deepEqual(b.styles, [{ start: 4, length: 1, style: "spoiler" }], "the replacement is hidden too");
  // An IME commit with no shared prefix ("sacred" over "secret").
  m = secretEdit();
  b = m.build("teh sacred plan");
  assert.deepEqual(b.styles, [{ start: 4, length: 6, style: "spoiler" }]);
  // "secret" pasted over itself: nothing changes.
  m = secretEdit();
  m.sync(SECRET_BODY, 10);
  b = m.build(SECRET_BODY);
  neverUncovered(b, "paste over itself");
  assert.equal(b.unchanged, true);
});

test("text_retyped_at_a_gap_is_spoilered_and_a_toggle_off_frees_it", () => {
  const m = secretEdit();
  m.sync("teh  plan", 4);
  m.sync("teh x plan", 5);
  let b = m.build("teh x plan");
  assert.deepEqual(b.styles, [{ start: 4, length: 1, style: "spoiler" }]);
  // The user's toggle-off: plain, no gap left, nothing lost.
  assert.equal(m.toggleStyle("teh x plan", 4, 5, "spoiler"), true);
  b = m.build("teh x plan");
  assert.deepEqual(b.styles, []);
  assert.equal(b.lostSpoiler, false);
  m.sync("teh xy plan", 6);
  m.sync("teh zxy plan", 5);
  assert.deepEqual(m.build("teh zxy plan").styles, [], "the gap is gone");
});

test("moving_the_secret_elsewhere_is_hidden_or_refused_by_the_content_check", () => {
  // Pasted in one input: hidden as deleted hidden text (round 5).
  let m = secretEdit();
  m.sync("teh  plan", 4);
  let v = "teh  plan secret";
  m.sync(v, 16);
  let b = m.build(v);
  assert.equal(b.lostSpoiler, false);
  assert.ok(spoilered(b, 10, 16));
  // Typed back one key at a time away from its gap: the content check refuses it.
  m = secretEdit();
  m.sync("teh  plan", 4);
  v = "teh  plan ";
  m.sync(v, 10);
  for (const ch of "secret") { v += ch; m.sync(v, v.length); }
  b = m.build(v);
  assert.equal(b.lostSpoiler, true);
});

test("edit_never_uncovers_spoiler_text_through_undo", () => {
  // As the property test above, with Ctrl+Z steps: each undoes the last change (its inverse input).
  const body = "a ΩΩΩ b ΩΩ c";
  const ranges = [{ start: 2, length: 3, kind: "spoiler" }, { start: 8, length: 2, kind: "spoiler" }];
  const pieces = ["", "x", "yz", "\n", "\u{1F600}"];
  for (let seed = 1; seed <= 200; seed++) {
    const rnd = prng(seed * 7919);
    const m = new C.Mentions();
    m.edit(body, body, ranges, []);
    let v = body;
    const history = [];
    for (let step = 0; step < 16; step++) {
      if (history.length > 0 && rnd() < 0.35) {
        const h = history.pop();
        v = h.value;
        m.sync(v, h.caret);
      } else {
        const a = Math.floor(rnd() * (v.length + 1));
        const e = rnd() < 0.5 ? a : Math.min(v.length, a + 1 + Math.floor(rnd() * 3));
        const ins = pieces[Math.floor(rnd() * pieces.length)];
        if (a === e && ins === "") continue;
        // The undo puts back v.slice(a, e) at a: the caret after it.
        history.push({ value: v, caret: a + (e - a) });
        v = v.slice(0, a) + ins + v.slice(e);
        m.sync(v, a + ins.length);
      }
      const built = m.build(v);
      if (built.lostSpoiler) continue;
      const runs = built.styles.filter((r) => r.style === "spoiler");
      for (let i = 0; i < built.text.length; i++) {
        if (built.text[i] === "Ω") assert.ok(runs.some((r) => r.start <= i && i < r.start + r.length), `seed ${seed} step ${step}: Ω at ${i} sent visible (${JSON.stringify(built.text)})`);
      }
    }
  }
});

test("a_toggle_off_may_split_a_run_at_the_cap_once", () => {
  // Rule: a toggle-on may leave at most 250 runs of a style, a toggle-off at most 251 (the send
  // then refuses with tooMany): the user can always un-spoiler a part once.
  const v = "x".repeat(600);
  const s = styled(v);
  for (let i = 0; i < 248; i++) assert.equal(s.toggleStyle(v, 2 * i, 2 * i + 1, "spoiler"), true);
  s.toggleStyle(v, 496, 499, "spoiler");
  s.toggleStyle(v, 500, 503, "spoiler");
  assert.equal(s.styles.list().length, 250);
  assert.equal(s.toggleStyle(v, 504, 505, "spoiler"), false, "a 251st run by a toggle-on is refused");
  assert.equal(s.toggleStyle(v, 497, 498, "spoiler"), true, "a split at the cap is allowed");
  assert.equal(s.styles.list().length, 251);
  assert.equal(s.build(v).tooMany, true, "not sent that way");
  assert.equal(s.toggleStyle(v, 501, 502, "spoiler"), false, "a split past 251 is refused");
  assert.equal(s.toggleStyle(v, 502, 503, "spoiler"), true, "a toggle-off that adds no run is allowed");
  assert.equal(s.toggleStyle(v, 497, 498, "spoiler"), true, "merging back");
  assert.equal(s.styles.list().length, 250);
  assert.equal(s.build(v).tooMany, false);
});

// ---- Task 4 fix round 2: a fill never consumes a deletion gap ---------------------------

test("stepwise_undo_of_three_deletions_keeps_every_letter_hidden", () => {
  // Repro 1: "s", "e", "c" deleted at 4, then two undos.
  let m = secretEdit();
  m.sync("teh ecret plan", 4);
  m.sync("teh cret plan", 4);
  m.sync("teh ret plan", 4);
  m.sync("teh cret plan", 5);
  m.sync("teh ecret plan", 5);
  let b = m.build("teh ecret plan");
  assert.deepEqual(b.styles, [{ start: 4, length: 5, style: "spoiler" }], "the restored \"e\" is hidden");
  m.sync(SECRET_BODY, 5);
  assert.deepEqual(m.build(SECRET_BODY).styles, [{ start: 4, length: 6, style: "spoiler" }]);
  // Repro 2: "t" at 9, then "s" and "e" at 4, then two undos.
  m = secretEdit();
  m.sync("teh secre plan", 9);
  m.sync("teh ecre plan", 4);
  m.sync("teh cre plan", 4);
  m.sync("teh ecre plan", 5);
  m.sync("teh secre plan", 5);
  b = m.build("teh secre plan");
  assert.deepEqual(b.styles, [{ start: 4, length: 5, style: "spoiler" }], "the restored \"s\" is hidden");
  m.sync(SECRET_BODY, 10);
  assert.deepEqual(m.build(SECRET_BODY).styles, [{ start: 4, length: 6, style: "spoiler" }]);
});

test("stepwise_deletes_and_partial_undos_never_show_a_restored_secret_character", () => {
  // Each character carries an id; an undo puts the deleted ids back where they were. Every
  // original spoiler character present in the sent text must be under a spoiler (or refused).
  const body = "ab secret cd hidden ef";
  const ranges = [{ start: 3, length: 6, kind: "spoiler" }, { start: 13, length: 6, kind: "spoiler" }];
  const secretIds = new Set([...Array(6).keys()].map((i) => 3 + i).concat([...Array(6).keys()].map((i) => 13 + i)));
  for (let seed = 1; seed <= 300; seed++) {
    const rnd = prng(seed * 104729);
    const m = new C.Mentions();
    m.edit(body, body, ranges, []);
    let chars = [...body].map((c, id) => ({ c, id }));
    const history = [];
    let nextId = 1000;
    for (let step = 0; step < 20; step++) {
      const r = rnd();
      if (history.length > 0 && r < 0.4) {
        const h = history.pop();
        chars = [...chars.slice(0, h.at), ...h.removed, ...chars.slice(h.at + h.added)];
        m.sync(chars.map((x) => x.c).join(""), h.at + h.removed.length);
      } else if (r < 0.85 && chars.length > 0) {
        // Backspace or Delete of 1-2 characters (mostly in the hidden words).
        const at = Math.floor(rnd() * chars.length);
        const n = Math.min(chars.length - at, 1 + Math.floor(rnd() * 2));
        history.push({ at, removed: chars.slice(at, at + n), added: 0 });
        chars = [...chars.slice(0, at), ...chars.slice(at + n)];
        m.sync(chars.map((x) => x.c).join(""), at);
      } else {
        const at = Math.floor(rnd() * (chars.length + 1));
        history.push({ at, removed: [], added: 1 });
        chars = [...chars.slice(0, at), { c: "x", id: nextId++ }, ...chars.slice(at)];
        m.sync(chars.map((x) => x.c).join(""), at + 1);
      }
      const built = m.build(chars.map((x) => x.c).join(""));
      if (built.lostSpoiler) continue;
      const hidden = built.styles.filter((s) => s.style === "spoiler");
      chars.forEach((x, i) => {
        if (secretIds.has(x.id)) {
          assert.ok(hidden.some((s) => s.start <= i && i < s.start + s.length),
            `seed ${seed} step ${step}: secret "${x.c}" at ${i} visible in ${JSON.stringify(built.text)}`);
        }
      });
    }
  }
});

// ---- Task 4 fix round 3: a history-free diff check behind the shadow --------------------

test("nested_deletions_undone_around_an_edit_elsewhere_are_refused_or_covered", () => {
  // The re-review's repro: delete "s" at 4, Backspace "t" at 8, delete "re" [6,8), delete "c" at
  // 5; Undo, Undo, "x" at 0, Undo, Undo.
  const m = secretEdit();
  const steps = [
    ["teh ecret plan", 4], ["teh ecre plan", 8], ["teh ec plan", 6], ["teh e plan", 5],
    ["teh ec plan", 6], ["teh ecre plan", 8], ["xteh ecre plan", 1], ["teh ecre plan", 0], ["teh ecret plan", 9],
  ];
  for (const [v, caret] of steps) m.sync(v, caret);
  const b = m.build("teh ecret plan");
  assert.ok(b.lostSpoiler || spoilered(b, 4, 9), `refused or covered: ${JSON.stringify(b)}`);
});

test("the_diff_check_refuses_kept_hidden_text_the_history_lost", () => {
  // A forged history: the shadow forgot the spoiler, but the text still holds its characters.
  const m = secretEdit();
  m.styles.reset([], []);
  const b = m.build("teh secret plans");
  assert.equal(b.lostSpoiler, true);
  // Freed by a toggle-off: allowed.
  const n = secretEdit();
  n.toggleStyle(SECRET_BODY, 4, 10, "spoiler");
  assert.equal(n.build("teh secret plans").lostSpoiler, false);
  // Partly kept ("ecre" of "secret", the rest rewritten) and uncovered: refused.
  const k = secretEdit();
  k.styles.reset([], []);
  k.sync("teh zecret plan", 5); // one letter at a time: the pair source does not hide it
  k.sync("teh zecrez plan", 10);
  assert.equal(k.build("teh zecrez plan").lostSpoiler, true);
});

/**
 * Sound oracle for the diff check: original spoiler characters that every longest common
 * subsequence of `a` (the body) and `b` (the sent text) keeps, with every partner they can
 * have uncovered (not spoilered, not freed). Any such character must make the edit refused.
 */
function forcedVisible(a, b, hiddenAt, shown) {
  const n = a.length, m = b.length, W = m + 1;
  const pre = new Int32Array((n + 1) * W), suf = new Int32Array((n + 2) * (W + 1));
  for (let i = 1; i <= n; i++) for (let j = 1; j <= m; j++) {
    pre[i * W + j] = a[i - 1] === b[j - 1] ? pre[(i - 1) * W + j - 1] + 1 : Math.max(pre[(i - 1) * W + j], pre[i * W + j - 1]);
  }
  const S = (i, j) => suf[i * (W + 1) + j];
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) {
    suf[i * (W + 1) + j] = a[i] === b[j] ? S(i + 1, j + 1) + 1 : Math.max(S(i + 1, j), S(i, j + 1));
  }
  const total = pre[n * W + m];
  const out = [];
  for (let i = 0; i < n; i++) {
    if (!hiddenAt(i)) continue;
    let skippable = false;
    for (let j = 0; j <= m && !skippable; j++) if (pre[i * W + j] + S(i + 1, j) === total) skippable = true;
    if (skippable) continue;
    let anyShown = false;
    for (let j = 0; j < m; j++) {
      if (a[i] === b[j] && pre[i * W + j] + 1 + S(i + 1, j + 1) === total && shown(j)) anyShown = true;
    }
    if (!anyShown) out.push(i);
  }
  return out;
}

test("stepwise_edits_and_undos_never_send_kept_hidden_text_visible", () => {
  const body = "ab secret cd hidden ef";
  const ranges = [{ start: 3, length: 6, kind: "spoiler" }, { start: 13, length: 6, kind: "spoiler" }];
  const hiddenAt = (i) => (i >= 3 && i < 9) || (i >= 13 && i < 19);
  const alphabet = "secrthidn";
  const seeds = Number(process.env.STYLE_FUZZ_SEEDS ?? 300);
  for (let seed = 1; seed <= seeds; seed++) {
    const rnd = prng(seed * 15485863);
    const m = new C.Mentions();
    m.edit(body, body, ranges, []);
    let v = body;
    const history = [];
    // A caret the browser may leave: after the change (usual), at its start, or anywhere.
    const caretFor = (start, end) => {
      const r = rnd();
      return r < 0.6 ? end : r < 0.8 ? start : Math.floor(rnd() * (v.length + 1));
    };
    for (let step = 0; step < 24; step++) {
      const r = rnd();
      if (history.length > 0 && r < 0.35) {
        const h = history.pop();
        v = h.value;
        m.sync(v, caretFor(h.at, h.at + h.back));
      } else {
        const at = Math.floor(rnd() * (v.length + 1));
        const del = r < 0.7 ? Math.min(v.length - at, 1 + Math.floor(rnd() * 5)) : 0;
        const len = del > 0 && rnd() < 0.6 ? 0 : 1 + Math.floor(rnd() * 3);
        let ins = "";
        for (let i = 0; i < len; i++) ins += alphabet[Math.floor(rnd() * alphabet.length)];
        if (del === 0 && ins === "") continue;
        history.push({ value: v, at, back: del });
        v = v.slice(0, at) + ins + v.slice(at + del);
        m.sync(v, caretFor(at, at + ins.length));
      }
      const b = m.build(v);
      if (b.lostSpoiler) continue;
      const covered = (j) => b.styles.some((s) => s.style === "spoiler" && s.start <= j && j < s.start + s.length);
      const bad = forcedVisible(body, b.text, hiddenAt, covered);
      assert.deepEqual(bad, [], `seed ${seed} step ${step}: ${JSON.stringify(b.text)} ${JSON.stringify(b.styles)}`);
    }
  }
});

test("the_diff_check_is_fast_at_the_largest_body", () => {
  const max = 64 * 1024;
  const words = "lorem ipsum dolor sit amet secret plan ".repeat(Math.ceil(max / 39)).slice(0, max);
  const spoilers = Array.from({ length: 200 }, (_, i) => ({ start: i * 300 + 7, length: 20, kind: "spoiler" }));
  const cases = {
    "edits all over": (() => {
      const rnd = prng(42);
      let v = words;
      for (let i = 0; i < 300; i++) {
        const at = Math.floor(rnd() * v.length);
        v = v.slice(0, at) + (rnd() < 0.5 ? "" : "xy") + v.slice(at + 1);
      }
      return v;
    })(),
    "all rewritten": "z".repeat(max),
    "repeated letters, one cut": "a".repeat(max / 2) + "a".repeat(max / 2 - 3000),
    "half deleted": words.slice(0, max / 2),
  };
  const bodies = { "repeated letters, one cut": "a".repeat(max) };
  // The check's worst case is bounded by MAX_DIFF (about MAX_DIFF² steps whatever the length:
  // "all rewritten" takes ~23 ms on a dev machine, and a cold first run on a shared CI runner took
  // 64 ms). So one untimed warm-up run (JIT), then the median of 5, under 100 ms: CI-safe, and a
  // blow-up in the body's length (quadratic: ~4·10⁹ steps at 64 Ki; even N·MAX_DIFF: ~1.3·10⁸)
  // still takes far longer than that.
  const BUDGET_MS = 100;
  for (const [name, text] of Object.entries(cases)) {
    const body = bodies[name] ?? words;
    const once = () => {
      const m = new C.Mentions();
      m.edit(body, body, spoilers, []);
      m.styles.reset([], []); // nothing covered: the check runs over all of it
      const t = performance.now();
      const b = m.build(text);
      return { ms: performance.now() - t, b };
    };
    const warm = once();
    const runs = [];
    for (let r = 0; r < 5; r++) {
      const { ms, b } = once();
      assert.deepEqual(b, warm.b, `${name}: the same result each run`);
      runs.push(ms);
    }
    runs.sort((x, y) => x - y);
    const median = runs[2];
    assert.ok(median < BUDGET_MS, `${name}: median ${median.toFixed(1)} ms of ${runs.map((x) => x.toFixed(1)).join(", ")}`);
  }
});

// ---- Task 4 fix round 4: styles travel with cut, copy, paste and drag; diff check minors ----

test("cut_spoiler_text_pasted_elsewhere_stays_spoilered", () => {
  const m = secretEdit();
  m.keepClip(SECRET_BODY, 4, 8); // cut "secr"
  m.sync("teh et plan", 4);
  const v = "teh et plansecr";
  m.sync(v, 15);
  assert.equal(m.applyClip(v, 15, "secr"), true);
  const b = m.build(v);
  assert.equal(b.lostSpoiler, false);
  assert.ok(spoilered(b, 11, 15), JSON.stringify(b.styles));
  assert.ok(spoilered(b, 4, 6), "the rest stays hidden");
});

test("copied_styles_paste_with_the_same_text_only", () => {
  const v = "make it bold";
  const s = styled(v);
  s.toggleStyle(v, 8, 12, "bold");
  s.keepClip(v, 8, 12);
  const w = "make it bold bold";
  s.sync(w, 17);
  assert.equal(s.applyClip(w, 17, "bold"), true);
  assert.deepEqual(s.build(w).styles, [{ start: 8, length: 4, style: "bold" }, { start: 13, length: 4, style: "bold" }]);
  // Other text pasted: no styles.
  const x = w + " other";
  s.sync(x, x.length);
  assert.equal(s.applyClip(x, x.length, " other"), false);
  assert.deepEqual(s.build(x).styles, [{ start: 8, length: 4, style: "bold" }, { start: 13, length: 4, style: "bold" }]);
  // CRLF from the clipboard is the textarea's LF.
  const t = styled("a\nb");
  t.toggleStyle("a\nb", 0, 3, "italic");
  t.keepClip("a\nb", 0, 3);
  t.sync("a\nb a\nb", 7);
  assert.equal(t.applyClip("a\nb a\nb", 7, "a\r\nb"), true);
});

test("drag_moved_spoiler_text_stays_spoilered", () => {
  const m = secretEdit();
  m.keepClip(SECRET_BODY, 4, 10); // dragstart over "secret"
  m.sync("teh  plan", 4); // deleteByDrag
  const v = "teh  plan secret"; // insertFromDrop
  m.sync(v, 16);
  m.applyClip(v, 16, "secret");
  const b = m.build(v);
  assert.equal(b.lostSpoiler, false);
  assert.ok(spoilered(b, 10, 16));
});

test("cut_and_paste_moves_never_send_two_hidden_letters_in_a_row_visible", () => {
  // Identity fuzz: each character carries an id; cut/paste moves, deletions, insertions of
  // the secrets' letters and undos. No two original hidden letters that were neighbours go out
  // next to each other uncovered (single alignment-ambiguous letters are the accepted residual).
  const body = "ab secret cd hidden ef";
  const ranges = [{ start: 3, length: 6, kind: "spoiler" }, { start: 13, length: 6, kind: "spoiler" }];
  const hiddenId = (id) => (id >= 3 && id < 9) || (id >= 13 && id < 19);
  const alphabet = "secrthidn";
  const seeds = Number(process.env.STYLE_FUZZ_SEEDS ?? 300);
  for (let seed = 1; seed <= seeds; seed++) {
    const rnd = prng(seed * 32452843);
    const m = new C.Mentions();
    m.edit(body, body, ranges, []);
    let chars = [...body].map((c, id) => ({ c, id }));
    let nextId = 1000;
    const str = () => chars.map((x) => x.c).join("");
    const history = [];
    for (let step = 0; step < 24; step++) {
      const r = rnd();
      if (history.length > 0 && r < 0.3) {
        const h = history.pop();
        chars = h.chars;
        m.sync(str(), h.caret);
      } else if (r < 0.55 && chars.length > 1) {
        // Cut [a, e), paste at c (of the text after the cut).
        const a = Math.floor(rnd() * chars.length);
        const e = Math.min(chars.length, a + 1 + Math.floor(rnd() * 5));
        const v0 = str();
        m.keepClip(v0, a, e);
        const cut = chars.slice(a, e);
        history.push({ chars, caret: e });
        chars = [...chars.slice(0, a), ...chars.slice(e)];
        m.sync(str(), a);
        const c = Math.floor(rnd() * (chars.length + 1));
        history.push({ chars, caret: c });
        chars = [...chars.slice(0, c), ...cut, ...chars.slice(c)];
        const v = str();
        m.sync(v, c + cut.length);
        // Sometimes the paste misses the clip (middle-click, clipboard history, redo): no applyClip.
        if (rnd() < 0.6) m.applyClip(v, c + cut.length, cut.map((x) => x.c).join(""));
      } else if (r < 0.8 && chars.length > 0) {
        const a = Math.floor(rnd() * chars.length);
        const n = Math.min(chars.length - a, 1 + Math.floor(rnd() * 5));
        history.push({ chars, caret: a + n });
        chars = [...chars.slice(0, a), ...chars.slice(a + n)];
        m.sync(str(), a);
      } else {
        const a = Math.floor(rnd() * (chars.length + 1));
        const ins = Array.from({ length: 1 + Math.floor(rnd() * 3) }, () => ({ c: alphabet[Math.floor(rnd() * alphabet.length)], id: nextId++ }));
        history.push({ chars, caret: a });
        chars = [...chars.slice(0, a), ...ins, ...chars.slice(a)];
        m.sync(str(), a + ins.length);
      }
      const b = m.build(str());
      if (b.lostSpoiler) continue;
      const shown = (i) => !b.styles.some((s) => s.style === "spoiler" && s.start <= i && i < s.start + s.length);
      for (let i = 0; i + 1 < chars.length; i++) {
        const x = chars[i], y = chars[i + 1];
        assert.ok(!(hiddenId(x.id) && y.id === x.id + 1 && hiddenId(y.id) && shown(i) && shown(i + 1)),
          `seed ${seed} step ${step}: "${x.c}${y.c}" at ${i} visible in ${JSON.stringify(b.text)}`);
      }
    }
  }
});

test("a_full_toggle_off_lifts_the_alignment_bound", () => {
  const body = "secret " + "a".repeat(3000);
  const m = new C.Mentions();
  m.edit(body, body, [{ start: 0, length: 6, kind: "spoiler" }], []);
  m.toggleStyle(body, 0, 6, "spoiler");
  const v = "z".repeat(3000);
  m.sync(v, 3000);
  assert.equal(m.build(v).lostSpoiler, false, "nothing hidden is left to guard");
});

test("an_edit_past_the_alignment_bound_with_hidden_text_inside_is_refused", () => {
  // The secret stays covered, but the texts are too far apart to prove it: fail-closed.
  const body = "a".repeat(3000) + " secret " + "a".repeat(3000);
  const m = new C.Mentions();
  m.edit(body, body, [{ start: 3001, length: 6, kind: "spoiler" }], []);
  let v = "z".repeat(3000) + " secret " + "a".repeat(3000);
  m.sync(v, 3000);
  v = "z".repeat(3000) + " secret " + "z".repeat(3000);
  m.sync(v, v.length);
  const b = m.build(v);
  assert.ok(spoilered(b, 3001, 3007));
  assert.equal(b.lostSpoiler, true);
  // Hidden text only in the common start: no alignment needed, not refused.
  const n = new C.Mentions();
  const body2 = "secret " + "a".repeat(3000);
  n.edit(body2, body2, [{ start: 0, length: 6, kind: "spoiler" }], []);
  const w = "secret " + "z".repeat(3000);
  n.sync(w, w.length);
  assert.equal(n.build(w).lostSpoiler, false);
});

test("the_alignment_never_pairs_halves_of_different_emoji", () => {
  // A hidden 😀 replaced by a visible 😁 (same high surrogate): nothing of 😀 is kept.
  const body = "x \u{1F600} y";
  const m = new C.Mentions();
  m.edit(body, body, [{ start: 2, length: 2, kind: "spoiler" }], []);
  m.styles.reset([], []); // as if the user had toggled it off and the history were lost
  assert.equal(m.build("x \u{1F601} y").lostSpoiler, false);
  // The same emoji kept and uncovered: refused.
  assert.equal(m.build("x \u{1F600} y!").lostSpoiler, true);
});

// ---- Task 4 fix round 5: a sticky bound, and pastes that miss the clip -------------------

test("the_alignment_bound_stays_once_hidden_text_left_the_shadow", () => {
  // Repro A: delete "t", then "secre"; type "q" there and toggle it off; undo twice; rewrite
  // more than 2000 changes around it.
  const A = "a".repeat(2500), body = A + " secret " + A, p = 2501;
  const m = new C.Mentions();
  m.edit(body, body, [{ start: p, length: 6, kind: "spoiler" }], []);
  let v = body.slice(0, p + 5) + body.slice(p + 6); m.sync(v, p + 5);
  v = v.slice(0, p) + v.slice(p + 5); m.sync(v, p);
  v = v.slice(0, p) + "q" + v.slice(p); m.sync(v, p + 1);
  assert.equal(m.toggleStyle(v, p, p + 1, "spoiler"), true);
  v = v.slice(0, p) + v.slice(p + 1); m.sync(v, p);
  v = v.slice(0, p) + "secre" + v.slice(p); m.sync(v, p + 5);
  v = "z".repeat(2500) + v.slice(2500); m.sync(v, 2500);
  v = v.slice(0, v.length - 2500) + "z".repeat(2500); m.sync(v, v.length);
  assert.equal(m.styles.holdsHidden(), true);
  assert.equal(m.build(v).lostSpoiler, true);
});

test("a_paste_that_misses_the_clip_still_hides_deleted_hidden_text", () => {
  // Repro D: "secr" deleted (no cut event, so no clip), then inserted elsewhere in one input
  // (X11 middle-click, clipboard history, redo).
  const m = secretEdit();
  m.sync("teh et plan", 4);
  const v = "teh et plan secr";
  m.sync(v, 16);
  const b = m.build(v);
  assert.equal(b.lostSpoiler, false);
  assert.ok(spoilered(b, 12, 16), JSON.stringify(b.styles));
  assert.ok(!spoilered(b, 11, 12), "the space is no part of it");
  // An unrelated paste sharing no 2-character run with it stays plain.
  const w = v + " hello world";
  m.sync(w, w.length);
  assert.deepEqual(m.build(w).styles.filter((s) => s.start >= 16), []);
  // Typing one key at a time away from the gap is not watched (the accepted residual).
  const n = secretEdit();
  n.sync("teh et plan", 4);
  n.sync("teh et plans", 12);
  n.sync("teh et planse", 13);
  assert.ok(!spoilered(n.build("teh et planse"), 11, 13));
});

// ---- final review fixes: the original spoiler text is the pair source (C1), whole-mention
// styles (I1), the caret at an insertion's start (M1) ----------------------------------------

/** Backspace once at `caret` of `v` (the caret goes one back). */
const backspace = (m, v, caret) => {
  const w = v.slice(0, caret - 1) + v.slice(caret);
  m.sync(w, caret - 1);
  return w;
};

test("hidden_text_deleted_per_key_and_pasted_back_is_hidden_E1", () => {
  const m = secretEdit();
  let v = SECRET_BODY;
  for (let c = 8; c > 4; c--) v = backspace(m, v, c); // "secr" deleted key by key
  assert.equal(v, "teh et plan");
  v += " secr"; // one input (middle-click, clipboard history)
  m.sync(v, v.length);
  const b = m.build(v);
  assert.equal(b.lostSpoiler, false);
  assert.ok(spoilered(b, 12, 16), JSON.stringify(b.styles));
  assert.ok(!spoilered(b, 11, 12), "the space is no part of it");
});

test("hidden_text_deleted_forward_and_pasted_back_is_hidden_E2", () => {
  const m = secretEdit();
  let v = SECRET_BODY;
  for (let i = 0; i < 4; i++) { v = v.slice(0, 4) + v.slice(5); m.sync(v, 4); } // Delete x4
  assert.equal(v, "teh et plan");
  v += " secr";
  m.sync(v, v.length);
  const b = m.build(v);
  assert.equal(b.lostSpoiler, false);
  assert.ok(spoilered(b, 12, 16), JSON.stringify(b.styles));
});

test("hidden_text_deleted_in_pieces_and_pasted_back_is_hidden_E3", () => {
  const m = secretEdit();
  let v = "teh seet plan"; // "cr" deleted
  m.sync(v, 6);
  v = "teh et plan"; // then "se"
  m.sync(v, 4);
  v += " ec"; // "ec" spans both pieces
  m.sync(v, v.length);
  const b = m.build(v);
  assert.equal(b.lostSpoiler, false);
  assert.ok(spoilered(b, 12, 14), JSON.stringify(b.styles));
});

test("a_whole_spoiler_deleted_per_key_and_pasted_back_short_is_hidden_E4", () => {
  const m = secretEdit();
  let v = SECRET_BODY;
  for (let c = 10; c > 4; c--) v = backspace(m, v, c);
  v += " secre";
  m.sync(v, v.length);
  const b = m.build(v);
  assert.equal(b.lostSpoiler, false);
  assert.ok(spoilered(b, 10, 15), JSON.stringify(b));
});

test("hidden_text_copied_without_a_copy_event_is_hidden_E6", () => {
  const m = secretEdit();
  const v = SECRET_BODY + " secre"; // X11 PRIMARY: no copy event, no delete
  m.sync(v, v.length);
  const b = m.build(v);
  assert.equal(b.lostSpoiler, false);
  assert.ok(spoilered(b, 4, 10) && spoilered(b, 16, 21), JSON.stringify(b.styles));
  // Outside an edit there is no source: the same text stays plain.
  const n = styled("teh secret plan");
  n.sync(v, v.length);
  assert.deepEqual(n.build(v).styles, []);
});

test("typing_and_one_letter_compositions_are_not_hidden_by_the_pair_source", () => {
  const m = secretEdit();
  let v = SECRET_BODY;
  for (const ch of " secret") { v += ch; m.sync(v, v.length); } // per key, or GBoard appending a letter
  const b = m.build(v);
  assert.deepEqual(b.styles, [{ start: 4, length: 6, style: "spoiler" }]);
  assert.equal(b.lostSpoiler, true, "the whole text shown is still refused (content check)");
  // An unrelated paste sharing no 2-letter run with the spoiler stays plain.
  const n = secretEdit();
  const w = SECRET_BODY + " hello world";
  n.sync(w, w.length);
  assert.deepEqual(n.build(w).styles, [{ start: 4, length: 6, style: "spoiler" }]);
});

test("hidden_text_deleted_after_a_paste_hides_no_more_than_the_original", () => {
  // Text hidden by a match and then deleted adds nothing to the source (no growth path).
  const m = secretEdit();
  let v = SECRET_BODY + " xy";
  m.sync(v, v.length);
  m.toggleStyle(v, 16, 18, "spoiler"); // "xy" hidden by the user, not original
  v = SECRET_BODY + " ";
  m.sync(v, v.length);
  v += "xy";
  m.sync(v, v.length);
  assert.ok(!spoilered(m.build(v), 16, 18));
});

test("freed_text_cut_and_pasted_stays_freed", () => {
  const m = secretEdit();
  assert.equal(m.toggleStyle(SECRET_BODY, 4, 10, "spoiler"), true); // the user frees "secret"
  m.keepClip(SECRET_BODY, 4, 10); // cut
  m.sync("teh  plan", 4);
  const v = "teh  plan secret";
  assert.equal(m.applyClip(v, 16, "secret"), true); // as main.ts: the paste's input
  const b = m.build(v);
  assert.deepEqual(b.styles, []);
  assert.equal(b.lostSpoiler, false);
  // Freed text copied (no cut) and pasted is freed too.
  const n = secretEdit();
  n.toggleStyle(SECRET_BODY, 4, 10, "spoiler");
  n.keepClip(SECRET_BODY, 4, 10);
  const w = SECRET_BODY + " secret";
  assert.equal(n.applyClip(w, w.length, "secret"), true);
  const c = n.build(w);
  assert.deepEqual(c.styles, []);
  assert.equal(c.lostSpoiler, false);
  // The same text pasted without the clip (another source) is hidden again.
  const o = secretEdit();
  o.toggleStyle(SECRET_BODY, 4, 10, "spoiler");
  o.sync(w, w.length);
  assert.ok(spoilered(o.build(w), 16, 22));
});

test("an_original_spoiler_past_the_bound_fails_closed", () => {
  const max = C.LIMITS_SPOILER_SOURCE;
  assert.equal(typeof max, "number");
  const at = (n) => {
    const body = "a" + "b".repeat(n);
    const m = new C.Mentions();
    m.edit(body, body, [{ start: 1, length: n, kind: "spoiler" }], []);
    return m.build(body + "!");
  };
  assert.equal(at(max).lostSpoiler, false, "at the bound");
  assert.equal(at(max + 1).lostSpoiler, true, "past it: refused");
});

test("a_style_on_part_of_a_mention_covers_the_whole_mention", () => {
  const m = new C.Mentions();
  let v = "hi @";
  m.sync(v, v.length);
  v = m.insert(v, 3, 4, { handle: "h1", name: "Name" }).value; // "hi @Name "
  assert.equal(m.toggleStyle(v, 4, 8, "spoiler"), true); // "Name" without the "@"
  assert.deepEqual(spans(m), [[3, 8, "spoiler"]]);
  assert.deepEqual(m.build(v).styles, [{ start: 3, length: 1, style: "spoiler" }]);
  // Off on a part: off on the whole mention.
  assert.equal(m.toggleStyle(v, 5, 6, "spoiler"), true);
  assert.deepEqual(spans(m), []);
  // A selection from before into a mention snaps to its end.
  assert.equal(m.toggleStyle(v, 0, 5, "bold"), true);
  assert.deepEqual(spans(m), [[0, 8, "bold"]]);
  // A collapsed caret inside a mention still does nothing (R4).
  assert.equal(m.toggleStyle(v, 5, 5, "italic"), false);
});

test("an_insertion_with_the_caret_at_its_start_is_placed_there", () => {
  // Undo re-selects restored text: the caret (selectionStart) is at its start.
  const m = styled("ab");
  m.toggleStyle("ab", 0, 2, "bold");
  m.sync("abab", 0); // "ab" restored before the bold "ab"
  assert.deepEqual(spans(m), [[2, 4, "bold"]]);
  // With the selection's end too, the restored text is exactly the selection.
  const n = styled("ab");
  n.toggleStyle("ab", 0, 2, "bold");
  n.sync("abab", 2, 4); // restored after it; the caret-at-end reading would say [0, 2)
  assert.deepEqual(spans(n), [[0, 2, "bold"]]);
  // Typing (collapsed caret at the end) is unchanged.
  const t = styled("aa");
  t.toggleStyle("aa", 1, 2, "bold");
  t.sync("aaa", 1);
  assert.deepEqual(spans(t), [[2, 3, "bold"]]);
});

// ---- final re-review residual: freed text never grows over an insertion -------------------

test("hidden_text_pasted_inside_freed_text_is_hidden_or_refused", () => {
  const m = secretEdit();
  assert.equal(m.toggleStyle(SECRET_BODY, 6, 8, "spoiler"), true); // the user frees "cr"
  const v = "teh secsecretret plan"; // "secret" pasted between "c" and "r", no clip (middle-click)
  m.sync(v, 13);
  const b = m.build(v);
  assert.ok(b.lostSpoiler || spoilered(b, 7, 13), JSON.stringify(b));
  // A whole spoiler pasted into freed text: the same.
  const n = secretEdit();
  n.toggleStyle(SECRET_BODY, 4, 10, "spoiler"); // all of "secret" freed
  const w = "teh secsecretret plan";
  n.sync(w, 13);
  const c = n.build(w);
  assert.ok(c.lostSpoiler || spoilered(c, 7, 13), JSON.stringify(c));
});

test("freed_text_pasted_inside_freed_text_through_the_clip_stays_freed", () => {
  const m = secretEdit();
  m.toggleStyle(SECRET_BODY, 4, 10, "spoiler");
  m.keepClip(SECRET_BODY, 4, 10); // copy the freed "secret"
  const v = "teh secsecretret plan";
  assert.equal(m.applyClip(v, 13, "secret"), true);
  const b = m.build(v);
  assert.deepEqual(b.styles, []);
  assert.equal(b.lostSpoiler, false);
});

test("text_typed_inside_freed_text_is_not_freed", () => {
  // Key by key inside freed text: no freedom, so the whole spoiler text typed there is refused.
  const m = secretEdit();
  m.toggleStyle(SECRET_BODY, 4, 10, "spoiler");
  let v = SECRET_BODY;
  let at = 7;
  for (const ch of "secret") { v = v.slice(0, at) + ch + v.slice(at); at++; m.sync(v, at); }
  assert.equal(v, "teh secsecretret plan");
  assert.equal(m.build(v).lostSpoiler, true);
  // In one input (an IME commit) inside freed text: the pair source hides it.
  const n = secretEdit();
  n.toggleStyle(SECRET_BODY, 4, 10, "spoiler");
  const w = "teh sececret plan"; // "ec" committed inside the freed "secret"
  n.sync(w, 9);
  assert.ok(spoilered(n.build(w), 7, 9), JSON.stringify(n.build(w).styles));
});
