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
