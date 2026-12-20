// SPDX-License-Identifier: AGPL-3.0-only
import { test, before } from "node:test";
import assert from "node:assert/strict";

let P;
before(async () => {
  P = await import("../build/renderer/pictures.js");
});

const JPEG = [0xff, 0xd8, 0xff, 0xe0, 1, 2];
const PNG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0];
const WEBP = [0x52, 0x49, 0x46, 0x46, 9, 9, 9, 9, 0x57, 0x45, 0x42, 0x50, 7];
const buf = (a) => new Uint8Array(a).buffer;

/** Fake URL functions: URLs are numbered, every create and revoke is recorded. */
function urls() {
  const made = [];
  const revoked = [];
  return {
    made, revoked,
    api: { create: (b) => { const u = `blob:null/${made.length + 1}`; made.push({ url: u, blob: b }); return u; }, revoke: (u) => revoked.push(u) },
  };
}

test("picture_types_by_magic_bytes_only", () => {
  assert.equal(P.pictureType(new Uint8Array(JPEG)), "image/jpeg");
  assert.equal(P.pictureType(new Uint8Array(PNG)), "image/png");
  assert.equal(P.pictureType(new Uint8Array(WEBP)), "image/webp");
  for (const bad of [
    [], [0xff, 0xd8], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a], // too short
    [0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0, 0, 0, 0, 0, 0], // GIF
    [0x52, 0x49, 0x46, 0x46, 9, 9, 9, 9, 0x57, 0x41, 0x56, 0x45], // RIFF WAVE
    [0x52, 0x49, 0x46, 0x46, 9, 9, 9, 9, 0x57, 0x45, 0x42], // RIFF ... WEB (11 bytes)
    Array.from("<svg xmlns", (c) => c.charCodeAt(0)), Array.from("<!doctype html>", (c) => c.charCodeAt(0)),
  ]) assert.equal(P.pictureType(new Uint8Array(bad)), null, JSON.stringify(bad));
});

test("set_then_url_and_the_blob_type_is_ours", async () => {
  const u = urls();
  const p = new P.Pictures(u.api);
  assert.equal(p.url("a"), null);
  assert.equal(p.set("a", buf(PNG)), true);
  assert.equal(p.url("a"), "blob:null/1");
  assert.equal(u.made[0].blob.type, "image/png");
  assert.deepEqual([...new Uint8Array(await u.made[0].blob.arrayBuffer())], PNG, "the blob keeps its own copy");
  p.set("b", buf(WEBP));
  assert.equal(u.made[1].blob.type, "image/webp");
  assert.equal(p.url("b"), "blob:null/2");
  assert.deepEqual(u.revoked, []);
});

test("replace_revokes_the_old_url", () => {
  const u = urls();
  const p = new P.Pictures(u.api);
  p.set("a", buf(JPEG));
  p.set("a", buf(PNG));
  assert.equal(p.url("a"), "blob:null/2");
  assert.deepEqual(u.revoked, ["blob:null/1"]);
  // null removes and revokes.
  assert.equal(p.set("a", null), true);
  assert.equal(p.url("a"), null);
  assert.deepEqual(u.revoked, ["blob:null/1", "blob:null/2"]);
  assert.equal(p.set("a", null), false, "nothing to remove: unchanged");
});

test("a_bad_magic_value_is_not_shown_and_removes_the_old_one", () => {
  const u = urls();
  const p = new P.Pictures(u.api);
  p.set("a", buf(JPEG));
  const gif = buf([0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 1, 2, 3, 4, 5, 6]);
  assert.equal(p.set("a", gif), true);
  assert.equal(p.url("a"), null);
  assert.equal(u.made.length, 1, "no URL for the GIF");
  assert.deepEqual(u.revoked, ["blob:null/1"]);
  assert.ok(new Uint8Array(gif).every((x) => x === 0), "refused bytes are zero-filled");
  // A detached (empty) buffer is refused too.
  const gone = buf(PNG);
  structuredClone(gone, { transfer: [gone] });
  p.set("b", gone);
  assert.equal(p.url("b"), null);
  assert.equal(u.made.length, 1);
});

test("the_input_is_zero_filled_after_the_blob_is_made", () => {
  const u = urls();
  const p = new P.Pictures(u.api);
  const b = buf(WEBP);
  p.set("a", b);
  assert.ok(new Uint8Array(b).every((x) => x === 0));
  assert.equal(u.made.length, 1);
});

test("clear_revokes_all", () => {
  const u = urls();
  const p = new P.Pictures(u.api);
  p.set("a", buf(JPEG));
  p.set("b", buf(PNG));
  p.set("c", buf(WEBP));
  p.clear();
  assert.deepEqual([...u.revoked].sort(), ["blob:null/1", "blob:null/2", "blob:null/3"]);
  for (const id of ["a", "b", "c"]) assert.equal(p.url(id), null);
  p.clear();
  assert.equal(u.revoked.length, 3, "nothing revoked twice");
});

test("retain_keeps_only_the_asked_ids", () => {
  const u = urls();
  const p = new P.Pictures(u.api);
  p.set("a", buf(JPEG));
  p.set("b", buf(PNG));
  p.retain(new Set(["b", "z"]));
  assert.equal(p.url("a"), null);
  assert.equal(p.url("b"), "blob:null/2");
  assert.deepEqual(u.revoked, ["blob:null/1"]);
});

test("the_default_urls_are_the_browsers", () => {
  const orig = { c: URL.createObjectURL, r: URL.revokeObjectURL };
  const revoked = [];
  URL.createObjectURL = () => "blob:null/x";
  URL.revokeObjectURL = (x) => revoked.push(x);
  try {
    const p = new P.Pictures();
    p.set("a", buf(JPEG));
    assert.equal(p.url("a"), "blob:null/x");
    p.clear();
    assert.deepEqual(revoked, ["blob:null/x"]);
  } finally { URL.createObjectURL = orig.c; URL.revokeObjectURL = orig.r; }
});
