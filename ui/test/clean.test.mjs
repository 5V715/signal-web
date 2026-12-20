// SPDX-License-Identifier: AGPL-3.0-only
import { test, before } from "node:test";
import assert from "node:assert/strict";

let C;
before(async () => {
  C = await import("../build/renderer/clean.js");
});

const ascii = (s) => [...s].map((c) => c.charCodeAt(0));
const be32 = (n) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
const le32 = (n) => [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
// CRC is zeros on purpose: classify and hasMetadata must not need valid CRCs.
const chunk = (type, data = []) => [...be32(data.length), ...ascii(type), ...data, 0, 0, 0, 0];
const ihdr = (colour) => chunk("IHDR", [...be32(10), ...be32(10), 8, colour, 0, 0, 0]);
const png = (...chunks) => new Uint8Array([...PNG_SIG, ...chunks.flat()]);
const riff = (...chunks) => {
  const body = [...ascii("WEBP"), ...chunks.flat()];
  return new Uint8Array([...ascii("RIFF"), ...le32(body.length), ...body]);
};
const webpChunk = (type, data) => [...ascii(type), ...le32(data.length), ...data];
const vp8x = (flags) => webpChunk("VP8X", [flags, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
const ftyp = (major, ...compat) => {
  const body = [...ascii(major), 0, 0, 0, 0, ...compat.flatMap(ascii)];
  return new Uint8Array([...be32(8 + body.length), ...ascii("ftyp"), ...body]);
};

test("classify: JPEG, by magic bytes", () => {
  assert.deepEqual(C.classify(new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 16])), { kind: "photo", alpha: false });
});

test("classify: PNG RGB, RGBA, grey+alpha and tRNS", () => {
  assert.deepEqual(C.classify(png(ihdr(2), chunk("IDAT", [1]))), { kind: "photo", alpha: false });
  assert.deepEqual(C.classify(png(ihdr(6), chunk("IDAT", [1]))), { kind: "photo", alpha: true });
  assert.deepEqual(C.classify(png(ihdr(4), chunk("IDAT", [1]))), { kind: "photo", alpha: true });
  assert.deepEqual(C.classify(png(ihdr(2), chunk("tRNS", [0, 0, 0, 0, 0, 0]), chunk("IDAT", [1]))), { kind: "photo", alpha: true });
  // A tRNS after IDAT is not looked at (R9: before IDAT).
  assert.deepEqual(C.classify(png(ihdr(2), chunk("IDAT", [1]), chunk("tRNS", [0]))), { kind: "photo", alpha: false });
});

test("classify: APNG (acTL before IDAT) is unchanged", () => {
  const k = C.classify(png(ihdr(6), chunk("acTL", [0, 0, 0, 2, 0, 0, 0, 0]), chunk("IDAT", [1])));
  assert.deepEqual(k, { kind: "unchanged", image: true });
});

test("classify: truncated PNG headers do not throw", () => {
  assert.deepEqual(C.classify(new Uint8Array(PNG_SIG)), { kind: "photo", alpha: false });
  assert.deepEqual(C.classify(new Uint8Array([...PNG_SIG, 0, 0, 0])), { kind: "photo", alpha: false });
  // A chunk length that runs past the head ends the walk.
  assert.deepEqual(C.classify(new Uint8Array([...PNG_SIG, 0xff, 0xff, 0xff, 0xff, ...ascii("IHDR")])), { kind: "photo", alpha: false });
});

test("classify: WebP lossy, VP8X alpha, VP8X animation, VP8L", () => {
  assert.deepEqual(C.classify(riff(webpChunk("VP8 ", [0, 0, 0, 0]))), { kind: "photo", alpha: false });
  assert.deepEqual(C.classify(riff(vp8x(0x10), webpChunk("VP8 ", [0]))), { kind: "photo", alpha: true });
  assert.deepEqual(C.classify(riff(vp8x(0x00), webpChunk("VP8 ", [0]))), { kind: "photo", alpha: false });
  assert.deepEqual(C.classify(riff(vp8x(0x02), webpChunk("ANIM", [0]))), { kind: "unchanged", image: true });
  assert.deepEqual(C.classify(riff(vp8x(0x12), webpChunk("ANIM", [0]))), { kind: "unchanged", image: true });
  assert.deepEqual(C.classify(riff(webpChunk("VP8L", [0x2f, 0, 0, 0, 0]))), { kind: "photo", alpha: true });
});

test("classify: GIF89a and GIF87a are unchanged images", () => {
  assert.deepEqual(C.classify(new Uint8Array(ascii("GIF89a\x01\x00\x01\x00"))), { kind: "unchanged", image: true });
  assert.deepEqual(C.classify(new Uint8Array(ascii("GIF87a\x01\x00\x01\x00"))), { kind: "unchanged", image: true });
});

test("classify: HEIC, HEIF and AVIF by major or compatible brand", () => {
  for (const b of ["heic", "heix", "mif1", "avif"]) {
    assert.deepEqual(C.classify(ftyp(b)), { kind: "photo", alpha: false }, b);
  }
  assert.deepEqual(C.classify(ftyp("isom", "mp41", "avif")), { kind: "photo", alpha: false });
  assert.deepEqual(C.classify(ftyp("xxxx", "yyyy", "heic")), { kind: "photo", alpha: false });
  // A video brand is a file.
  assert.deepEqual(C.classify(ftyp("isom", "mp41")), { kind: "file" });
  assert.deepEqual(C.classify(ftyp("qt  ")), { kind: "file" });
  // Brands past the box size are not compatible brands.
  const box = ftyp("isom");
  const padded = new Uint8Array([...box, ...ascii("heic")]);
  assert.deepEqual(C.classify(padded), { kind: "file" });
});

test("classify: TIFF, both byte orders", () => {
  assert.deepEqual(C.classify(new Uint8Array([0x49, 0x49, 0x2a, 0x00, 8, 0, 0, 0])), { kind: "photo", alpha: false });
  assert.deepEqual(C.classify(new Uint8Array([0x4d, 0x4d, 0x00, 0x2a, 0, 0, 0, 8])), { kind: "photo", alpha: false });
});

test("classify: a ZIP is a file, whatever its name says (Review Focus 5)", () => {
  assert.deepEqual(C.classify(new Uint8Array([0x50, 0x4b, 0x03, 0x04, 20, 0, 0, 0])), { kind: "file" });
});

test("classify: PDF, three random bytes and empty are files", () => {
  assert.deepEqual(C.classify(new Uint8Array(ascii("%PDF-1.7\n"))), { kind: "file" });
  assert.deepEqual(C.classify(new Uint8Array([0x13, 0x37, 0x42])), { kind: "file" });
  assert.deepEqual(C.classify(new Uint8Array(0)), { kind: "file" });
});

test("scaledSize keeps the aspect ratio, never upscales, min 1 px", () => {
  assert.deepEqual(C.scaledSize(4000, 3000, 1600), { w: 1600, h: 1200 });
  assert.deepEqual(C.scaledSize(3000, 4000, 1600), { w: 1200, h: 1600 });
  assert.deepEqual(C.scaledSize(800, 600, 1600), { w: 800, h: 600 });
  assert.deepEqual(C.scaledSize(100000, 1, 1600), { w: 1600, h: 1 });
  assert.deepEqual(C.scaledSize(1, 100000, 1600), { w: 1, h: 1600 });
});

test("LEVELS are the spec's values", () => {
  assert.deepEqual(C.LEVELS, {
    standard: { side: 1600, q: 0.7, target: 1048576 },
    high: { side: 4096, q: 0.75, target: 3145728 },
  });
});

// ---- hasMetadata (R8) ----
const jseg = (marker, data) => [0xff, marker, ...[(data.length + 2) >> 8, (data.length + 2) & 255], ...data];
const jpeg = (...segs) => new Uint8Array([0xff, 0xd8, ...segs.flat(), 0xff, 0xda, 0, 2, 1, 2, 3, 0xff, 0xd9]);
const EXIF = [...ascii("Exif"), 0, 0, 0x49, 0x49, 0x2a, 0, 8, 0, 0, 0];
const XMP = [...ascii("http://ns.adobe.com/xap/1.0/"), 0, ...ascii("<x:xmpmeta/>")];

test("hasMetadata: JPEG with Exif or XMP APP1 is flagged, clean JPEG is not", () => {
  assert.equal(C.hasMetadata(jpeg(jseg(0xe0, ascii("JFIF\0")), jseg(0xdb, [0, 1, 2]))), false);
  assert.equal(C.hasMetadata(jpeg(jseg(0xe1, EXIF))), true);
  assert.equal(C.hasMetadata(jpeg(jseg(0xe0, ascii("JFIF\0")), jseg(0xe1, XMP))), true);
  // An APP1 that is neither Exif nor XMP is not metadata we know of.
  assert.equal(C.hasMetadata(jpeg(jseg(0xe1, ascii("other")))), false);
});

test("hasMetadata: PNG eXIf, tEXt, iTXt, zTXt are flagged, clean PNG is not", () => {
  assert.equal(C.hasMetadata(png(ihdr(2), chunk("IDAT", [1]), chunk("IEND"))), false);
  for (const t of ["eXIf", "tEXt", "iTXt", "zTXt"]) {
    assert.equal(C.hasMetadata(png(ihdr(2), chunk(t, [65, 0, 66]), chunk("IDAT", [1]), chunk("IEND"))), true, t);
    // Also after the image data.
    assert.equal(C.hasMetadata(png(ihdr(2), chunk("IDAT", [1]), chunk(t, [65, 0, 66]), chunk("IEND"))), true, t);
  }
});

test("hasMetadata fails closed: malformed or unknown output is refused", () => {
  assert.equal(C.hasMetadata(new Uint8Array(0)), true);
  assert.equal(C.hasMetadata(new Uint8Array(ascii("GIF89a"))), true);
  // JPEG segment longer than the data.
  assert.equal(C.hasMetadata(new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0xff, 0xff, 1])), true);
  // PNG chunk longer than the data.
  assert.equal(C.hasMetadata(new Uint8Array([...PNG_SIG, 0, 0, 1, 0, ...ascii("IDAT"), 1])), true);
});

test("hasMetadata: an Exif APP1 hidden after the scan data is found too", () => {
  const sneaky = new Uint8Array([0xff, 0xd8, 0xff, 0xda, 0, 2, 9, 0xff, 0x00, 8, ...jseg(0xe1, EXIF), 0xff, 0xd9]);
  assert.equal(C.hasMetadata(sneaky), true);
});
