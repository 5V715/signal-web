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
  // Any APP1 is flagged (Exif, XMP, Extended XMP, unknown).
  assert.equal(C.hasMetadata(jpeg(jseg(0xe1, ascii("other")))), true);
  assert.equal(C.hasMetadata(jpeg(jseg(0xe1, ascii("http://ns.adobe.com/xmp/extension/\0")))), true);
  // APP0, APP2 (ICC) and APP14 stay allowed.
  assert.equal(C.hasMetadata(jpeg(jseg(0xe2, ascii("ICC_PROFILE\0")), jseg(0xee, ascii("Adobe")))), false);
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

// ---- cleanPhoto ----
const LEVEL_STD = 1048576;
const cleanJpeg = (size) => {
  const b = new Uint8Array(Math.max(size, 20));
  b.set(jpeg(jseg(0xe0, ascii("JFIF\0"))));
  b.fill(7, 30);
  return b;
};
const cleanPng = (size) => {
  const b = new Uint8Array(Math.max(size, 64));
  b.set(png(ihdr(6), chunk("IDAT", [1]), chunk("IEND")));
  return b;
};

// Valid outputs of exactly `size` bytes: the padding sits inside the scan / IDAT data.
const sizedJpeg = (size) => {
  const head = [0xff, 0xd8, ...jseg(0xe0, ascii("JFIF\0")), 0xff, 0xda, 0, 2];
  const pad = new Array(Math.max(0, size - head.length - 2)).fill(7);
  return new Uint8Array([...head, ...pad, 0xff, 0xd9]);
};
const sizedPng = (size) => {
  const fixed = png(ihdr(6), chunk("IDAT", []), chunk("IEND")).length;
  return png(ihdr(6), chunk("IDAT", new Array(Math.max(1, size - fixed)).fill(7)), chunk("IEND"));
};

/** A fake codec. `sizeOf(w, h, type)` gives the byte length of an encode. */
function fakeCodec({ dims = { w: 6000, h: 4000 }, sizeOf, exif = false, decodeNull = false, encodeThrows = false } = {}) {
  const calls = { decode: 0, encode: [], closed: 0, outputs: [], decoded: null };
  return {
    calls,
    async decode(bytes) {
      calls.decode++;
      calls.decoded = new Uint8Array(bytes).slice(); // what the codec saw
      if (decodeNull) return null;
      return { ...dims, close() { calls.closed++; } };
    },
    async encode(img, w, h, type, q) {
      calls.encode.push({ w, h, type, q });
      if (encodeThrows) throw new Error("boom");
      const size = sizeOf(w, h, type);
      const out = exif ? jpeg(jseg(0xe1, EXIF)) : type === "image/png" ? sizedPng(size) : sizedJpeg(size);
      calls.outputs.push(out.buffer);
      return out.buffer;
    },
  };
}
const isZero = (buf) => new Uint8Array(buf).every((x) => x === 0);
// ~ 0.35 bytes per pixel JPEG
const jpegSize = (w, h) => Math.floor(w * h * 0.35);

test("cleanPhoto: Standard encodes JPEG at 1600 px, q 0.7", async () => {
  const codec = fakeCodec({ dims: { w: 800, h: 600 }, sizeOf: () => 100_000 });
  const r = await C.cleanPhoto(cleanJpeg(500).buffer, false, "standard", codec);
  assert.equal(r.ok, true);
  assert.deepEqual(codec.calls.encode, [{ w: 800, h: 600, type: "image/jpeg", q: 0.7 }]);
  assert.equal(r.w, 800);
  assert.equal(r.h, 600);
  assert.equal(r.bytes.byteLength, 100_000);
});

test("cleanPhoto: a 4000x3000 source is scaled to the level's longest side", async () => {
  const std = fakeCodec({ dims: { w: 4000, h: 3000 }, sizeOf: () => 1000 });
  await C.cleanPhoto(cleanJpeg(500).buffer, false, "standard", std);
  assert.deepEqual(std.calls.encode[0], { w: 1600, h: 1200, type: "image/jpeg", q: 0.7 });
  const high = fakeCodec({ dims: { w: 8000, h: 6000 }, sizeOf: () => 1000 });
  await C.cleanPhoto(cleanJpeg(500).buffer, false, "high", high);
  assert.deepEqual(high.calls.encode[0], { w: 4096, h: 3072, type: "image/jpeg", q: 0.75 });
});

test("cleanPhoto: alpha gives PNG", async () => {
  const codec = fakeCodec({ dims: { w: 100, h: 100 }, sizeOf: () => 5000 });
  const r = await C.cleanPhoto(cleanPng(500).buffer, true, "standard", codec);
  assert.equal(r.ok, true);
  assert.equal(codec.calls.encode[0].type, "image/png");
});

test("cleanPhoto: a 30 MB 6000x4000 photo ends at or under 1 MiB on Standard (Review Focus 1)", async () => {
  const codec = fakeCodec({ sizeOf: (w, h) => jpegSize(w, h) * 3 });
  const input = cleanJpeg(30 * 1024 * 1024).buffer;
  const r = await C.cleanPhoto(input, false, "standard", codec);
  assert.equal(r.ok, true);
  assert.ok(r.bytes.byteLength <= LEVEL_STD, `size ${r.bytes.byteLength}`);
  assert.ok(Math.max(r.w, r.h) <= 1600);
  assert.equal(C.hasMetadata(new Uint8Array(r.bytes)), false);
  // Original is wiped; the returned buffer is not.
  assert.ok(isZero(input));
  assert.equal(isZero(r.bytes), false);
  // The decoder saw the real bytes before the wipe.
  assert.equal(codec.calls.decoded[100], 7);
});

test("cleanPhoto: the ladder steps by 0.8 (floor) while over target and above 256 px", async () => {
  // Always over target: walk down to the end.
  const codec = fakeCodec({ dims: { w: 2000, h: 1000 }, sizeOf: () => 2_000_000 });
  const r = await C.cleanPhoto(cleanJpeg(500).buffer, false, "standard", codec);
  const sides = codec.calls.encode.map((c) => [c.w, c.h]);
  assert.deepEqual(sides.slice(0, 4), [[1600, 800], [1280, 640], [1024, 512], [819, 409]]);
  // Stops once the longest side is at most 256.
  const last = sides[sides.length - 1];
  assert.ok(Math.max(...last) <= 256);
  assert.ok(sides.slice(0, -1).every(([w]) => w > 256));
  // Still over target: send the smallest attempt, never block.
  assert.equal(r.ok, true);
});

test("cleanPhoto: over target at the end sends the smallest attempt; others are wiped", async () => {
  // Sizes: deliberately non-monotonic, the smallest is in the middle.
  const table = [3_000_000, 2_500_000, 2_700_000, 2_900_000, 3_100_000, 3_300_000, 3_500_000, 3_700_000, 3_900_000, 4_000_000, 4_100_000, 4_200_000];
  let i = 0;
  const codec = fakeCodec({ dims: { w: 1600, h: 1000 }, sizeOf: () => table[i++] ?? 4_500_000 });
  const r = await C.cleanPhoto(cleanJpeg(500).buffer, false, "standard", codec);
  assert.equal(r.ok, true);
  assert.equal(r.bytes.byteLength, 2_500_000);
  for (const out of codec.calls.outputs) {
    if (out === r.bytes) assert.equal(isZero(out), false);
    else assert.ok(isZero(out), "a discarded attempt must be zero-filled");
  }
  assert.ok(codec.calls.outputs.includes(r.bytes));
  assert.equal(codec.calls.closed, 1);
});

test("cleanPhoto: stops at the first attempt that fits, wipes nothing it returns", async () => {
  // Fits on the third attempt.
  let n = 0;
  const codec = fakeCodec({ dims: { w: 1600, h: 1200 }, sizeOf: () => [2_000_000, 1_500_000, 900_000][n++] });
  const r = await C.cleanPhoto(cleanJpeg(500).buffer, false, "standard", codec);
  assert.equal(codec.calls.encode.length, 3);
  assert.equal(r.bytes.byteLength, 900_000);
  assert.deepEqual([r.w, r.h], [1024, 768]);
  const [a, b, c] = codec.calls.outputs;
  assert.ok(isZero(a) && isZero(b));
  assert.equal(isZero(c), false);
  assert.equal(c, r.bytes);
});

test("cleanPhoto: High uses its own target (3 MiB)", async () => {
  const codec = fakeCodec({ dims: { w: 4096, h: 3072 }, sizeOf: () => 2_500_000 });
  const r = await C.cleanPhoto(cleanJpeg(500).buffer, false, "high", codec);
  assert.equal(codec.calls.encode.length, 1);
  assert.equal(r.ok, true);
});

test("cleanPhoto: undecodable input is blocked, input wiped (Review Focus 5, HEIC)", async () => {
  const codec = fakeCodec({ decodeNull: true, sizeOf: () => 1 });
  const input = cleanJpeg(500).buffer;
  const r = await C.cleanPhoto(input, false, "standard", codec);
  assert.deepEqual(r, { ok: false });
  assert.ok(isZero(input));
  assert.equal(codec.calls.encode.length, 0);
});

test("cleanPhoto: a decoder that throws is blocked, input wiped", async () => {
  const codec = fakeCodec({ sizeOf: () => 1 });
  codec.decode = async () => { throw new Error("nope"); };
  const input = cleanJpeg(500).buffer;
  assert.deepEqual(await C.cleanPhoto(input, false, "standard", codec), { ok: false });
  assert.ok(isZero(input));
});

test("cleanPhoto: an encoder that throws is blocked, closed, input and attempts wiped", async () => {
  const codec = fakeCodec({ sizeOf: () => 1, encodeThrows: true });
  const input = cleanJpeg(500).buffer;
  assert.deepEqual(await C.cleanPhoto(input, false, "standard", codec), { ok: false });
  assert.ok(isZero(input));
  assert.equal(codec.calls.closed, 1);
});

test("cleanPhoto: output that still carries Exif is blocked (R8), everything wiped", async () => {
  const codec = fakeCodec({ dims: { w: 100, h: 100 }, sizeOf: () => 5000, exif: true });
  const input = cleanJpeg(500).buffer;
  const r = await C.cleanPhoto(input, false, "standard", codec);
  assert.deepEqual(r, { ok: false });
  assert.ok(isZero(input));
  assert.equal(codec.calls.closed, 1);
  assert.ok(codec.calls.outputs.every(isZero));
});

test("cleanPhoto: an Exif attempt after a good one wipes the good one too", async () => {
  let n = 0;
  const good = fakeCodec({ dims: { w: 1600, h: 1000 }, sizeOf: () => 2_000_000 });
  const realEncode = good.encode.bind(good);
  const bad = fakeCodec({ exif: true, sizeOf: () => 10 });
  good.encode = async (...a) => (n++ === 0 ? realEncode(...a) : (bad.encode(...a).then((o) => { good.calls.outputs.push(o); return o; })));
  const r = await C.cleanPhoto(cleanJpeg(500).buffer, false, "standard", good);
  assert.deepEqual(r, { ok: false });
  assert.ok(good.calls.outputs.every(isZero));
});

test("cleanPhoto: close() is called on every path", async () => {
  const ok = fakeCodec({ dims: { w: 10, h: 10 }, sizeOf: () => 1000 });
  await C.cleanPhoto(cleanJpeg(500).buffer, false, "standard", ok);
  assert.equal(ok.calls.closed, 1);
  const bad = fakeCodec({ dims: { w: 10, h: 10 }, sizeOf: () => 1000, exif: true });
  await C.cleanPhoto(cleanJpeg(500).buffer, false, "standard", bad);
  assert.equal(bad.calls.closed, 1);
});

test("cleanPhoto: a degenerate decode size is blocked", async () => {
  const codec = fakeCodec({ dims: { w: 0, h: 10 }, sizeOf: () => 1000 });
  const input = cleanJpeg(500).buffer;
  assert.deepEqual(await C.cleanPhoto(input, false, "standard", codec), { ok: false });
  assert.ok(isZero(input));
  assert.equal(codec.calls.closed, 1);
});

test("browserCodec exists and touches no browser API at import", () => {
  assert.equal(typeof C.browserCodec.decode, "function");
  assert.equal(typeof C.browserCodec.encode, "function");
});

test("hasMetadata: APP13 and COM segments are flagged", () => {
  assert.equal(C.hasMetadata(jpeg(jseg(0xed, ascii("Photoshop 3.0\0")))), true);
  assert.equal(C.hasMetadata(jpeg(jseg(0xfe, ascii("hello")))), true);
});

test("hasMetadata: bytes after EOI or IEND are flagged", () => {
  const j = jpeg(jseg(0xe0, ascii("JFIF\0")));
  assert.equal(C.hasMetadata(new Uint8Array([...j, 0x41])), true);
  const p = png(ihdr(2), chunk("IDAT", [1]), chunk("IEND"));
  assert.equal(C.hasMetadata(p), false);
  assert.equal(C.hasMetadata(new Uint8Array([...p, 0])), true);
});

test("hasMetadata: PNG tIME is flagged", () => {
  assert.equal(C.hasMetadata(png(ihdr(2), chunk("tIME", [7, 234, 12, 18, 1, 2, 3]), chunk("IDAT", [1]), chunk("IEND"))), true);
  // Other chunks (e.g. pHYs) are left alone.
  assert.equal(C.hasMetadata(png(ihdr(2), chunk("pHYs", [0, 0, 0, 1, 0, 0, 0, 1, 1]), chunk("IDAT", [1]), chunk("IEND"))), false);
});

test("classify: head is capped at 64 KiB (acTL after 64 KiB is a plain photo)", () => {
  const big = png(ihdr(2), chunk("tEXt", new Array(70000).fill(65)), chunk("acTL", [0, 0, 0, 2, 0, 0, 0, 0]), chunk("IDAT", [1]));
  assert.deepEqual(C.classify(big), { kind: "photo", alpha: false });
});

test("classify: more HEIF/AVIF brands", () => {
  for (const b of ["heim", "heis", "hevc", "hevx", "mif2", "msf1", "avis"]) {
    assert.deepEqual(C.classify(ftyp(b)), { kind: "photo", alpha: false }, b);
    assert.deepEqual(C.classify(ftyp("isom", b)), { kind: "photo", alpha: false }, "compat " + b);
  }
});

test("classify: ftyp box size 0 runs to the end, size 1 uses the 64-bit size", () => {
  const withSize = (size, brand, compat) => new Uint8Array([...size, ...ascii("ftyp"), ...brand, 0, 0, 0, 0, ...compat]);
  assert.deepEqual(C.classify(withSize(be32(0), ascii("isom"), ascii("heic"))), { kind: "photo", alpha: false });
  // size 1: 64-bit size at 8..16, major brand at 16..20.
  const big = (brand, compat) => new Uint8Array([...be32(1), ...ascii("ftyp"), ...be32(0), ...be32(24 + compat.length), ...ascii(brand), 0, 0, 0, 0, ...compat]);
  assert.deepEqual(C.classify(big("heic", [])), { kind: "photo", alpha: false });
  assert.deepEqual(C.classify(big("isom", ascii("avif"))), { kind: "photo", alpha: false });
  assert.deepEqual(C.classify(big("isom", ascii("mp41"))), { kind: "file" });
  // Large-size box that ends before a trailing brand-like string: not compatible.
  const cut = new Uint8Array([...big("isom", []), ...ascii("heic")]);
  assert.deepEqual(C.classify(cut), { kind: "file" });
});

test("cleanPhoto: a close() that throws does not escape; result stands, all wiped", async () => {
  const codec = fakeCodec({ dims: { w: 10, h: 10 }, sizeOf: () => 1000 });
  const dec = codec.decode;
  codec.decode = async (b) => { const i = await dec(b); i.close = () => { throw new Error("close"); }; return i; };
  const input = cleanJpeg(500).buffer;
  const r = await C.cleanPhoto(input, false, "standard", codec);
  assert.equal(r.ok, true);
  assert.ok(isZero(input));
  // Blocked path too.
  const bad = fakeCodec({ dims: { w: 10, h: 10 }, sizeOf: () => 1000, exif: true });
  const d2 = bad.decode;
  bad.decode = async (b) => { const i = await d2(b); i.close = () => { throw new Error("close"); }; return i; };
  assert.deepEqual(await C.cleanPhoto(cleanJpeg(500).buffer, false, "standard", bad), { ok: false });
  assert.ok(bad.calls.outputs.every(isZero));
});

test("cleanPhoto: a detached input does not escape as an exception", async () => {
  const codec = fakeCodec({ dims: { w: 10, h: 10 }, sizeOf: () => 1000 });
  const input = cleanJpeg(500).buffer;
  structuredClone(input, { transfer: [input] });
  assert.equal(input.byteLength, 0);
  await assert.doesNotReject(C.cleanPhoto(input, false, "standard", codec));
  // A zero-length input is fine too.
  await assert.doesNotReject(C.cleanPhoto(new ArrayBuffer(0), false, "standard", codec));
});

test("hasMetadata: APP3, APP11 (JUMBF/C2PA), APP12 and APP15 are flagged", () => {
  for (const m of [0xe3, 0xeb, 0xec, 0xef]) {
    assert.equal(C.hasMetadata(jpeg(jseg(m, ascii("data")))), true, m.toString(16));
  }
  // APP0, APP2 and APP14 are still allowed.
  for (const m of [0xe0, 0xe2, 0xee]) {
    assert.equal(C.hasMetadata(jpeg(jseg(m, ascii("data")))), false, m.toString(16));
  }
});

test("classify: an ftyp box declaring fewer than 16 bytes is a file", () => {
  const small = new Uint8Array([...be32(8), ...ascii("ftyp"), ...ascii("heic"), 0, 0, 0, 0]);
  assert.deepEqual(C.classify(small), { kind: "file" });
  const twelve = new Uint8Array([...be32(12), ...ascii("ftyp"), ...ascii("heic"), 0, 0, 0, 0]);
  assert.deepEqual(C.classify(twelve), { kind: "file" });
});

test("classify: ftyp box size 15 is a file, 16 is the smallest that counts", () => {
  const box = (size) => new Uint8Array([...be32(size), ...ascii("ftyp"), ...ascii("heic"), 0, 0, 0, 0]);
  assert.deepEqual(C.classify(box(15)), { kind: "file" }, "15");
  assert.deepEqual(C.classify(box(16)), { kind: "photo", alpha: false }, "16");
});

test("hasMetadata: APP0, APP2 and APP14 together pass; any APP1..APP15 besides them is flagged", () => {
  const ok = [jseg(0xe0, ascii("JFIF\0")), jseg(0xe2, ascii("ICC_PROFILE\0")), jseg(0xee, ascii("Adobe"))];
  assert.equal(C.hasMetadata(jpeg(...ok)), false);
  for (let m = 0xe1; m <= 0xef; m++) {
    if (m === 0xe2 || m === 0xee) continue;
    assert.equal(C.hasMetadata(jpeg(...ok, jseg(m, ascii("x")))), true, m.toString(16));
  }
  assert.equal(C.hasMetadata(jpeg(...ok, jseg(0xfe, ascii("comment")))), true, "COM");
});
