// SPDX-License-Identifier: AGPL-3.0-only
// Photo cleaning, in the sandboxed renderer. Pure except `browserCodec`.
// A photo is decoded and re-encoded (so EXIF/GPS, XMP and PNG text chunks do
// not survive), scaled to the chosen quality level, and checked once more for
// metadata before it may leave. File type is decided from magic bytes only.
// Dependency-free: the renderer bundler accepts only local named imports.

export type Quality = "standard" | "high";

export const LEVELS = {
  standard: { side: 1600, q: 0.7, target: 1048576 },
  high: { side: 4096, q: 0.75, target: 3145728 },
};

export type Kind =
  | { kind: "photo"; alpha: boolean }
  | { kind: "unchanged"; image: boolean }
  | { kind: "file" };

const FILE: Kind = { kind: "file" };

function ascii(b: Uint8Array, at: number, s: string): boolean {
  if (at < 0 || at + s.length > b.length) return false;
  for (let i = 0; i < s.length; i++) if (b[at + i] !== s.charCodeAt(i)) return false;
  return true;
}

function be32(b: Uint8Array, at: number): number {
  return ((b[at]! << 24) | (b[at + 1]! << 16) | (b[at + 2]! << 8) | b[at + 3]!) >>> 0;
}

const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

function isPng(b: Uint8Array): boolean {
  if (b.length < 8) return false;
  for (let i = 0; i < 8; i++) if (b[i] !== PNG_SIG[i]) return false;
  return true;
}

function classifyPng(b: Uint8Array): Kind {
  let alpha = false;
  let at = 8;
  // Chunks: length(4) type(4) data crc(4). CRCs are not checked.
  while (at + 8 <= b.length) {
    const len = be32(b, at);
    const type = String.fromCharCode(b[at + 4]!, b[at + 5]!, b[at + 6]!, b[at + 7]!);
    if (type === "IDAT" || type === "IEND") break;
    if (type === "acTL") return { kind: "unchanged", image: true };
    if (type === "tRNS") alpha = true;
    if (type === "IHDR" && len >= 10 && at + 8 + 10 <= b.length) {
      const colour = b[at + 8 + 9]!;
      if (colour === 4 || colour === 6) alpha = true;
    }
    const next = at + 8 + len + 4;
    if (next > b.length) break;
    at = next;
  }
  return { kind: "photo", alpha };
}

function classifyWebp(b: Uint8Array): Kind {
  if (ascii(b, 12, "VP8L")) return { kind: "photo", alpha: true };
  if (ascii(b, 12, "VP8X") && b.length > 20) {
    const flags = b[20]!;
    if (flags & 0x02) return { kind: "unchanged", image: true };
    return { kind: "photo", alpha: (flags & 0x10) !== 0 };
  }
  return { kind: "photo", alpha: false };
}

const PHOTO_BRANDS = ["heic", "heix", "heim", "heis", "hevc", "hevx", "mif1", "mif2", "msf1", "avif", "avis"];

function classifyFtyp(b: Uint8Array): Kind {
  const photo: Kind = { kind: "photo", alpha: false };
  // Box size: 0 = to the end; 1 = 64-bit size at 8..16 (brands shift by 8).
  const size = be32(b, 0);
  let hdr = 8;
  let end = b.length;
  // A box too small to hold brand + version (2..15) is not a real ftyp.
  if (size !== 0 && size !== 1 && size < 16) return FILE;
  if (size === 1) {
    hdr = 16;
    if (b.length < 16) return FILE;
    if (be32(b, 8) === 0) end = Math.min(b.length, be32(b, 12));
  } else if (size !== 0) {
    end = Math.min(b.length, size);
  }
  if (b.length < hdr + 4) return FILE;
  if (PHOTO_BRANDS.some((x) => ascii(b, hdr, x))) return photo;
  // Compatible brands follow the 4-byte minor version.
  for (let at = hdr + 8; at + 4 <= end; at += 4) {
    if (PHOTO_BRANDS.some((x) => ascii(b, at, x))) return photo;
  }
  return FILE;
}

/** Magic bytes only; `head` is at most the first 64 KiB. */
export function classify(head: Uint8Array): Kind {
  // Only the first 64 KiB is looked at. An APNG whose acTL sits beyond that is
  // classified as a photo and flattened to its first frame: safe, because it
  // is cleaned, but the animation is lost.
  head = head.subarray(0, 65536);
  if (head.length >= 3 && head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff) {
    return { kind: "photo", alpha: false };
  }
  if (isPng(head)) return classifyPng(head);
  if (ascii(head, 0, "GIF8")) return { kind: "unchanged", image: true };
  if (ascii(head, 0, "RIFF") && ascii(head, 8, "WEBP")) return classifyWebp(head);
  if (ascii(head, 4, "ftyp")) return classifyFtyp(head);
  if (head.length >= 4) {
    const le = head[0] === 0x49 && head[1] === 0x49 && head[2] === 0x2a && head[3] === 0x00;
    const bigEndian = head[0] === 0x4d && head[1] === 0x4d && head[2] === 0x00 && head[3] === 0x2a;
    if (le || bigEndian) return { kind: "photo", alpha: false };
  }
  return FILE;
}

/** Keeps the aspect ratio, never upscales, at least 1 px per side. */
export function scaledSize(w: number, h: number, side: number): { w: number; h: number } {
  const longest = Math.max(w, h);
  if (longest <= side) return { w: Math.max(1, w), h: Math.max(1, h) };
  // Integer arithmetic only: exact for every size the caps allow.
  return {
    w: Math.max(1, Math.floor((w * side) / longest)),
    h: Math.max(1, Math.floor((h * side) / longest)),
  };
}

function jpegHasMetadata(b: Uint8Array): boolean {
  let at = 2;
  while (at + 2 <= b.length) {
    if (b[at] !== 0xff) return true; // not a marker: malformed
    const marker = b[at + 1]!;
    if (marker === 0xff) { at += 1; continue; } // fill byte
    if (marker === 0xd9) return at + 2 !== b.length; // EOI; bytes after it are flagged
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) { at += 2; continue; }
    if (at + 4 > b.length) return true;
    const len = (b[at + 2]! << 8) | b[at + 3]!;
    if (len < 2 || at + 2 + len > b.length) return true;
    // APP1 (Exif, XMP, Extended XMP), APP13 (Photoshop/IPTC) and COM are denied.
    // Every other APPn (APP3, APP11 JUMBF/C2PA, APP12, APP15, ...) is denied too:
    // only APP0 (JFIF), APP2 (ICC) and APP14 (Adobe colour) are allowed.
    if (marker === 0xfe || (marker >= 0xe1 && marker <= 0xef && marker !== 0xe2 && marker !== 0xee)) return true;
    at += 2 + len;
    if (marker === 0xda) {
      // Entropy-coded data: skip to the next real marker.
      while (at + 1 < b.length && !(b[at] === 0xff && b[at + 1] !== 0x00 && !(b[at + 1]! >= 0xd0 && b[at + 1]! <= 0xd7))) at++;
    }
  }
  return true; // ended without EOI: truncated
}

const PNG_META = new Set(["eXIf", "tEXt", "iTXt", "zTXt", "tIME"]);

function pngHasMetadata(b: Uint8Array): boolean {
  let at = 8;
  while (at + 12 <= b.length) {
    const len = be32(b, at);
    const type = String.fromCharCode(b[at + 4]!, b[at + 5]!, b[at + 6]!, b[at + 7]!);
    if (PNG_META.has(type)) return true;
    const next = at + 8 + len + 4;
    if (next > b.length) return true; // chunk runs past the data
    if (type === "IEND") return next !== b.length; // bytes after IEND are flagged
    at = next;
  }
  return true; // no IEND: truncated
}

/**
 * True when encoder output still carries metadata: in a JPEG every APPn except APP0/APP2/APP14,
 * COM, or bytes after EOI; in a PNG an eXIf/tEXt/iTXt/zTXt/tIME chunk, or bytes after IEND.
 * Fails closed: anything that is not a well-formed JPEG or PNG counts as "has metadata".
 */
export function hasMetadata(out: Uint8Array): boolean {
  if (out.length >= 4 && out[0] === 0xff && out[1] === 0xd8 && out[2] === 0xff) return jpegHasMetadata(out);
  if (isPng(out)) return pngHasMetadata(out);
  return true;
}

export interface Decoded {
  w: number;
  h: number;
  close(): void;
}

export interface Codec {
  /** null when the image cannot be decoded. */
  decode(bytes: ArrayBuffer): Promise<Decoded | null>;
  encode(img: Decoded, w: number, h: number, type: "image/jpeg" | "image/png", q: number): Promise<ArrayBuffer>;
}

export type CleanResult = { ok: true; bytes: ArrayBuffer; w: number; h: number } | { ok: false };

const MIN_SIDE = 256;

const wipe = (buf: ArrayBuffer | null): void => {
  try {
    if (buf !== null && buf.byteLength !== 0) new Uint8Array(buf).fill(0);
  } catch {
    // A detached or foreign buffer must not turn a block into an exception.
  }
};

/**
 * Re-encodes a photo without metadata. Takes ownership of `bytes`: it is
 * zero-filled on every path. Every encoded buffer except the returned one is
 * zero-filled too, and `close()` is always called.
 */
export async function cleanPhoto(bytes: ArrayBuffer, alpha: boolean, quality: Quality, codec: Codec): Promise<CleanResult> {
  let img: Decoded | null = null;
  try {
    img = await codec.decode(bytes);
  } catch {
    img = null;
  } finally {
    wipe(bytes);
  }
  if (img === null) return { ok: false };

  let best: { buf: ArrayBuffer; w: number; h: number } | null = null;
  try {
    if (!(Number.isInteger(img.w) && Number.isInteger(img.h) && img.w >= 1 && img.h >= 1)) return { ok: false };
    const level = LEVELS[quality];
    const type = alpha ? "image/png" : "image/jpeg";
    let { w, h } = scaledSize(img.w, img.h, level.side);
    for (;;) {
      const buf = await codec.encode(img, w, h, type, level.q);
      if (hasMetadata(new Uint8Array(buf))) {
        wipe(buf);
        wipe(best?.buf ?? null);
        best = null;
        return { ok: false };
      }
      if (best === null || buf.byteLength < best.buf.byteLength) {
        wipe(best?.buf ?? null);
        best = { buf, w, h };
      } else {
        wipe(buf);
      }
      if (best.buf.byteLength <= level.target || Math.max(w, h) <= MIN_SIDE) break;
      // R10: both sides by 0.8 (integer arithmetic), at least 1 px.
      w = Math.max(1, Math.floor((w * 4) / 5));
      h = Math.max(1, Math.floor((h * 4) / 5));
    }
    const out = best;
    best = null;
    return { ok: true, bytes: out.buf, w: out.w, h: out.h };
  } catch {
    wipe(best?.buf ?? null);
    return { ok: false };
  } finally {
    try {
      img.close();
    } catch {
      // Closing is best effort; the result stands.
    }
  }
}

interface BitmapImage extends Decoded {
  bitmap: ImageBitmap;
}

/**
 * The browser codec: createImageBitmap + OffscreenCanvas. The only part of
 * this module that touches browser APIs; it is not exercised in node.
 */
export const browserCodec: Codec = {
  async decode(bytes) {
    try {
      // The Blob copies the bytes, so the caller may zero `bytes` afterwards.
      // "from-image" applies the EXIF orientation before drawing.
      const bitmap = await createImageBitmap(new Blob([bytes]), { imageOrientation: "from-image" });
      const img: BitmapImage = { w: bitmap.width, h: bitmap.height, bitmap, close: () => bitmap.close() };
      return img;
    } catch {
      return null;
    }
  },
  async encode(img, w, h, type, q) {
    const bitmap = (img as BitmapImage).bitmap;
    let canvas: OffscreenCanvas | null = new OffscreenCanvas(w, h);
    const ctx: OffscreenCanvasRenderingContext2D | null = canvas.getContext("2d");
    try {
      if (ctx === null) throw new Error("no 2d context");
      ctx.imageSmoothingQuality = "high";
      if (type === "image/jpeg") {
        // JPEG has no alpha: transparent pixels would turn black.
        ctx.fillStyle = "#fff";
        ctx.fillRect(0, 0, w, h);
      }
      ctx.drawImage(bitmap, 0, 0, w, h);
      const blob = await canvas.convertToBlob({ type, quality: q });
      // A browser that cannot encode the type falls back to PNG: refuse that.
      if (blob.type !== type) throw new Error("unexpected encoder output type");
      return await blob.arrayBuffer();
    } finally {
      canvas.width = 0;
      canvas.height = 0;
      canvas = null;
    }
  },
};
