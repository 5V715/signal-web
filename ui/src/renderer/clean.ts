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

const PHOTO_BRANDS = ["heic", "heix", "mif1", "avif"];

function classifyFtyp(b: Uint8Array): Kind {
  const photo: Kind = { kind: "photo", alpha: false };
  if (b.length < 12) return FILE;
  if (PHOTO_BRANDS.some((s) => ascii(b, 8, s))) return photo;
  // Compatible brands: from byte 16 to the end of the box (clamped to head).
  const end = Math.min(b.length, be32(b, 0));
  for (let at = 16; at + 4 <= end; at += 4) {
    if (PHOTO_BRANDS.some((s) => ascii(b, at, s))) return photo;
  }
  return FILE;
}

/** Magic bytes only; `head` is at most the first 64 KiB. */
export function classify(head: Uint8Array): Kind {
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

const EXIF_PREFIX = "Exif\0";
const XMP_PREFIX = "http://ns.adobe.com/xap/1.0/\0";

function jpegHasMetadata(b: Uint8Array): boolean {
  let at = 2;
  while (at + 2 <= b.length) {
    if (b[at] !== 0xff) return true; // not a marker: malformed
    const marker = b[at + 1]!;
    if (marker === 0xff) { at += 1; continue; } // fill byte
    if (marker === 0xd9) return false; // EOI
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) { at += 2; continue; }
    if (at + 4 > b.length) return true;
    const len = (b[at + 2]! << 8) | b[at + 3]!;
    if (len < 2 || at + 2 + len > b.length) return true;
    if (marker === 0xe1 && (ascii(b, at + 4, EXIF_PREFIX) || ascii(b, at + 4, XMP_PREFIX))) return true;
    at += 2 + len;
    if (marker === 0xda) {
      // Entropy-coded data: skip to the next real marker.
      while (at + 1 < b.length && !(b[at] === 0xff && b[at + 1] !== 0x00 && !(b[at + 1]! >= 0xd0 && b[at + 1]! <= 0xd7))) at++;
    }
  }
  return true; // ended without EOI: truncated
}

const PNG_META = new Set(["eXIf", "tEXt", "iTXt", "zTXt"]);

function pngHasMetadata(b: Uint8Array): boolean {
  let at = 8;
  while (at + 12 <= b.length) {
    const len = be32(b, at);
    const type = String.fromCharCode(b[at + 4]!, b[at + 5]!, b[at + 6]!, b[at + 7]!);
    if (PNG_META.has(type)) return true;
    const next = at + 8 + len + 4;
    if (next > b.length) return true; // chunk runs past the data
    if (type === "IEND") return false;
    at = next;
  }
  return true; // no IEND: truncated
}

/**
 * True when encoder output still carries metadata: JPEG APP1 Exif/XMP, or PNG
 * eXIf/tEXt/iTXt/zTXt. Fails closed: anything that is not a well-formed JPEG
 * or PNG counts as "has metadata".
 */
export function hasMetadata(out: Uint8Array): boolean {
  if (out.length >= 4 && out[0] === 0xff && out[1] === 0xd8 && out[2] === 0xff) return jpegHasMetadata(out);
  if (isPng(out)) return pngHasMetadata(out);
  return true;
}
