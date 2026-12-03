// SPDX-License-Identifier: AGPL-3.0-only
// BlurHash decoder (https://github.com/woltapp/blurhash, algorithm of its
// TypeScript reference `decode`, punch 1). The hash is untrusted: anything that
// is not a well-formed hash gives null (the caller shows a plain box). Output is
// bounded to MAX_PREVIEW × MAX_PREVIEW pixels; the spec bounds components to 9×9.

/** Largest decoded preview edge (pixels). */
export const MAX_PREVIEW = 32;
/** The spec's component bound per axis. */
const MAX_COMPONENTS = 9;

const DIGITS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz#$%*+,-.:;=?@[]^_{|}~";

function decode83(s: string, from: number, to: number): number {
  let v = 0;
  for (let i = from; i < to; i++) {
    const d = DIGITS.indexOf(s.charAt(i));
    if (d < 0) return -1;
    v = v * 83 + d;
  }
  return v;
}

function sRGBToLinear(value: number): number {
  const v = value / 255;
  return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
}

function linearTosRGB(value: number): number {
  const v = Math.max(0, Math.min(1, value));
  return v <= 0.0031308 ? Math.trunc(v * 12.92 * 255 + 0.5) : Math.trunc((1.055 * Math.pow(v, 1 / 2.4) - 0.055) * 255 + 0.5);
}

const signPow = (v: number, exp: number): number => Math.sign(v) * Math.pow(Math.abs(v), exp);

/**
 * RGBA pixels (width × height × 4) for `hash`, or null when the hash is malformed or
 * the requested size is outside 1..MAX_PREVIEW.
 */
export function decodeBlurhash(hash: string, width: number, height: number): Uint8ClampedArray | null {
  if (!Number.isInteger(width) || !Number.isInteger(height) ||
    width < 1 || height < 1 || width > MAX_PREVIEW || height > MAX_PREVIEW) return null;
  // At most 4 + 2·9·9 characters; checked before any decoding.
  if (typeof hash !== "string" || hash.length < 6 || hash.length > 4 + 2 * MAX_COMPONENTS * MAX_COMPONENTS) return null;
  const sizeFlag = decode83(hash, 0, 1);
  if (sizeFlag < 0) return null;
  const numY = Math.floor(sizeFlag / 9) + 1;
  const numX = (sizeFlag % 9) + 1;
  if (numX > MAX_COMPONENTS || numY > MAX_COMPONENTS || hash.length !== 4 + 2 * numX * numY) return null;
  const quantMax = decode83(hash, 1, 2);
  const dc = decode83(hash, 2, 6);
  if (quantMax < 0 || dc < 0) return null;
  const maximumValue = (quantMax + 1) / 166;
  const colors: number[] = [sRGBToLinear(dc >> 16), sRGBToLinear((dc >> 8) & 255), sRGBToLinear(dc & 255)];
  for (let i = 1; i < numX * numY; i++) {
    const ac = decode83(hash, 4 + i * 2, 6 + i * 2);
    if (ac < 0) return null;
    const qR = Math.floor(ac / (19 * 19));
    const qG = Math.floor(ac / 19) % 19;
    const qB = ac % 19;
    colors.push(signPow((qR - 9) / 9, 2) * maximumValue, signPow((qG - 9) / 9, 2) * maximumValue,
      signPow((qB - 9) / 9, 2) * maximumValue);
  }
  const px = new Uint8ClampedArray(width * height * 4);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      let r = 0, g = 0, b = 0;
      for (let j = 0; j < numY; j++) {
        const by = Math.cos((Math.PI * y * j) / height);
        for (let i = 0; i < numX; i++) {
          const basis = Math.cos((Math.PI * x * i) / width) * by;
          const c = (i + j * numX) * 3;
          r += (colors[c] ?? 0) * basis;
          g += (colors[c + 1] ?? 0) * basis;
          b += (colors[c + 2] ?? 0) * basis;
        }
      }
      const o = 4 * (x + y * width);
      px[o] = linearTosRGB(r);
      px[o + 1] = linearTosRGB(g);
      px[o + 2] = linearTosRGB(b);
      px[o + 3] = 255;
    }
  }
  return px;
}

/** Preview size for an image of `w` × `h`: the aspect ratio, longest edge MAX_PREVIEW. */
export function previewSize(w: number, h: number): [number, number] {
  if (!(w > 0) || !(h > 0)) return [MAX_PREVIEW, MAX_PREVIEW];
  if (w >= h) return [MAX_PREVIEW, Math.min(MAX_PREVIEW, Math.max(1, Math.round((MAX_PREVIEW * h) / w)))];
  return [Math.min(MAX_PREVIEW, Math.max(1, Math.round((MAX_PREVIEW * w) / h))), MAX_PREVIEW];
}
