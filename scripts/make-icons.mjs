// SPDX-License-Identifier: AGPL-3.0-only
// The installable app's icons (web/icons/*.png), drawn here and nowhere else:
//
//   node scripts/make-icons.mjs
//
// An original design, not Signal's logo: a rounded speech bubble with a square
// tail at its lower left and a keyhole cut out of it, in the dark palette
// (ui/src/palette.css: --bg #121417, --accent #78a2f5). "any" icons draw it on a
// rounded square on transparency; the maskable icon fills the whole square, and
// all of the drawing stays within 0.40 S of the centre (the maskable safe zone).
//
// Deterministic: each pixel is the mean of a 4x4 supersample grid, computed with
// plain float arithmetic; the PNG is RGBA 8-bit with one IDAT from
// zlib.deflateSync at level 9 and no time or text chunk.
// scripts/test/icons.test.mjs checks that the committed files are this output.
import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { crc32, deflateSync } from "node:zlib";

const BG = [0x12, 0x14, 0x17];
const ACCENT = [0x78, 0xa2, 0xf5];
const GRID = 4;

/** Inside the rounded rectangle (x0, y0)-(x1, y1) with corner radius r. */
function inRoundedRect(x, y, x0, y0, x1, y1, r) {
  if (x < x0 || x > x1 || y < y0 || y > y1) return false;
  const cx = x < x0 + r ? x0 + r : x > x1 - r ? x1 - r : x;
  const cy = y < y0 + r ? y0 + r : y > y1 - r ? y1 - r : y;
  const dx = x - cx;
  const dy = y - cy;
  return dx * dx + dy * dy <= r * r;
}

/** The colour at a point in unit coordinates, or null for transparent. */
function colourAt(x, y, maskable) {
  let c = maskable || inRoundedRect(x, y, 0, 0, 1, 1, 0.18) ? BG : null;
  // The bubble: a rounded rectangle and its tail (0.30, 0.70), (0.42, 0.70), (0.30, 0.80).
  const tail = x >= 0.30 && y >= 0.70 && (x - 0.30) / 0.12 + (y - 0.70) / 0.10 <= 1;
  if (inRoundedRect(x, y, 0.22, 0.24, 0.78, 0.70, 0.08) || tail) c = ACCENT;
  // The keyhole, cut out in the background colour.
  const dx = x - 0.50;
  const dy = y - 0.43;
  if (dx * dx + dy * dy <= 0.06 * 0.06 || (x >= 0.475 && x <= 0.525 && y >= 0.43 && y <= 0.58)) c = BG;
  return c;
}

function chunk(type, data) {
  const head = Buffer.alloc(8);
  head.writeUInt32BE(data.length, 0);
  head.write(type, 4, "latin1");
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([head.subarray(4), data])), 0);
  return Buffer.concat([head, data, crc]);
}

/** The icon of `size` x `size` pixels as PNG bytes. */
export function iconPng(size, maskable) {
  const stride = 1 + 4 * size;
  const raw = Buffer.alloc(size * stride); // each row: filter 0, then RGBA
  for (let py = 0; py < size; py++) {
    for (let px = 0; px < size; px++) {
      let n = 0;
      const sum = [0, 0, 0];
      for (let j = 0; j < GRID; j++) {
        for (let i = 0; i < GRID; i++) {
          const c = colourAt((px + (i + 0.5) / GRID) / size, (py + (j + 0.5) / GRID) / size, maskable);
          if (c === null) continue;
          n++;
          for (let k = 0; k < 3; k++) sum[k] += c[k];
        }
      }
      const p = py * stride + 1 + 4 * px;
      if (n === 0) continue; // transparent black
      for (let k = 0; k < 3; k++) raw[p + k] = Math.round(sum[k] / n);
      raw[p + 3] = Math.round((n * 255) / (GRID * GRID));
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA; compression, filter and interlace stay 0
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(raw, { level: 9 })),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

function main() {
  const dir = join(fileURLToPath(new URL("..", import.meta.url)), "web", "icons");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "icon-192.png"), iconPng(192, false));
  writeFileSync(join(dir, "icon-512.png"), iconPng(512, false));
  writeFileSync(join(dir, "icon-maskable-512.png"), iconPng(512, true));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
