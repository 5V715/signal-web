// SPDX-License-Identifier: AGPL-3.0-only
// The installable app's manifest and icons: the committed PNGs hold the
// generator's image (IHDR, chunk list and inflated scanlines; the deflate bytes
// may differ between zlib builds), well-formed RGBA PNGs of the declared sizes, and the
// maskable icon draws nothing outside its safe zone.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { inflateSync } from "node:zlib";
import { iconPng } from "../make-icons.mjs";

const ROOT = new URL("../../", import.meta.url).pathname;
const WEB = join(ROOT, "web");
const ICONS = [
  ["icon-192.png", 192, false],
  ["icon-512.png", 512, false],
  ["icon-maskable-512.png", 512, true],
];
const SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function chunks(png) {
  assert.deepEqual(png.subarray(0, 8), SIGNATURE, "PNG signature");
  const out = [];
  for (let i = 8; i < png.length;) {
    const len = png.readUInt32BE(i);
    out.push({ type: png.toString("latin1", i + 4, i + 8), data: png.subarray(i + 8, i + 8 + len) });
    i += 12 + len;
  }
  return out;
}

/** RGBA rows of an 8-bit colour-type-6 PNG whose rows all use filter 0. */
function decode(png) {
  const cs = chunks(png);
  const ihdr = cs[0].data;
  const w = ihdr.readUInt32BE(0);
  const h = ihdr.readUInt32BE(4);
  const raw = inflateSync(Buffer.concat(cs.filter((c) => c.type === "IDAT").map((c) => c.data)));
  assert.equal(raw.length, h * (1 + 4 * w));
  return { w, h, at: (x, y) => {
    const row = y * (1 + 4 * w);
    assert.equal(raw[row], 0, "filter 0");
    const p = row + 1 + 4 * x;
    return [raw[p], raw[p + 1], raw[p + 2], raw[p + 3]];
  } };
}

const scanlines = (cs) => inflateSync(Buffer.concat(cs.filter((c) => c.type === "IDAT").map((c) => c.data)));

test("committed_icons_are_the_generator_output", () => {
  for (const [name, size, maskable] of ICONS) {
    const want = chunks(iconPng(size, maskable));
    const got = chunks(readFileSync(join(WEB, "icons", name)));
    assert.deepEqual(got.map((c) => c.type), ["IHDR", "IDAT", "IEND"], `${name} chunks`);
    assert.deepEqual(got.map((c) => c.type), want.map((c) => c.type), `${name} chunks`);
    assert.ok(got[0].data.equals(want[0].data), `${name} IHDR`);
    assert.ok(scanlines(got).equals(scanlines(want)), `${name} scanlines`);
  }
});

test("icons_have_the_declared_sizes_and_are_rgba_png", () => {
  for (const [name, size] of ICONS) {
    const cs = chunks(readFileSync(join(WEB, "icons", name)));
    assert.deepEqual(cs.map((c) => c.type), ["IHDR", "IDAT", "IEND"], name);
    const ihdr = cs[0].data;
    assert.equal(ihdr.readUInt32BE(0), size, `${name} width`);
    assert.equal(ihdr.readUInt32BE(4), size, `${name} height`);
    assert.equal(ihdr[8], 8, `${name} bit depth`);
    assert.equal(ihdr[9], 6, `${name} colour type`);
    assert.deepEqual([...ihdr.subarray(10, 13)], [0, 0, 0], `${name} compression, filter, interlace`);
  }
});

test("maskable_icon_keeps_its_drawing_in_the_safe_zone", () => {
  const { w, h, at } = decode(readFileSync(join(WEB, "icons", "icon-maskable-512.png")));
  const bg = [0x12, 0x14, 0x17, 255];
  let outside = 0;
  let accent = 0;
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const dx = (x + 0.5) / w - 0.5;
      const dy = (y + 0.5) / h - 0.5;
      const px = at(x, y);
      if (dx * dx + dy * dy > 0.4 * 0.4) {
        outside++;
        assert.deepEqual(px, bg, `pixel ${x},${y}`);
      } else if (px[0] === 0x78 && px[1] === 0xa2 && px[2] === 0xf5) accent++;
    }
  }
  assert.ok(outside > 0 && accent > 0, "both the safe zone's border and the drawing were seen");
  // The "any" icon is a rounded square on transparency: its corner is clear.
  assert.deepEqual(decode(readFileSync(join(WEB, "icons", "icon-512.png"))).at(0, 0), [0, 0, 0, 0]);
});

test("manifest_names_the_app_and_its_icons", () => {
  const m = JSON.parse(readFileSync(join(WEB, "manifest.webmanifest"), "utf8"));
  assert.deepEqual(m, {
    name: "Signal Web",
    short_name: "Signal Web",
    start_url: "/",
    scope: "/",
    display: "standalone",
    background_color: "#121417",
    theme_color: "#121417",
    icons: [
      { src: "/icons/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" },
      { src: "/icons/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" },
      { src: "/icons/icon-maskable-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
    ],
  });
  assert.ok(!("orientation" in m));
  for (const i of m.icons) assert.ok(existsSync(join(WEB, i.src)), i.src);
});
