#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Writes core/src/testdata/voice-lame.mp3: a voice note as the shell records it, for the core's
// tests (sniff.rs sniffs_the_vendored_lame_encoders_output, attachment_tests.rs
// a_voice_note_from_the_vendored_lame_encoder_is_sent_as_a_voice_note). The vendored LAME build
// (web/vendor/lame, Desktop's, unmodified) at the recorder's settings (voice-worklet.ts: q 7,
// 90 kbps, the context's rate, here 48 kHz), fed as the worklet is (128-sample render quanta),
// then flushed, the LAME tag frame written over the first frame (voice.ts #complete).
// The input: 0.3 s of a 440 Hz sine at half scale. LAME is deterministic, so the output is the
// same on every run (scripts/test/voice-fixture.test.mjs checks the committed file is).
//   node scripts/make-voice-fixture.mjs           write the file
//   node scripts/make-voice-fixture.mjs --check   exit 1 if the committed file differs
import { readFileSync, writeFileSync } from "node:fs";
import { Encoder } from "../web/vendor/lame/index.mjs";

export const FIXTURE = new URL("../core/src/testdata/voice-lame.mp3", import.meta.url);
const RATE = 48_000;
const SECONDS = 0.3;
const QUANTUM = 128;

export function encodeFixture() {
  const enc = new Encoder({ q: 7, sampleRate: RATE, bitRate: 90 });
  const total = Math.round(RATE * SECONDS);
  const parts = [];
  for (let at = 0; at < total; at += QUANTUM) {
    const n = Math.min(QUANTUM, total - at);
    const block = new Float32Array(n);
    for (let i = 0; i < n; i++) block[i] = 0.5 * Math.sin((2 * Math.PI * 440 * (at + i)) / RATE);
    parts.push(Uint8Array.from(enc.encode(block)));
  }
  parts.push(Uint8Array.from(enc.flush()));
  const tag = Uint8Array.from(enc.getLametagFrame());
  const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  if (tag.length > out.length) throw new Error("the LAME tag frame is longer than the clip");
  out.set(tag);
  return out;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const mp3 = encodeFixture();
  if (process.argv.includes("--check")) {
    const ok = Buffer.compare(Buffer.from(mp3), readFileSync(FIXTURE)) === 0;
    console.log(ok ? "voice-lame.mp3 is up to date" : "voice-lame.mp3 differs from the encoder's output");
    process.exit(ok ? 0 : 1);
  }
  writeFileSync(FIXTURE, mp3);
  console.log(`wrote ${FIXTURE.pathname} (${mp3.length} bytes)`);
}
