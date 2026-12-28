// SPDX-License-Identifier: AGPL-3.0-only
// core/src/testdata/voice-lame.mp3 is exactly what scripts/make-voice-fixture.mjs makes with the
// vendored LAME build (final review M7): the core's tests sniff the shell's real encoder output.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { FIXTURE, encodeFixture } from "../make-voice-fixture.mjs";

test("the_voice_fixture_is_the_vendored_lame_encoders_output", () => {
  const committed = readFileSync(FIXTURE);
  const made = encodeFixture();
  assert.ok(committed.length < 8 * 1024, `small: ${committed.length}`);
  assert.ok(Buffer.compare(Buffer.from(made), committed) === 0, "regenerate: node scripts/make-voice-fixture.mjs");
});
