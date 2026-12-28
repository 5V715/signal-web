# Core test data

- `voice-lame.mp3` (2592 bytes): a voice note as the shell records it. Made by
  `node scripts/make-voice-fixture.mjs` with the vendored LAME build (`web/vendor/lame`,
  Signal Desktop's, unmodified) at the recorder's settings (`ui/src/voice-worklet.ts`: q 7,
  90 kbps, a 48 kHz context, 128-sample blocks), flushed, with the LAME tag frame written over
  the first frame (`ui/src/voice.ts` `#complete`). The input is 0.3 s of a 440 Hz sine at half
  scale; LAME resamples it to 32 kHz MPEG-1 Layer III, as it does in the browser. LAME is
  deterministic: `scripts/test/voice-fixture.test.mjs` checks this file is exactly the script's
  output (`node scripts/make-voice-fixture.mjs --check` too). Used by `sniff.rs`
  `sniffs_the_vendored_lame_encoders_output` and `send/tests/attachment_tests.rs`
  `a_voice_note_from_the_vendored_lame_encoder_is_sent_as_a_voice_note`.
