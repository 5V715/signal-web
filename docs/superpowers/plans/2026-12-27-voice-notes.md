# Voice notes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Received voice notes and other audio play inline from memory, with Desktop's player: play/pause, seek, time, speed and waveform. The trusted shell records, encodes and sends voice notes in Desktop's own format, with Desktop's limits. The untrusted renderer never touches the microphone.

**Architecture:**
- **Core:** keeps a received attachment's `audioWaveform` and `audioDurationSeconds` (new `MessageRecord::V9`) and shows them in the view. It recognises MP3 by its magic bytes and sends a voice note as Desktop does: `audio/mpeg`, flag `VOICE_MESSAGE`, waveform and duration.
- **Renderer:** draws the audio player. The bytes come through the existing `openAttachment` path and are played from a `blob:` URL in memory (renderer CSP `media-src blob:`).
- **Shell:** owns everything that records:
  - the mic button, at a fixed place over the renderer's empty Send slot;
  - the recording strip and the preview;
  - `getUserMedia`, and an `AudioWorklet` that encodes MP3 with Desktop's own LAME build (vendored, signed bundle file).

  It sends the result through the worker. The renderer only says whether its Send slot is free (`voiceSlot`) and learns `voiceState`.

**Tech Stack:** Rust core (prost), TypeScript (shell, worklet, renderer, worker), CSS, vendored `@signalapp/lame` (Signal, AGPL-3.0; LAME 3.100, LGPL-2.0) compiled to plain JS, Node tests (linkedom), headless Chrome with a fake microphone for e2e.

**Spec:** `docs/superpowers/specs/2026-12-27-calls-voice-styles-design.md` (owner-approved, binding), goal 2, constraints, builder-check answers. **Depends on** the text-styles plan (`2026-12-27-text-styles.md`) being merged: `sendAttachment` already has `styles` then.

## Global Constraints

- **Security:** maximum security. The untrusted renderer gets no microphone, no media stream, and no recording, encoded or decoded audio of a recording.
  - It gets only `voiceState`, plus its existing capabilities. Playback of received audio uses the bytes it already gets for "view" today.
  - Only a trusted (`event.isTrusted`) click or tap on a shell-drawn control starts, stops or sends a recording. A message from the renderer never does.
  - Every new message is validated on both sides with `exactKeys`. `sendAttachment.voice` is accepted only from the shell, never from the renderer (`parseRendererAction` refuses the key).
- **Headers:**
  - `Permissions-Policy` goes from `microphone=()` to `microphone=(self)` for the top-level document only. The renderer iframe gets `allow="microphone 'none'"` on top of its opaque-origin sandbox.
  - The shell CSP gains `media-src blob:` (the preview plays in the shell). The renderer srcdoc CSP gains `media-src blob:`. Nothing else changes; `autoplay=()` stays.
- **Persistent data** only in the encrypted vault on the phone: recordings, encoded bytes and decoded audio live in memory only. No IndexedDB, Cache API, files or service-worker cache. Buffers are zero-filled after the send, as `wipeSend` does.
- **No signing keys or secrets** in CI, the repo, logs, arguments or env.
- **Desktop wins:** mirror Signal Desktop (`main` @ `2ad75a9d`, 8.42.0-alpha.1); Signal Android for the phone layout. Facts go into `docs/protocol/signal-facts.md` §10 (new): CONFIRMED (file:line) / INFERRED / DIFFERS.
- **Desktop behaviour unchanged except where named:** audio attachments get the player in place of the tile's preview. The composer's Send slot hosts the shell's mic button when the composer is empty.
- **Untrusted input:** waveform at most 100 bytes, a duration finite and `0 ..= 86_400` s, else dropped. Never trusted for layout: bars are drawn from the clamped values.
- **Record formats:** `MessageRecord::V9` with full read compatibility (`V1`-`V8` and M1 keep decoding), documented in the `model.rs` version table.
- **Copy:** exactly Desktop's English strings, with their icu keys in `texts.ts` comments (list in the Researched values). signal-web's own: "Your browser can't record voice messages" (spec) and "Stop" / "Stop recording" (the spec's Stop button; Desktop has none).
- **Tests:** node tests with `--test-concurrency=1` (8 GB machine); one Chrome at a time.
- **Commits:**
  - Test first, then commit by path (the controller pushes). Never amend or force-push.
  - Trailers:
    - `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`
    - `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`
- **Checks (repo root), every task:**
  - core changed: `cargo fmt --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked` (wasm32 is checked by CI only);
  - `npm run --prefix ui build && node --test --test-concurrency=1 'ui/test/*.test.mjs' && scripts/check-sinks.sh`;
  - `node --test --test-concurrency=1 'web/test/**/*.test.mjs' 'scripts/test/*.test.mjs'`;
  - Chrome e2e: `BUNDLE_E2E=1 node --test --test-concurrency=1 scripts/test/voice-record.test.mjs scripts/test/renderer-layout.test.mjs` after the ui build, when Chrome is available.

### Researched values

| Value | Desktop / source | Where |
|---|---|---|
| Content type | `audio/mpeg` (`AUDIO_MPEG`) | `ts/state/ducks/audioRecorder.preload.ts` L191; `ts/types/MIME.std.ts` L24 |
| Container / codec | MP3 (LAME, MPEG audio Layer III), mono | `ts/services/audioRecorder.dom.ts` L22, L79; `packages/lame/wrapper.c` `lame_set_mode(gf, MONO)` |
| Encoder settings | VBR `vbr_mtrh`, VBR quality `q = 7`, max bitrate 90 kbps | `ts/workers/mp3Encoder.std.ts` L13-14, L21-25; `packages/lame/wrapper.c` `wrapper_init` |
| Sample rate | the `AudioContext`'s (`globalThis.sampleRate`); `new AudioContext()` without options, so the device's rate (typically 48 000 Hz) | `audioRecorder.dom.ts` L21; `mp3Encoder.std.ts` L23 |
| Input | `getUserMedia({ audio: { channelCount: { ideal: 1 } } })`, first channel only | `audioRecorder.dom.ts` L114-118; `mp3Encoder.std.ts` L73 |
| VBR header | LAME tag frame written over the first frame after flush | `audioRecorder.dom.ts` L97-99 |
| Attachment flag | `AttachmentPointer.Flags.VOICE_MESSAGE` = 1 | `audioRecorder.preload.ts` L194; `protos/SignalService.proto` L926-931 |
| Waveform | `audioWaveform` (field 21), ≤ 100 bytes, 0 silence … 255 loudest: RMS per bucket, `toPeak`: `round(max(0, 10·log10(ms) + 60) / 60 · 255)` | `ts/util/waveformBuilder.std.ts` L5-86; proto L957-959 |
| Duration | `audioDurationSeconds` (field 22, float) = samples / sampleRate | `mp3Encoder.std.ts` L54-56; `ts/util/uploadAttachment.preload.ts` L226-229 |
| Live level | a peak every 100 ms (`PEAK_EVERY_S = 0.1`), mean square → `toPeak`; the strip keeps the last 400 (`MAX_PEAKS`) | `mp3Encoder.std.ts` L17-18, L100-116; `audioRecorder.preload.ts` L25 |
| Max length | one hour (`DurationInSeconds.HOUR`), then "Voice message recording stopped because the maximum time limit was reached." with Discard / Send anyway | `ts/components/CompositionRecording.dom.tsx` L73-104 |
| Switching apps | the recording stops into a draft on window `blur` | `CompositionRecording.dom.tsx` L45-51 |
| Receive bounds | waveform cut to 100; duration kept only if a finite number ≥ 0 | `ts/textsecure/processDataMessage.preload.ts` L78, L153-158; `ts/util/isValidDuration.std.ts` L4-6 |
| Player | 47 bars (`BAR_COUNT`); a missing waveform is computed by decoding (`computeWaveform`); rates cycle `[1, 1.5, 2, 0.5]` shown with "×"; time shown is the **countdown** (duration − currentTime) | `ts/components/conversation/MessageAudio.dom.tsx` L83, L182-189, L341-348; `ts/hooks/useComputePeaks.dom.ts`; `ts/components/PlaybackRateButton.dom.tsx` L85-115; `stylesheets/components/PlaybackRateButton.scss` L52-53 |
| Time text | `m:ss`, or `h:mm:ss` from one hour | `ts/util/durationToPlaybackText.std.ts` L9-27 |
| Audio test | the first attachment's type starts with `audio/` and does not end with `aiff` | `ts/util/Attachment.std.ts` L190-197; `ts/types/MIME.std.ts` L51-52 |
| Encoder build | `@signalapp/lame` `wrapper.mjs` (emscripten `-sWASM=0 -sDYNAMIC_EXECUTION=0 -sENVIRONMENT=worklet`: plain JS, no `eval`), `index.mjs` `Encoder` | `packages/lame/README.md`, `index.mjs`, `wrapper.mjs` (sha256 `90a0aad263fecc5ff3a53177bfe8c036696dbafdcf00d80288d04e4c6e03768d`), `index.mjs` (sha256 `95f893d25765e68dc88fe4209efe4796b7373d5b3f6ed178f5df9362b247dad8`) |

Copy (`_locales/en/messages.json`, Desktop 8.42.0-alpha.1):
- "Start recording voice message" (`icu:voiceRecording--start` L1349);
- "Cancel" (`icu:RecordingComposer__cancel` L134), "Send" (`icu:RecordingComposer__send` L138);
- "Discard" (`icu:discard` L1451), "Send anyway" (`icu:sendAnyway` L810), "OK" (`icu:ok` L1445);
- "Voice message recording stopped because the maximum time limit was reached." (`icu:voiceRecordingInterruptedMax` L1353);
- "Voice messages are limited to one hour. Recording will stop if you switch to another app." (`icu:voiceNoteLimit` L1357);
- "There was an error with the voice recorder." (`icu:voiceNoteError` L1365);
- "To send voice messages, allow Signal Desktop to access your microphone." (`icu:audioPermissionNeeded` L1385), used as "… allow Signal Web …" (DIFFERS, R7);
- "Play audio attachment" (`icu:MessageAudio--play` L7646), "Pause audio attachment" (`--pause` L7650), "Playback time of audio attachment" (`--slider` L7662);
- "1", "1.5", "2", ".5" (`icu:MessageAudio--playbackRate1` L7666, `…1p5` L7670, `…2` L7674, `…p5` L7678).

### Rulings (decided here; see the report)

- **R1 Desktop sends MP3, not AAC (spec conflict).** The spec's starting point was "AAC in M4A", picked through MediaRecorder or WebCodecs; a WASM AAC encoder was rejected. Desktop records `audio/mpeg` with LAME. Browsers cannot produce MP3 with MediaRecorder or WebCodecs. The spec binds "Desktop's voice-note format", so the shell encodes MP3 with Desktop's own LAME build, vendored unmodified and pinned by sha256.
  - It is no AAC encoder: MP3 patents have expired, and the build is Signal's AGPL package around LGPL LAME.
  - It is plain JS: no `wasm-unsafe-eval` use and no `eval`.
  - It is 264 KB, loaded only when recording starts.

  Phones play `audio/mpeg` natively (INFERRED: Desktop sends nothing else to them). **Owner confirmation recommended before execution.**
- **R2 Support check:** recording is offered when `isSecureContext`, `navigator.mediaDevices?.getUserMedia` and `AudioWorkletNode` exist. Otherwise the mic button is disabled with "Your browser can't record voice messages" (`title` and `aria-label`). Every current Chrome passes; the check stays for other browsers.
- **R3 The mic button is shell UI at a fixed place.** The shell draws `button.voice-mic` at the renderer's Send slot, positioned from shell-side constants per layout, not from renderer geometry. A lying renderer can only show or hide it, never move it under another control.
  - `MIC_SLOT_PX = { desktop: { right: 24, bottom: 20 }, tablet: { right: 24, bottom: 20 }, phone: { right: 12, bottom: 20 } }` (`renderer.css` `.composer` padding L403 and the phone section), size 44 px (`.send`).
  - An e2e asserts the overlap.
- **R4 The strip is a shell dialog docked at the bottom.** While it is open the renderer is inert (as for every shell dialog), Escape is Cancel / Discard (Desktop `useEscapeHandling(onCancel)`), and back on phone and tablet is Cancel. This also covers the spec's non-goal "recording while switching chats".
- **R5 Preview plays in the shell.** The finished bytes never reach the renderer: fewer capabilities than the spec allows. The renderer receives only `voiceState`.
- **R6 A voice note may quote:** Desktop sends the composer's quote with it (`ts/state/ducks/composer.preload.ts` L758, L770-778). The renderer's `voiceSlot` carries the reply target. The shell checks it with `replyOk` like any send.
- **R7 Refusal text:** Desktop's `icu:audioPermissionNeeded` names "Signal Desktop". signal-web shows "To send voice messages, allow Signal Web to access your microphone." (the manifest's app name). DIFFERS, for sign-off.
- **R8 Player, as Desktop (spec conflicts, Desktop wins):**
  - the time shown is the countdown, not "elapsed/total";
  - the rates are `1, 1.5, 2, 0.5`, not three.
- **R9 No computed waveform.** Desktop decodes audio to compute a missing waveform. signal-web draws bars only from the attachment's waveform (spec: "if the attachment provides one"); otherwise a plain seek bar. DIFFERS, kept to avoid WebAudio decoding of untrusted bytes in the renderer.
- **R10 Audio metadata only for `audio/*`:** Desktop keeps a waveform on any attachment; signal-web keeps it only on audio types. DIFFERS, smaller surface.
- **R11 No Ctrl/⌘+Shift+Y.** Desktop's shortcut ("Begin recording voice note", `ts/components/conversation/AudioCapture.dom.tsx` L42-52) would need the renderer to start recordings. DIFFERS.
- **R12 One send at a time:** the shell's voice send takes the existing `sendingConv` gate. The mic is disabled while any attachment send is in flight. The worker's `attachmentSend*` events for the shell's own voice send are not posted to the renderer (its queue never asked). The message itself arrives through the normal message events.

## Review Focus

1. **Play after a slow download:** `play()` is rejected because the click's activation expired (`autoplay=()` stays). The player returns to Play with the bytes in memory, and the next click plays at once (Task 3 `a_rejected_play_after_download_returns_to_play`).
2. **Lock, unlink or reset while recording or previewing:** the mic tracks stop, the worklet and `AudioContext` close, the bytes are zero-filled, the strip closes and nothing is sent (Task 5 `lock_during_recording_stops_the_mic_and_sends_nothing`).
3. **Permission denied, or the device busy (`NotAllowedError`, `NotReadableError`):** R7's text or Desktop's error text shows in the strip. No context or track is left running, and the mic works again after OK (Task 4 `denied_or_busy_microphone_leaves_nothing_running`).
4. **Hostile received metadata:** a 1000-byte waveform, `NaN`, `-1`, `Infinity` or `1e12` seconds, a waveform on `image/png`. They are cut, dropped or ignored, and the bars stay inside the player (Task 1 `hostile_audio_metadata_is_bounded_or_dropped`).
5. **The tab is hidden mid-recording** (an app switch on the phone): the recording stops into the preview (Desktop's blur rule), the encoder flushes, and the preview has the whole clip with the LAME tag (Task 5 `hiding_the_tab_stops_into_preview`).

## File Structure

- Create:
  - `ui/src/playback.ts` (pure, shared): `playbackText`;
  - `ui/src/voice.ts` (shell only): constants, `WaveformBuilder`, `toPeak`, `VoiceEnv`, `browserVoiceEnv`, `VoiceRecorder`;
  - `ui/src/voice-worklet.ts`: the `AudioWorkletProcessor` (`signal-web-mp3`);
  - `ui/src/voice-strip.ts` (shell only): the mic button, strip and preview DOM;
  - `web/vendor/lame/{index.mjs, wrapper.mjs, LICENSE, acknowledgments.md}`;
  - `ui/test/voice.test.mjs`, `scripts/test/voice-record.test.mjs`.
- Modify:
  - `core/src/model.rs`: `AudioMeta`, `AttachmentRef.audio`, `AttachmentView` fields, `MessageRecord::V9`, version table;
  - `core/src/receive.rs` (`attachment_ref` L4029);
  - `core/src/sniff.rs`;
  - `core/src/send/attachment.rs` (`pointer_of` L230, `placeholder` L313);
  - `core/src/client.rs`: `VoiceIn`, `parse_voice`, `send_attachment`, `ATTACHMENT_SEND_ERRORS`;
  - `core/src/wasm/mod.rs` (`send_attachment` L491);
  - `ui/src/core/signal_web_core.d.ts`;
  - `ui/src/protocol.ts`: `AttachmentView`, `voiceSlot`, `voiceState`, `SendAttachment.voice`;
  - `ui/src/worker-logic.ts`;
  - `ui/src/shell-app.ts`, `ui/src/shell.ts` (script-URL policy, iframe `allow`, env), `ui/src/shell.css`;
  - `ui/src/renderer/{main.ts, render.ts, texts.ts, renderer.css}`;
  - `ui/build.mjs`: renderer CSP `media-src blob:`, worklet and vendor copy;
  - `scripts/bundle-tools.mjs`: `media-src blob:`, `microphone=(self)`;
  - `scripts/bundle.sh`: `vendor/lame/`, the required files;
  - `scripts/test/{headers,bundle,renderer-layout}.test.mjs`, `scripts/test/chrome.mjs` (extra Chrome args);
  - `web/vendor/README.md`;
  - `docs/protocol/signal-facts.md` §10.

---

### Task 1: Received audio metadata in the record and the view

**Files:**
- Modify: `core/src/model.rs` (`AttachmentRef` L587, `AttachmentView` L858, `MessageRecord` L1803, `encode_message` L2719, `MessageRecord::decode` L2776, the version table L30), `core/src/receive.rs` (`attachment_ref` L4029), every `AttachmentRef { .. }` literal (`audio: None`), `docs/protocol/signal-facts.md` (§10.1-10.2)
- Test: `core/src/model.rs` tests, `core/src/receive/tests.rs`

**Interfaces:**
- Produces in `core/src/model.rs`:
  - `pub struct AudioMeta { pub waveform: Vec<u8>, pub duration_ms: Option<u32> }` (`Clone, Debug, PartialEq, Eq`, `Deserialize`). `waveform` has 0..=`MAX_WAVEFORM` bytes (`pub const MAX_WAVEFORM: usize = 100`). `duration_ms` is at most `MAX_AUDIO_DURATION_MS: u32 = 86_400_000`.
  - `AttachmentRef` gains `#[serde(skip)] pub audio: Option<AudioMeta>`, outside the `V2` attachment layout.
  - `MessageRecord::V9(Message)`, `const V9: u8 = 9`. The payload is the `V8` payload unchanged, then `Vec<Option<AudioMetaV9>>` with exactly one entry per attachment of the current message. Revisions keep none.
    - Invariants, an error on write and read: the list length equals `attachments.len()`; each entry is within bounds; an entry only on an attachment whose content type passes `is_audio`; a tombstone has none.
    - `V8` and older decode with `audio: None`. `encode_message` writes `V9`.
  - `pub(crate) fn is_audio(content_type: &str) -> bool`: `starts_with("audio/") && !ends_with("aiff")`, Desktop's `MIME.isAudio`. The existing quote-kind rule uses it too.
  - `AttachmentView` gains:
    - `#[serde(default, skip_serializing_if = "is_false")] pub voice: bool`: `flags & 1 != 0`, or audio with no or empty file name (the existing legacy rule of `QuoteAttachmentKind::Voice`);
    - `pub waveform: Option<Vec<u8>>` (absent when none);
    - `pub duration_ms: Option<u32>` (absent when none), camelCase `durationMs`.
- Produces in `core/src/receive.rs`: `attachment_ref` fills `audio` only for `is_audio(content_type)`. The waveform is cut to `MAX_WAVEFORM` bytes. `audioDurationSeconds` counts only when finite, `>= 0` and `<= 86_400.0`; it is stored as `(s * 1000.0).round() as u32`. A meta with an empty waveform and no duration is `None`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn v9_roundtrips_audio_meta_and_v8_reads_without_it()
// a message with an audio/mpeg attachment, waveform [0, 128, 255], duration 1500 ms → encode → decode V9 equal;
// a stored V8 fixture (existing helper) decodes with audio None; a V9 with a list length != attachments → error;
// a meta on image/png → error on write and read
#[test] fn hostile_audio_metadata_is_bounded_or_dropped()     // Review Focus 4
// pointers: waveform 1000 bytes → 100 kept; duration NaN, -1.0, f32::INFINITY, 1e12 → None;
// waveform on image/png → audio None; empty waveform + no duration → None
#[test] fn view_marks_voice_notes_and_carries_their_waveform()
// flags 1 → voice true, waveform and durationMs in the JSON; audio/aac without file name → voice true;
// audio/mpeg named "song.mp3", flags 0 → voice absent
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core v9_roundtrips hostile_audio view_marks_voice`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces. Add the `V9` row to the version table (the `V8` row moves into the "older" column, as earlier versions did). Facts §10.1 "Desktop's voice-note format" (the table above). §10.2 "Receive bounds" (R10 DIFFERS).
- [ ] **Step 4: Run** the step 2 command and the core checks. Expected: PASS.
- [ ] **Step 5: Commit** `core: keep received audio waveforms and durations (MessageRecord V9)`, with the trailers.

---

### Task 2: The core sends voice notes

**Files:**
- Modify: `core/src/sniff.rs`, `core/src/send/attachment.rs` (`pointer_of` L230, `placeholder` L313), `core/src/client.rs` (`send_attachment` L3899, `send_attachment_json` L4001, `ATTACHMENT_SEND_ERRORS` L968), `core/src/wasm/mod.rs` (`send_attachment` L491)
- Test: `core/src/sniff.rs` tests, `core/src/send/tests/attachment_tests.rs`, `core/src/client/tests/text_send.rs`

**Interfaces:**
- Consumes: Task 1's `AudioMeta`, `AttachmentRef.audio`.
- Produces in `core/src/sniff.rs`: `sniff` recognises `audio/mpeg` (checked after the image types, before `ftyp`):
  - an ID3v2 tag: `"ID3"`, a major version byte 2..=4, then four syncsafe size bytes each `< 0x80`; or
  - an MPEG audio Layer III frame header at 0: `0xFF`, `b1 & 0xE0 == 0xE0`, version bits `!= 0b01`, layer bits `== 0b01`, bitrate index `1..=14`, sample-rate index `!= 0b11`. When the file is longer than the frame, a second frame header must follow at the frame length: `144 · bitrate / rate + padding` for MPEG-1, `72 · bitrate / rate + padding` for MPEG-2 and 2.5 (the standard tables).
- Produces in `core/src/client.rs`:
  - `pub struct VoiceIn { pub waveform: Vec<u8>, pub duration_s: f32 }`.
  - `pub fn parse_voice(json: &str) -> Result<VoiceIn, CoreError>`: JSON `{"waveform":[u8…],"durationS":number}`, `deny_unknown_fields`, at most 1024 bytes, waveform 0..=100 entries. `durationS` is finite and `0 < d <= 3601.0`: one hour plus a second of encoder flush. Anything else is `perr("bad voice note")`.
  - `send_attachment(.., voice: Option<&VoiceIn>)`. With `Some`:
    - the sniffed type must be `audio/mpeg`, else `"bad voice note"`;
    - no file name, no caption, no mentions, no styles (each present is `"bad voice note"`);
    - `flags = 1` (`VOICE_MESSAGE`);
    - `audio = Some(AudioMeta { waveform, duration_ms })`;
    - width and height 0;
    - a reply is allowed (R6).

    A retry of a failed voice note resends the stored meta.
  - `ATTACHMENT_SEND_ERRORS` gains `"bad voice note"`.
- Produces in `core/src/send/attachment.rs`: `pointer_of` sets `audio_waveform` (when non-empty) and `audio_duration_seconds` (`duration_ms as f32 / 1000.0`) from `r.audio`. The sync transcript carries the same. `placeholder` keeps `audio` so the "Not sent" record already shows the player.
- Produces in `core/src/wasm/mod.rs`: `sendAttachment(.., replyTo, mentions, styles, voice)`, where `voice` is `null`/absent or the JSON above, parsed before the bytes are used.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn sniffs_mp3_by_id3_or_two_frame_headers()
// ID3\x03\0\0\0\0\x0a… → audio/mpeg; a 48 kHz 64 kbps MPEG-1 L3 frame (len 192) followed by another → audio/mpeg;
// one frame header followed by garbage at the frame length → None; 0xFF 0xFB with bitrate index 15 → None;
// the existing types unchanged (recognizes_each_type still passes)
#[test] fn a_voice_note_goes_out_as_desktop_sends_it()
// send_attachment(mp3 bytes, voice {waveform [1,2,3], durationS 2.5}) → the PUT's AttachmentPointer has
// contentType "audio/mpeg", flags 1, audioWaveform [1,2,3], audioDurationSeconds 2.5, no fileName;
// the stored message's attachment audio = Some(waveform, 2500 ms); the sync transcript carries the same pointer fields
#[test] fn a_voice_note_that_is_not_mp3_or_has_a_caption_is_refused()
// png bytes + voice → "bad voice note", nothing stored or uploaded; mp3 + voice + caption → "bad voice note";
// durationS 0, NaN (as JSON null → parse error), 4000 → "bad voice note"
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core sniffs_mp3 a_voice_note`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces. Callers that pass no voice pass `None`.
- [ ] **Step 4: Run** the step 2 command and the core checks. Expected: PASS.
- [ ] **Step 5: Commit** `core: send voice notes as audio/mpeg with Desktop's flag, waveform and duration`, with the trailers.

---

### Task 3: The renderer's audio player

**Files:**
- Create: `ui/src/playback.ts`
- Modify: `ui/src/protocol.ts` (`AttachmentView` and `parseAttachmentView` L1831), `ui/src/renderer/render.ts` (new `renderAudioPlayer`, `waveformBars`, `nextRate`; `renderAttachmentTile` L1400 uses the player for audio), `ui/src/renderer/main.ts` (the `"attachment"` update L4183 accepts audio for a player waiting for bytes; player state per tile key; `revokeAll`), `ui/src/renderer/texts.ts` (new `AUDIO_TEXT`), `ui/src/renderer/renderer.css`, `ui/build.mjs` (`rendererDocument` CSP L92)
- Test: `ui/test/render.test.mjs`, `ui/test/protocol.test.mjs`, `ui/test/build.test.mjs`

**Interfaces:**
- Consumes: Task 1's view fields.
- Produces in `ui/src/protocol.ts`: `AttachmentView` gains `voice?: true`, `waveform?: number[]` (1..100 integers 0..255) and `durationMs?: number` (integer 0..86 400 000). `parseAttachmentView` validates each exactly; a bad value makes the view null, as other bad fields do. `export function isAudioType(ct: string): boolean` (Desktop's rule).
- Produces in `render.ts`:
  - `export const AUDIO_BARS = 47;`
  - `export const PLAYBACK_RATES = [1, 1.5, 2, 0.5] as const;`
  - `export function nextRate(r: number): number`;
  - `playbackText(seconds: number): string` lives in a new pure module `ui/src/playback.ts` (no DOM, no imports), so the renderer bundle and the shell's strip share it. It is Desktop's `durationToPlaybackText`, and `""` for a negative or non-finite value.
  - `export function waveformBars(waveform: readonly number[], bars: number): number[]`: Desktop's `waveformToPeaks`, values 0..1.
  - `export interface AudioView { url: string | null; loading: boolean; playing: boolean; position: number; duration: number | null; rate: number; error: AttachmentCode | null }`.
  - `export function renderAudioPlayer(a: AttachmentView, v: AudioView, h: AudioHandlers, doc: Document): HTMLDivElement`, where `AudioHandlers = { play(): void; pause(): void; seek(fraction: number): void; rate(): void; save(): void; keep(): void; unkeep(): void; cancel(): void }`. It draws:
    - `div.audio` (+ `.voice` when `a.voice`);
    - a play/pause `button` with `aria-label` "Play audio attachment" / "Pause audio attachment";
    - a seek control: `input[type=range]` 0..1000 with `aria-label` "Playback time of audio attachment". With a waveform, `AUDIO_BARS` `span.bar`s, each with height `--h` set by `style.setProperty` and the played ones `.played`;
    - the countdown `playbackText(duration − position)`, or `playbackText(duration)` before playing (R8);
    - a rate `button` with text `"1"`, `"1.5"`, `"2"` or `".5"`, plus CSS `::after { content: "×" }`;
    - the existing Save / Keep / Cancel actions and error line;
    - for non-voice audio, the file name, as the tile shows it.
- main.ts:
  - The first Play opens the attachment ("view"). When the bytes arrive for a waiting player of an audio type (`isAudioType` on both the update's and the view's type), it creates `URL.createObjectURL(new Blob([bytes], { type }))`, one `Audio` element per player (`doc.createElement("audio")`, never attached to the DOM), then calls `play()`.
  - A rejected `play()` sets `playing: false` and keeps the URL (Review Focus 1).
  - `timeupdate`, `ended` and `loadedmetadata` update `AudioView`. The duration comes from `durationMs`, else from `audio.duration` when finite.
  - Only one player plays at a time (Desktop's `VoiceNotesPlaybackContext`).
  - The existing `revokeAll()` also pauses every audio element and drops it (chat switch, lock, wipe).
- `ui/build.mjs` renderer CSP gains `"media-src blob:"` after `"img-src blob:"`.

- [ ] **Step 1: Write the failing tests**

```js
// protocol.test.mjs
test("attachment_view_audio_fields_are_strict", ...)  // waveform of 101, 256, 1.5, "a"; durationMs -1, 1e9, 1.5 → null; voice false → null
// render.test.mjs
test("player_has_desktops_controls_and_labels", ...)
// voice view with waveform, durationMs 65000: 47 .bar, play label "Play audio attachment", slider label,
// text "1:05", rate "1"; nextRate cycles 1 → 1.5 → 2 → 0.5 → 1; playbackText(3725) === "1:02:05"
test("first_play_fetches_and_plays_from_a_blob_url", ...)
// click play → sent openAttachment; "attachment" update with audio/mpeg bytes → one blob URL created, play() called
test("a_rejected_play_after_download_returns_to_play", ...)   // Review Focus 1
// play() rejects NotAllowedError → button label back to "Play audio attachment", URL kept; second click → play() again, no new request
test("bytes_for_a_non_audio_type_or_no_waiting_player_are_dropped", ...)  // no createObjectURL
test("leaving_the_chat_stops_audio_and_revokes_the_url", ...)
test("audio_without_a_waveform_draws_no_bars", ...)
// build.test.mjs
test("renderer_csp_allows_blob_media_only", ...)  // media-src exactly "blob:"; other directives unchanged
```

- [ ] **Step 2: Run** `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/protocol.test.mjs ui/test/render.test.mjs ui/test/build.test.mjs`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command and the ui checks. Expected: PASS.
- [ ] **Step 5: Commit** `ui: inline audio and voice-note player, played from memory`, with the trailers.

---

### Task 4: The shell's recorder and the MP3 worklet

**Files:**
- Create: `ui/src/voice.ts`, `ui/src/voice-worklet.ts`, `web/vendor/lame/{index.mjs,wrapper.mjs,LICENSE,acknowledgments.md}`, `ui/test/voice.test.mjs`, `scripts/test/voice-record.test.mjs`
- Modify: `ui/src/shell.ts` (`workerScriptUrl` L47 becomes `scriptUrl(path: "./worker.js" | "./voice-worklet.js")` with an exact allowlist; the iframe gets `allow="microphone 'none'"`; `browserVoiceEnv` wired into the shell env), `ui/build.mjs` (vendor copy L164: also `vendor/lame/*`), `scripts/bundle.sh` (vendor loop L95 handles `lame/`; required files gain `voice-worklet.js vendor/lame/index.mjs vendor/lame/wrapper.mjs`), `scripts/bundle-tools.mjs` (`buildHeaders`: `"media-src blob:"` after `img-src`, `microphone=(self)`), `scripts/test/chrome.mjs` (`browser(chrome, prefix, extraArgs = [])`), `scripts/test/headers.test.mjs`, `scripts/test/bundle.test.mjs`, `web/vendor/README.md`, `docs/protocol/signal-facts.md` (§10.3)
- Test: `ui/test/voice.test.mjs`, `scripts/test/{headers,bundle,voice-record}.test.mjs`

**Interfaces:**
- Produces in `ui/src/voice.ts` (no DOM; shell only):
  - Constants:
    - `VOICE_MAX_MS = 3_600_000`;
    - `PEAK_EVERY_S = 0.1`;
    - `MAX_PEAKS = 400`;
    - `MAX_WAVEFORM = 100`;
    - `LAME_Q = 7`, `LAME_MAX_KBPS = 90`;
    - `WORKLET_NAME = "signal-web-mp3"`.
  - `export function toPeak(meanSquare: number): number` and `export class WaveformBuilder { push(sample: number): void; collect(): number[] }`: Desktop's algorithm exactly (`waveformBuilder.std.ts`).
  - `export interface VoiceResult { bytes: ArrayBuffer; waveform: number[]; durationS: number }`.
  - `export interface VoiceEnv { supported(): boolean; getUserMedia(): Promise<MediaStream>; newContext(): AudioContext; workletUrl(): string; now(): number }`. `browserVoiceEnv(win: Window): VoiceEnv`:
    - `getUserMedia` uses `{ audio: { channelCount: { ideal: 1 } } }`;
    - `newContext` is `new AudioContext()` with no options;
    - `workletUrl` is the trusted `./voice-worklet.js`.
  - `export class VoiceRecorder`:
    - `constructor(env: VoiceEnv, onPeak: (p: number) => void, onLimit: () => void)`;
    - `start(): Promise<"recording" | "denied" | "error">`: a `NotAllowedError` or `SecurityError` is `"denied"`, anything else `"error"`. Either way every track is stopped and the context closed;
    - `stop(): Promise<VoiceResult | null>`: posts `{ type: "stop" }`, stops the tracks, and resolves with the chunks concatenated and the LAME tag frame written over the start;
    - `cancel(): void`: stops everything and zero-fills the chunks;
    - `elapsedMs(): number`.

    At `VOICE_MAX_MS` it stops by itself and calls `onLimit`. Calls out of order are no-ops.
- Produces in `ui/src/voice-worklet.ts`:
  - `registerProcessor(WORKLET_NAME, …)`: Desktop's `mp3Encoder.std.ts` logic, with `import { Encoder } from "./vendor/lame/index.mjs"` and `new Encoder({ q: 7, sampleRate, bitRate: 90 })`;
  - port messages `{ type: "chunk", chunk } | { type: "peak", peak } | { type: "complete", lametagFrame, finalFrame, waveform, durationS }`;
  - the worklet imports only the vendored encoder (it has no access to the shell's modules). It declares the minimal ambient types for `AudioWorkletProcessor`, `registerProcessor` and `sampleRate`.
- The vendored files are Desktop's `packages/lame` at `2ad75a9d` byte for byte, with `web/vendor/README.md` recording the version, licenses and the two sha256 values above. `scripts/test/pins.test.mjs` gains `vendored_lame_matches_its_pinned_hashes`.
- Headers: `microphone=(self)`, everything else `=()` as before. CSP `media-src blob:`.

- [ ] **Step 1: Write the failing tests**

```js
// voice.test.mjs
test("waveform_and_peaks_match_desktop", ...)
// toPeak(1) === 255, toPeak(1e-6) === 0, toPeak(1e-3) === 128, toPeak(0.25) === 229; WaveformBuilder with
// samples of 0.5: 3 → [229, 229, 229]; 100 → 100 × 229; 250 → 63 × 229 (Desktop's compaction, computed from
// waveformBuilder.std.ts; the port must give exactly these lengths)
test("recorder_runs_the_worklet_and_returns_the_mp3", ...)
// fake env/context/worklet port: start → getUserMedia once, addModule(workletUrl), node "signal-web-mp3";
// port "chunk"s then "complete" → stop() resolves bytes = chunks with lametag over the start, waveform, durationS
test("denied_or_busy_microphone_leaves_nothing_running", ...)   // Review Focus 3
// getUserMedia rejects NotAllowedError → "denied", context.close called; NotReadableError → "error"; tracks stopped
test("the_hour_limit_stops_and_reports", ...)                    // fake clock at VOICE_MAX_MS → onLimit once, tracks stopped
test("cancel_zero_fills_and_stops", ...)
// scripts/test/headers.test.mjs
test("microphone_is_self_only_and_media_src_is_blob", ...)
// permissions-policy contains "microphone=(self)", every other listed feature "=()"; csp media-src ["blob:"]
// scripts/test/pins.test.mjs
test("vendored_lame_matches_its_pinned_hashes", ...)
```

```js
// scripts/test/voice-record.test.mjs (BUNDLE_E2E; Chrome with --use-fake-device-for-media-stream
// --use-fake-ui-for-media-stream; a node http server serving ui/build with buildHeaders' headers)
test("chrome_records_a_desktop_format_mp3_in_the_shell", ...)
// a test page imports ./voice.js, records 2 s: bytes start with an MPEG-1 L3 frame header, every frame header
// is followed by the next at its frame length to the end, mono, sample rate = the context's, durationS ≈ 2 (±0.2),
// 1 ≤ waveform.length ≤ 100; the TT policy refuses any other worklet URL (addModule throws)
test("the_renderer_iframe_has_no_microphone", ...)
// a sandbox="allow-scripts" allow="microphone 'none'" iframe: document.featurePolicy.allowsFeature("microphone") false
// and getUserMedia rejects; the top document allowsFeature("microphone") true
```

- [ ] **Step 2: Run** `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/voice.test.mjs scripts/test/headers.test.mjs scripts/test/pins.test.mjs`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces. Copy the vendored files from Desktop at `2ad75a9d`: `packages/lame/index.mjs`, `wrapper.mjs`, `LICENSE` and `dist/acknowledgments.md`. Check both hashes before committing. Facts §10.3 "Encoding in the shell" (R1 to R2).
- [ ] **Step 4: Run** the step 2 command, the web/script checks and `BUNDLE_E2E=1 node --test --test-concurrency=1 scripts/test/voice-record.test.mjs`. Expected: PASS.
- [ ] **Step 5: Commit** `shell: record and encode voice notes in Desktop's MP3 format`, with the trailers.

---

### Task 5: The mic button, recording strip and preview; sending

**Files:**
- Create: `ui/src/voice-strip.ts`
- Modify:
  - `ui/src/protocol.ts`: RendererAction `voiceSlot`, ViewUpdate `voiceState`, `SendAttachment.voice` (ShellCommand only);
  - `ui/src/shell-app.ts`: the slot, strip, send through `sendingConv`, lock and `retire` teardown, nav dialog entry;
  - `ui/src/shell.css`;
  - `ui/src/worker-logic.ts`: `voice` JSON to `sendAttachment`;
  - `ui/src/core/signal_web_core.d.ts`;
  - `ui/src/renderer/main.ts`: posts `voiceSlot`; hides `.send` when the slot is offered; handles `voiceState`;
  - `ui/src/renderer/renderer.css`;
  - `docs/protocol/signal-facts.md` §10.4;
  - `scripts/test/renderer-layout.test.mjs`.
- Test: `ui/test/{protocol,shell,render,worker}.test.mjs`, `scripts/test/renderer-layout.test.mjs`

**Interfaces:**
- Consumes: Task 4's `VoiceRecorder`, `VoiceEnv`; Task 3's `playbackText` (`ui/src/playback.ts`); Task 2's wasm `voice`.
- Produces in `ui/src/protocol.ts`:
  - RendererAction `| { t: "voiceSlot"; convId: string; show: boolean; replyTo?: string }`: `exactKeys(o, ["convId", "show"], ["replyTo"])`, `replyTo` as `replyOf`. `show: true` means the composer is empty, no drafts, no edit, and the chat may send.
  - ViewUpdate `| { t: "voiceState"; state: "idle" | "open"; sent: boolean }`: `exactKeys`; `sent` only `true` with `"idle"`.
  - `SendAttachment.voice?: { waveform: number[]; durationS: number }` accepted by `parseShellCommand` only (0..100 integers 0..255; finite, `0 < durationS <= 3601`); `parseRendererAction` refuses the key.
  - `ATTACHMENT_SEND_ERRORS` gains `"bad voice note"` (the core's list; `sendErrorText` already maps unknown codes to "Couldn't send. Try again.").
- Produces in `ui/src/voice-strip.ts` (shell DOM, `textContent` only):
  - `export function renderMicButton(supported: boolean, doc: Document): HTMLButtonElement`:
    - `button.voice-mic` with `aria-label` "Start recording voice message";
    - when unsupported, `aria-disabled="true"` with `title` and `aria-label` "Your browser can't record voice messages".
  - `export function renderStrip(v: StripView, h: StripHandlers, doc: Document): HTMLDivElement`, with
    - `StripView = { phase: "recording" | "preview" | "limit" | "denied" | "error"; elapsedMs: number; peaks: readonly number[]; playing: boolean; position: number }`;
    - `StripHandlers = { cancel, stop, send, play, pause, discard, ok }`.

    Per phase:
    - recording: timer `playbackText`, the level bars (newest right, each a `span` with height `--h`), "Cancel", "Stop" (`aria-label` "Stop recording"), "Send", and the hint "Voice messages are limited to one hour. Recording will stop if you switch to another app.";
    - preview: play/pause (Desktop's audio labels), time, "Discard", "Send";
    - limit: Desktop's max text with "Discard" and "Send anyway";
    - denied: R7's text with "OK";
    - error: Desktop's error text with "OK".
- Shell (`shell-app.ts`):
  - The mic button is visible only on the chats screen, for `openConv === a.convId`, with `show: true`, no dialog open and `sendingConv === null`. It is positioned by `MIC_SLOT_PX[layout.mode]` (R3).
  - A trusted click on it creates the recorder and calls `start()`. That shows the strip through `openDialog(strip, cancel)` with class `voice-strip` (bottom-docked; R4) and posts `{ t: "voiceState", state: "open", sent: false }`.
  - Stop, a tab `visibilitychange` to hidden, or a window `blur` go to the preview. Cancel or Discard zero-fill the result and post `idle`, `sent: false`.
  - Send (from recording it stops first; from limit "Send anyway") forwards `{ t: "sendAttachment", convId, bytes, fileName: null, width: 0, height: 0, caption: null, retryOf: null, voice: { waveform, durationS }, replyTo? }` (transferred). It goes through the `forwardSend` checks (`replyOk`, `sendingConv`), sets `voiceSending = convId`, and posts `idle`, `sent: true`.
  - `attachmentSend*` events for `voiceSending` are not posted to the renderer (R12).
  - `requestLock`, `clearForLock`, `showState` leaving chats, and `retire` call `voice.cancel()` and close the strip.
  - The preview plays in the shell from a `blob:` URL that is revoked on close.
- Renderer (`main.ts`):
  - posts `voiceSlot` on every change of the composer's emptiness, drafts, edit, reply or send state, and when a chat opens or closes (`show: false` on close);
  - while it offered the slot, `.send` gets `.slot` (`visibility: hidden`, keeps its box);
  - on `voiceState` `idle` with `sent: true` it drops the reply bar (`stopReply()`).
- Worker: `sendAttachment` passes `JSON.stringify({ waveform, durationS })` or null as the `voice` argument.

- [ ] **Step 1: Write the failing tests**

```js
// protocol.test.mjs
test("voice_messages_are_exact_and_voice_comes_only_from_the_shell", ...)
// voiceSlot with an extra key / show "yes" → null; voiceState sent true with "open" → null;
// parseRendererAction(sendAttachment with voice) → null; parseShellCommand accepts it; waveform 101 → null
// shell.test.mjs (fakeEnv gains `voice`: a fake VoiceEnv with a scripted recorder)
test("only_a_trusted_click_on_the_shell_mic_records", ...)
// voiceSlot show for the open chat → .voice-mic visible at MIC_SLOT_PX.desktop; a synthetic click with
// isTrusted false → no getUserMedia; trusted click → strip "recording", renderer inert, voiceState open posted;
// voiceSlot for another conv, or with a dialog open, or sendingConv set → no mic
test("stop_preview_send_forwards_one_voice_attachment", ...)
// stop → preview; send → worker got sendAttachment with voice, fileName null, caption null, bytes transferred;
// renderer got voiceState idle sent true; attachmentSendDone for that conv is not posted to the renderer
test("cancel_and_discard_send_nothing_and_zero_fill", ...)
test("lock_during_recording_stops_the_mic_and_sends_nothing", ...)     // Review Focus 2
test("hiding_the_tab_stops_into_preview", ...)                          // Review Focus 5
test("denied_shows_the_refusal_and_ok_closes", ...)
test("the_hour_limit_offers_discard_or_send_anyway", ...)
test("unsupported_browser_shows_a_disabled_mic_with_the_tooltip", ...)
test("phone_back_cancels_the_strip", ...)
// render.test.mjs
test("renderer_offers_the_slot_only_for_an_empty_composer", ...)
// typing → voiceSlot show false; empty again → true (with replyTo while replying); drafts or edit → false;
// voiceState idle sent → reply bar gone
// worker.test.mjs
test("voice_reaches_the_core_as_json", ...)
```

```js
// scripts/test/renderer-layout.test.mjs (BUNDLE_E2E)
test("the_shell_mic_slot_covers_the_renderers_send_button", ...)
// at 1600×775, 800×775, 380×775 (touch) and 1024×768 (touch): the renderer's .send rect (offset by the iframe's
// rect) equals the shell's MIC_SLOT_PX box for that layout within 1 px
```

- [ ] **Step 2: Run** `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/protocol.test.mjs ui/test/shell.test.mjs ui/test/render.test.mjs ui/test/worker.test.mjs`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces. Facts §10.4 "Recording UI" (R3 to R8, R11 and R12).
- [ ] **Step 4: Run** the step 2 command, all checks and the Chrome e2e. Expected: PASS.
- [ ] **Step 5: Commit** `shell, ui: record, preview and send voice notes from shell-owned controls`, with the trailers.
