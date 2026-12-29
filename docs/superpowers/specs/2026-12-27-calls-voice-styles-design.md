# Call notices, voice notes and text styles: design

Status: approved in conversation on 2026-12-27 ("go with 1) but also plan for voice notes. also signal allows text style like italic and bold and even spoiler", then "go on" to the proposed design, which had no ring).

## Intent

signal-web should feel complete next to the phone. It should not pretend it can do things it cannot do. Three gaps are visible today:

1. A call to the account leaves no trace in signal-web.
2. Voice notes can only be downloaded, and no voice note can be sent.
3. Received bold, italic, strikethrough, monospace and spoiler text is shown, but the composer cannot create any of it.

Signal Desktop is the reference for behaviour and copy ("Desktop wins"). The phone layout follows Signal Android where Desktop has no touch equivalent.

## Goals

### 1. Call notices (no audio or video)
- **Incoming call bar.** When a 1:1 call offer arrives, one bar for the whole app shows, whatever chat is open (owner, 2026-12-29; as Desktop's `IncomingCallBar`). It holds:
  - the chat's avatar and title;
  - "Incoming voice call" or "Incoming video call";
  - a **Decline** button;
  - the hint "Answer on your phone".

  It has Desktop's look on desktop and tablet. On phone it takes the form of Signal Android's heads-up incoming-call card (the full-screen call screen does not apply: signal-web cannot answer). With several rings it shows the one Desktop would show; the others are visible through their row markers.
- **No ringtone,** in signal-web or anywhere else. The primary phone rings anyway.
- **Bar clears** when the call ends, is answered elsewhere, is declined, or times out.
- **Notification.** If notifications are on, a system notification reads only "Incoming call", with no name and no voice/video distinction. This follows the anonymous message-notification rule; the bell's notification style still applies.
- **Chat list.** A chat with a ringing call shows a call marker in its row, as well as the bar.
- **Always on.** No "Enable incoming calls" setting (owner, 2026-12-29); calls behave as Desktop's default.
- **Known contacts with no chat yet.** A call from a known contact (a system contact, a contact we share our profile with, or an accepted message request), or a group ring in a group signal-web has a record of, shows even if signal-web has no conversation for it yet. The conversation is created as an incoming message creates it, so the bar and the line appear (owner, 2026-12-29).
  - Strangers and message requests follow the acceptance rules: no conversation is created for a stranger, and nothing shows.
  - This differs from Desktop, which ignores a call with no conversation. Desktop has a conversation for every contact it knows, while signal-web stores fewer conversations.
- **Call-history line.** Afterwards a line goes into the conversation, as in Desktop:
  - "Missed voice call", "Missed video call", "Incoming voice call", "Outgoing video call" and so on, with the time;
  - "Declined" when we declined it.

  The line is stored in the vault like other timeline items.
- **Decline** does what Desktop does when the user declines on a linked device:
  - the caller gets the hangup it expects (declined on another device);
  - our own other devices stop ringing, through the sync Desktop sends.
- **Group calls.** A group call shows the same bar and line ("Group call started"; the plan uses Desktop's actual strings), without Decline unless Desktop offers one for group rings (it does).

### 2. Voice notes
- **Playing received ones.** An attachment flagged as a voice message plays inline:
  - play/pause, a seek bar, elapsed/total duration and Desktop's speed toggle (1×, 1.5×, 2×);
  - a waveform if the attachment provides one, as Desktop shows;
  - other audio attachments get the same player without the voice styling.
- **Played from memory only.** Audio is decrypted into a blob in memory and nothing is written outside the vault. The existing on-demand media rules apply: fetch when played, optional keep.
- **Recording.**
  - A microphone button replaces Send while the composer is empty.
  - Tapping or clicking it starts recording, with a timer and a level indicator.
  - **Cancel** discards the recording; **Stop** gives a preview with play, discard and send; **Send** sends at once.
  - Desktop's maximum length applies.
  - It works the same in the phone layout. Hold-to-record on touch is not required.
- **Sending** uses Desktop's voice-note format: the content type, container and voice flag Desktop sends, so Signal Android and iOS play it natively. The builder confirms this from Desktop's source; the starting point is AAC in M4A.
- **Quotes.** A quoted voice note shows "Voice Message" (this string already exists).

### 3. Text styles in the composer
- **Toolbar.** Selecting text in the composer shows a small toolbar with Bold, Italic, Strikethrough, Monospace and Spoiler, as in Desktop. On touch it appears above the selection.
- **Shortcuts.** Desktop's keyboard shortcuts on selected text:
  - Ctrl/⌘ B for bold;
  - Ctrl/⌘ I for italic;
  - Ctrl/⌘ Shift X for strikethrough;
  - Ctrl/⌘ E for monospace;
  - Ctrl/⌘ Shift B for spoiler.
- **The composer shows the styles while typing** (a styled mirror layer behind the textarea; see the builder-check answers). They are sent as Signal body ranges, using the same encoding the receive side already stores.
- **Toggling and overlap.** Applying a style toggles it. Styles combine and overlap as Desktop allows.
- **Editing** a message keeps and edits its styles. The existing "lost spoiler" guard keeps working.

## Non-goals
- Answering calls, or any audio or video media in signal-web. That needs a RingRTC-compatible stack and was set aside on 2026-12-27.
- Ringtones or call sounds.
- Placing calls from signal-web.
- Hold-to-record gestures, or recording while switching chats.
- Markdown-style typing shortcuts (`**bold**`). Desktop doesn't have them.
- Voice-note transcription.

## Anti-goals (a failure even if it works)
- The untrusted renderer gets microphone access or a live media stream.
- A recording, or any decoded audio, persists outside the vault: no IndexedDB, Cache API, files or service-worker cache.
- A call notification shows a name, a number or the call type.
- A sent voice note that Signal Android or iOS cannot play.
- Desktop layout or behaviour changes for anything not named here.

## Constraints
- **Security first.** The microphone is used only by the trusted shell.
  - **Recording flow.** The renderer asks to record; the shell calls `getUserMedia`, records and encodes. The renderer receives only status (level, elapsed time) and, at the end, the finished blob for preview. The shell sends it, through the worker, as an attachment.
  - **Headers.** `Permissions-Policy` goes from `microphone=()` to `microphone=(self)`, for the top-level document only. The renderer iframe keeps no microphone permission.
  - **Playback** needs `media-src blob:` in the renderer's CSP (and the shell's, if the shell plays the preview). Nothing else is added.
- **Permission timing.** Microphone permission is requested only when the user presses record. A refusal shows Desktop's message.
- **Calls.**
  - Call messages arrive as `CallMessage` content over the existing chat connection.
  - They are decrypted and handled by the core like other content.
  - An offer older than Desktop's ring timeout raises no bar and is recorded as missed.
  - Busy, hangup and answer from other devices are handled as Desktop handles them.
- **Persistence.** Call-history lines and voice-note attachments go into the vault through the existing records. Any record format change gets a new version with full read compatibility, as the model's version table requires.
- **Untrusted input.** Body ranges and waveforms from the network are validated and bounded. Malformed ones are dropped, never trusted for layout.
- **Mirror Signal.** Copy strings come from Desktop's `_locales/en/messages.json` (icu keys noted as in `texts.ts`).

## Approaches
- **Calls:**
  - (a) Notices only. Picked: cheap, no media path, no new attack surface.
  - (b) Full calls through a WASM media stack plus a UDP forwarder (relay or phone). Set aside: very large, and fragile against RingRTC changes.
  - (c) (a) now and (b) later. (b) would be its own decision.
- **Recording location:**
  - In the shell. Picked: the trusted context keeps the microphone.
  - In the renderer. Rejected: the untrusted, content-facing iframe would get the mic.
- **Encoding:**
  - MediaRecorder with an MP4/AAC MIME type where the browser supports it. Picked if it produces what Desktop sends.
  - Otherwise WebCodecs AudioEncoder (AAC) plus a small MP4 muxer in the shell.
  - Rejected: a WASM AAC encoder (size, licensing). Opus/Ogg is out unless Desktop itself sends that, because phones must play it natively.
- **Style editing:**
  - Extend the existing composer, which already tracks style spans when editing, with a styled mirror layer behind the textarea. Picked by the owner.
  - Toolbar and shortcuts only, with styles visible only after sending. Rejected by the owner.
  - Replace it with a rich-text editor library. Rejected: dependency size and the Trusted Types/CSP constraints.

## Decided by me, open to the owner's correction
- No ring and no call sound. The bar plus an optional anonymous notification only.
- The call notification text is "Incoming call", with no voice/video distinction.
- Voice-note recording starts with a click or tap, not hold-to-record.
- The toolbar shows on selection and shortcuts work. There is no separate "format" button.

## Builder check: answers (my calls unless marked)
- **Who controls recording and sending.** The shell owns the voice-note controls. The microphone button, the recording strip (timer, level, Cancel, Stop) and the preview's Send/Discard are shell-drawn UI over the composer area, like the shell's existing dialogs. The renderer cannot start, stop or send a recording: it only asks for the strip to open, and only a real user gesture on shell UI records. This follows the standing "maximum security" rule. Cost if wrong: more shell UI code.
- **Call-history lines** are a new kind of timeline item, stored as a new `MessageRecord` version with full read compatibility, and handled as Desktop handles them:
  - a missed call counts as unread and moves the chat up; other lines do neither;
  - delete-for-me removes them;
  - they cannot be quoted or reacted to;
  - they page like messages and are subject to the history window;
  - the builder checks whether Desktop expires them under the disappearing timer and mirrors that.
- **Calls the phone placed or answered** come from `SyncMessage.CallEvent`, as in Desktop, and are in scope. They are deduplicated with `CallMessage`-derived lines by call id. `CallLogEvent` clearing is handled as Desktop does.
- **Group calls get the ring bar only,** cleared by ring cancel, ring timeout or a decline, plus the "Group call started" line from `groupCallUpdate`. There is no peek of the calling server: no new endpoint and no new credential use.
- **Browsers that can't record the required format** show the microphone button disabled, with the tooltip "Your browser can't record voice messages". Playback still works wherever the browser can decode the audio.
- **Same phone:** the bar and notification stay as specified, because signal-web cannot tell it runs on the primary phone.
- **(Owner, 2026-12-29) Calls:** one app-wide incoming-call bar (Desktop's look; on phone, Android's heads-up call card), with the row marker as well. No "Enable incoming calls" setting. Calls from known contacts, and group rings in known groups, show even without a stored chat: it is created as for an incoming message. Strangers get nothing.
- **(Owner, 2026-12-27: "Go with a") How styles look while typing:** a styled mirror layer behind the textarea renders the draft with its styles. It is built only from text nodes and offsets, never HTML: no new sinks, and Trusted Types unchanged. The textarea stays the input. Its text is transparent and the caret stays visible, so mentions, emoji completion and drafts keep working unchanged.

## Left to the builder (verify against Desktop's source and report)
- **Voice notes:** Desktop's exact voice-note content type, container, sample rate, bitrate, maximum duration and the attachment flag; whether Desktop sends a waveform; how Chrome on Android and desktop can produce that format.
- **Calls:**
  - which `CallMessage` variants Desktop turns into history lines, and their exact copy;
  - Desktop's ring timeout;
  - how Desktop declines from a linked device: the hangup type, device id and sync message;
  - whether group-call rings offer Decline.
- **Styles:** how overlapping styles are encoded on send, matching Desktop.
- **Body ranges:** limits on send, using the receive side's `MAX_RANGES`.
