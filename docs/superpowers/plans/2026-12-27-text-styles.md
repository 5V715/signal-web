# Text styles in the composer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The composer creates bold, italic, strikethrough, monospace and spoiler text as Signal Desktop does: a toolbar on a selection (also on touch), Desktop's shortcuts, the styles visible while typing in a mirror layer behind the textarea, sent as Signal body ranges, kept and changed by an edit. Received styles are shown.

**Architecture:**
- **Core:** a send gains explicit style ranges (`StyleIn`, JSON `[{start,length,style}]`), validated and merged with the mentions into the message's `BodyRange`s (`compose_in`); an edit takes them too. The view's `RangeView` gains the four non-spoiler styles, so received and sent styles are shown. No record format changes: `V6`+ records already store style ranges.
- **Renderer:** a pure `StyleSpans` model in `compose.ts` follows the textarea's text like the mention tracker does. The mirror (`renderDraftMirror`) is built from text nodes and `createElement` only. The toolbar (`renderFormatToolbar`) and the shortcuts only toggle spans; nothing new crosses the port except `styles` on sends.
- **Protocol:** `styles?: StyleOut[]` on `sendText`, `edit` and `sendAttachment`, validated with `exactKeys` at every hop (renderer → shell → worker → core).

**Tech Stack:** Rust core (prost, serde_json), TypeScript (renderer, shell, worker), CSS, Node tests (linkedom), headless Chrome over CDP for the mirror alignment e2e.

**Spec:** `docs/superpowers/specs/2026-12-27-calls-voice-styles-design.md` (owner-approved, binding), goal 3 and the builder-check answer "Go with a".

## Global Constraints

- **Security:** maximum security. The renderer is untrusted and gets no new capability: no new message types, no clipboard, no new sinks.
  - The mirror and the toolbar are built from `doc.createTextNode`, `createElement` and `textContent`, plus `classList`, `setAttribute` of fixed names and `style.setProperty` (CSSOM, as today). No `innerHTML`, `outerHTML`, `insertAdjacentHTML` or `document.write`. `scripts/check-sinks.sh` stays green. Trusted Types policies and both CSPs are unchanged.
  - Every new field is validated on both sides (`parseRendererAction` in the shell, `parseShellCommand` in the worker, `parse_styles` in the core), each with exact keys.
- **Persistent data** only in the encrypted vault on the phone: no IndexedDB, Cache API or files. Draft styles live in renderer memory only, like the draft text.
- **No signing keys or secrets** in CI, the repo, logs, arguments or env.
- **Desktop wins:** mirror Signal Desktop (`signalapp/Signal-Desktop` `main` @ `2ad75a9d`, 8.42.0-alpha.1); the phone layout follows Signal Android. Each fact goes into `docs/protocol/signal-facts.md` §9 (new), marked CONFIRMED (file:line) / INFERRED / DIFFERS.
- **Desktop behaviour unchanged except where named:** the composer gains the mirror (pixel-identical with no styles), the toolbar and the shortcuts; received bodies and quotes show the four styles.
- **Untrusted input:** received ranges are clamped and bounded as spoilers are (`MAX_RANGES` = 250 per kind), malformed ones dropped; never trusted for layout.
- **Copy:** exactly Desktop's English strings, with their icu keys in `texts.ts` comments:
  - toolbar `aria-label` "Text formatting" (`icu:FormatMenu__ToolbarLabel`, L4649);
  - button labels "Mark selected text as bold" / "… italic" / "… strikethrough" / "… monospace" (`icu:Keyboard--composer--bold` L4605, `--italic` L4609, `--strikethrough` L4613, `--monospace` L4617) and "Mark selected text as a spoiler" (`--spoiler` L4621);
  - guides "Bold", "Italic", "Strikethrough", "Monospace", "Spoiler" (`icu:FormatMenu--guide--*`, L4629-4645);
  - "Ctrl" (`icu:Keyboard--Key--ctrl` L4561), "Shift" (`icu:Keyboard--Key--shift` L4573).
- **Limits:** at most `MAX_RANGES` (250) ranges per style per text, on send as on receive (`LIMITS.ranges`).
- **Record formats:** none change in this plan. Any change would need a new version with full read compatibility (the `model.rs` version table).
- **Tests:** node tests always with `--test-concurrency=1` (8 GB machine); one Chrome at a time.
- **Commits:**
  - Test first, then commit by path (the controller pushes). Never amend or force-push.
  - Trailers:
    - `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`
    - `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`
- **Checks (repo root), every task:**
  - `cargo fmt --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked` when `core/` changed (no local wasm32 target: CI runs `cargo check --target wasm32-unknown-unknown`).
  - `npm run --prefix ui build && node --test --test-concurrency=1 'ui/test/*.test.mjs' && scripts/check-sinks.sh` (the build runs tsc).
  - `node --test --test-concurrency=1 'web/test/**/*.test.mjs' 'scripts/test/*.test.mjs'`.
  - Chrome e2e: `BUNDLE_E2E=1 node --test --test-concurrency=1 scripts/test/renderer-layout.test.mjs` after the ui build, when Chrome is available (CI wasm job runs it).

### Researched values (Desktop `main` @ `2ad75a9d`)

- **Shortcuts:** `ts/quill/formatting/menu.dom.tsx` L109-115: `$mod+B` bold, `$mod+I` italic, `$mod+E` monospace, `$mod+Shift+X` strikethrough, `$mod+Shift+B` spoiler (`$mod` = ⌘ on macOS, Ctrl elsewhere).
- **Toolbar:** shown while the editor has focus and a non-empty selection that is not newline-only (L157-186); buttons in the order Bold, Italic, Strikethrough, Monospace, Spoiler (L345-387). Each has a guide and a shortcut: macOS `⌘B` / `⌘⇧X`, else `Ctrl+B` / `Ctrl+Shift+X` (`formatShortcut`, L40-54).
- **Toggle:** a style counts as on when the whole selection has it (`isStyleEnabledInSelection`, L260-266). Toggling sets it on the whole selection when it is off anywhere, else removes it (`toggleForStyle`, L268-270).
- **Encoding on send:** `ts/quill/util.dom.ts` `getTextAndRangesFromOps` L143-250 with `extractAllFormats` L97-141. Each style is tracked on its own; one range per maximal run of that style, closed when the style ends. Styles overlap freely; a newline-only op neither breaks nor ends a run (L159-162). A mention placeholder inside a run is covered by it.
- **Received look:** `ts/components/conversation/MessageTextRenderer.dom.tsx` L274-282: `<strong>`, `<em>`, `<s>`, and class `MessageTextRenderer__formatting--monospace` (monospace font, `stylesheets/components/MessageTextRenderer.scss` L13-15). Links stay links inside formatting (L292-306).
- **Composer look:** spoiler text visible on a grey background, monospace font (`stylesheets/components/CompositionInput.scss` L523-537).

### Rulings (decided here; see the report)

- **R1 Received styles are shown.** Spec conflict: the spec says received bold/italic/strikethrough/monospace "is shown", but core `valid_ranges` and facts §4.7 show spoilers and mentions only. Without this, sent styles would be invisible in signal-web itself. Desktop shows them, so the view gains them (Task 1).
- **R2 Wire encoding:** per style, one range per maximal run in the sent text (Desktop). signal-web sorts them by `(start, style)` with style order bold, italic, spoiler, strikethrough, monospace (core `Style` order). Desktop emits them in closing order. Receivers do not depend on the order: Desktop does not sort (facts §4.7), and the 250 cap is never reached by one draft. Ranges of one style never overlap or touch; ranges of different styles may overlap.
- **R3 Typing at a run's edge is plain:** an insertion strictly inside a run (`start < p < end`) joins the run; one at `p == start` or `p == end` does not. DIFFERS: quill continues the style at the end and Desktop can toggle a style at a collapsed caret. signal-web has no caret formats (spec: shortcuts act "on selected text"), and continuing at the end would trap the user in the style. A replaced selection behaves as a deletion, then an insertion at its start (so typing over part of a bold word stays bold).
- **R4 Shortcuts with a collapsed caret or a newline-only selection** do nothing and do not `preventDefault` (the browser's own Ctrl+E etc. still runs).
- **R5 Mirror look must not move the caret.** The textarea's glyphs are transparent over the mirror, so every mirror style must keep each character's advance width. Strikethrough (a decoration) and spoiler (a background) always do. Bold, italic and monospace use their real look only when `measureStyleLook` finds the same width at runtime. Otherwise they use a metric-neutral stand-in: bold `-webkit-text-stroke: 0.035em currentColor`; italic `text-decoration: underline dotted`; monospace a `var(--subtle)` background. Desktop's composer uses the real fonts (it is not a mirror). The sent ranges are the same either way.
- **R6 Mentions:** a style covers a mention's U+FFFC when it covers the mention's first composer character ("@").
- **R7 Edits send their styles explicitly** (`styles`). `keep` stays for mentions only. The core still accepts style keeps from older UIs (unchanged code). The lost-spoiler guard stays as a fail-closed check: `StyleSpans` keeps a shadow of the edited message's spoiler runs. It follows text changes like the runs do, but only a user's Spoiler toggle-off removes text from it. `build()` sets `lostSpoiler` when any shadow character is not covered by a spoiler run, and the edit is refused with the existing toast.
- **R8 Quotes, the reply bar and pending bubbles** show the styles too (Desktop renders formatting in quotes, `RenderLocation.Quote`). Hidden spoilers stay as they are (§4.8).
- **R9 Touch toolbar placement:** above the selection's first line (the mirror's `Range.getBoundingClientRect`), flipped below the line when there is less than the toolbar's height plus 8 px of room above. Desktop centres it above the selection (`side="top"`).
- **R10 Platform for the shortcut text:** macOS when `/Mac|iPhone|iPad/.test(navigator.platform)` in the renderer. That reads nothing new: the renderer already has `navigator`.

## Review Focus

1. **An Android keyboard replaces a whole word through composition** (GBoard sends `input` with the word removed and re-inserted while composing), inside and at the edge of a bold run: the run follows (inside stays bold, edge per R3), the mirror stays aligned and no run is lost (Task 4 `spans_follow_a_composition_that_replaces_a_word`).
2. **A multi-line paste over a selection spanning a bold and an italic run:** the runs are clipped, the paste is plain (R3: its start is an edge), no style overlaps itself, and every sent range lies inside the text (Task 4 `paste_over_two_runs_clips_both_and_sends_valid_ranges`).
3. **A selection that ends inside a surrogate pair or a ZWJ emoji** (selection by touch handles): the toggled range is snapped outward to code-point boundaries, and the sent ranges never split a pair (Task 4 `toggle_snaps_to_code_points`).
4. **Malicious received ranges:** past the end, zero length, the 251st bold, overlapping bolds, a bold covering half a mention. They are clamped, merged or dropped as spoilers are. The mention still reads "@Name", and nothing is rendered outside the text (Task 1 `received_styles_are_clamped_merged_and_bounded`).
5. **Editing a message with a spoiler and a mention, then bolding part of the spoiler and typing inside it:** the edit sends the spoiler covering its old text plus the typed text, the kept mention and the new bold, and is not refused as a lost spoiler (Task 4 `edit_keeps_spoiler_and_mention_while_adding_bold`).

## File Structure

- Modify:
  - `core/src/model.rs`: `RangeKind`, `ValidRange`, `valid_ranges`, `MessageView::from` ranges, tests;
  - `core/src/client.rs`: `StyleIn`, `parse_styles`, `style_ranges`, `compose_in`, `send_text_with_record`, attachment sends; `ATTACHMENT_SEND_ERRORS` gains `"bad range"`;
  - `core/src/client/actions.rs`: `send_edit_keeping` takes `styles`;
  - `core/src/wasm/mod.rs`: `sendText`, `sendEdit`, `sendAttachment` take `styles`;
  - `ui/src/core/signal_web_core.d.ts`;
  - `ui/src/protocol.ts`: `STYLE_KINDS`, `StyleKind`, `StyleOut`, `stylesOf`, the `RangeView` union, `RANGE_KINDS`, `ATTACHMENT_SEND_ERRORS`;
  - `ui/src/worker-logic.ts`: `stylesJson`;
  - `ui/src/shell-app.ts`: forwards `styles` (validation is in the parsers);
  - `ui/src/renderer/compose.ts`: `StyleSpans`, `Mentions` integration;
  - `ui/src/renderer/render.ts`: `renderRich` styles, `renderDraftMirror`, `measureStyleLook`, `renderFormatToolbar`;
  - `ui/src/renderer/main.ts`: composer wrapper, mirror refresh, toolbar, shortcuts, sends;
  - `ui/src/renderer/texts.ts`: `FORMAT_TEXT`;
  - `ui/src/renderer/renderer.css`;
  - `docs/protocol/signal-facts.md`: §4.7 (styles now shown), new §9.
- Test:
  - `core/src/model.rs` tests, `core/src/client/tests/compose.rs`, `core/src/client/tests/actions.rs`;
  - `ui/test/{compose,render,protocol,worker,shell,layout}.test.mjs`;
  - `scripts/test/renderer-layout.test.mjs`.

---

### Task 1: Received styles are shown

**Files:**
- Modify: `core/src/model.rs` (`RangeKind` L1186, `ValidRange`, `valid_ranges` L1423, `QuoteView` ranges), `ui/src/protocol.ts` (`RangeView` L276, `RANGE_KINDS` L1548, `rangesOf` L1630, `validRanges` L1586), `ui/src/renderer/render.ts` (`Piece`, `piecesOf` L454, `pieceNodes` L437, `renderRich` L501), `ui/src/renderer/renderer.css`, `docs/protocol/signal-facts.md` (§4.7 and new §9.1)
- Test: `core/src/model.rs` tests (replace `view_keeps_only_spoiler_styles` L5317), `ui/test/protocol.test.mjs`, `ui/test/render.test.mjs`

**Interfaces:**
- Produces in core: `RangeKind` gains `Bold`, `Italic`, `Strikethrough`, `Monospace`, serialized `"bold"`, `"italic"`, `"strikethrough"`, `"monospace"` (`rename_all = "lowercase"`). `valid_ranges` treats each of the four as it treats spoilers: clamped to the text, dropped when empty, the 251st and later of a kind dropped in list order, overlapping ranges of one kind merged into their union (touching ones stay apart). Mentions are unchanged. Sorted by start, then the longer first, then list order.
- Produces in `ui/src/protocol.ts`: `RangeView` gains `| { start: number; length: number; kind: "bold" | "italic" | "strikethrough" | "monospace" }`. `RANGE_KINDS = ["mention", "spoiler", "bold", "italic", "strikethrough", "monospace"] as const` (exported). `rangesOf` caps the list at `RANGE_KINDS.length * LIMITS.ranges`, and at `LIMITS.ranges` per kind. `validRanges` applies the core's rules to the four (including `splitsPair` snapping, as for spoilers).
- `renderRich`: cut points at every style boundary. A piece carries `styles: ReadonlySet<"bold" | "italic" | "strikethrough" | "monospace">`. `pieceNodes` wraps the piece's nodes in `strong` (bold), then `em` (italic), then `s` (strikethrough), then `span.mono` (monospace), innermost first, as Desktop nests them. A mention piece is wrapped the same way. A spoiler hides styled text exactly as today (the hidden span has no styled children); revealed, its pieces carry their styles. Links stay linkified inside styles.
- CSS: `.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }` (the stack of `renderer.css` L32).

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn view_shows_every_style() {
    let mut m = message(vec![]);
    m.body = "bold italic strike mono spoiler".into();
    m.ranges = vec![style(0, 4, Style::Bold), style(5, 6, Style::Italic),
        style(12, 6, Style::Strikethrough), style(19, 4, Style::Monospace), style(24, 7, Style::Spoiler)];
    let v = MessageView::from(&m);
    assert_eq!(range_summary(&v), [(0, 4, "bold"), (5, 6, "italic"), (12, 6, "strikethrough"),
        (19, 4, "monospace"), (24, 7, "spoiler")]);
}
#[test]
fn received_styles_are_clamped_merged_and_bounded() {   // Review Focus 4
    // past the end → clamped; zero length → dropped; overlapping bolds → one union;
    // 251 bolds → the 251st dropped; bold over half a mention keeps the mention intact
    // assert on range_summary for each case
}
```

```js
// protocol.test.mjs
test("ranges_accept_the_four_styles_and_cap_each_kind", ...)
// { start, length, kind: "bold" } accepted; kind "underline" → null; 251 "italic" → null; 250 of each of six kinds → accepted
// render.test.mjs
test("rich_text_nests_styles_like_desktop", ...)
// "ab cd" bold [0,5) italic [3,5): strong > ["ab ", em > "cd"]; textContent unchanged
test("styled_text_inside_a_hidden_spoiler_stays_hidden_until_revealed", ...)
// spoiler [0,5) bold [0,2): the hidden span has no children; after a click, strong inside span.spoiler.revealed
test("styles_keep_links_and_mentions", ...)  // bold over "see https://signal.org" keeps the link button; bold over a mention → strong > span.mention "@Ann"
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core view_shows_every_style received_styles_are` and `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/protocol.test.mjs ui/test/render.test.mjs`. Expected: FAIL (`bold` is not a `RangeKind`).
- [ ] **Step 3: Implement** the Interfaces. In facts §4.7, replace "Only mentions and spoilers reach the view; other styles stay in the record and are never shown" with the R1 rule. Add §9.1 "Received styles" with the Researched values' received-look line.
- [ ] **Step 4: Run** the step 2 commands and the Global Constraints checks. Expected: PASS.
- [ ] **Step 5: Commit** `core, ui: show received bold, italic, strikethrough and monospace`, with the trailers.

---

### Task 2: The core sends style ranges

**Files:**
- Modify: `core/src/client.rs` (`MentionIn` L649 neighbourhood, `compose_in` L3670, `send_text_with_record` L3609, `send_attachment` L3899, `send_attachment_json` L4001, `ATTACHMENT_SEND_ERRORS` L968), `core/src/client/actions.rs` (`send_edit_keeping` L479, `kept_ranges` L948), `core/src/wasm/mod.rs` (`send_text` L304, `send_edit` L365, `send_attachment` L491)
- Test: `core/src/client/tests/compose.rs`, `core/src/client/tests/actions.rs`, `core/src/client/tests/text_send.rs`

**Interfaces:**
- Produces in `core/src/client.rs`:
  - `pub struct StyleIn { pub start: u32, pub length: u32, pub style: Style }` (`Clone, Debug, PartialEq, Eq`).
  - `pub fn parse_styles(json: &str) -> Result<Vec<StyleIn>, CoreError>`: JSON `[{"start","length","style"}]`, `deny_unknown_fields`, `style` exactly one of `"bold"`, `"italic"`, `"spoiler"`, `"strikethrough"`, `"monospace"`. Bounds: at most `MAX_STYLES_JSON = (5 * MAX_RANGES + 1) * 56` bytes and at most `5 * MAX_RANGES + 1` entries. Anything else is `perr(actions::ERR_BAD_RANGE)` ("bad range"), with nothing of the input echoed.
  - `pub(crate) fn style_ranges(text: &str, styles: &[StyleIn]) -> Result<Vec<BodyRange>, CoreError>`:
    - every range has `length >= 1` and `start + length <= ` the UTF-16 length of `text`;
    - at most `MAX_RANGES` per style;
    - no two ranges of one style overlap (R2);
    - a range does not start or end inside a surrogate pair.

    Anything else is `ERR_BAD_RANGE`. Output: `BodyRange::Style`s.
  - `compose_in(.., mentions: &[MentionIn], styles: &[StyleIn], wipe_gone)`: `Compose.ranges` = mention ranges ∪ style ranges, sorted by `(start, kind_index)` (R2). `ERR_BAD_MENTION` is checked before `ERR_BAD_RANGE`.
  - `send_text_with_record(conv_id, text, reply_to, mentions, styles: &[StyleIn])`, `send_text(.., styles)`. The attachment send's caption takes `styles` like its mentions. A retry (`retry_of`) takes none, as for mentions (the stored ranges are resent).
  - `ATTACHMENT_SEND_ERRORS` gains `"bad range"` (19 entries).
- Produces in `core/src/client/actions.rs`: `send_edit_keeping(msg_id, text, mentions, keeps, styles: &[StyleIn])`. The edit's ranges are fresh mentions ∪ `kept_ranges(..)` ∪ `style_ranges(text, styles)`. A kept style identical to an explicit one is deduplicated. Two overlapping ranges of one style are `ERR_BAD_RANGE`.
- Produces in `core/src/wasm/mod.rs`: `sendText(convId, text, replyTo, mentions, styles)`, `sendEdit(msgId, text, mentions, keeps, styles)` and `sendAttachment(.., replyTo, mentions, styles)`. `styles` is `null`/absent or the JSON above, parsed with `parse_styles` before anything else runs.

- [ ] **Step 1: Write the failing tests**

```rust
// compose.rs
#[test] fn styles_become_body_ranges_merged_with_mentions()
// text "\u{FFFC} hi there", mention at 0, bold [2,4), italic [2,10) → ranges sorted
// [Mention 0, Style(2,2,Bold), Style(2,8,Italic)], and the wire DataMessage carries them with
// required_protocol_version set (compose::apply)
#[test] fn bad_styles_send_and_store_nothing()
// each of: length 0; start+length past the UTF-16 end; 251 bold; two overlapping italics;
// a range ending inside "😀" (surrogate pair); unknown style; extra key → "bad range", no record, no request
// text_send.rs
#[test] fn a_styled_text_is_stored_and_sent_with_its_ranges()   // the stored Message.ranges equal the wire ranges
// actions.rs
#[test] fn an_edit_sends_explicit_styles_and_kept_mentions()
// target body "\u{FFFC} old" with a mention kept by `keep`, styles [spoiler 2..5] → edit ranges [mention, spoiler];
// a style keep plus the same explicit style → one range
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core styles_become bad_styles a_styled_text an_edit_sends_explicit`. Expected: FAIL (no `StyleIn`).
- [ ] **Step 3: Implement** the Interfaces. Update every caller of the changed signatures (tests pass `&[]`).
- [ ] **Step 4: Run** the step 2 command and the core checks. Expected: PASS.
- [ ] **Step 5: Commit** `core: send style ranges with texts, captions and edits`, with the trailers.

---

### Task 3: `styles` across the protocol and the worker

**Files:**
- Modify: `ui/src/protocol.ts` (`SendText` L319, `MessageAction` edit L337, `SendAttachment` L469, `parseSendText` L1363, `parseMessageAction` edit L1396, the sendAttachment parser L1470, `ATTACHMENT_SEND_ERRORS` L507), `ui/src/worker-logic.ts` (`CoreClient` L29-54, `sendText` L1293, the attachment send L1603, the action call L1641), `ui/src/core/signal_web_core.d.ts`, `ui/src/shell-app.ts` (the forwards at L1209 and L1378 and the edit refusal at L1019 pass `styles` through)
- Test: `ui/test/protocol.test.mjs`, `ui/test/worker.test.mjs`, `ui/test/shell.test.mjs`

**Interfaces:**
- Consumes: Task 2's wasm signatures.
- Produces in `ui/src/protocol.ts`:
  - `export const STYLE_KINDS = ["bold", "italic", "spoiler", "strikethrough", "monospace"] as const;` and `export type StyleKind = typeof STYLE_KINDS[number];`.
  - `export interface StyleOut { start: number; length: number; style: StyleKind }`.
  - `function stylesOf(o: Rec, text: string | null): StyleOut[] | null | undefined`: absent → undefined. Otherwise:
    - 1..`STYLE_KINDS.length * LIMITS.ranges` entries, each exactly `start`, `length` and `style` (`shapeKeys`);
    - `length >= 1` and `start + length <= text.length`;
    - at most `LIMITS.ranges` per style, and no overlap within a style.

    Else null (also without text). Returns fresh objects.
  - `SendText.styles?`, edit `styles?`, `SendAttachment.styles?` (never with `retryOf`, never without a caption, as mentions). Each parser lists `"styles"` among its optional keys.
  - `ATTACHMENT_SEND_ERRORS` gains `"bad range"` (the core's list).
- Produces in `ui/src/worker-logic.ts`: `function stylesJson(s: StyleOut[] | undefined): string | null` (`JSON.stringify` of fresh `{start,length,style}` objects, null when absent). It is passed as the new last argument of `sendText`, `sendEdit` and `sendAttachment`.
- The shell forwards the parsed `styles` unchanged. It adds no check of its own: the parsers already bound them.

- [ ] **Step 1: Write the failing tests**

```js
// protocol.test.mjs
test("styles_are_validated_exactly_at_both_hops", ...)
// parseRendererAction and parseShellCommand: sendText with styles [{start:0,length:2,style:"bold"}] kept;
// each of: style "underline", length 0, past the end, extra key, 251 bold, overlapping italics,
// styles on a sendAttachment without caption or with retryOf → null
// worker.test.mjs
test("styles_reach_the_core_as_json", ...)
// fake core records args: sendText 5th arg '[{"start":0,"length":2,"style":"bold"}]'; absent → null;
// edit and sendAttachment the same
// shell.test.mjs
test("shell_forwards_styles_unchanged", ...)
```

- [ ] **Step 2: Run** `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/protocol.test.mjs ui/test/worker.test.mjs ui/test/shell.test.mjs`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command and the ui checks. Expected: PASS.
- [ ] **Step 5: Commit** `ui: carry style ranges from the renderer to the core`, with the trailers.

---

### Task 4: The composer's style model

**Files:**
- Modify: `ui/src/renderer/compose.ts` (new `StyleSpans`; `Mentions` L817: `reset`, `edit`, `shift`, `build`; `BuiltText` L795), `ui/src/renderer/main.ts` (`submit` L1958, `sendDrafts` L2070, `sendEdit` L2104, `fillEdit` L3373, the pending bubble's `p.ranges`)
- Test: `ui/test/compose.test.mjs`, `ui/test/render.test.mjs`

**Interfaces:**
- Consumes: Task 3's `StyleKind`, `StyleOut`, `STYLE_KINDS`.
- Produces in `ui/src/renderer/compose.ts`:
  - `export interface DraftSpan { start: number; end: number; style: StyleKind }`: composer (textarea value) offsets.
  - `export class StyleSpans`:
    - `list(): DraftSpan[]`: sorted by start, then `STYLE_KINDS` order;
    - `isOn(style: StyleKind, a: number, b: number): boolean`: every character of `[a, b)` is covered;
    - `active(a: number, b: number): Set<StyleKind>`: the styles that are on for the selection;
    - `toggle(style: StyleKind, a: number, b: number, value: string): boolean`:
      - snaps `a` down and `b` up to code-point boundaries of `value`;
      - does nothing and returns false when `a === b` or `value.slice(a, b)` is newline-only (R4);
      - otherwise removes the style from `[a, b)` if `isOn`, else adds and merges it;
      - returns true.

      Removing spoiler from shadow characters removes them from the shadow (R7).
    - `shift(p: number, oldEnd: number, inserted: number): void`: the text's `[p, oldEnd)` was replaced by `inserted` characters. Each run (and the shadow) loses the deleted part. An insertion then joins a run only strictly inside it (R3). Runs left empty are dropped.
    - `reset(spans?: readonly DraftSpan[], shadow?: readonly { start: number; end: number }[]): void`.
    - `lostSpoiler(): boolean`: a shadow character is not under a spoiler run (R7).
  - `Mentions` owns `readonly styles = new StyleSpans()`:
    - `shift()` forwards each change to it;
    - `reset()` clears it;
    - `edit()` fills it from the non-mention `editRanges` (mapped with the same `at()` offsets), with the spoiler ones also as the shadow;
    - `toggleStyle(value: string, a: number, b: number, style: StyleKind): boolean` syncs first, then calls `styles.toggle`.
  - `BuiltText` gains `styles: StyleOut[]`: the runs mapped to the sent text, where each mention is one U+FFFC and R6 decides it. Ranges whose mapped length is 0 are dropped. There is one range per maximal run per style, sorted by `(start, STYLE_KINDS index)` (R2).
  - `build()` in an edit:
    - `keep` holds mention keeps only;
    - `lostSpoiler = styles.lostSpoiler()`;
    - `unchanged` additionally needs the sent styles to equal the edited body's style ranges, both normalized to per-style unions.
- main.ts:
  - `submit` sends `styles` when non-empty;
  - `sendDrafts` puts them on the caption's (last) draft;
  - `sendEdit` sends them;
  - the pending bubble's `p.ranges` adds them as `RangeView`s (spoiler kind for spoilers).

- [ ] **Step 1: Write the failing tests** (in `compose.test.mjs`, pure; `s = new Mentions()` and `ta(value, caret)` helpers)

```js
test("toggle_applies_and_removes_like_desktop", ...)
// "hello world": toggle bold [0,5) → on; toggle bold [0,11) → applied to all (not all on);
// toggle bold [0,11) again → removed; newline-only "\n\n" selection → false, nothing changes
test("typing_inside_a_run_joins_it_and_at_its_edges_does_not", ...)        // R3: p == start, p == end, start < p < end
test("toggle_snaps_to_code_points", ...)                                    // Review Focus 3
// "a😀b", toggle italic [0,2) (mid-pair) → run [0,3); the sent range never splits the pair
test("spans_follow_a_composition_that_replaces_a_word", ...)                // Review Focus 1
// bold "hello" in "say hello now"; sync("say hullo now") with caret 9 (word replaced) → bold [4,9)
test("paste_over_two_runs_clips_both_and_sends_valid_ranges", ...)          // Review Focus 2
test("build_sends_one_range_per_run_and_counts_a_mention_as_one_unit", ...)
// "@Ann is here" with a picked mention, bold over [0,7) → text "\uFFFC is here", styles [{start:0,length:4,style:"bold"}]
test("edit_keeps_spoiler_and_mention_while_adding_bold", ...)               // Review Focus 5
// edit of body "\uFFFC secret" (mention kept, spoiler [2,8)); type "X" at 5; toggle bold over [5,8) →
// build: keep [{start:0,from:0}], styles spoiler [2,9) and bold [5,8) (out coordinates), lostSpoiler false
test("edit_never_uncovers_spoiler_text_without_a_toggle", ...)
// property-style: 200 seeded random sequences of insert/delete/replace (with and without caret) on a body
// with spoilers; after each, every surviving shadow character is under a spoiler run → lostSpoiler() false;
// a toggle-off of spoiler over part → those characters leave the shadow, lostSpoiler() false
test("an_edit_that_only_changes_styles_is_not_unchanged", ...)
```

```js
// render.test.mjs (main.ts wiring through the existing chat harness)
test("submit_sends_styles_and_the_pending_bubble_shows_them", ...)
// select [0,4) of "bold text", handle.formatSelection("bold") (the toolbar comes in Task 6), Enter →
// sent sendText has styles [{0,4,"bold"}]; the pending .msg holds strong "bold"
```

- [ ] **Step 2: Run** `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/compose.test.mjs ui/test/render.test.mjs`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces. `formatSelection(style: StyleKind): boolean` is a main.ts function: it toggles on the composer's current selection and refreshes the mirror (from Task 5 on). `RendererHandle` (main.ts L236) gains `formatSelection(style: StyleKind): boolean`, documented "For tests", like `apply` and `enqueue`.
- [ ] **Step 4: Run** the step 2 command and the ui checks. Expected: PASS.
- [ ] **Step 5: Commit** `ui: composer style runs, sent as body ranges, kept by edits`, with the trailers.

---

### Task 5: The styled mirror behind the textarea

**Files:**
- Modify: `ui/src/renderer/render.ts` (new `renderDraftMirror`, `measureStyleLook`, `StyleLook`), `ui/src/renderer/main.ts` (composer build L1906-1930, `input`/`scroll`/`compositionend`/`select` handlers, `fillEdit`), `ui/src/renderer/renderer.css` (`.composer textarea` L438), `scripts/test/renderer-layout.test.mjs`
- Test: `ui/test/render.test.mjs`, `ui/test/layout.test.mjs`, `ui/test/sinks.test.mjs`, `scripts/test/renderer-layout.test.mjs`

**Interfaces:**
- Consumes: Task 4's `DraftSpan`, `Mentions.styles`.
- Produces in `render.ts`:
  - `export type StyleLook = Readonly<Record<"bold" | "italic" | "monospace", "real" | "neutral">>`.
  - `export function measureStyleLook(width: (cls: string) => number): StyleLook`: `width(cls)` is the width of the probe text `"Wjil0Oa mM"` in a span with class `cls` inside the mirror. A style is `"real"` when `|width("draft-" + s) - width("")| <= 0.5`, else `"neutral"`.
  - `export function renderDraftMirror(value: string, spans: readonly DraftSpan[], mentions: readonly { start: number; end: number }[], look: StyleLook, doc: Document): Node[]`. It splits `value` at every boundary and makes one text node per piece, wrapped in `span`s with classes in a fixed order:
    - `draft-bold` (or `draft-bold-n`), `draft-italic` (or `-n`), `draft-strike`, `draft-mono` (or `-n`), `draft-spoiler`;
    - `mention` for mention text.

    A trailing `"\n"` gets one extra zero-width text node `"\u200b"` (as textarea mirrors do), so the last line keeps its height.
- main.ts:
  - the textarea goes into `div.compose-input` (`position: relative; flex: 1`), with `div.compose-mirror` (`aria-hidden="true"`, `inert`) before it;
  - `refreshMirror()` replaces the mirror's children on `input`, `compositionend`, a toggle and `fillEdit`, and copies `ta.scrollTop` to the mirror on `scroll` and after each refresh;
  - `look` is measured once per composer build, after it is attached.
- CSS:
  - `.compose-mirror` takes the textarea's box exactly (`position: absolute; inset: 0`, the same border width as transparent, padding, font, `line-height`, `white-space: pre-wrap; overflow-wrap: break-word; overflow: hidden`);
  - the textarea gets `color: transparent; caret-color: var(--text); background: transparent; position: relative`;
  - `::placeholder { color: var(--muted) }` and `::selection { color: transparent; background: var(--primary-soft) }`;
  - the mirror holds the textarea's former background (`var(--surface)`);
  - `draft-spoiler` uses `background: var(--draft-spoiler)`, a new `palette.css` variable: light `#b9b9b9`, dark `#848484` (Desktop's `$color-gray-25` / `$color-gray-45`, `stylesheets/_variables.scss` L28/L30). The text on it must keep 4.5:1, checked in `ui/test/contrast.test.mjs`. If it does not, the background is lightened (light) or darkened (dark) until it passes, as a DIFFERS in §9.4;
  - the neutral looks follow R5.

- [ ] **Step 1: Write the failing tests**

```js
// render.test.mjs
test("mirror_is_text_nodes_in_styled_spans_only", ...)
// renderDraftMirror("ab cd\n", [{0,5,"bold"},{3,5,"spoiler"}], [], allReal): spans/text only, no attributes
// but class; textContent === "ab cd\n\u200b"; a value "<img src=x onerror=1>" stays text (no element but span)
test("neutral_look_when_a_style_changes_widths", ...)  // measureStyleLook((c) => c === "draft-bold" ? 10 : 9) → bold "neutral", italic "real"
test("mirror_follows_typing_edits_and_toggles", ...)   // chat harness: type, toggle, fillEdit → mirror text equals ta.value (+ zwsp rule)
// layout.test.mjs
test("mirror_matches_the_textarea_box", ...)           // the .compose-mirror rule's padding, border-width, font-size, line-height equal `.composer textarea`'s
// sinks.test.mjs: the existing scan covers render.ts; no allowlist change
```

```js
// scripts/test/renderer-layout.test.mjs (BUNDLE_E2E)
test("mirror_glyphs_sit_under_the_textarea_caret", ...)
// open c0, type "Wjil0Oa mM Wjil0Oa", bold [0,7), italic [8,10), monospace [11,18); for character indices
// 0, 7, 11, 18: a collapsed Range in the mirror at that index has the same x (±1 px) as the caret x measured
// with a hidden clone of the textarea (same styles) and a marker span. Run at 1600×775 and 380×775.
```

- [ ] **Step 2: Run** `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/render.test.mjs ui/test/layout.test.mjs ui/test/sinks.test.mjs`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command, the ui checks and the Chrome e2e. Expected: PASS, and the existing layout cases stay green (the composer height is unchanged).
- [ ] **Step 5: Commit** `ui: styled mirror behind the composer textarea`, with the trailers.

---

### Task 6: Toolbar on selection and Desktop's shortcuts

**Files:**
- Modify: `ui/src/renderer/render.ts` (new `renderFormatToolbar`, `formatShortcut`), `ui/src/renderer/texts.ts` (new `FORMAT_TEXT`), `ui/src/renderer/main.ts` (the composer's `keydown` L1990 before Enter handling, `select`/`selectionchange`, `blur`), `ui/src/renderer/renderer.css`, `docs/protocol/signal-facts.md` (§9.2-9.4)
- Test: `ui/test/render.test.mjs`, `scripts/test/renderer-layout.test.mjs`

**Interfaces:**
- Consumes: Task 4's `formatSelection`, `Mentions.styles.active`; Task 5's mirror (for the selection's rect).
- Produces in `texts.ts`: `FORMAT_TEXT = { toolbar: "Text formatting", label: { bold: "Mark selected text as bold", italic: "Mark selected text as italic", strikethrough: "Mark selected text as strikethrough", monospace: "Mark selected text as monospace", spoiler: "Mark selected text as a spoiler" }, guide: { bold: "Bold", italic: "Italic", strikethrough: "Strikethrough", monospace: "Monospace", spoiler: "Spoiler" }, ctrl: "Ctrl", shift: "Shift" }`, with the Global Constraints' keys in comments.
- Produces in `render.ts`:
  - `export const TOOLBAR_STYLES: readonly StyleKind[] = ["bold", "italic", "strikethrough", "monospace", "spoiler"]` (Desktop's order).
  - `export function formatShortcut(mac: boolean, key: string, shift: boolean): string`: mac `"⌘" + (shift ? "⇧" : "") + key`; else `"Ctrl+" + (shift ? "Shift+" : "") + key`.
  - `export function renderFormatToolbar(active: ReadonlySet<StyleKind>, mac: boolean, onToggle: (s: StyleKind) => void, doc: Document): HTMLDivElement`:
    - a `div.format-toolbar` with `role="toolbar"`, `aria-label` `FORMAT_TEXT.toolbar`;
    - one `button.format-<style>` per style: `aria-label` the label, `aria-pressed` from `active`, `title` `guide + " " + shortcut`, and visible content an `aria-hidden` span with `B`, `I`, `S`, `M` or `▓` (styled bold, italic, struck, monospace, as a block);
    - `pointerdown` calls `preventDefault()` so the textarea keeps focus and its selection, and `click` calls `onToggle`;
    - roving tabindex with ←/→ (`rove`, L789).
- main.ts:
  - shows the toolbar while the textarea is focused and its selection is non-empty and not newline-only (R4). It is hidden on blur unless focus moved into the toolbar, on Escape, and when the selection collapses.
  - Its position (CSSOM `style.setProperty("--fmt-x"/"--fmt-y")`) comes from a `Range` over the mirror's text at the selection, above it with the R9 flip, clamped inside the composer's box.
  - Keydown, before the mention/emoji handlers' Enter logic: `mod = mac ? e.metaKey : e.ctrlKey`, with no `altKey`. Then `B` (no shift) → bold, `I` → italic, `E` → monospace, `X` with shift → strikethrough, `B` with shift → spoiler (by `e.code`: `KeyB`, `KeyI`, `KeyE`, `KeyX`, so other keyboard layouts work like Desktop's tinykeys). Only when `formatSelection` returns true: `preventDefault()`. A toggle keeps the selection.
- facts §9.2 shortcuts and toolbar, §9.3 encoding (R2, R3 DIFFERS), §9.4 composer look (R5 DIFFERS).

- [ ] **Step 1: Write the failing tests**

```js
// render.test.mjs
test("toolbar_has_desktops_buttons_labels_and_shortcuts", ...)
// renderFormatToolbar(new Set(["italic"]), false, ...): role toolbar "Text formatting"; 5 buttons in TOOLBAR_STYLES
// order; labels as FORMAT_TEXT; titles "Bold Ctrl+B", "Italic Ctrl+I", "Strikethrough Ctrl+Shift+X",
// "Monospace Ctrl+E", "Spoiler Ctrl+Shift+B"; mac: "Bold ⌘B", "Spoiler ⌘⇧B"; italic aria-pressed "true"
test("toolbar_shows_on_a_selection_and_hides_when_it_collapses", ...)
// select [0,4) → .format-toolbar visible; collapse → hidden; "\n\n" selection → hidden; blur → hidden
test("shortcuts_toggle_only_with_a_selection", ...)
// Ctrl+B with [0,4) → defaultPrevented, bold on; Ctrl+B collapsed → not prevented, nothing; Ctrl+Shift+X →
// strikethrough; Ctrl+E → monospace; Ctrl+Shift+B → spoiler; Ctrl+Alt+B → nothing; mac layout uses metaKey
test("toolbar_click_keeps_focus_and_selection", ...)  // pointerdown default prevented; after the click ta is focused, selection unchanged
test("touch_toolbar_sits_above_the_selection_and_flips_below", ...)  // fake rects: room above → --fmt-y above; none → below
```

```js
// scripts/test/renderer-layout.test.mjs (BUNDLE_E2E, phone 380×775 with touch emulation)
test("touch_selection_shows_the_toolbar_inside_the_window", ...) // the toolbar's rect lies inside the window and does not cover the selection's line
```

- [ ] **Step 2: Run** `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/render.test.mjs`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command, the ui checks and the Chrome e2e. Expected: PASS.
- [ ] **Step 5: Commit** `ui: formatting toolbar and Desktop's style shortcuts`, with the trailers.
