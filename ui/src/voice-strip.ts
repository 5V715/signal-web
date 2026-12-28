// SPDX-License-Identifier: AGPL-3.0-only
// Voice notes: the shell's own controls (shell only; the renderer never sees any of this). The
// mic button over the renderer's empty Send slot (R3), and the recording strip with its preview
// (R4, R5), Desktop's CompositionRecording / CompositionRecordingDraft. DOM only, fixed text
// only (textContent); shell-app.ts owns the recorder and decides what each control does.

import { playbackText } from "./playback.js";
import type { Layout } from "./protocol.js";

/** Desktop's English strings (`_locales/en/messages.json`, 8.42.0-alpha.1), and signal-web's own. */
export const VOICE_TEXT = Object.freeze({
  /** icu:voiceRecording--start (L1349) */
  start: "Start recording voice message",
  /** signal-web's own (spec, R2) */
  unsupported: "Your browser can't record voice messages",
  /** icu:RecordingComposer__cancel (L134) */
  cancel: "Cancel",
  /** icu:RecordingComposer__send (L138) */
  send: "Send",
  /** signal-web's own (the spec's Stop button; Desktop has none) */
  stop: "Stop",
  stopLabel: "Stop recording",
  /** icu:discard (L1451) */
  discard: "Discard",
  /** icu:sendAnyway (L810) */
  sendAnyway: "Send anyway",
  /** icu:ok (L1445) */
  ok: "OK",
  /** icu:voiceRecordingInterruptedMax (L1353) */
  limit: "Voice message recording stopped because the maximum time limit was reached.",
  /** icu:voiceNoteLimit (L1357) */
  hint: "Voice messages are limited to one hour. Recording will stop if you switch to another app.",
  /** icu:voiceNoteError (L1365) */
  error: "There was an error with the voice recorder.",
  /** icu:audioPermissionNeeded (L1385), "Signal Desktop" as "Signal Web" (DIFFERS, R7) */
  denied: "To send voice messages, allow Signal Web to access your microphone.",
  /** icu:MessageAudio--play (L7646) */
  play: "Play audio attachment",
  /** icu:MessageAudio--pause (L7650) */
  pause: "Pause audio attachment",
});

/**
 * Where the mic button sits, per layout (R3): the renderer's Send button, from the right and
 * bottom of the renderer frame (`renderer.css` `.composer` padding 12px 24px 20px, 12px on the
 * phone), 44 px (`.send`). Shell-side constants: a renderer can only show or hide the button.
 */
export const MIC_SLOT_PX: Readonly<Record<Layout, Readonly<{ right: number; bottom: number }>>> = Object.freeze({
  desktop: Object.freeze({ right: 24, bottom: 20 }),
  tablet: Object.freeze({ right: 24, bottom: 20 }),
  phone: Object.freeze({ right: 12, bottom: 20 }),
});
export const MIC_SIZE_PX = 44;

/**
 * The strip's phase. `starting`: the microphone is being opened (the permission prompt may
 * show): only Cancel. `recording`: Cancel, Stop, Send. `preview`: the finished clip, played in
 * the shell. `limit`: the hour ran out. `sending`: the voice note went to the worker and the core
 * has not stored it yet (no control). `failed`: it was not sent; the clip is kept (Discard, Send
 * again). `refused`: the shell or the core refused it for good (a reply the chat never showed,
 * a chat it may not send to): Discard only. `denied` / `error`: why nothing records (or the
 * worker failed while sending), with OK.
 */
export type StripPhase = "starting" | "recording" | "preview" | "limit" | "sending" | "failed" | "refused" | "denied" | "error";
export interface StripView {
  phase: StripPhase;
  /** The recording's length so far, or the clip's (preview, limit). */
  elapsedMs: number;
  /** Levels 0..255, oldest first (at most MAX_PEAKS). */
  peaks: readonly number[];
  /** How many levels came so far (the bars redraw when it changes). */
  levels: number;
  /** The preview plays. */
  playing: boolean;
  /** The preview's position, in seconds. */
  position: number;
}
export interface StripHandlers {
  cancel(): void;
  stop(): void;
  send(): void;
  play(): void;
  pause(): void;
  discard(): void;
  ok(): void;
}

const SVG = "http://www.w3.org/2000/svg";

function svgEl(doc: Document, name: string, attrs: Record<string, string>): SVGElement {
  const e = doc.createElementNS(SVG, name) as SVGElement;
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
}

/** A microphone glyph (decorative). */
function micIcon(doc: Document): SVGElement {
  const svg = svgEl(doc, "svg", {
    viewBox: "0 0 24 24", width: "20", height: "20", fill: "none", stroke: "currentColor", "stroke-width": "2",
    "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true", focusable: "false",
  });
  svg.appendChild(svgEl(doc, "rect", { x: "9", y: "3", width: "6", height: "11", rx: "3" }));
  svg.appendChild(svgEl(doc, "path", { d: "M5 11a7 7 0 0 0 14 0M12 18v3" }));
  return svg;
}

/** A strip button: `onClick` runs for trusted clicks only. */
function button(doc: Document, cls: string, text: string, onClick: () => void): HTMLButtonElement {
  const b = doc.createElement("button");
  b.setAttribute("type", "button");
  b.className = cls;
  b.textContent = text;
  // Only a trusted click or tap (the user's, or Enter / Space on the focused button) works it.
  b.addEventListener("click", (e) => { if (e.isTrusted === true) onClick(); });
  return b;
}

/**
 * The mic button (`button.voice-mic`). Unsupported (R2): `aria-disabled` with Desktop-style
 * tooltip text as its `title` and name. The shell places it (placeMic) and handles its clicks.
 */
export function renderMicButton(supported: boolean, doc: Document): HTMLButtonElement {
  const b = doc.createElement("button");
  b.setAttribute("type", "button");
  b.className = "voice-mic";
  b.appendChild(micIcon(doc));
  if (supported) {
    b.setAttribute("aria-label", VOICE_TEXT.start);
  } else {
    b.setAttribute("aria-disabled", "true");
    b.setAttribute("title", VOICE_TEXT.unsupported);
    b.setAttribute("aria-label", VOICE_TEXT.unsupported);
  }
  return b;
}

/** Put the mic button at the Send slot of `mode` (shell.css adds the safe-area insets). */
export function placeMic(b: HTMLElement, mode: Layout): void {
  const px = MIC_SLOT_PX[mode];
  b.style.setProperty("--mic-right", `${px.right}px`);
  b.style.setProperty("--mic-bottom", `${px.bottom}px`);
}

/** The level bars, newest on the right: each a span whose height is `--h` (0..1). */
function fillBars(bars: HTMLElement, peaks: readonly number[], levels: number, doc: Document): void {
  // Redrawn only when a level came (the timer redraws the time alone).
  const key = String(levels);
  if (bars.dataset.levels === key) return;
  bars.dataset.levels = key;
  const spans = peaks.map((p) => {
    const s = doc.createElement("span");
    s.style.setProperty("--h", String(Math.min(255, Math.max(0, p)) / 255));
    return s;
  });
  bars.replaceChildren(...spans);
}

/** The time a phase shows: the recorded length, or the preview's countdown (as the player's). */
function timeText(v: StripView): string {
  const total = v.elapsedMs / 1000;
  if (v.phase === "preview" && (v.playing || v.position > 0)) return playbackText(Math.max(0, total - v.position));
  return playbackText(total);
}

/**
 * The strip (a shell dialog docked at the bottom, R4): `div.overlay.voice-strip` with
 * `data-phase`, its box and the phase's controls (see StripPhase). Escape and back are the
 * shell's (they close it, as Cancel / Discard / OK).
 */
export function renderStrip(v: StripView, h: StripHandlers, doc: Document): HTMLDivElement {
  const overlay = doc.createElement("div");
  overlay.className = "overlay voice-strip";
  overlay.dataset.phase = v.phase;
  const box = doc.createElement("div");
  box.className = "dialog voice-box";
  box.setAttribute("aria-modal", "true");
  const row = doc.createElement("div");
  row.className = "voice-row";
  const time = doc.createElement("span");
  time.className = "voice-time";
  time.id = "voice-time";
  time.textContent = timeText(v);
  const text = (t: string): HTMLParagraphElement => {
    const p = doc.createElement("p");
    p.className = "voice-text";
    p.id = "voice-text";
    p.textContent = t;
    return p;
  };
  switch (v.phase) {
    case "starting":
    case "recording": {
      box.setAttribute("role", "dialog");
      box.setAttribute("aria-labelledby", "voice-hint");
      const bars = doc.createElement("div");
      bars.className = "voice-bars";
      bars.setAttribute("aria-hidden", "true");
      fillBars(bars, v.peaks, v.levels, doc);
      const dot = doc.createElement("span");
      dot.className = "voice-dot";
      dot.setAttribute("aria-hidden", "true");
      row.append(button(doc, "voice-cancel", VOICE_TEXT.cancel, h.cancel), dot, time, bars);
      // Stop and Send only once the microphone records (never during the permission prompt).
      if (v.phase === "recording") {
        const stop = button(doc, "voice-stop", VOICE_TEXT.stop, h.stop);
        stop.setAttribute("aria-label", VOICE_TEXT.stopLabel);
        row.append(stop, button(doc, "voice-send primary", VOICE_TEXT.send, h.send));
      }
      const hint = doc.createElement("p");
      hint.className = "voice-hint";
      hint.id = "voice-hint";
      hint.textContent = VOICE_TEXT.hint;
      box.append(row, hint);
      break;
    }
    case "preview": {
      box.setAttribute("role", "dialog");
      box.setAttribute("aria-labelledby", "voice-time");
      const play = button(doc, "voice-play", "", () => (play.dataset.playing === "true" ? h.pause() : h.play()));
      setPlaying(play, v.playing);
      const fill = doc.createElement("span");
      fill.className = "voice-grow";
      row.append(button(doc, "voice-discard", VOICE_TEXT.discard, h.discard), play, time, fill,
        button(doc, "voice-send primary", VOICE_TEXT.send, h.send));
      box.append(row);
      break;
    }
    case "limit":
      box.setAttribute("role", "alertdialog");
      box.setAttribute("aria-labelledby", "voice-text");
      row.append(button(doc, "voice-discard", VOICE_TEXT.discard, h.discard),
        button(doc, "voice-send primary", VOICE_TEXT.sendAnyway, h.send));
      box.append(text(VOICE_TEXT.limit), row);
      break;
    case "sending": {
      // Until the core stored it: the time, and Send waiting (no control acts).
      box.setAttribute("role", "dialog");
      box.setAttribute("aria-labelledby", "voice-time");
      box.setAttribute("aria-busy", "true");
      box.tabIndex = -1;
      const fill = doc.createElement("span");
      fill.className = "voice-grow";
      const send = button(doc, "voice-send primary", VOICE_TEXT.send, () => {});
      send.disabled = true;
      row.append(time, fill, send);
      box.append(row);
      break;
    }
    case "failed":
      // Not sent (refused before the core stored it): Desktop's error, the clip kept.
      box.setAttribute("role", "alertdialog");
      box.setAttribute("aria-labelledby", "voice-text");
      row.append(button(doc, "voice-discard", VOICE_TEXT.discard, h.discard),
        button(doc, "voice-send primary", VOICE_TEXT.send, h.send));
      box.append(text(VOICE_TEXT.error), row);
      break;
    case "refused":
      // Refused for good: Desktop's error, Discard only (Send would be refused again).
      box.setAttribute("role", "alertdialog");
      box.setAttribute("aria-labelledby", "voice-text");
      row.append(button(doc, "voice-discard", VOICE_TEXT.discard, h.discard));
      box.append(text(VOICE_TEXT.error), row);
      break;
    case "denied":
    case "error":
      box.setAttribute("role", "alertdialog");
      box.setAttribute("aria-labelledby", "voice-text");
      row.append(button(doc, "voice-ok primary", VOICE_TEXT.ok, h.ok));
      box.append(text(v.phase === "denied" ? VOICE_TEXT.denied : VOICE_TEXT.error), row);
      break;
  }
  overlay.appendChild(box);
  return overlay;
}

function setPlaying(play: HTMLElement, playing: boolean): void {
  play.dataset.playing = playing ? "true" : "false";
  play.setAttribute("aria-label", playing ? VOICE_TEXT.pause : VOICE_TEXT.play);
}

/**
 * Update a drawn strip of the same phase in place (time, bars, play state), so focus stays on
 * its buttons while it records or plays.
 */
export function updateStrip(strip: HTMLElement, v: StripView, doc: Document): void {
  const time = strip.querySelector<HTMLElement>(".voice-time");
  if (time) time.textContent = timeText(v);
  const bars = strip.querySelector<HTMLElement>(".voice-bars");
  if (bars) fillBars(bars, v.peaks, v.levels, doc);
  const play = strip.querySelector<HTMLElement>(".voice-play");
  if (play) setPlaying(play, v.playing);
}
