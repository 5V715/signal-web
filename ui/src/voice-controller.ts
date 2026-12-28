// SPDX-License-Identifier: AGPL-3.0-only
// Voice notes: the shell's controller (shell only; the renderer never touches the microphone).
// It owns the mic button, the strip and its preview, and the recorder (voice.ts), and sends the
// shell's own voice note through the shell's gates. The shell injects its state and its dialog,
// worker and renderer hooks (VoiceHost); shell-app.ts makes one per page.
// The renderer only offers its Send slot (voiceSlot) and learns voiceState. Only a trusted click
// on these controls starts, stops or sends a recording (R3, R4, R5, R12).

import {
  isVoiceMeta, type AttachmentSendError, type Layout, type ShellCommand, type ViewUpdate, type WorkerEvent,
} from "./protocol.js";
import { MAX_PEAKS, VoiceRecorder, type VoiceEnv, type VoiceResult } from "./voice.js";
import { placeMic, renderMicButton, renderStrip, updateStrip, type StripHandlers, type StripPhase, type StripView } from "./voice-strip.js";

/** What the controller needs of the shell. */
export interface VoiceHost {
  doc: Document;
  /** The top window's microphone and encoder (null: none, the mic says unsupported). */
  env: VoiceEnv | null;
  /** Monotonic ms clock (the shell's). */
  now(): number;
  objectUrls: { create(b: Blob): string; revoke(url: string): void };
  layout(): Layout;
  /** The open chat, while the chats screen shows (not stopped, a renderer mounted); else null. */
  openChat(): string | null;
  /** A chat the worker announced this session. */
  known(convId: string): boolean;
  /** Another shell dialog is open. */
  dialogOpen(): boolean;
  /**
   * Open `el` as the one shell dialog: the renderer inert, its own history entry (no nav
   * budget). `onBack`: a user back (phone, tablet); true keeps the dialog (its entry comes back).
   */
  openDialog(el: HTMLElement, onBack: () => boolean): void;
  /** Close the open dialog (the shell calls `closed(el)` back). */
  closeDialog(): void;
  /** `el` is the open dialog. */
  isDialog(el: HTMLElement): boolean;
  /** An attachment send is in flight (one at a time, R12). */
  sendBusy(): boolean;
  /** The reply target may be quoted in `convId` (absent: none). */
  replyOk(convId: string, replyTo: string | undefined): boolean;
  /**
   * Post the voice note to the worker, moving `transfer`; false if there is no worker or the
   * post failed. On true the shell counts it as the send in flight.
   */
  post(cmd: Extract<ShellCommand, { t: "sendAttachment" }>, transfer: Transferable[]): boolean;
  /** Post to the current renderer (if any). */
  toRenderer(u: ViewUpdate): void;
}

/**
 * What the renderer is told when the shell's voice note failed after it was stored and even its
 * failed state could not be saved: the renderer's own text for a failed send (texts.ts
 * `sendErrorText`'s default; the renderer's modules are not shipped beside the shell's).
 */
export const VOICE_SEND_FAILED_TEXT = "Couldn't send. Try again.";
/**
 * How the strip shows a refusal before the core stored the voice note, per core code: "refused"
 * (Discard only) for one that would come again with the same clip, chat and reply; "failed"
 * (Discard, Send again) for one that may pass later. Every code is listed, so a new one must be
 * classified here (the compiler checks it).
 */
export const VOICE_REFUSAL: Readonly<Record<AttachmentSendError, "refused" | "failed">> = Object.freeze({
  "not-member": "refused",
  "admins-only": "refused",
  pending: "refused",
  ended: "refused",
  "too-large": "refused",
  "nothing to retry": "refused",
  "bad conversation id": "refused",
  "message body too long": "refused",
  "empty attachment": "refused",
  "bad reply target": "refused",
  "bad mention": "refused",
  "bad range": "refused",
  "bad voice note": "refused",
  "bad dimensions": "refused",
  // signal-web has no accept-safety-number action: a retry fails the same until a new message
  // from the contact brings its new key.
  "identity changed": "refused",
  cancelled: "failed",
  "upload in progress": "failed",
  "retry in progress": "failed",
  network: "failed",
  locked: "failed",
  "send failed": "failed",
});
/** Mic and strip Send clicks this soon after the button appeared are ignored (input protection). */
export const VOICE_INPUT_GUARD_MS = 500;
/** How often the strip's timer is redrawn while recording (levels redraw it too). */
const VOICE_TICK_MS = 250;

interface VoiceSession {
  convId: string;
  replyTo: string | undefined;
  rec: VoiceRecorder;
  view: StripView;
  /** The strip (the open dialog while the session lasts; its content is redrawn per phase). */
  el: HTMLDivElement;
  /** The finished clip (preview, limit, sending, failed), until it is sent or dropped (zero-filled). */
  result: VoiceResult | null;
  /** A stop is running: the strip's buttons wait for it. */
  busy: boolean;
  /** The core stored the voice note (attachmentSendStarted): the strip closes as sent. */
  sent: boolean;
  /** When the phase that shows Send began (its clicks are ignored for VOICE_INPUT_GUARD_MS). */
  sendFrom: number;
  tick: unknown;
  audio: HTMLAudioElement | null;
  url: string | null;
}

/** Zero-fill a buffer the shell holds (a detached one holds nothing). */
function wipe(b: ArrayBuffer): void {
  try {
    if (b.byteLength > 0) new Uint8Array(b).fill(0);
  } catch {
    // Detached: its bytes are gone already.
  }
}

export class VoiceController {
  readonly #h: VoiceHost;
  readonly #doc: Document;
  /** The renderer's latest free Send slot (voiceSlot show: true) and the reply it would quote. */
  #slot: { convId: string; replyTo?: string } | null = null;
  /** The chat whose voice note went to the worker and is not answered yet (R12). */
  #sending: string | null = null;
  /** The voice send was stored (attachmentSendStarted came). */
  #sendStarted = false;
  #mic: HTMLButtonElement | null = null;
  #micSupported = false;
  /** When the mic was (re)attached: its clicks are ignored for VOICE_INPUT_GUARD_MS. */
  #micFrom = 0;
  #s: VoiceSession | null = null;

  constructor(host: VoiceHost) {
    this.#h = host;
    this.#doc = host.doc;
    // Desktop's blur rule: switching apps stops the recording into the preview (a hidden tab too).
    this.#doc.addEventListener("visibilitychange", () => { if (this.#doc.visibilityState === "hidden") this.#away(); });
    this.#doc.defaultView?.addEventListener("blur", () => this.#away());
  }

  /**
   * The renderer's voiceSlot (never starts anything). An offer counts only on the chats screen
   * for a known chat; a take-back always counts.
   */
  slot(a: { convId: string; show: boolean; replyTo?: string }): void {
    if (!a.show) {
      if (this.#slot?.convId === a.convId) this.#slot = null;
      return;
    }
    if (this.#h.openChat() === null || !this.#h.known(a.convId)) return;
    this.#slot = a.replyTo === undefined ? { convId: a.convId } : { convId: a.convId, replyTo: a.replyTo };
  }

  /** The open chat changed or closed: its slot goes (the renderer offers the new one's). */
  chatChanged(): void {
    this.#slot = null;
  }

  /** The renderer is gone (a remount, a lock): its slot and the strip go with it. */
  resetRenderer(): void {
    this.drop();
    this.#slot = null;
    this.#mic?.remove();
  }

  /** The session ended (lock, unlink, reset, stop): nothing of it stays. */
  forget(): void {
    this.drop();
    this.#slot = null;
    this.#sending = null;
    this.#sendStarted = false;
  }

  /** The renderer may not cancel the shell's own voice upload. */
  ownsUpload(convId: string): boolean {
    return convId === this.#sending;
  }

  /**
   * A worker attachment-send event: true if it is the shell's own voice send's (then it is not
   * posted to the renderer, R12). Before the core stored it (no attachmentSendStarted), a failure
   * shows the error in the strip, with the clip kept for Discard, and for Send again unless the
   * refusal would come again (VOICE_REFUSAL); a failure the core could not save after that is
   * told to the renderer as a send error (fixed text).
   */
  workerEvent(e: Extract<WorkerEvent, { t: "attachmentSendStarted" | "attachmentProgress" | "attachmentSendDone" | "attachmentSendFailed" }>): boolean {
    if (e.convId !== this.#sending) return false;
    const s = this.#s;
    const waiting = s !== null && s.view.phase === "sending";
    if (e.t === "attachmentSendStarted" || e.t === "attachmentSendDone") {
      this.#sendStarted = true;
      if (waiting) {
        s.sent = true;
        this.#h.closeDialog();
      }
    }
    if (e.t === "attachmentSendDone" || e.t === "attachmentSendFailed") {
      const started = this.#sendStarted;
      this.#sending = null;
      this.#sendStarted = false;
      if (e.t === "attachmentSendFailed") {
        if (waiting && !started) this.#phase(s, VOICE_REFUSAL[e.error]);
        else if (e.notSaved) {
          this.#h.toRenderer({ t: "error", where: "send", code: "failed", message: VOICE_SEND_FAILED_TEXT });
        }
      }
    }
    return true;
  }

  /**
   * The worker failed (its error event): a voice note waiting in "sending" gets no answer now, so
   * the strip shows its error (OK closes it, the clip zero-filled). The send stays the shell's
   * (a late answer of it is still not posted to the renderer, R12). True: a voice note the core
   * has not stored was waiting (the shell then terminates the worker, so it never stores it).
   */
  workerFailed(): boolean {
    const s = this.#s;
    const waiting = this.#sending !== null && !this.#sendStarted;
    if (s !== null && s.view.phase === "sending") this.#phase(s, "error");
    return waiting;
  }

  /**
   * Show the mic at the renderer's free Send slot (R3: shell-side constants per layout): on the
   * chats screen, for the open chat only, while no shell dialog is open. While an attachment
   * send is in flight it waits (aria-disabled, R12).
   */
  refreshMic(): void {
    const s = this.#slot;
    const want = s !== null && s.convId === this.#h.openChat() && this.#h.known(s.convId) && !this.#h.dialogOpen() &&
      this.#s === null;
    if (!want) {
      this.#mic?.remove();
      return;
    }
    if (this.#mic === null) {
      this.#micSupported = this.#h.env?.supported() === true;
      const b = renderMicButton(this.#micSupported, this.#doc);
      b.addEventListener("click", (e) => { if (e.isTrusted === true) this.#start(); });
      this.#mic = b;
    }
    const mic = this.#mic;
    if (this.#micSupported) {
      if (this.#h.sendBusy()) mic.setAttribute("aria-disabled", "true");
      else mic.removeAttribute("aria-disabled");
    }
    placeMic(mic, this.#h.layout());
    if (!mic.isConnected) {
      this.#doc.body.appendChild(mic);
      this.#micFrom = this.#h.now();
    }
  }

  /** The shell closed `el` (closeDialog): if it is the strip, the session ends. */
  closed(el: HTMLElement): void {
    if (this.#s !== null && el === this.#s.el) this.#end();
  }

  /** Lock, unlink, reset, a remount or a stop: any recording or preview goes, nothing is sent. */
  drop(): void {
    const s = this.#s;
    if (s === null) return;
    if (this.#h.isDialog(s.el)) this.#h.closeDialog();
    else this.#end();
  }

  /** A trusted click on the mic: the strip opens and the recorder starts (inside the click). */
  #start(): void {
    const h = this.#h;
    const slot = this.#slot;
    const env = h.env;
    if (!env || !this.#micSupported || this.#s !== null || h.dialogOpen() || h.sendBusy() || slot === null ||
      slot.convId !== h.openChat() || !h.known(slot.convId)) return;
    // Input protection: a mic that just appeared (the renderer offered the slot under a click).
    if (h.now() - this.#micFrom < VOICE_INPUT_GUARD_MS) return;
    const view: StripView = { phase: "starting", elapsedMs: 0, peaks: [], levels: 0, playing: false, position: 0 };
    const session: VoiceSession = {
      convId: slot.convId, replyTo: slot.replyTo, view, el: this.#doc.createElement("div"), result: null, busy: false,
      sent: false, sendFrom: 0, tick: null, audio: null, url: null,
      rec: new VoiceRecorder(env, (p) => this.#peak(session, p), () => this.#stop(session, "limit"),
        () => this.#phase(session, "error")),
    };
    this.#s = session;
    // Synchronously, in this click: its AudioContext may run (autoplay=()).
    const started = session.rec.start();
    session.el = this.#strip(session);
    // A back is Cancel / Discard / OK, except while sending (the voice note already left).
    h.openDialog(session.el, () => session.view.phase === "sending");
    h.toRenderer({ t: "voiceState", state: "open", sent: false });
    this.#focus(session);
    void started.then((r) => {
      if (this.#s !== session) return; // cancelled meanwhile (the recorder released it all)
      // The tab was hidden during the permission prompt: nothing was recorded yet, so nothing
      // is kept, and the error says so (never a silent close).
      if (r === "recording" && this.#doc.visibilityState === "hidden") {
        session.rec.cancel();
        this.#phase(session, "error");
        return;
      }
      this.#phase(session, r);
      if (r === "recording") this.#arm(session);
    });
  }

  /** The strip's overlay (it stays the dialog; #phase redraws what is inside). */
  #strip(s: VoiceSession): HTMLDivElement {
    const el = renderStrip(s.view, this.#handlers(s), this.#doc);
    // Escape is Cancel / Discard / OK (Desktop's useEscapeHandling): the strip closes.
    el.addEventListener("keydown", (e) => {
      if ((e as KeyboardEvent).key !== "Escape" || e.isTrusted !== true || this.#s !== s) return;
      e.preventDefault();
      // While sending, nothing: the voice note already left (as Desktop, no cancel once sent).
      if (s.view.phase !== "sending") this.#h.closeDialog();
    });
    return el;
  }

  #focus(s: VoiceSession): void {
    const pick = {
      starting: ".voice-cancel", recording: ".voice-stop", preview: ".voice-play", limit: ".voice-send",
      sending: ".voice-box", failed: ".voice-send", refused: ".voice-discard", denied: ".voice-ok", error: ".voice-ok",
    }[s.view.phase];
    s.el.querySelector<HTMLElement>(pick)?.focus?.();
  }

  /** The strip's controls (voice-strip.ts calls them for trusted clicks only). */
  #handlers(s: VoiceSession): StripHandlers {
    const close = (): void => { if (this.#s === s) this.#h.closeDialog(); };
    return {
      cancel: close,
      discard: close,
      ok: close,
      stop: () => this.#stop(s, "preview"),
      send: () => {
        // Input protection: Send sits where the mic was; not in the moment it appears.
        if (this.#h.now() - s.sendFrom < VOICE_INPUT_GUARD_MS) return;
        if (s.view.phase === "recording") this.#stop(s, "send");
        else if (s.view.phase === "preview" || s.view.phase === "limit" || s.view.phase === "failed") this.#send(s);
      },
      play: () => this.#play(s),
      pause: () => { s.audio?.pause?.(); },
    };
  }

  /** Redraw the strip for `phase`, in place (the overlay stays the dialog). */
  #phase(s: VoiceSession, phase: StripPhase): void {
    if (this.#s !== s || !this.#h.isDialog(s.el) || s.view.phase === phase) return;
    if (phase !== "recording") this.#clearTick(s);
    if (phase !== "preview") this.#stopPreview(s);
    s.view = { ...s.view, phase };
    s.busy = false;
    if (phase === "recording" || phase === "preview" || phase === "limit" || phase === "failed") s.sendFrom = this.#h.now();
    const next = renderStrip(s.view, this.#handlers(s), this.#doc);
    s.el.dataset.phase = phase;
    s.el.replaceChildren(...Array.from(next.childNodes));
    this.#focus(s);
  }

  #peak(s: VoiceSession, p: number): void {
    if (this.#s !== s || s.view.phase !== "recording") return;
    const peaks = [...s.view.peaks, p];
    if (peaks.length > MAX_PEAKS) peaks.splice(0, peaks.length - MAX_PEAKS);
    s.view = { ...s.view, peaks, levels: s.view.levels + 1, elapsedMs: s.rec.elapsedMs() };
    updateStrip(s.el, s.view, this.#doc);
  }

  #arm(s: VoiceSession): void {
    const env = this.#h.env;
    if (!env) return;
    s.tick = env.setTimer(() => {
      s.tick = null;
      if (this.#s !== s || s.view.phase !== "recording") return;
      s.view = { ...s.view, elapsedMs: s.rec.elapsedMs() };
      updateStrip(s.el, s.view, this.#doc);
      this.#arm(s);
    }, VOICE_TICK_MS);
  }

  #clearTick(s: VoiceSession): void {
    if (s.tick !== null) this.#h.env?.clearTimer(s.tick);
    s.tick = null;
  }

  #away(): void {
    if (this.#s !== null) this.#stop(this.#s, "preview");
  }

  /**
   * Stop recording, then `next`: the preview (Stop, a hidden tab, a window blur), the hour's
   * notice (the recorder stopped itself) or the send (Send while recording). A stop that gives
   * nothing (the worklet failed or did not answer) shows the error: it never ends silently.
   */
  #stop(s: VoiceSession, next: "preview" | "limit" | "send"): void {
    if (this.#s !== s || s.view.phase !== "recording" || s.busy) return;
    s.busy = true;
    this.#clearTick(s);
    const done = s.rec.stop();
    s.view = { ...s.view, elapsedMs: s.rec.elapsedMs() };
    updateStrip(s.el, s.view, this.#doc);
    void done.then((res) => {
      // Cancelled meanwhile: the recorder zero-filled it (cancel), nothing more to do.
      if (this.#s !== s) return;
      s.busy = false;
      if (res === null) {
        this.#phase(s, "error");
        return;
      }
      s.result = res;
      s.view = { ...s.view, elapsedMs: res.durationS * 1000, position: 0, playing: false };
      if (next === "send") this.#send(s);
      else this.#phase(s, next);
    });
  }

  /**
   * Send the clip as a voice note (Desktop's format; the core sniffs and flags it), through the
   * same gates as any send: a known chat, one send at a time, a reply this chat showed. A copy
   * moves to the worker; the clip stays here (the strip shows "sending") until the core stored
   * the message, so a refusal before that can be sent again or discarded. Anything the shell
   * refuses shows the error, the clip kept the same way.
   */
  #send(s: VoiceSession): void {
    const h = this.#h;
    const res = s.result;
    if (this.#s !== s || res === null || s.busy) return;
    this.#stopPreview(s);
    const meta = { waveform: [...res.waveform], durationS: res.durationS };
    // A refusal that would come again (an unknown chat, a reply it never showed, bad metadata):
    // Discard only. One that may pass later (a send in flight): Send again too.
    if (!h.known(s.convId) || !h.replyOk(s.convId, s.replyTo) || !isVoiceMeta(meta)) {
      this.#phase(s, "refused");
      return;
    }
    if (h.openChat() === null || h.sendBusy()) {
      this.#phase(s, "failed");
      return;
    }
    const bytes = res.bytes.slice(0);
    const cmd: Extract<ShellCommand, { t: "sendAttachment" }> = {
      t: "sendAttachment", convId: s.convId, bytes, fileName: null, width: 0, height: 0, caption: null,
      retryOf: null, voice: meta,
    };
    if (s.replyTo !== undefined) cmd.replyTo = s.replyTo;
    if (!h.post(cmd, [bytes])) {
      wipe(bytes); // not moved: this copy does not stay here
      this.#phase(s, "failed");
      return;
    }
    this.#sending = s.convId;
    this.#sendStarted = false;
    this.#phase(s, "sending");
  }

  /** The preview plays in the shell (R5) from a blob: URL of the clip, made on the first Play. */
  #play(s: VoiceSession): void {
    if (this.#s !== s || s.view.phase !== "preview" || s.result === null) return;
    let a = s.audio;
    if (a === null) {
      const url = this.#h.objectUrls.create(new Blob([s.result.bytes], { type: "audio/mpeg" }));
      s.url = url;
      const el = this.#doc.createElement("audio");
      const show = (playing: boolean, position: number): void => {
        if (this.#s !== s || s.audio !== el) return;
        s.view = { ...s.view, playing, position };
        updateStrip(s.el, s.view, this.#doc);
      };
      el.addEventListener("timeupdate", () => show(s.view.playing, el.currentTime || 0));
      el.addEventListener("pause", () => show(false, el.currentTime || 0));
      el.addEventListener("ended", () => show(false, 0));
      el.setAttribute("src", url);
      s.audio = el;
      a = el;
    }
    s.view = { ...s.view, playing: true };
    updateStrip(s.el, s.view, this.#doc);
    const audio = a;
    const stopped = (): void => {
      if (this.#s === s && s.audio === audio) {
        s.view = { ...s.view, playing: false };
        updateStrip(s.el, s.view, this.#doc);
      }
    };
    try {
      void Promise.resolve(audio.play?.()).catch(stopped);
    } catch {
      stopped();
    }
  }

  /** The preview's audio stops, lets go of its media, and its blob: URL is revoked. */
  #stopPreview(s: VoiceSession): void {
    const a = s.audio;
    s.audio = null;
    if (a) {
      a.pause?.();
      a.removeAttribute("src");
      a.load?.();
    }
    if (s.url !== null) this.#h.objectUrls.revoke(s.url);
    s.url = null;
  }

  /**
   * The strip closed: the recorder stops, the clip is zero-filled, the preview's URL revoked,
   * and the renderer told (sent: the core stored the voice note, so its reply is done).
   */
  #end(): void {
    const s = this.#s;
    if (s === null) return;
    this.#s = null;
    this.#clearTick(s);
    this.#stopPreview(s);
    s.rec.cancel(); // stops what still runs and zero-fills its last result (the clip)
    if (s.result) wipe(s.result.bytes);
    s.result = null;
    this.#h.toRenderer({ t: "voiceState", state: "idle", sent: s.sent });
  }
}
