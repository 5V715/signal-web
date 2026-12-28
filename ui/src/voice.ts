// SPDX-License-Identifier: AGPL-3.0-only
// Voice notes: recording and encoding (shell only; the renderer never touches the microphone).
// Desktop's AudioRecorder (ts/services/audioRecorder.dom.ts): the microphone feeds an
// AudioWorklet (voice-worklet.ts) that encodes MP3 with Desktop's own LAME build, a level every
// 100 ms and Desktop's waveform. Everything stays in memory: the encoded chunks are zero-filled
// once joined, and a cancelled recording's bytes are zero-filled. No DOM here; the browser APIs
// come in through VoiceEnv (browserVoiceEnv is the real one).

import { scriptUrl } from "./script-url.js";

/** Desktop's one-hour limit (`CompositionRecording.dom.tsx` L73-104, `DurationInSeconds.HOUR`). */
export const VOICE_MAX_MS = 3_600_000;
/** A live level every 100 ms (`mp3Encoder.std.ts` L17). */
export const PEAK_EVERY_S = 0.1;
/** The levels the strip keeps (`audioRecorder.preload.ts` L25). */
export const MAX_PEAKS = 400;
/** `audioWaveform` is at most 100 bytes (`waveformBuilder.std.ts` L5). */
export const MAX_WAVEFORM = 100;
/** LAME VBR quality and maximum bitrate in kbps (`mp3Encoder.std.ts` L13-14). */
export const LAME_Q = 7;
export const LAME_MAX_KBPS = 90;
/** The worklet's processor name (voice-worklet.ts registers it). */
export const WORKLET_NAME = "signal-web-mp3";

const HALF_WAVEFORM = MAX_WAVEFORM >>> 1;
const NOISE_BED_DB = -60;

/**
 * A mean square as a level 0 (silence) … 255 (full scale): Desktop's `toPeak`
 * (`waveformBuilder.std.ts` L79-86), dB above a -60 dB noise bed.
 */
export function toPeak(meanSquare: number): number {
  const val = Math.max(0, 10 * Math.log10(meanSquare) - NOISE_BED_DB) / -NOISE_BED_DB;
  return Math.round(val * 255);
}

/**
 * Desktop's `WaveformBuilder` (`waveformBuilder.std.ts` L10-77): the mean square of every
 * bucket of samples, at most 100 buckets. When they are full, pairs are averaged into the
 * first half and each bucket takes twice as many samples from then on.
 */
export class WaveformBuilder {
  readonly #waveform = new Float64Array(MAX_WAVEFORM);
  readonly #secondHalf = this.#waveform.subarray(HALF_WAVEFORM);
  #length = 0;
  #shift = 0;

  push(sample: number): void {
    let index = this.#length >>> this.#shift;
    if (index >= MAX_WAVEFORM) {
      for (let i = 0; i < HALF_WAVEFORM; i += 1) {
        this.#waveform[i] = ((this.#waveform[i * 2] ?? 0) + (this.#waveform[i * 2 + 1] ?? 0)) / 2;
      }
      this.#secondHalf.fill(0);
      this.#shift += 1;
      index = HALF_WAVEFORM;
    }
    this.#waveform[index] = (this.#waveform[index] ?? 0) + sample ** 2 / (1 << this.#shift);
    this.#length += 1;
  }

  collect(): number[] {
    let length = this.#length >>> this.#shift;
    // The last bucket, if incomplete, is the mean of the samples it has.
    const lastSamples = this.#length % (1 << this.#shift);
    if (lastSamples !== 0) {
      this.#waveform[length] = ((this.#waveform[length] ?? 0) * (1 << this.#shift)) / lastSamples;
      length += 1;
    }
    const out = new Array<number>(length);
    for (let i = 0; i < length; i += 1) out[i] = toPeak(this.#waveform[i] ?? 0);
    return out;
  }
}

/** A finished recording: MP3 bytes with the LAME tag, Desktop's waveform, the sample duration. */
export interface VoiceResult { bytes: ArrayBuffer; waveform: number[]; durationS: number }

/** The browser APIs the recorder uses (the top window's; tests inject fakes). */
export interface VoiceEnv {
  /** Whether recording can be offered at all (R2). */
  supported(): boolean;
  getUserMedia(): Promise<MediaStream>;
  newContext(): AudioContext;
  /** `new AudioWorkletNode(ctx, name, options)`. */
  newNode(ctx: AudioContext, name: string, options: AudioWorkletNodeOptions): AudioWorkletNode;
  /** The encoder worklet's URL (the trusted `./voice-worklet.js` only). */
  workletUrl(): string;
  /** Monotonic ms clock. */
  now(): number;
  /** A one-shot timer (setTimeout) and its cancel. */
  setTimer(fn: () => void, ms: number): unknown;
  clearTimer(handle: unknown): void;
}

interface VoiceWindow {
  isSecureContext: boolean;
  navigator: { mediaDevices?: { getUserMedia?: (c: MediaStreamConstraints) => Promise<MediaStream> } };
  AudioContext?: typeof AudioContext;
  AudioWorkletNode?: typeof AudioWorkletNode;
  performance: { now(): number };
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}

/** The real VoiceEnv of a (top) window, with Desktop's input constraints. */
export function browserVoiceEnv(win: Window): VoiceEnv {
  const w = win as unknown as VoiceWindow;
  return {
    supported: () => w.isSecureContext === true && typeof w.navigator.mediaDevices?.getUserMedia === "function" &&
      typeof w.AudioWorkletNode === "function" && typeof w.AudioContext === "function",
    // Desktop's constraints (`audioRecorder.dom.ts` L114-118): mono if the device can.
    getUserMedia: () => w.navigator.mediaDevices!.getUserMedia!({ audio: { channelCount: { ideal: 1 } } }),
    // No options: the device's sample rate, as Desktop (`audioRecorder.dom.ts` L21).
    newContext: () => new w.AudioContext!(),
    newNode: (ctx, name, options) => new w.AudioWorkletNode!(ctx, name, options),
    workletUrl: () => scriptUrl("./voice-worklet.js"),
    now: () => w.performance.now(),
    setTimer: (fn, ms) => w.setTimeout(fn, ms),
    clearTimer: (h) => w.clearTimeout(h),
  };
}

type State = "idle" | "starting" | "recording" | "stopping";

/** A "complete" from a cancelled recording that may still arrive: zero-filled, for this long. */
const DRAIN_MS = 1000;
/** How long `stop()` waits for the worklet's "complete" before it gives up (null). */
export const STOP_WAIT_MS = 3000;

const isBytes = (v: unknown): v is Uint8Array => v instanceof Uint8Array;
const isLevel = (v: unknown): v is number => Number.isInteger(v) && (v as number) >= 0 && (v as number) <= 255;
const wipe = (b: Uint8Array | ArrayBuffer): void => {
  // A buffer transferred away (to the worker) is detached: nothing is left here to fill.
  if (b.byteLength > 0) (b instanceof Uint8Array ? b : new Uint8Array(b)).fill(0);
};
/** Zero-fills whatever bytes a worklet message carries. */
function wipeMessage(m: unknown): void {
  if (typeof m !== "object" || m === null) return;
  for (const v of Object.values(m)) if (isBytes(v)) wipe(v);
}

/**
 * One voice recording at a time: `start` → `stop` (or `cancel`), then again. Calls out of
 * order change nothing (`start` then resolves "error", `stop` the last result or null), except
 * `stop` during `start`, which is `cancel`.
 * Messages from the worklet are checked (Desktop's shapes and ranges); anything else is a
 * failure, as is the worklet's `processorerror`.
 */
export class VoiceRecorder {
  readonly #env: VoiceEnv;
  readonly #onPeak: (p: number) => void;
  readonly #onLimit: () => void;
  readonly #onError: () => void;
  #state: State = "idle";
  /** Bumped by every start, cancel and failure: callbacks of an older attempt do nothing. */
  #gen = 0;
  #ctx: AudioContext | null = null;
  #node: AudioWorkletNode | null = null;
  #stream: MediaStream | null = null;
  #source: MediaStreamAudioSourceNode | null = null;
  #chunks: Uint8Array[] = [];
  #startedAt = 0;
  #elapsed = 0;
  #limitTimer: unknown = null;
  #stopTimer: unknown = null;
  #result: Promise<VoiceResult | null> | null = null;
  #resolve: ((r: VoiceResult | null) => void) | null = null;
  #last: VoiceResult | null = null;

  /**
   * `onError`: a recording that had started ended by a failure (the worklet failed or sent
   * something malformed). Everything is released then; a pending or later `stop()` gives null.
   */
  constructor(env: VoiceEnv, onPeak: (p: number) => void, onLimit: () => void, onError: () => void = () => {}) {
    this.#env = env;
    this.#onPeak = onPeak;
    this.#onLimit = onLimit;
    this.#onError = onError;
  }

  /**
   * Opens the microphone (the permission prompt, if any, comes now) and starts encoding.
   * "denied": permission refused (`NotAllowedError`, `SecurityError`); "error": anything else
   * (busy or missing device, the worklet failed, a cancel meanwhile). Either way nothing is
   * left running. The previous result, if any, is zero-filled.
   */
  start(): Promise<"recording" | "denied" | "error"> {
    if (this.#state !== "idle") return Promise.resolve("error");
    const gen = ++this.#gen;
    this.#state = "starting";
    this.#result = null;
    if (this.#last) wipe(this.#last.bytes);
    this.#last = null;
    this.#elapsed = 0;
    // Made synchronously, inside the click that starts it, so it may run (autoplay=()).
    try {
      this.#ctx = this.#env.newContext();
    } catch {
      this.#state = "idle";
      return Promise.resolve("error");
    }
    return this.#open(this.#ctx, gen);
  }

  async #open(ctx: AudioContext, gen: number): Promise<"recording" | "denied" | "error"> {
    let stream: MediaStream | null = null;
    // After every await: a cancel or a failure meanwhile has released this attempt (its
    // context is closed); whatever came since is released here (the finally below).
    const stale = () => gen !== this.#gen || this.#state !== "starting";
    try {
      await ctx.audioWorklet.addModule(this.#env.workletUrl());
      if (stale()) return "error";
      const node = this.#env.newNode(ctx, WORKLET_NAME, { numberOfInputs: 1, numberOfOutputs: 0 });
      this.#node = node;
      node.port.onmessage = (e: MessageEvent) => this.#message(gen, e.data);
      node.onprocessorerror = () => { if (gen === this.#gen) this.#fail(); };
      stream = await this.#env.getUserMedia();
      if (stale()) return "error";
      this.#stream = stream;
      const source = ctx.createMediaStreamSource(stream);
      this.#source = source;
      source.connect(node);
      this.#startedAt = this.#env.now();
      this.#state = "recording";
      this.#armLimit(gen, VOICE_MAX_MS);
      return "recording";
    } catch (e) {
      if (!stale()) this.#fail();
      const name = (e as { name?: unknown } | null)?.name;
      return name === "NotAllowedError" || name === "SecurityError" ? "denied" : "error";
    } finally {
      // A stream that came after a cancel or failure (or that could not be used) is released at once.
      if (stream && this.#stream !== stream) stopTracks(stream);
      if (gen !== this.#gen || this.#state === "idle") {
        if (this.#ctx === ctx) this.#release();
      }
    }
  }

  /** The hour by the clock too, so a suspended context (no worklet messages) still stops. */
  #armLimit(gen: number, ms: number): void {
    this.#limitTimer = this.#env.setTimer(() => {
      this.#limitTimer = null;
      if (gen !== this.#gen || this.#state !== "recording") return;
      const left = VOICE_MAX_MS - this.elapsedMs();
      if (left > 0) this.#armLimit(gen, left);
      else this.#limit();
    }, ms);
  }

  #limit(): void {
    void this.stop();
    this.#onLimit();
  }

  #message(gen: number, m: unknown): void {
    if (gen !== this.#gen) { wipeMessage(m); return; }
    const t = (m as { type?: unknown } | null)?.type;
    if (t === "chunk" && isBytes((m as { chunk: unknown }).chunk)) {
      const chunk = (m as { chunk: Uint8Array }).chunk;
      if (this.#state === "recording" || this.#state === "stopping") this.#chunks.push(chunk);
      else wipe(chunk);
    } else if (t === "peak" && isLevel((m as { peak: unknown }).peak)) {
      if (this.#state === "recording") this.#onPeak((m as { peak: number }).peak);
    } else if (t === "complete" && this.#state === "stopping") {
      this.#complete(m as Record<string, unknown>);
      return;
    } else {
      wipeMessage(m);
      this.#fail();
      return;
    }
    if (this.#state === "recording" && this.elapsedMs() >= VOICE_MAX_MS) this.#limit();
  }

  #complete(m: Record<string, unknown>): void {
    const { lametagFrame, finalFrame, waveform, durationS } = m;
    const parts = [...this.#chunks, ...(isBytes(finalFrame) ? [finalFrame] : [])];
    this.#chunks = [];
    const total = parts.reduce((n, p) => n + p.length, 0);
    let result: VoiceResult | null = null;
    if (isBytes(lametagFrame) && isBytes(finalFrame) && lametagFrame.length <= total &&
      Array.isArray(waveform) && waveform.length <= MAX_WAVEFORM && waveform.every(isLevel) &&
      typeof durationS === "number" && Number.isFinite(durationS) && durationS >= 0) {
      const bytes = new Uint8Array(total);
      let at = 0;
      for (const p of parts) { bytes.set(p, at); at += p.length; }
      // The LAME tag frame (full duration, for VBR) over the placeholder first frame.
      bytes.set(lametagFrame);
      result = { bytes: bytes.buffer, waveform: [...waveform as number[]], durationS };
    }
    for (const p of parts) wipe(p);
    wipeMessage(m);
    this.#last = result;
    this.#release();
    this.#settle(result);
  }

  /**
   * Stops the microphone at once and resolves with the recording once the encoder has
   * flushed (null if there is none, or if the worklet does not answer within STOP_WAIT_MS).
   * While stopping, and afterwards until the next start or cancel, it gives the same result.
   * During `start` (the permission prompt) it is `cancel()`: no recording starts.
   */
  stop(): Promise<VoiceResult | null> {
    if (this.#state === "starting") {
      this.cancel();
      return Promise.resolve(null);
    }
    if (this.#state !== "recording") return this.#result ?? Promise.resolve(null);
    const gen = this.#gen;
    this.#state = "stopping";
    this.#elapsed = this.#env.now() - this.#startedAt;
    this.#clearLimit();
    this.#result = new Promise((res) => { this.#resolve = res; });
    // A worklet that never answers (hung, or its context suspended) ends as a failure.
    this.#stopTimer = this.#env.setTimer(() => {
      this.#stopTimer = null;
      if (gen === this.#gen && this.#state === "stopping") this.#fail();
    }, STOP_WAIT_MS);
    this.#node?.port.postMessage({ type: "stop" });
    if (this.#stream) stopTracks(this.#stream);
    this.#source?.disconnect();
    return this.#result;
  }

  /** Stops everything and zero-fills what was recorded, and the last result if any. */
  cancel(): void {
    if (this.#state === "idle" && !this.#last) return;
    // The worklet may have posted its "complete" already: zero-fill it when it lands.
    const drain = this.#state === "stopping";
    this.#gen++;
    for (const c of this.#chunks) wipe(c);
    this.#chunks = [];
    if (this.#last) wipe(this.#last.bytes);
    this.#last = null;
    this.#release(drain);
    this.#settle(null);
    this.#result = null;
    this.#elapsed = 0;
  }

  /** The time recorded so far (frozen once stopped). */
  elapsedMs(): number {
    return this.#state === "recording" ? this.#env.now() - this.#startedAt : this.#elapsed;
  }

  /**
   * Something failed: nothing is kept, nothing runs; a started recording reports it. While
   * stopping, the port drains (a "complete" in flight is zero-filled) and `stop()` gives null.
   */
  #fail(): void {
    const wasRecording = this.#state === "recording";
    const drain = this.#state === "stopping";
    this.#gen++;
    for (const c of this.#chunks) wipe(c);
    this.#chunks = [];
    this.#release(drain);
    this.#settle(null);
    this.#result = null;
    this.#elapsed = 0;
    if (wasRecording) this.#onError();
  }

  #clearLimit(): void {
    if (this.#limitTimer !== null) this.#env.clearTimer(this.#limitTimer);
    this.#limitTimer = null;
  }

  #clearStopWait(): void {
    if (this.#stopTimer !== null) this.#env.clearTimer(this.#stopTimer);
    this.#stopTimer = null;
  }

  /**
   * Releases the microphone, the worklet and the context; the state is idle afterwards.
   * `drain`: the node's port stays open a moment to zero-fill a "complete" in flight.
   */
  #release(drain = false): void {
    this.#clearLimit();
    this.#clearStopWait();
    if (this.#stream) stopTracks(this.#stream);
    this.#stream = null;
    this.#source?.disconnect();
    this.#source = null;
    const node = this.#node;
    this.#node = null;
    if (node) {
      node.onprocessorerror = null;
      node.disconnect();
      if (drain) {
        const timer = this.#env.setTimer(() => node.port.close(), DRAIN_MS);
        node.port.onmessage = (e: MessageEvent) => {
          wipeMessage(e.data);
          if ((e.data as { type?: unknown } | null)?.type === "complete") {
            this.#env.clearTimer(timer);
            node.port.close();
          }
        };
      } else {
        node.port.onmessage = null;
        node.port.close();
      }
    }
    const ctx = this.#ctx;
    this.#ctx = null;
    if (ctx) void ctx.close().catch(() => {});
    this.#state = "idle";
  }

  #settle(r: VoiceResult | null): void {
    const resolve = this.#resolve;
    this.#resolve = null;
    resolve?.(r);
  }
}

function stopTracks(stream: MediaStream): void {
  for (const t of stream.getTracks()) t.stop();
}
