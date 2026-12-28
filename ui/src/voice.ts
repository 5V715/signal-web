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
  /** The encoder worklet's URL (the trusted `./voice-worklet.js` only). */
  workletUrl(): string;
  /** Monotonic ms clock. */
  now(): number;
}

interface VoiceWindow {
  isSecureContext: boolean;
  navigator: { mediaDevices?: { getUserMedia?: (c: MediaStreamConstraints) => Promise<MediaStream> } };
  AudioContext?: typeof AudioContext;
  AudioWorkletNode?: unknown;
  performance: { now(): number };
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
    workletUrl: () => scriptUrl("./voice-worklet.js"),
    now: () => w.performance.now(),
  };
}

/** What the worklet posts (voice-worklet.ts). */
type WorkletMessage =
  | { type: "chunk"; chunk: Uint8Array }
  | { type: "peak"; peak: number }
  | { type: "complete"; lametagFrame: Uint8Array; finalFrame: Uint8Array; waveform: number[]; durationS: number };

type State = "idle" | "starting" | "recording" | "stopping";

const isBytes = (v: unknown): v is Uint8Array => v instanceof Uint8Array;
const wipe = (b: Uint8Array | ArrayBuffer): void => {
  // A buffer transferred away (to the worker) is detached: nothing is left here to fill.
  if (b.byteLength > 0) (b instanceof Uint8Array ? b : new Uint8Array(b)).fill(0);
};

/**
 * One voice recording at a time: `start` → `stop` (or `cancel`), then again. Calls out of
 * order change nothing (`start` then resolves "error", `stop` the last result or null).
 */
export class VoiceRecorder {
  readonly #env: VoiceEnv;
  readonly #onPeak: (p: number) => void;
  readonly #onLimit: () => void;
  #state: State = "idle";
  /** Bumped by every start and cancel: callbacks of an older recording do nothing. */
  #gen = 0;
  #ctx: AudioContext | null = null;
  #node: AudioWorkletNode | null = null;
  #stream: MediaStream | null = null;
  #source: MediaStreamAudioSourceNode | null = null;
  #chunks: Uint8Array[] = [];
  #startedAt = 0;
  #elapsed = 0;
  #result: Promise<VoiceResult | null> | null = null;
  #resolve: ((r: VoiceResult | null) => void) | null = null;
  #last: VoiceResult | null = null;

  constructor(env: VoiceEnv, onPeak: (p: number) => void, onLimit: () => void) {
    this.#env = env;
    this.#onPeak = onPeak;
    this.#onLimit = onLimit;
  }

  /**
   * Opens the microphone (the permission prompt, if any, comes now) and starts encoding.
   * "denied": permission refused (`NotAllowedError`, `SecurityError`); "error": anything else
   * (busy or missing device, the worklet failed). Either way nothing is left running.
   */
  start(): Promise<"recording" | "denied" | "error"> {
    if (this.#state !== "idle") return Promise.resolve("error");
    const gen = ++this.#gen;
    this.#state = "starting";
    this.#result = null;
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
    try {
      await ctx.audioWorklet.addModule(this.#env.workletUrl());
      if (gen !== this.#gen) return "error";
      const node = new AudioWorkletNode(ctx, WORKLET_NAME, { numberOfInputs: 1, numberOfOutputs: 0 });
      this.#node = node;
      node.port.onmessage = (e: MessageEvent) => this.#message(gen, e.data as WorkletMessage);
      node.onprocessorerror = () => { if (gen === this.#gen) this.#fail(); };
      stream = await this.#env.getUserMedia();
      if (gen !== this.#gen) return "error";
      this.#stream = stream;
      const source = ctx.createMediaStreamSource(stream);
      this.#source = source;
      source.connect(node);
      this.#startedAt = this.#env.now();
      this.#state = "recording";
      return "recording";
    } catch (e) {
      if (gen === this.#gen) this.#fail();
      const name = (e as { name?: unknown } | null)?.name;
      return name === "NotAllowedError" || name === "SecurityError" ? "denied" : "error";
    } finally {
      // A stream that came after a cancel (or that could not be used) is released at once.
      if (stream && this.#stream !== stream) stopTracks(stream);
    }
  }

  #message(gen: number, m: WorkletMessage): void {
    if (gen !== this.#gen || typeof m !== "object" || m === null) return;
    if (m.type === "chunk" && isBytes(m.chunk)) {
      if (this.#state === "recording" || this.#state === "stopping") this.#chunks.push(m.chunk);
    } else if (m.type === "peak" && typeof m.peak === "number") {
      if (this.#state === "recording") this.#onPeak(m.peak);
    } else if (m.type === "complete" && this.#state === "stopping") {
      this.#complete(m);
      return;
    }
    if (this.#state === "recording" && this.elapsedMs() >= VOICE_MAX_MS) {
      void this.stop();
      this.#onLimit();
    }
  }

  #complete(m: Extract<WorkletMessage, { type: "complete" }>): void {
    const { lametagFrame, finalFrame, waveform, durationS } = m;
    const parts = [...this.#chunks, ...(isBytes(finalFrame) ? [finalFrame] : [])];
    this.#chunks = [];
    const total = parts.reduce((n, p) => n + p.length, 0);
    let result: VoiceResult | null = null;
    if (isBytes(lametagFrame) && lametagFrame.length <= total && Array.isArray(waveform) &&
      typeof durationS === "number" && Number.isFinite(durationS)) {
      const bytes = new Uint8Array(total);
      let at = 0;
      for (const p of parts) { bytes.set(p, at); at += p.length; }
      // The LAME tag frame (full duration, for VBR) over the placeholder first frame.
      bytes.set(lametagFrame);
      result = { bytes: bytes.buffer, waveform: waveform.slice(0, MAX_WAVEFORM), durationS };
    }
    for (const p of parts) wipe(p);
    if (isBytes(lametagFrame)) wipe(lametagFrame);
    this.#last = result;
    this.#release();
    this.#settle(result);
  }

  /**
   * Stops the microphone at once and resolves with the recording once the encoder has
   * flushed (null if there is none). While stopping, and afterwards until the next start or
   * cancel, it gives the same result.
   */
  stop(): Promise<VoiceResult | null> {
    if (this.#state !== "recording") return this.#result ?? Promise.resolve(null);
    this.#state = "stopping";
    this.#elapsed = this.#env.now() - this.#startedAt;
    this.#result = new Promise((res) => { this.#resolve = res; });
    this.#node?.port.postMessage({ type: "stop" });
    if (this.#stream) stopTracks(this.#stream);
    this.#source?.disconnect();
    return this.#result;
  }

  /** Stops everything and zero-fills what was recorded, and the last result if any. */
  cancel(): void {
    if (this.#state === "idle" && !this.#last) return;
    this.#gen++;
    for (const c of this.#chunks) wipe(c);
    this.#chunks = [];
    if (this.#last) wipe(this.#last.bytes);
    this.#last = null;
    this.#release();
    this.#settle(null);
    this.#result = null;
    this.#elapsed = 0;
  }

  /** The time recorded so far (frozen once stopped). */
  elapsedMs(): number {
    return this.#state === "recording" ? this.#env.now() - this.#startedAt : this.#elapsed;
  }

  /** Something failed: nothing is kept, nothing runs. */
  #fail(): void {
    for (const c of this.#chunks) wipe(c);
    this.#chunks = [];
    this.#release();
    this.#settle(null);
    this.#result = null;
    this.#elapsed = 0;
  }

  /** Releases the microphone, the worklet and the context; the state is idle afterwards. */
  #release(): void {
    if (this.#stream) stopTracks(this.#stream);
    this.#stream = null;
    this.#source?.disconnect();
    this.#source = null;
    if (this.#node) {
      this.#node.port.onmessage = null;
      this.#node.onprocessorerror = null;
      this.#node.port.close();
      this.#node.disconnect();
    }
    this.#node = null;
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
