// SPDX-License-Identifier: AGPL-3.0-only
// The MP3 encoder AudioWorklet (loaded by the shell only, through scriptUrl): Desktop's
// ts/workers/mp3Encoder.std.ts with Desktop's own LAME build (web/vendor/lame, unmodified).
// It runs in the AudioWorkletGlobalScope, so it imports only the vendored encoder; the
// constants and Desktop's waveform algorithm are voice.ts's, repeated here (test
// the_worklet_encodes_desktops_mp3_and_the_shells_waveform checks they agree).
// Port messages: in { type: "stop" }; out "chunk", "peak", "complete" (voice.ts WorkletMessage).

import { Encoder } from "./vendor/lame/index.mjs";

// The few AudioWorkletGlobalScope names used here (the DOM lib does not declare them).
declare class AudioWorkletProcessor {
  readonly port: MessagePort;
  constructor();
}
declare function registerProcessor(name: string, ctor: new () => AudioWorkletProcessor): void;
declare const sampleRate: number;

/** = voice.ts WORKLET_NAME, LAME_Q, LAME_MAX_KBPS, PEAK_EVERY_S, MAX_WAVEFORM. */
const WORKLET_NAME = "signal-web-mp3";
const LAME_Q = 7;
const LAME_MAX_KBPS = 90;
const PEAK_EVERY_S = 0.1;
const MAX_WAVEFORM = 100;

const HALF_WAVEFORM = MAX_WAVEFORM >>> 1;
const NOISE_BED_DB = -60;
const PEAK_EVERY = Math.round(sampleRate * PEAK_EVERY_S);

/** = voice.ts toPeak (Desktop's `waveformBuilder.std.ts` L79-86). */
function toPeak(meanSquare: number): number {
  const val = Math.max(0, 10 * Math.log10(meanSquare) - NOISE_BED_DB) / -NOISE_BED_DB;
  return Math.round(val * 255);
}

/** = voice.ts WaveformBuilder (Desktop's `waveformBuilder.std.ts` L10-77). */
class WaveformBuilder {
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

class Mp3Encoder extends AudioWorkletProcessor {
  readonly #encoder = new Encoder({ q: LAME_Q, sampleRate, bitRate: LAME_MAX_KBPS });
  readonly #waveform = new WaveformBuilder();
  #stopped = false;
  #peakSquares = 0;
  #peakSamples = 0;
  #totalSamples = 0;

  constructor() {
    super();
    this.port.onmessage = (e: MessageEvent) => {
      // Only "stop", once (Desktop throws otherwise; here it changes nothing).
      if ((e.data as { type?: unknown } | null)?.type !== "stop" || this.#stopped) return;
      this.#stopped = true;
      const finalFrame = new Uint8Array(this.#encoder.flush());
      const lametagFrame = new Uint8Array(this.#encoder.getLametagFrame());
      this.port.postMessage({
        type: "complete",
        lametagFrame,
        finalFrame,
        waveform: this.#waveform.collect(),
        durationS: this.#totalSamples / sampleRate,
      }, [lametagFrame.buffer, finalFrame.buffer]);
    };
  }

  process(inputs: Float32Array[][]): boolean {
    if (this.#stopped) return false;
    const [input] = inputs;
    if (input === undefined) throw new Error(`Invalid input count: ${inputs.length}`);
    // Desktop's first channel only (the input is asked mono).
    const [channel] = input;
    if (channel === undefined) return true;
    for (const sample of channel) {
      this.#totalSamples += 1;
      this.#streamPeaks(sample);
      this.#waveform.push(sample);
    }
    const shared = this.#encoder.encode(channel);
    if (shared.length === 0) return true;
    // The encoder's output lives in its own memory: post a copy.
    const chunk = new Uint8Array(shared);
    this.port.postMessage({ type: "chunk", chunk }, [chunk.buffer]);
    return true;
  }

  /** A level every PEAK_EVERY samples: the mean square as toPeak. */
  #streamPeaks(sample: number): void {
    this.#peakSquares += sample ** 2;
    this.#peakSamples += 1;
    if (this.#peakSamples < PEAK_EVERY) return;
    const meanSquare = this.#peakSquares / this.#peakSamples;
    this.#peakSquares = 0;
    this.#peakSamples = 0;
    this.port.postMessage({ type: "peak", peak: toPeak(meanSquare) });
  }
}

registerProcessor(WORKLET_NAME, Mp3Encoder);
