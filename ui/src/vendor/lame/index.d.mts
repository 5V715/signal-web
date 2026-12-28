// SPDX-License-Identifier: AGPL-3.0-only
// Types for web/vendor/lame/index.mjs (Desktop's @signalapp/lame, vendored unmodified; copied
// next to voice-worklet.js by ui/build.mjs). As Desktop's packages/lame/index.d.mts.

export interface Options {
  readonly q: 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9;
  readonly sampleRate: number;
  /** The maximum VBR bitrate, kbps. */
  readonly bitRate: number;
}

export class Encoder {
  constructor(options: Options);
  /** The MP3 bytes for these samples, in the encoder's own memory (copy before the next call). */
  encode(data: Float32Array): Uint8Array;
  flush(): Uint8Array;
  /** The LAME tag (Xing/Info) frame; closes the encoder. */
  getLametagFrame(): Uint8Array;
}
