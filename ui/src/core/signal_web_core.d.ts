// SPDX-License-Identifier: AGPL-3.0-only
// Hand-written types for the wasm-pack output (`wasm-pack build core --target web`)
// as consumed by worker.ts. The real module is core/pkg/signal_web_core.js and is
// placed next to the built worker as ./core/signal_web_core.js (+ _bg.wasm) by the
// bundle step. Source of truth: core/src/wasm/mod.rs.

export default function init(moduleOrPath?: unknown): Promise<unknown>;

export class Client {
  private constructor();
  static create(relayUrl: string, passphrase: string): Promise<Client>;
  static unlock(relayUrl: string, passphrase: string): Promise<Client>;
  static isInitialized(): Promise<boolean>;
  isLinked(): Promise<boolean>;
  startLinking(deviceName: string, onUrl: (url: string) => void): Promise<void>;
  connect(onEvent: (json: string) => void): Promise<void>;
  conversations(): Promise<string>;
  messages(convId: string, beforeTs: number, limit: number): Promise<string>;
  sendText(convId: string, text: string): Promise<string>;
  lock(): Promise<void>;
  free(): void;
}

export function qrMatrix(text: string): Promise<{ size: number; modules: Uint8Array }>;
