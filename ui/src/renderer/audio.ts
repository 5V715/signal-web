// SPDX-License-Identifier: AGPL-3.0-only
// The renderer's audio players: one per audio tile that was played, by tile key. Each has its
// own <audio> element, never in the DOM, playing the tile's blob URL (the host's tile state).
// It goes with that URL (the host's dropTile calls drop: chat switch, lock, wipe, prune).
// Memory only. One plays at a time, as Desktop's single global player (globalMessageAudio).

import { isAudioType, type AttachmentView } from "../protocol.js";
import { nextRate, updateAudioPlayer, type AudioHandlers, type AudioView, type TileView } from "./render.js";

/** What the players need from the renderer around them. */
export interface AudioHost {
  doc: Document;
  /** Tile state by tile key (blob URL, loading, error, keeping), shared with image tiles. */
  tiles: Map<string, TileView>;
  /** The attachment, only while it is shown in the open chat and of an audio type. */
  shown(msgId: string, index: number): AttachmentView | null;
  /** The tile's live element, if rendered. */
  node(key: string): HTMLElement | undefined;
  /** Re-render the tile (for state beyond the moving parts). */
  refresh(msgId: string, index: number): void;
  /** Drop the tile's URL and state; it calls `drop(key)` before the URL is revoked. */
  dropTile(key: string): void;
  /** Ask the core for the bytes ("view"). */
  open(msgId: string, index: number): void;
}

/** The player's controls (the rest of AudioHandlers are the tile's own actions). */
export type AudioControls = Pick<AudioHandlers, "play" | "pause" | "seek" | "step" | "rate">;

interface Player {
  readonly msgId: string;
  readonly index: number;
  audio: HTMLAudioElement | null;
  playing: boolean;
  /** Seconds played. */
  position: number;
  /** The element's duration, once finite (used without the sender's durationMs). */
  elementDuration: number | null;
  rate: number;
  /** Play was pressed before the bytes came: play them on arrival. */
  wantPlay: boolean;
  /** Counts play() calls: only the latest one's rejection resets the button. */
  seq: number;
}

/** An audio blob's type: the content type's lowercased base when it is a plain token pair, else none. */
export function audioBlobType(contentType: string): string {
  const base = (contentType.split(";")[0] ?? "").trim().toLowerCase();
  return /^audio\/[a-z0-9][a-z0-9.+-]{0,126}$/.test(base) ? base : "";
}

export class AudioPlayers {
  private readonly players = new Map<string, Player>();

  constructor(private readonly host: AudioHost) {}

  has(key: string): boolean {
    return this.players.has(key);
  }

  keys(): string[] {
    return [...this.players.keys()];
  }

  /** The view of `key`'s player for attachment `a` (a fresh player's when there is none). */
  view(key: string, a: AttachmentView): AudioView {
    const t = this.host.tiles.get(key);
    const p = this.players.get(key);
    // The sender's duration wins, as Desktop's useComputePeaks; else the element's.
    const duration = a.durationMs !== undefined ? a.durationMs / 1000 : p?.elementDuration ?? null;
    return {
      url: t?.url ?? null, loading: t?.loading ?? false, error: t?.error ?? null, keeping: t?.keeping === true,
      playing: p?.playing ?? false, position: p?.position ?? 0, duration, rate: p?.rate ?? 1,
    };
  }

  /** The controls of the tile `key` (attachment `index` of message `msgId`). */
  controls(key: string, msgId: string, index: number): AudioControls {
    return {
      play: () => this.play(key, msgId, index),
      pause: () => {
        const p = this.players.get(key);
        if (!p) return;
        p.wantPlay = false;
        p.playing = false;
        p.audio?.pause();
        this.paint(key);
      },
      seek: (fraction) => {
        const d = this.duration(key);
        if (d !== null) this.moveTo(key, fraction * d);
      },
      step: (seconds) => {
        const p = this.players.get(key);
        if (p && this.duration(key) !== null) this.moveTo(key, p.position + seconds);
      },
      // Only a loaded player has a rate (MessageAudio: `if (active)`); the button shows while playing.
      rate: () => {
        const p = this.players.get(key);
        if (!p?.audio || !this.host.shown(msgId, index)) return;
        p.rate = nextRate(p.rate);
        p.audio.playbackRate = p.rate;
        this.paint(key);
      },
    };
  }

  /**
   * Bytes of tile `key`: taken only for a player waiting for them (Play pressed, the tile
   * loading without a URL) of an audio type on both sides. Then a blob URL and an element are
   * made and it plays. True: taken (its bytes zero-filled after the Blob copy); false: not
   * taken (the caller zero-fills them).
   */
  receive(key: string, msgId: string, index: number, contentType: string, bytes: ArrayBuffer): boolean {
    const t = this.host.tiles.get(key);
    const p = this.players.get(key);
    if (!this.host.shown(msgId, index) || !t || !t.loading || t.url !== null || !p?.wantPlay ||
      !isAudioType(contentType)) return false;
    // new Blob() copies the bytes at once: the caller's buffer is zero-filled after it (the
    // Blob's own copy is the browser's: it goes with the revoked URL, facts 10.4).
    const url = URL.createObjectURL(new Blob([bytes], { type: audioBlobType(contentType) }));
    new Uint8Array(bytes).fill(0);
    this.host.tiles.set(key, { url, loading: false, error: null, keeping: t.keeping === true });
    this.load(p, key, url);
    this.host.refresh(msgId, index);
    p.wantPlay = false;
    this.start(key);
    return true;
  }

  /** The request ended without bytes (Cancel, an error): nothing waits for them any more. */
  stopWaiting(key: string): void {
    const p = this.players.get(key);
    if (p) p.wantPlay = false;
  }

  /** Stop `key`'s player and let go of its element (before the host revokes the URL). */
  drop(key: string): void {
    const p = this.players.get(key);
    if (!p) return;
    this.players.delete(key);
    const a = p.audio;
    p.audio = null;
    p.playing = false;
    p.wantPlay = false;
    if (!a) return;
    try {
      a.pause();
      a.removeAttribute("src");
      a.load?.();
    } catch {
      // Already gone: nothing holds the URL any more.
    }
  }

  private play(key: string, msgId: string, index: number): void {
    if (!this.host.shown(msgId, index)) return;
    const p = this.playerOf(key, msgId, index);
    const t = this.host.tiles.get(key);
    if (t?.url && p.audio) {
      this.start(key);
      return;
    }
    p.wantPlay = true;
    // Already loading: asked again, as image Show does (the shell de-duplicates a request in
    // flight), so a request it dropped (Play right after Cancel) never leaves it loading.
    if (t?.loading) {
      this.host.open(msgId, index);
      return;
    }
    this.host.tiles.set(key, { url: null, loading: true, error: null, keeping: t?.keeping === true });
    this.host.refresh(msgId, index);
    this.host.open(msgId, index);
  }

  private playerOf(key: string, msgId: string, index: number): Player {
    let p = this.players.get(key);
    if (!p) {
      p = { msgId, index, audio: null, playing: false, position: 0, elementDuration: null, rate: 1, wantPlay: false, seq: 0 };
      this.players.set(key, p);
    }
    return p;
  }

  /** The duration in seconds of a loaded player's attachment, or null (nothing to seek in). */
  private duration(key: string): number | null {
    const p = this.players.get(key);
    const a = p ? this.host.shown(p.msgId, p.index) : null;
    if (!p?.audio || !a) return null;
    const d = this.view(key, a).duration;
    return d !== null && d > 0 ? d : null;
  }

  /** Move to `seconds` (clamped to the duration); a paused player plays (Desktop's updatePosition). */
  private moveTo(key: string, seconds: number): void {
    const p = this.players.get(key);
    const d = this.duration(key);
    if (!p?.audio || d === null || !Number.isFinite(seconds)) return;
    p.position = Math.min(d, Math.max(0, seconds));
    try { p.audio.currentTime = p.position; } catch { /* not seekable yet */ }
    this.paint(key);
    if (!p.playing) this.start(key);
  }

  /** Repaint a player's moving parts in place (no re-render: focus and a drag stay). */
  private paint(key: string): void {
    const p = this.players.get(key);
    const node = this.host.node(key);
    const a = p ? this.host.shown(p.msgId, p.index) : null;
    if (!node || !a || !node.isConnected) return;
    updateAudioPlayer(node, a, this.view(key, a));
  }

  /** Play `key`'s loaded audio; every other player pauses first. */
  private start(key: string): void {
    const p = this.players.get(key);
    const audio = p?.audio;
    if (!p || !audio) return;
    for (const [k, o] of this.players) {
      if (k === key || !o.playing) continue;
      o.playing = false;
      o.audio?.pause();
      this.paint(k);
    }
    audio.playbackRate = p.rate;
    p.playing = true;
    const seq = ++p.seq;
    this.paint(key);
    let started: Promise<void> | undefined;
    try {
      started = audio.play();
    } catch (e) {
      started = Promise.reject(e);
    }
    // Refused (the click's activation expired during a slow download, autoplay=()): back to
    // Play with the bytes kept; the next click plays at once.
    Promise.resolve(started).catch(() => {
      if (this.players.get(key) !== p || p.seq !== seq) return;
      p.playing = false;
      this.paint(key);
    });
  }

  /** Give player `p` its own <audio> element on the tile's blob URL. */
  private load(p: Player, key: string, url: string): void {
    const audio = this.host.doc.createElement("audio");
    audio.preload = "auto";
    const mine = (): boolean => this.players.get(key) === p && p.audio === audio;
    audio.addEventListener("timeupdate", () => {
      if (!mine() || !Number.isFinite(audio.currentTime)) return;
      p.position = Math.max(0, audio.currentTime);
      this.paint(key);
    });
    const meta = (): void => {
      if (!mine()) return;
      const d = audio.duration;
      p.elementDuration = Number.isFinite(d) && d >= 0 ? d : null;
      this.paint(key);
    };
    audio.addEventListener("loadedmetadata", meta);
    audio.addEventListener("durationchange", meta);
    audio.addEventListener("pause", () => {
      if (!mine() || !p.playing) return;
      p.playing = false;
      this.paint(key);
    });
    audio.addEventListener("ended", () => {
      if (!mine()) return;
      p.playing = false;
      p.position = 0;
      try { audio.currentTime = 0; } catch { /* not seekable: the next play starts over anyway */ }
      this.paint(key);
    });
    // Bytes the browser cannot decode: the URL goes and the tile says so, as a broken image.
    audio.addEventListener("error", () => {
      if (!mine()) return;
      this.host.dropTile(key);
      this.host.tiles.set(key, { url: null, loading: false, error: "damaged" });
      this.host.refresh(p.msgId, p.index);
    });
    audio.playbackRate = p.rate;
    audio.src = url;
    p.audio = audio;
    if (p.position > 0) {
      try { audio.currentTime = p.position; } catch { p.position = 0; }
    }
  }
}
