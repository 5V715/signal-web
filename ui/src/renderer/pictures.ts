// SPDX-License-Identifier: AGPL-3.0-only
// Profile and group pictures as the renderer shows them: conversation id -> blob URL.
// Bytes arrive (transferred) from the shell; only JPEG, PNG or WebP by magic bytes are
// shown, under our own type constant. Memory only: every URL is revoked when replaced,
// removed, no longer asked for, and on lock, wipe, pagehide and every screen change.

/** The picture types the renderer shows (the browser's or sender's type is never used). */
export type PictureType = "image/jpeg" | "image/png" | "image/webp";

/** The type of `b` by its magic bytes, or null (anything else is never shown). */
export function pictureType(b: Uint8Array): PictureType | null {
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "image/jpeg";
  const png = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (b.length >= 8 && png.every((x, i) => b[i] === x)) return "image/png";
  // "RIFF" ???? "WEBP"
  const riff = [0x52, 0x49, 0x46, 0x46];
  const webp = [0x57, 0x45, 0x42, 0x50];
  if (b.length >= 12 && riff.every((x, i) => b[i] === x) && webp.every((x, i) => b[8 + i] === x)) return "image/webp";
  return null;
}

/** Blob URL functions (the browser's by default; injected in tests). */
export interface PictureUrls {
  create(b: Blob): string;
  revoke(url: string): void;
}

const BROWSER_URLS: PictureUrls = {
  create: (b) => URL.createObjectURL(b),
  revoke: (u) => URL.revokeObjectURL(u),
};

export class Pictures {
  private readonly urls: PictureUrls;
  private readonly byId = new Map<string, string>();

  constructor(urls: PictureUrls = BROWSER_URLS) {
    this.urls = urls;
  }

  /**
   * Show `bytes` for `convId`, or remove its picture (null, or not a JPEG/PNG/WebP by magic
   * bytes). The previous URL of `convId` is revoked; `bytes` is zero-filled once the Blob
   * (its own copy) is made, and also when refused. True when what is shown changed.
   */
  set(convId: string, bytes: ArrayBuffer | null): boolean {
    let url: string | null = null;
    // A detached buffer (byteLength 0) is refused like any other non-picture.
    if (bytes !== null && bytes.byteLength > 0) {
      const view = new Uint8Array(bytes);
      const type = pictureType(view);
      try {
        if (type !== null) url = this.urls.create(new Blob([view], { type }));
      } finally {
        view.fill(0);
      }
    }
    const old = this.byId.get(convId);
    if (url === null) {
      if (old === undefined) return false;
      this.byId.delete(convId);
    } else {
      this.byId.set(convId, url);
    }
    if (old !== undefined) this.urls.revoke(old);
    return true;
  }

  /** The blob URL shown for `convId`, or null. */
  url(convId: string): string | null {
    return this.byId.get(convId) ?? null;
  }

  /** Revoke and forget every picture whose id is not in `ids` (the latest request). */
  retain(ids: ReadonlySet<string>): void {
    for (const [id, url] of [...this.byId]) {
      if (ids.has(id)) continue;
      this.byId.delete(id);
      this.urls.revoke(url);
    }
  }

  /** Revoke and forget everything (lock, wipe, pagehide, screen change). */
  clear(): void {
    const urls = [...this.byId.values()];
    this.byId.clear();
    for (const u of urls) this.urls.revoke(u);
  }
}
