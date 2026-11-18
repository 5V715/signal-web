// SPDX-License-Identifier: AGPL-3.0-only
// Core worker logic, independent of the wasm module so it can be tested with
// a fake core. This compartment alone holds keys, the encrypted store and
// the network; it renders nothing and only emits WorkerEvents.

import {
  LIMITS, parseConversation, parseMessage, parseShellCommand, parseWorkerEvent,
  type Conversation, type Message, type ShellCommand, type WorkerEvent,
} from "./protocol.js";

/** The JS API of core/src/wasm/mod.rs `Client` (an unlocked handle). */
export interface CoreClient {
  isLinked(): Promise<boolean>;
  startLinking(deviceName: string, onUrl: (url: string) => void): Promise<void>;
  connect(onEvent: (json: string) => void): Promise<void>;
  conversations(): Promise<string>;
  messages(convId: string, beforeTs: number, limit: number): Promise<string>;
  sendText(convId: string, text: string): Promise<string>;
  lock(): Promise<void>;
  free?(): void;
}

/** Static side of the core module (`Client.*` and `qrMatrix`). */
export interface CoreModule {
  isInitialized(): Promise<boolean>;
  create(relayUrl: string, passphrase: string): Promise<CoreClient>;
  unlock(relayUrl: string, passphrase: string): Promise<CoreClient>;
  qrMatrix(text: string): Promise<{ size: number; modules: Uint8Array }>;
}

export const PAGE_SIZE = 50;

function errMessage(e: unknown): string {
  const m = e instanceof Error ? e.message : String(e);
  return m.slice(0, LIMITS.message);
}

/** Core JSON message -> protocol Message (body capped to the protocol limit). */
export function toMessage(x: unknown): Message | null {
  if (typeof x === "object" && x !== null && typeof (x as { body?: unknown }).body === "string") {
    const body = (x as { body: string }).body;
    if (body.length > LIMITS.body) x = { ...x, body: body.slice(0, LIMITS.body) };
  }
  return parseMessage(x);
}

function toConversation(x: unknown): Conversation | null {
  if (typeof x === "object" && x !== null && typeof (x as { title?: unknown }).title === "string") {
    const title = (x as { title: string }).title;
    if (title.length > LIMITS.title) x = { ...x, title: title.slice(0, LIMITS.title) };
  }
  return parseConversation(x);
}

function parseJson(json: string): unknown {
  try {
    return JSON.parse(json);
  } catch {
    return null;
  }
}

/** Row-major Uint8Array (1 = dark) -> boolean[][]. */
export function qrRows(size: number, modules: Uint8Array): boolean[][] {
  if (!Number.isInteger(size) || size <= 0 || modules.length !== size * size) throw new Error("bad QR matrix");
  const rows: boolean[][] = [];
  for (let r = 0; r < size; r++) rows.push(Array.from(modules.subarray(r * size, (r + 1) * size), (v) => v !== 0));
  return rows;
}

/**
 * Start the worker state machine. Returns the handler for raw incoming
 * messages (validated with parseShellCommand; invalid ones are dropped).
 */
export function startWorker(core: CoreModule, relayUrl: string, postRaw: (e: WorkerEvent) => void):
  (data: unknown) => Promise<void> {
  // Validate our own output too: the shell would drop it anyway.
  const post = (e: WorkerEvent): void => {
    const ok = parseWorkerEvent(e);
    if (ok) postRaw(ok);
  };
  const fail = (where: "unlock" | "link" | "send" | "core", e: unknown): void => {
    const message = errMessage(e);
    post({ t: "error", where, code: message === "bad passphrase" ? "badPassphrase" : "failed", message });
  };

  let client: CoreClient | null = null;
  let unlocking = false;
  let lockRequested = false; // lock arrived while unlocking: honour it once unlock resolves
  let generation = 0; // bumps on lock/unlink: late results of an old client are dropped
  // Generation whose client is linking (null: none). A link abandoned by
  // lock/unlink belongs to an old generation and never blocks a new one.
  let linkingGen: number | null = null;

  const postMessages = (convId: string, raw: unknown, append: boolean): void => {
    if (!Array.isArray(raw)) return;
    const items: Message[] = [];
    for (const x of raw) {
      const m = toMessage(x);
      if (m && m.convId === convId) items.push(m);
    }
    for (let i = 0; i < items.length; i += LIMITS.messages) {
      post({ t: "messages", convId, items: items.slice(i, i + LIMITS.messages), append });
    }
  };

  const onCoreEvent = (gen: number) => (json: string): void => {
    if (gen !== generation) return;
    const e = parseJson(json) as { type?: unknown; [k: string]: unknown } | null;
    if (!e || typeof e !== "object") return;
    switch (e.type) {
      case "conversationUpdated": {
        const c = toConversation(e.conversation);
        if (c) post({ t: "conversations", items: [c] });
        return;
      }
      case "messageAdded":
      case "messageUpdated": {
        const m = toMessage(e.message);
        if (m) post({ t: "messages", convId: m.convId, items: [m], append: true });
        return;
      }
      case "identityChanged":
        if (typeof e.convId === "string") post({ t: "identityChanged", convId: e.convId });
        return;
      case "unlinked": {
        // The core wiped the local store.
        const c = client;
        client = null;
        generation++;
        linkingGen = null;
        void c?.lock().catch(() => {}).finally(() => c.free?.());
        post({ t: "unlinked" });
        post({ t: "state", state: "create" });
        return;
      }
      default:
        return; // decryptionError and future events: nothing to show in M1
    }
  };

  async function loadConversations(c: CoreClient, gen: number): Promise<void> {
    const raw = parseJson(await c.conversations());
    if (gen !== generation || !Array.isArray(raw)) return;
    const items = raw.map(toConversation).filter((x): x is Conversation => x !== null);
    for (let i = 0; i < items.length; i += LIMITS.conversations) {
      post({ t: "conversations", items: items.slice(i, i + LIMITS.conversations) });
    }
  }

  async function goOnline(c: CoreClient, gen: number): Promise<void> {
    post({ t: "state", state: "chats" });
    post({ t: "connection", state: "connecting" });
    try {
      await c.connect(onCoreEvent(gen));
      if (gen === generation) post({ t: "connection", state: "online" });
    } catch (e) {
      if (gen !== generation) return;
      post({ t: "connection", state: "offline" });
      fail("core", e);
    }
    try {
      await loadConversations(c, gen);
    } catch (e) {
      if (gen === generation) fail("core", e);
    }
  }

  async function handle(cmd: ShellCommand): Promise<void> {
    switch (cmd.t) {
      case "unlock": {
        if (client || unlocking) return;
        unlocking = true;
        lockRequested = false;
        let c: CoreClient;
        try {
          c = cmd.create ? await core.create(relayUrl, cmd.passphrase) : await core.unlock(relayUrl, cmd.passphrase);
        } catch (e) {
          fail("unlock", e);
          return;
        } finally {
          unlocking = false;
        }
        if (lockRequested) {
          lockRequested = false;
          await c.lock().catch(() => {});
          c.free?.();
          post({ t: "state", state: "unlock" });
          return;
        }
        client = c;
        const gen = ++generation;
        if (await c.isLinked()) await goOnline(c, gen);
        else if (gen === generation) post({ t: "state", state: "link" });
        return;
      }
      case "startLinking": {
        const c = client;
        if (!c || linkingGen === generation) return;
        const gen = generation;
        linkingGen = gen;
        post({ t: "linkStatus", status: "waiting" });
        try {
          await c.startLinking(cmd.deviceName, (url) => {
            core.qrMatrix(url).then(
              (q) => { if (gen === generation) post({ t: "qr", size: q.size, modules: qrRows(q.size, q.modules) }); },
              (e) => { if (gen === generation) fail("link", e); },
            );
          });
        } catch (e) {
          if (gen === generation) {
            post({ t: "linkStatus", status: "error" });
            fail("link", e);
          }
          return;
        } finally {
          if (linkingGen === gen) linkingGen = null;
        }
        if (gen === generation) await goOnline(c, gen);
        return;
      }
      case "openConversation":
      case "loadMore": {
        const c = client;
        if (!c) return;
        const gen = generation;
        const before = cmd.t === "loadMore" ? cmd.before : Number.NaN;
        try {
          const raw = parseJson(await c.messages(cmd.convId, before, PAGE_SIZE));
          if (gen === generation) postMessages(cmd.convId, raw, cmd.t === "openConversation");
        } catch (e) {
          if (gen === generation) fail("core", e);
        }
        return;
      }
      case "sendText": {
        const c = client;
        if (!c) return;
        const gen = generation;
        try {
          const out = parseJson(await c.sendText(cmd.convId, cmd.text)) as
            { message?: unknown; persistError?: unknown } | null;
          if (gen !== generation || !out) return;
          const m = toMessage(out.message);
          if (m) post({ t: "messages", convId: m.convId, items: [m], append: true });
          if (typeof out.persistError === "string" && out.persistError) {
            fail("send", "sent, but could not be saved locally: " + out.persistError);
          }
        } catch (e) {
          if (gen === generation) fail("send", e);
        }
        return;
      }
      case "lock": {
        if (unlocking) lockRequested = true;
        const c = client;
        if (!c) return;
        client = null;
        generation++;
        linkingGen = null;
        await c.lock().catch(() => {}); // dropping the handle below stops the loop anyway
        c.free?.();
        post({ t: "state", state: "unlock" });
        return;
      }
    }
  }

  void core.isInitialized().then(
    (init) => post({ t: "state", state: init ? "unlock" : "create" }),
    (e) => fail("core", e),
  );

  return async (data: unknown) => {
    const cmd = parseShellCommand(data);
    if (cmd) await handle(cmd);
  };
}
