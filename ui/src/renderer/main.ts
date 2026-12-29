// SPDX-License-Identifier: AGPL-3.0-only
// Renderer app: runs in the sandboxed srcdoc iframe (opaque origin, CSP
// connect-src 'none'). Receives ViewUpdates over the MessagePort the shell
// transfers once at boot and sends RendererActions back. It holds no keys
// and cannot reach the network; everything it shows is untrusted text.
// No side effects at import: build.mjs appends `startRenderer(window, document)`.
// No <form> elements: the iframe is sandboxed without allow-forms, which
// blocks form submission before the submit event fires. Buttons are
// type="button" with click handlers; Enter is handled by keydown.

import {
  HISTORY_DAYS_DEFAULT, LIMITS, MAX_PICTURE_IDS, parseViewUpdate, type ErrorCode, type MentionOut,
  type AttachmentView, type HistoryDays, type BuildRefusal, type Channel, type CloseReason, type Conversation, type HistoryProgress,
  type MediaLoadProgress, type MediaLoadState, type MemberView, type Message, type Notice, type QuoteView, type RangeView,
  type ReactionsView, type RendererAction, type Screen, type SendText, type ThemeMode, type ViewUpdate, type NotifyContent, NOTIFY_CONTENTS,
  type Layout, type NavLevel, NAV_LEVELS, type StyleKind, type StyleOut,
  isAudioType, isSendCaption, isSendRefusal, validRanges, MAX_TYPERS_PER_CHAT, MAX_TYPING_CHATS, type RingView,
  PIN_LIMIT,
} from "../protocol.js";
import {
  ATTACHMENT_ERROR_TEXT, MEDIA_TEXT, SIZE_STEPS, conversationKind, conversationTitle, el, historyText, imageType, mediaBackfillText, mediaCapText,
  mediaDaysLabel, mediaDoneText, mediaPeriodText, mediaLoadBytes, mediaPickDays, mediaPickSize, mediaProgressText, mediaSizeMax,
  mediaWindowText, renderAttachmentTile, renderConversationRow, renderMessage, renderQr, sizeAt, sizePos, themeIcon, bellIcon, pinIcon,
  sendStateOf, type MediaPick, type MediaTable, type TileView,
  renderSending, renderWaiting, updateSending, type FailedSendView, type SendingView, renderPendingText,
  attachIcon, officialBadge, renderDraft, renderAvatar, renderReactorList, reactorTabs, type RichHandlers,
  renderActionMenu, renderReactionPicker, renderConfirm, renderReplyBar, renderEditBar, renderMentionList, replyQuoteOf,
  renderEmojiCompletion, renderDraftMirror, measureStyleLook, lookSamples, LookWidths, type StyleLook,
  renderFormatToolbar, STYLE_SHORTCUTS, TOOLBAR_STYLES,
  renderAudioPlayer, type TileActions, renderListHead, splitPinned, renderTypingBubble,
  renderCallBar, renderCallLine, pickRing,
  type ActionEntry, type ConfirmView, type MessageActionsView,
} from "./render.js";
import { Pictures } from "./pictures.js";
import { AudioPlayers } from "./audio.js";
import {
  Drafts, Mentions, SendQueue, matchMembers, mentionQuery, type DraftFile, type DraftSpan, type EditMention, type Outgoing,
} from "./compose.js";
import { browserCodec, type Codec } from "./clean.js";
import {
  ACTION_TEXT, ACTION_TOAST, DRAFT_TEXT, EMOJI_TEXT, LAYOUT_TEXT, LIST_HEAD_TEXT, LOAD_TEXT, NOTIFY_STATE_TEXT, NOTIFY_TEXT, QUOTE_TEXT, REACTION_TEXT, SAVE_ACTION_TEXT, SEND_STATE_TEXT,
  PIN_TEXT,
  actionErrorText,
  sendErrorText,
} from "./texts.js";
import { formatSize } from "../bytes.js";
import { loadingIndicator, setLoadingText } from "../loading.js";
import { safeText } from "./text.js";
import { isTableEmoji, variantOf, type SkinTone } from "../emoji-set.js";
import { completionLabel, completionRange, emojiAction } from "./emoji.js";
import { renderEmojiPicker, type EmojiPicker } from "./picker.js";

const MAX_MESSAGES = 2000;
/** While the media dialog waits for Signal's time: ask again this often, at most MEDIA_RETRIES times. */
export const MEDIA_RETRY_MS = 5000;
export const MEDIA_RETRIES = 24;

/** What the media dialog shows. */
type MediaPhase = "counting" | "backfill" | "waiting" | "failed" | "ready" | "starting";

/** The media load as the side panel shows it (null: nothing to show). */
type MediaPanel =
  | { kind: "running"; p: MediaLoadProgress | null }
  | { kind: "unreadable" }
  | { kind: "done"; kept: number; failed: number }
  | { kind: "stopped" };

interface RendererState {
  screen: Screen | null;
  convs: Map<string, Conversation>;
  current: string | null;
  msgs: Map<string, Message>;
  safety: Set<string>;
  release: number | null;
  channel: Channel | null;
  signer: string | null;
  refused: BuildRefusal | null;
  connection: "connecting" | "online" | "offline";
  /** The stored chat list has loaded (`conversations` with `complete`) since the unlock. */
  listLoaded: boolean;
  /** The open chat's first page has not arrived yet. */
  msgsLoading: boolean;
  linkStatus: "idle" | "waiting" | "error";
  qr: boolean[][] | null;
  search: string;
  pair: PairView;
  /** Attachment tiles of the open conversation with state (shown, loading, error), by tileKey. */
  tiles: Map<string, TileView>;
  /** The kept-media cap notice: shown at most once per session. */
  capNotice: "none" | "shown" | "dismissed";
  /** The theme in effect as the shell reported it (dark until it does). */
  theme: ThemeMode;
  /** The notifications setting as the shell last reported it (off until it does). */
  notify: boolean;
  /** The note under the bell: the browser blocks notifications, or cannot show them. */
  notifyNote: "none" | "blocked" | "unsupported";
  /** What notifications show, as the shell last reported it ("count" until it does). */
  notifyContent: NotifyContent;
  /** The emoji settings the shell last reported (facts 6.14; none until it does, and after a lock). Memory only. */
  emoji: { skinTone: SkinTone | null; recents: string[] };
  /** The last history progress and when it arrived (renderer clock, for "up to N min"). */
  history: { p: HistoryProgress; at: number } | null;
  /** Skip or Stop was pressed and its answer is pending. */
  historyBusy: "none" | "skip" | "stop";
  /** A fixed line under the history panel (an action's outcome), or null. */
  historyNote: string | null;
  /** The finished (done/failed/stopped) panel was dismissed. */
  historyDismissed: boolean;
  /**
   * A skip or stop succeeded: this session's transfer is over, and progress events
   * still in flight from it are ignored until the next session.
   */
  historyHalted: boolean;
  /** The media load panel. */
  media: MediaPanel | null;
  /** Stop was pressed and its answer is pending. */
  mediaStopping: boolean;
  /** A fixed line under the media panel (Stop failed), or null. */
  mediaNote: string | null;
  /** Stop succeeded: progress still in flight from that job is ignored until the next Load. */
  mediaStopped: boolean;
  /** Messages of the open conversation with a Retry running (until "retryDone"). */
  retrying: Set<string>;
  /** Messages of the open conversation whose not-delivered names are shown. */
  ndOpen: Set<string>;
  /**
   * Failed messages of the open conversation with a Remove posted and pending (until
   * "messageRemoved", or the next "error" where "remove", which is how a removal is refused).
   */
  removing: Set<string>;
  /**
   * Send outcomes of chats that were not open (a failure before its message was stored, a
   * send not saved), by conversation: shown when that chat opens (M10), then cleared.
   */
  laterNotes: Map<string, string[]>;
  /** The open chat's notes from laterNotes: kept across re-renders until it is left. */
  openNotes: string[];
  /**
   * Revealed spoilers of the open chat's loaded messages, by message id (memory only, as
   * Desktop's Redux state): lost on chat switch and reload, reset when the message is edited.
   */
  revealed: Map<string, Set<number>>;
  /**
   * The open chat left the list ("conversationRemoved": deleted on the phone): it stays open,
   * empty, with its header, but has no row until a "conversations" brings it back. Forgotten
   * once another chat opens.
   */
  removedOpen: string | null;
  /** The message a quote jump just highlighted (until its timer ends), or null. */
  flash: string | null;
}

/** An update scrolls to the end only when the view was this close to the bottom (CSS px). */
const NEAR_BOTTOM_PX = 80;
/** How long a jumped-to message stays highlighted (ms). */
const FLASH_MS = 1500;
/** How long a quote toast's text stays in the (visually hidden) status region before it is emptied (ms). */
const TOAST_MS = 4000;
/** How long the line naming the notification state stays after a bell click (ms). */
const NOTIFY_STATUS_MS = 2000;
/** The bell's drawing for each notification state. */
const BELL_ICON = Object.freeze({ off: "bell-off", count: "bell", name: "bell-name", message: "bell-message" });

/** Edits and deletes for everyone: within this long of the sent time (Desktop's DAY; facts 6.4, 6.5). */
const ACTION_WINDOW_MS = 24 * 60 * 60 * 1000;

/** At most this many notes wait per closed chat (the oldest go first). */
const MAX_LATER_NOTES = 10;

/** Shown in the history panel during these phases: "Stop for now". */
const STOPPABLE: ReadonlySet<HistoryProgress["phase"]> = new Set(["downloading", "verifying", "importing"]);
const STOP_LABEL = "Stop for now — continues next time you unlock";
const HISTORY_NOTES = {
  skipFailed: "History could not be skipped. Try again.",
  stopFailed: "History could not be stopped. Try again.",
  stopped: "History import stopped. It continues next time you unlock.",
  halted: "History could not be skipped: the download had already begun. It continues next time you unlock.",
} as const;

/** Notes for a transfer that ended in this session and resumes at the next unlock (Dismiss shown). */
const PAUSED_NOTES: ReadonlySet<string> = new Set([HISTORY_NOTES.stopped, HISTORY_NOTES.halted]);

const tileKey = (msgId: string, index: number): string => `${index}:${msgId}`;

/** The same ranges (both absent counts as the same). */
function sameRanges(a: readonly RangeView[] | undefined, b: readonly RangeView[] | undefined): boolean {
  const x = a ?? [];
  const y = b ?? [];
  return x.length === y.length && x.every((r, i) => {
    const o = y[i]!;
    return r.start === o.start && r.length === o.length && r.kind === o.kind &&
      (r.kind === "mention" ? o.kind === "mention" && r.name === o.name : true);
  });
}

/** Where the pair screen is: QR, code comparison, waiting, or ended. */
interface PairView {
  stage: "connect" | "compare" | "waiting" | "closed";
  sas: string | null;
  reason: CloseReason;
  /** The user's answer on the compare screen (sent once). */
  decision: "none" | "confirmed" | "cancelled";
}

const PAIR_START: Readonly<PairView> = Object.freeze({ stage: "connect", sas: null, reason: "failed", decision: "none" });

/** The "History to import" presets: option value, label, days sent (null: everything). */
const HISTORY_PRESETS: readonly { value: string; label: string; days: HistoryDays }[] = [
  { value: "7", label: "7 days", days: 7 },
  { value: "45", label: "45 days", days: 45 },
  { value: "365", label: "1 year", days: 365 },
  { value: "all", label: "Everything", days: null },
];

/** What the renderer needs from its window: the message event and its parent. */
export interface RendererWindow {
  parent: unknown;
  addEventListener(type: "message", fn: (e: MessageEvent) => void): void;
  /** The frame goes away (removed by the shell, or the tab closes): drafts and the queue are wiped. */
  addEventListener(type: "pagehide", fn: (e: Event) => void): void;
  /** The frame was resized: the voice slot may move (desktop's narrow window wraps the chat). */
  addEventListener(type: "resize", fn: (e: Event) => void): void;
  /** Refreshes the "up to N min" countdown while waiting (absent in tests: no countdown). */
  setInterval?(fn: () => void, ms: number): number;
  clearInterval?(id: number): void;
  /**
   * Ends a quote jump's highlight, fills the toast status region on the next tick (so a repeat is
   * announced again) and empties it after TOAST_MS. Absent in tests: the text is set at once and
   * both stay until replaced.
   */
  setTimeout?(fn: () => void, ms: number): number;
  clearTimeout?(id: number): void;
  /** Whether the phone's back slides (the pane's transition; none with reduced motion). Absent in tests: it does not. */
  getComputedStyle?(el: Element): { transitionDuration: string };
  /** The platform, for the style shortcuts' ⌘ or Ctrl (plan R10). Absent in tests: not macOS. */
  navigator?: { platform?: string };
  /** The window's size, to keep the chat list's row menu inside it. Absent in tests: not clamped. */
  innerWidth?: number;
  innerHeight?: number;
}

/** Injected for tests: the photo codec (default: the browser's). */
export interface RendererOptions {
  codec?: Codec;
  /** For tests only: the drafts budget (default DRAFT_BUDGET_BYTES), to check its wiring. */
  draftBudget?: number;
}

export interface RendererHandle {
  /** For tests: apply an update as if it came from the port. */
  apply(u: ViewUpdate): void;
  /** For tests: queue files to send, as the composer's Send does (Task 5). */
  enqueue(convId: string, items: Outgoing[]): void;
  /** For tests: toggle `style` on the composer's selection, as the toolbar and shortcuts do (false: nothing changed). */
  formatSelection(style: StyleKind): boolean;
}

const NOTICES: Record<Notice, string> = {
  unlinked: "This device was removed from your Signal account. The vault session was closed. Connect again to link it.",
  reset: "signal-web data was deleted from your vault. Remove the old “signal-web” entry under Settings › Linked devices on your phone, then link again.",
  resetFailed: "signal-web data could not be deleted. Connect again and retry the reset.",
};

/** Fixed text per close reason (the core's reason string is never shown). */
const CLOSED_TEXT: Record<CloseReason, string> = {
  terminated: "The vault ended this session. It may have been replaced by a new connection or revoked on your phone.",
  denied: "The pairing was cancelled in this browser or not approved on your phone.",
  locked: "This browser was disconnected from your vault.",
  failed: "The connection to your vault was lost or could not be completed.",
  wrongApp: "This vault belongs to a different app or address.",
};

/** Close reasons shown as errors (the rest as warnings). */
const ERR_REASONS: ReadonlySet<CloseReason> = new Set<CloseReason>(["denied", "failed", "wrongApp"]);

/** A drag that carries files (not text or links). */
function hasFiles(e: DragEvent): boolean {
  const t = e.dataTransfer?.types;
  return t != null && Array.from(t).includes("Files");
}

/**
 * The files of a paste: clipboardData.files, or else its items of kind "file" (some
 * browsers fill only those for a copied image).
 */
function pastedFiles(data: DataTransfer | null): File[] {
  if (!data) return [];
  if (data.files && data.files.length > 0) return Array.from(data.files);
  const out: File[] = [];
  for (const item of Array.from(data.items ?? [])) {
    if (item.kind !== "file") continue;
    const f = item.getAsFile();
    if (f !== null) out.push(f);
  }
  return out;
}

const short = (fp: string | null): string => (fp ? fp.slice(0, 12) : "unknown");

/**
 * What the page says about a refused update. On an owner-release install a
 * signer/channel mismatch is a WARNING: clearing the site's data would install
 * whatever this server offers, so it is never suggested. Only a CI-build install
 * (a throwaway key, nothing to protect) is told how to switch.
 */
function refusalText(r: BuildRefusal, channel: Channel | null, installed: string | null): string {
  if (r.kind === "failed") {
    return "An update could not be installed (network, storage or verification problem). Your installed version keeps running. This message is no reason to clear this site's data.";
  }
  if (channel === "ci-ephemeral") {
    return "Another build of this site was offered and not installed; this tab keeps the build you installed. Clear this site's data to switch.";
  }
  return `WARNING: this server is offering code signed by a different key (${r.channel} build, signer ${short(r.signer)}) than the one this app was installed with (signer ${short(installed)}). Your installed version keeps running. Do not clear this site's data unless you trust that signer: clearing it would install whatever this server serves. Compare the signer above with the fingerprint the owner published (docs/DEPLOY.md).`;
}

export function startRenderer(win: RendererWindow, doc: Document, opts: RendererOptions = {}): RendererHandle {
  let port: MessagePort | null = null;
  const st: RendererState = {
    screen: null, convs: new Map(), current: null, msgs: new Map(), safety: new Set(),
    release: null, channel: null, signer: null, refused: null, connection: "connecting", listLoaded: false, msgsLoading: false,
    linkStatus: "idle", qr: null, search: "",
    pair: { ...PAIR_START }, tiles: new Map(), capNotice: "none", theme: "dark", notify: false, notifyNote: "none", notifyContent: "count",
    emoji: { skinTone: null, recents: [] },
    history: null, historyBusy: "none", historyNote: null, historyDismissed: false, historyHalted: false,
    media: null, mediaStopping: false, mediaNote: null, mediaStopped: false,
    retrying: new Set(), ndOpen: new Set(), removing: new Set(), laterNotes: new Map(), openNotes: [],
    revealed: new Map(), flash: null, removedOpen: null,
  };
  const root = el("div", "app", "", doc);
  // Until the shell reports the first screen (the worker is loading the core).
  const startup = loadingIndicator(doc, LOAD_TEXT.loading, "startup");
  /** The shown "coreFailed" alert of this screen, or null. */
  let coreNote: HTMLElement | null = null;
  /** The pill's text changed while it was silenced (aria-live off during the list's load). */
  let pillMissed = false;
  let pillTick: number | null = null;
  root.appendChild(startup);
  doc.body.appendChild(root);
  // The chats screen's status region (a failed Decline or pin): a live region from the start,
  // after the root and outside it, so a dialog making the root inert never takes it out of the
  // accessibility tree (final review 3). Drawn where it was (fixed, bottom centre); emptied off
  // the chats screen, and used there only (ui.callStatus).
  const callStatus = el("div", "call-status", "", doc);
  callStatus.setAttribute("role", "status");
  callStatus.setAttribute("aria-live", "polite");
  doc.body.appendChild(callStatus);
  // Always visible when the bundle is not an owner release, or another build was refused.
  const banner = el("div", "build-banner", "", doc);
  banner.setAttribute("role", "status");
  banner.hidden = true;
  doc.body.insertBefore(banner, root);

  /**
   * Voice notes: the chat whose slot was last offered (`slotShown`) and what was said
   * (`slotKey`; syncVoiceSlot posts changes only); `slotQuiet` holds it back while a chat opens.
   */
  let slotConv: string | null = null;
  let slotKey = "";
  let slotShown = false;
  let slotQuiet = 0;
  // `transfer`: buffers to move to the shell, not copy (a file to send). True once posted.
  const send = (a: RendererAction, transfer?: Transferable[]): boolean => {
    if (!port) return false;
    try {
      port.postMessage(a, transfer ?? []);
      return true;
    } catch {
      return false;
    }
  };
  const openLink = (url: string): void => { send({ t: "openLink", url }); };
  // Attachment sends: one at a time across all chats. It survives a chat switch (its retry
  // copies do not) and is cleared, zero-filled, on lock.
  const queue = new SendQueue(send);
  // Drafts of the open chat (memory only): dropped, zero-filled and their preview URLs
  // revoked on chat switch, lock and every screen change away from the chats.
  const drafts = new Drafts(opts.codec ?? browserCodec, {
    create: (b) => URL.createObjectURL(b),
    revoke: (u) => URL.revokeObjectURL(u),
  }, (convId) => { if (convId === st.current) refreshDrafts(); }, () => queue.heldBytes(), opts.draftBudget);
  /**
   * Zero-fill everything held for sending: the queue's waiting items and retry copies, the
   * drafts and photo originals (their preview URLs revoked); the pending send notes go too.
   * On the Lock button, the shell's "wipe" (this frame is about to be removed) and pagehide.
   */
  function wipeSending(): void {
    forgetPictures();
    // The frame is going (lock, wipe, pagehide): no watcher outlives it.
    unwatchMirror();
    // The reply, edit and mentions of the composer, and the open group's member names, go too.
    forgetCompose();
    if (ui.composerText) writeComposer(ui.composerText, "");
    refreshMirror();
    queue.clearAll();
    drafts.clearAll();
    // Send outcomes of the session go with it, and the text sends still unanswered (their
    // texts went with forgetCompose).
    st.laterNotes.clear();
    st.openNotes = [];
    textRoutes.clear();
  }
  // ---- profile and group pictures ---------------------------------------------
  // Blob URLs by conversation, for the ids of the latest "pictures" request only (the shell
  // passes on nothing else). Revoked when replaced, removed or no longer asked for, and by
  // forgetPictures on lock, wipe, pagehide and every screen change.
  const pictures = new Pictures();
  /** The ids of the latest request (null key: none since the last forget, so ask again). */
  let picturesKey: string | null = null;
  let picturesAsked: ReadonlySet<string> = new Set();
  /** The drawn conversation rows by id (for an in-place repaint of one avatar). */
  const rowEls = new Map<string, HTMLElement>();
  /** The Lock button was pressed: nothing is asked for until the shell's next screen update. */
  let picturesLocked = false;

  /** Revoke every picture URL and take the images off the page; the next list asks afresh. */
  function forgetPictures(): void {
    pictures.clear();
    picturesKey = null;
    picturesAsked = new Set();
    for (const img of [...root.querySelectorAll(".av > img")]) img.remove();
  }

  /**
   * Ask for the pictures of the open chat, then of `drawn` (the list rows top-down, unfiltered
   * by the search: a filter only hides rows, so typing never sends a request and a hidden row
   * keeps its picture), deduped, at most MAX_PICTURE_IDS. Sent only when the set (or the open
   * chat) changed; pictures of ids no longer asked for are revoked (no update would reach
   * them). `open` says whether ids[0] is the open chat (a top row is not). Nothing after the
   * Lock button until the next screen update.
   */
  function requestPictures(drawn: readonly string[]): void {
    if (picturesLocked) return;
    const ids: string[] = [];
    const seen = new Set<string>();
    // Note to Self's avatar is the notepad, never our picture (facts 6.16): never asked for.
    const add = (id: string): void => {
      if (ids.length < MAX_PICTURE_IDS && !seen.has(id) && st.convs.get(id)?.noteToSelf !== true) {
        seen.add(id);
        ids.push(id);
      }
    };
    const cur = st.current !== null ? st.convs.get(st.current) : undefined;
    const open = st.current !== null && cur !== undefined && cur.noteToSelf !== true ? st.current : null;
    if (open !== null) add(open);
    for (const id of drawn) add(id);
    const key = JSON.stringify([open, [...seen].sort()]);
    if (key === picturesKey) return;
    // Nothing asked since the last forget and nothing to ask: the shell's set is empty already.
    if (picturesKey === null && ids.length === 0) return;
    picturesKey = key;
    picturesAsked = seen;
    pictures.retain(seen);
    send({ t: "pictures", ids, open: open !== null });
  }

  /** The avatar of `convId` (row and, if open, header), with its picture if one is shown. */
  function avatarFor(convId: string, title: string): HTMLSpanElement {
    const nts = st.convs.get(convId)?.noteToSelf === true;
    return renderAvatar(convId, title, pictures.url(convId), (url) => brokenPicture(convId, url), doc, nts);
  }

  /** Repaint only the avatar of `convId` in its row and in the open chat's header. */
  function repaintPicture(convId: string): void {
    if (shownRing()?.convId === convId) refreshCallBar();
    const c = st.convs.get(convId);
    const old = rowEls.get(convId)?.querySelector(".av");
    if (c && old) old.replaceWith(avatarFor(convId, conversationTitle(c)));
    if (convId === st.current && ui.headAv) {
      const av = avatarFor(convId, c ? conversationTitle(c) : "Unknown");
      ui.headAv.replaceWith(av);
      ui.headAv = av;
    }
  }

  /** A shown picture failed to decode: drop it, the initial shows. A stale image changes nothing. */
  function brokenPicture(convId: string, url: string): void {
    if (pictures.url(convId) !== url) return;
    pictures.set(convId, null);
    repaintPicture(convId);
  }

  // Registered before the message listener (so it is in place before any content arrives).
  win.addEventListener("pagehide", () => wipeSending());
  // A desktop window narrowed or widened: the chat may wrap under the list (sendSlotFixed).
  win.addEventListener("resize", () => {
    syncVoiceSlot();
    // The open row menu stays inside the window (clamped again for its new size).
    const m = rowMenu;
    const box = m?.node.querySelector<HTMLElement>("[role=menu]");
    if (m && box) placeRowMenu(box, m.row, rowMenuAt);
  });
  // A file dragged anywhere outside the open chat's pane is swallowed, so the frame never
  // navigates to a dropped file (the pane's own handler, which runs first, accepts drops).
  for (const type of ["dragover", "drop"] as const) {
    doc.addEventListener(type, (e) => {
      if (!hasFiles(e) || e.defaultPrevented) return;
      e.preventDefault();
      if (e.dataTransfer) e.dataTransfer.dropEffect = "none";
    });
  }

  // Live elements of the current screen (null when not shown).
  let ui: {
    footer?: HTMLElement; notice?: HTMLElement; pairBody?: HTMLElement;
    qrBox?: HTMLElement; linkStatus?: HTMLElement; linkBtn?: HTMLButtonElement;
    list?: HTMLElement; listStatus?: HTMLElement; pill?: HTMLElement; pane?: HTMLElement;
    autoKeep?: HTMLButtonElement; capNotice?: HTMLElement; composer?: HTMLElement;
    draftStrip?: HTMLElement; draftStatus?: HTMLElement; composerText?: HTMLTextAreaElement; composeMirror?: HTMLElement;
    composeInput?: HTMLElement; formatBar?: HTMLDivElement;
    themeToggle?: HTMLButtonElement; notifyToggle?: HTMLButtonElement; notifyNote?: HTMLElement;
    notifyStatus?: HTMLElement; history?: HTMLElement; withHistory?: HTMLInputElement;
    historyDays?: HTMLSelectElement;
    media?: HTMLElement; mediaEntry?: HTMLButtonElement; headAv?: HTMLElement; toast?: HTMLElement;
    composeBar?: HTMLElement; mentionBox?: HTMLElement; sendBtn?: HTMLButtonElement; attachBtn?: HTMLButtonElement;
    emojiBox?: HTMLElement; emojiBtn?: HTMLButtonElement;
    /** The chat list's pane, its title and the Lock button's text (an icon only in phone and tablet). */
    side?: HTMLElement; listTitle?: HTMLElement; lockLabel?: HTMLElement;
    /** The chats screen (the list and the pane): `data-open` while a chat is open. */
    chats?: HTMLElement;
    /** The app-wide incoming call bar's slot: a child of the chats screen, outside the list and the pane. */
    callSlot?: HTMLElement;
    /** Beside it, the live region that says a failed Decline (empty otherwise). */
    callStatus?: HTMLElement;
    /** The list's search field and the open chat's ← (phone only). */
    search?: HTMLInputElement; navBack?: HTMLButtonElement;
    /**
     * The ⋮ of the list's top bar (hidden on desktop) and the open chat's header menu button
     * (every layout: "More Info" ⋯ on desktop, "More options" ⋮ on phone and tablet).
     */
    listOverflow?: HTMLButtonElement; chatOverflow?: HTMLButtonElement;
  } = {};

  /** The layout the shell last reported (desktop until it does: today's layout). */
  let layout: { mode: Layout; touch: boolean } = { mode: "desktop", touch: false };
  /**
   * The open ⋮ menu (the list's: phone and tablet; the chat's: every layout), or null. `mode`:
   * the layout it was drawn for (its entries differ by layout); `pin`: the chat menu's Pin entry.
   */
  let overflow: {
    kind: "list" | "chat"; node: HTMLElement; opener: HTMLElement; mode: Layout; pin: HTMLElement | null;
  } | null = null;
  /**
   * The chats whose pin or unpin is in flight, with the pin state asked for (true: pinned): the
   * worker drops a second request for them, so the toggle waits until the chat's pin state (the
   * boolean, not its index) reaches the target in a core update, or pinFailed answers. A lock,
   * a wipe or a screen change answers nothing, so it clears this (memory only).
   */
  const pinsPending = new Map<string, boolean>();
  /**
   * The chat list's open row menu (Desktop's context menu; Android's long-press popup on the
   * phone): its chat, its overlay and the row it was opened on (redrawn rows: found again by id).
   * One sheet-level overlay like the others; memory only.
   */
  let rowMenu: { convId: string; node: HTMLElement; row: HTMLElement } | null = null;
  /** Where the open row menu was asked for (the pointer, or null: by its row), to place it again on a resize. */
  let rowMenuAt: { x: number; y: number } | null = null;

  // ---- the back chain (phone and tablet) --------------------------------------------------
  // The shell owns the history; this renderer only says which levels it has open (navPush,
  // navBack: no ids) and follows a user back (navLevel). No history or URL access here.

  /** The levels the shell was told, in rank order. */
  let reported: NavLevel[] = [];
  /** Inside a change of several overlays at once: reported once, at its end (quietly). */
  let navQuiet = 0;

  /** The levels open now, in rank order. */
  function navLevels(): NavLevel[] {
    const out: NavLevel[] = [];
    if (st.current !== null) out.push("chat");
    if (viewer) out.push("viewer");
    if (action || reactors || mediaDialog || emojiDialog || overflow || rowMenu) out.push("sheet");
    return out;
  }

  /**
   * Tell the shell what changed since it was last told (phone and tablet, chats screen): one
   * navBack per level that closed (the top first), then one navPush per level that opened.
   */
  function reportNav(): void {
    syncVoiceSlot(); // an overlay opened or closed
    if (navQuiet > 0 || layout.mode === "desktop" || st.screen !== "chats") return;
    const now = navLevels();
    let k = 0;
    while (k < reported.length && k < now.length && reported[k] === now[k]) k++;
    for (let i = reported.length - 1; i >= k; i--) send({ t: "navBack" });
    for (const level of now.slice(k)) send({ t: "navPush", level });
    reported = now;
  }

  /** Run `fn`, which may open and close several levels, and report only the end result. */
  function quietly(fn: () => void): void {
    navQuiet++;
    try {
      fn();
    } finally {
      navQuiet--;
      reportNav();
    }
  }

  /**
   * A user back landed on `level` (the shell's history moved already): every level above it
   * closes as by the user, and nothing of it is reported back.
   */
  function followNavLevel(level: "list" | NavLevel): void {
    if (layout.mode === "desktop" || st.screen !== "chats") return;
    const rank = (l: "list" | NavLevel): number => l === "list" ? 0 : NAV_LEVELS.indexOf(l) + 1;
    reported = reported.filter((l) => rank(l) <= rank(level));
    quietly(() => {
      if (rank(level) < rank("sheet")) {
        closeOverflow(true);
        closeRowMenu(true);
        closeReactions("user");
        closeAction("user");
        closeEmojiDialog(true);
        closeMediaDialog(true);
      }
      if (rank(level) < rank("viewer")) closeViewer(true);
      if (level === "list") closeConversation();
    });
  }

  /** The page is shown (not a background tab): only then is a conversation "seen". */
  const visible = (): boolean => (doc as { visibilityState?: string }).visibilityState !== "hidden";

  /** Mark the open conversation read if it is visible and has incoming unread messages. */
  function markSeen(): void {
    const id = st.current;
    if (id === null || st.screen !== "chats" || !visible()) return;
    const unread = [...st.msgs.values()].some((m) => m.convId === id && !m.outgoing && m.status === "received");
    if (unread || (st.convs.get(id)?.unread ?? 0) > 0) send({ t: "markRead", convId: id });
  }
  doc.addEventListener("visibilitychange", () => markSeen());

  let countdown: number | null = null;
  function stopCountdown(): void {
    if (countdown !== null) win.clearInterval?.(countdown);
    countdown = null;
  }

  // ---- attachment blob URLs --------------------------------------------------
  // Every blob URL belongs to one tile in st.tiles; it is revoked when the image is
  // closed, the conversation or screen changes, on lock, and when its message or
  // attachment leaves the view. Nothing else creates URLs (the viewer reuses the tile's).

  function dropTile(key: string): void {
    const t = st.tiles.get(key);
    // The viewer shows this URL: it closes before the URL goes.
    if (viewer?.key === key) closeViewer(false);
    // An audio player stops and lets go of the URL before it is revoked.
    audio.drop(key);
    if (t?.url) URL.revokeObjectURL(t.url);
    st.tiles.delete(key);
  }

  // ---- audio players -----------------------------------------------------------
  // The player state machine lives in ./audio.ts; it shares st.tiles (the blob URLs) and goes
  // with each tile through dropTile.
  const audio = new AudioPlayers({
    doc,
    tiles: st.tiles,
    shown: (msgId, index) => {
      const f = shownAttachment(msgId, index);
      return f !== null && isAudioType(f.a.contentType) ? f.a : null;
    },
    node: (key) => tileEls.get(key),
    refresh: (msgId, index) => refreshTile(msgId, index),
    dropTile: (key) => dropTile(key),
    open: (msgId, index) => { send({ t: "openAttachment", msgId, index }); },
  });

  // ---- full-screen viewer ----------------------------------------------------
  // An overlay on top of the renderer (which fills the window), not the Fullscreen
  // API (that would need allow="fullscreen" on the sandboxed iframe). It shows the
  // tile's own blob URL and never makes one; every path that revokes the tile's
  // URL goes through dropTile, which closes the viewer first. While it is open the
  // rest of the renderer is inert, as the shell makes the renderer inert for its dialogs.

  let viewer: { key: string; node: HTMLElement } | null = null;
  /** A viewer closed under the user (not on lock): the tile whose area gets focus once re-rendered. */
  let refocusKey: string | null = null;

  /** The viewer's focusable elements, in document order (✕, plus anything else focusable). */
  function viewerFocusables(node: HTMLElement): HTMLElement[] {
    return [...node.querySelectorAll<HTMLElement>("button, input, textarea, select, a[href], [tabindex]")]
      .filter((e) => e.getAttribute("tabindex") !== "-1" && !(e as HTMLButtonElement).disabled);
  }

  /**
   * The keys of a modal overlay (viewer, media picker, reactor list): the overlay is focusable
   * (tabindex=-1), so a click on a part that is not focusable leaves focus in it and Escape
   * still reaches it; Escape calls `onEscape`; Tab and Shift+Tab cycle through the overlay's
   * own controls only (focus outside them: Tab brings it back in).
   */
  function modalKeys(overlay: HTMLElement, onEscape: () => void): void {
    overlay.setAttribute("tabindex", "-1");
    overlay.addEventListener("keydown", (e) => {
      const k = e as KeyboardEvent;
      if (k.key === "Escape") {
        e.preventDefault();
        onEscape();
      } else if (k.key === "Tab") {
        e.preventDefault();
        const items = viewerFocusables(overlay);
        if (items.length === 0) return;
        const i = items.indexOf(doc.activeElement as HTMLElement);
        const next = k.shiftKey
          ? (i <= 0 ? items[items.length - 1] : items[i - 1])
          : (i < 0 || i === items.length - 1 ? items[0] : items[i + 1]);
        next?.focus?.();
      }
    });
  }

  function openViewer(key: string, msgId: string, index: number): void {
    const url = st.tiles.get(key)?.url;
    if (!url || !shownAttachment(msgId, index) || reactors) return;
    closeViewer(false); // one viewer at a time
    refocusKey = null; // focus moves into the new one
    const overlay = el("div", "viewer", "", doc);
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-modal", "true");
    overlay.setAttribute("aria-label", "Image viewer");
    const close = el("button", "viewer-close", "✕", doc);
    close.setAttribute("type", "button");
    close.setAttribute("aria-label", "Close");
    close.addEventListener("click", () => closeViewer(true));
    // icu:save (Lightbox.dom.tsx L754-761): the shell asks before anything is saved.
    const saveIt = (): void => { if (shownAttachment(msgId, index)) send({ t: "saveAttachment", msgId, index }); };
    const save = el("button", "viewer-save", SAVE_ACTION_TEXT.save, doc);
    save.setAttribute("type", "button");
    save.addEventListener("click", saveIt);
    const img = el("img", "viewer-img", "", doc);
    img.setAttribute("alt", "Image");
    img.addEventListener("error", () => brokenImage(key, msgId, index, url));
    img.src = url;
    // The backdrop closes it; a click on the image (or the buttons) does not.
    overlay.addEventListener("click", (e) => { if (e.target === overlay) closeViewer(true); });
    modalKeys(overlay, () => closeViewer(true));
    // $mod+S saves (Lightbox.dom.tsx L298-315): Ctrl, or Cmd on a Mac.
    overlay.addEventListener("keydown", (e) => {
      const k = e as KeyboardEvent;
      if ((k.ctrlKey || k.metaKey) && !k.altKey && !k.shiftKey && (k.key === "s" || k.key === "S")) {
        e.preventDefault();
        saveIt();
      }
    });
    overlay.append(close, save, img);
    doc.body.appendChild(overlay);
    viewer = { key, node: overlay };
    root.inert = true;
    close.focus?.();
    reportNav();
  }

  /**
   * Close the viewer. `refocus` (a user close): focus back to the tile's Full screen
   * button now. Otherwise (the image was pruned, broke, or the screen goes), if focus was
   * in the viewer, the tile's area gets it once re-rendered (flushViewerFocus); callers
   * that lock or change screen drop that with revokeAll.
   */
  function closeViewer(refocus: boolean): void {
    const v = viewer;
    if (!v) return;
    const active = doc.activeElement;
    // No hasFocus/activeElement (tests): assume focus was in the viewer, as it is while open.
    const hadFocus = (doc.hasFocus?.() ?? true) && (!active || active === doc.body || v.node.contains(active));
    viewer = null;
    v.node.remove();
    root.inert = false;
    if (refocus) focusAfterViewer(v.key, ".att-full");
    else if (hadFocus) refocusKey = v.key;
    reportNav();
  }

  /**
   * Focus after a closed viewer, never left on body: the live tile's `prefer` control or
   * first button; a tile without buttons; else the message list (or the pane) as a
   * script-only focus target (tabindex=-1, not a tab stop).
   */
  function focusAfterViewer(key: string, prefer = "button"): void {
    const tile = tileEls.get(key);
    const live = tile && doc.body.contains(tile) ? tile : null;
    const target = live?.querySelector<HTMLElement>(prefer) ?? live?.querySelector<HTMLElement>("button") ?? null;
    if (target) { target.focus?.(); return; }
    const box = live ?? msgSection ?? ui.pane ?? null;
    if (!box) return;
    box.setAttribute("tabindex", "-1");
    box.focus?.();
  }

  /** After a re-render: move focus for a viewer that closed under the user, if any. */
  function flushViewerFocus(): void {
    const key = refocusKey;
    refocusKey = null;
    if (key !== null) focusAfterViewer(key);
  }

  /** The shown image (blob `url`) failed to decode: revoke it and mark the tile damaged. */
  function brokenImage(key: string, msgId: string, index: number, url: string): void {
    // Only the tile's current image: a stale <img> of a closed view changes nothing.
    if (st.tiles.get(key)?.url !== url) return;
    dropTile(key);
    st.tiles.set(key, { url: null, loading: false, error: "damaged" });
    refreshTile(msgId, index);
    // If the viewer closed under the user: focus to the surviving tile, not body.
    flushViewerFocus();
  }

  /** Lock, screen or conversation change: every URL goes, and no focus is restored. */
  function revokeAll(): void {
    endGesture();
    endRowPress();
    quietly(() => {
      closeOverflow(false);
      closeRowMenu(false);
      closeReactions("drop");
      closeAction("drop");
      closeEmojiDialog(false);
      for (const key of new Set([...st.tiles.keys(), ...audio.keys()])) dropTile(key);
      refocusKey = null;
    });
  }

  /** Forget tiles whose message or attachment is no longer in the open conversation. */
  function pruneTiles(): void {
    for (const key of new Set([...st.tiles.keys(), ...audio.keys()])) {
      const i = key.indexOf(":");
      const m = st.msgs.get(key.slice(i + 1));
      const index = Number(key.slice(0, i));
      const a = m?.attachments.find((x) => x.index === index);
      const t = st.tiles.get(key);
      // A shown or loading tile whose attachment is no longer of its kind goes too: an
      // allowlisted image without a player, or an audio type with one.
      const shown = t?.url != null || t?.loading === true;
      const kindOk = a !== undefined && (isAudioType(a.contentType)
        ? !shown || audio.has(key)
        : !audio.has(key) && (!shown || imageType(a.contentType) !== null));
      if (!m || m.convId !== st.current || !a || !kindOk) dropTile(key);
    }
  }

  /** The attachment `index` of message `msgId`, only if it is in the open conversation on screen. */
  function shownAttachment(msgId: string, index: number): { m: Message; a: AttachmentView } | null {
    if (st.screen !== "chats" || st.current === null) return null;
    const m = st.msgs.get(msgId);
    if (!m || m.convId !== st.current) return null;
    const a = m.attachments.find((x) => x.index === index);
    return a ? { m, a } : null;
  }

  function footerText(): string {
    const v = st.release === null ? "" : ` v${st.release}`;
    // Never "Signed release ... verified" for a CI build: its key is thrown away.
    const sig = st.signer ? ` · signer ${short(st.signer)}` : "";
    if (st.channel === "ci-ephemeral") return `UNRELEASED CI BUILD${v} · throwaway key, not an owner release${sig}`;
    return `Signed release${v} · verified${sig}`;
  }

  function refreshBuild(): void {
    const parts: string[] = [];
    if (st.channel === "ci-ephemeral") {
      parts.push("Unreleased CI build: signed with a throwaway key, not by the owner. Do not use it for real accounts.");
    }
    if (st.refused) parts.push(refusalText(st.refused, st.channel, st.signer));
    const kids: HTMLElement[] = [el("span", "build-text", parts.join(" "), doc)];
    // A CI install only (a throwaway key, nothing to protect) whose worker refused another build:
    // the shell checks the same condition again, confirms, and resets. Never on an owner release.
    if (st.channel === "ci-ephemeral" && st.refused?.kind === "mismatch") {
      const load = el("button", "build-load", "Load new build", doc);
      load.setAttribute("type", "button");
      load.addEventListener("click", () => { send({ t: "loadNewBuild" }); });
      kids.push(load);
    }
    banner.replaceChildren(...kids);
    banner.hidden = parts.length === 0;
    if (ui.footer) ui.footer.textContent = footerText();
  }

  function lockIcon(): HTMLElement {
    const s = el("span", "lock-icon", "", doc);
    s.setAttribute("aria-hidden", "true");
    return s;
  }

  // ---- pair (connect to the vault) -----------------------------------------
  function pairScreen(): HTMLElement {
    const card = el("section", "card narrow pair", "", doc);
    const notice = el("div", "note warn", "", doc);
    notice.setAttribute("role", "status");
    notice.hidden = true;
    const body = el("div", "stack center", "", doc);
    const foot = el("div", "foot", "", doc);
    const footer = el("span", "", footerText(), doc);
    foot.appendChild(footer);
    card.append(notice, body, foot);
    ui = { notice, pairBody: body, footer };
    refreshPair();
    return card;
  }

  function refreshPair(): void {
    const body = ui.pairBody;
    if (st.screen !== "pair" || !body) return;
    const p = st.pair;
    const nodes: HTMLElement[] = [lockIcon()];
    if (p.stage === "closed") {
      nodes.push(el("h1", "", "Vault disconnected", doc));
      const why = el("div", "note " + (ERR_REASONS.has(p.reason) ? "err" : "warn"), CLOSED_TEXT[p.reason], doc);
      why.setAttribute("role", "status");
      nodes.push(why, el("p", "muted", "Nothing is stored in this browser.", doc));
      const retry = el("button", "primary", "Connect again", doc);
      retry.setAttribute("type", "button");
      retry.addEventListener("click", () => {
        if (st.pair.stage !== "closed") return;
        st.pair = { ...PAIR_START };
        st.qr = null;
        refreshPair();
        send({ t: "retryPair" });
      });
      nodes.push(retry);
    } else if (p.stage === "connect") {
      nodes.push(el("h1", "", "Connect to your vault", doc),
        el("p", "muted", "Open your vault app on your phone and scan", doc));
      const box = el("div", "qrbox", "", doc);
      box.appendChild(st.qr ? renderQr(st.qr, doc, "Vault pairing QR code") : el("div", "qr-empty", "", doc));
      nodes.push(box);
    } else {
      const waiting = p.stage === "waiting";
      // With a code, the compare instruction stays up while waiting: the code
      // check is what protects against a man in the middle.
      nodes.push(el("h1", "", p.sas !== null ? "Compare code" : "Waiting for approval", doc));
      if (p.sas !== null) {
        // Text only: six validated ASCII digits, set through textContent.
        nodes.push(el("p", "sas", p.sas, doc),
          el("p", "muted", "Confirm on your phone and here.", doc),
          el("p", "", "Only confirm if your phone shows exactly this code.", doc),
          el("p", "muted", "If your phone shows a different code or no code at all, press Cancel: someone else may have read your pairing code.", doc));
        nodes.push(...decisionButtons(p));
      }
      if (waiting) {
        const w = el("p", "muted waiting", "Waiting for approval", doc);
        w.setAttribute("role", "status");
        nodes.push(w);
      }
    }
    body.replaceChildren(...nodes);
  }

  /** "Codes match" (until pressed) and "Cancel" (until pressed) on the compare screen. */
  function decisionButtons(p: PairView): HTMLElement[] {
    if (p.decision === "cancelled") {
      const c = el("p", "muted", "Cancelling…", doc);
      c.setAttribute("role", "status");
      return [c];
    }
    const out: HTMLElement[] = [];
    const row = el("div", "decide", "", doc);
    if (p.decision === "none") {
      const ok = el("button", "primary", "Codes match", doc);
      ok.setAttribute("type", "button");
      ok.addEventListener("click", () => {
        if (st.pair.sas === null || st.pair.decision !== "none" || st.pair.stage === "closed") return;
        st.pair = { ...st.pair, decision: "confirmed" };
        send({ t: "confirmSas" });
        refreshPair();
      });
      row.appendChild(ok);
    } else {
      out.push(el("p", "muted", "Confirmed in this browser.", doc));
    }
    const cancel = el("button", "secondary", "Cancel", doc);
    cancel.setAttribute("type", "button");
    cancel.addEventListener("click", () => {
      if (st.pair.sas === null || st.pair.decision === "cancelled" || st.pair.stage === "closed") return;
      st.pair = { ...st.pair, decision: "cancelled" };
      send({ t: "cancelPairing" });
      refreshPair();
    });
    row.appendChild(cancel);
    out.push(row);
    return out;
  }

  // ---- link ----------------------------------------------------------------
  function linkScreen(): HTMLElement {
    const sec = el("section", "card wide", "", doc);
    const left = el("div", "stack grow", "", doc);
    left.appendChild(el("h1", "", "Link this browser to your phone", doc));
    const check = el("div", "check", "", doc);
    const withHistory = el("input", "", "", doc);
    withHistory.id = "with-history";
    withHistory.type = "checkbox";
    withHistory.checked = true;
    const checkLabel = el("label", "", "Transfer message history", doc);
    checkLabel.setAttribute("for", "with-history");
    check.append(withHistory, checkLabel);
    left.appendChild(check);
    // How much history to import: fixed presets (the archive has no index to preview).
    const daysField = el("div", "field", "", doc);
    const daysLabel = el("label", "", "History to import", doc);
    daysLabel.setAttribute("for", "history-days");
    const days = el("select", "", "", doc);
    days.id = "history-days";
    for (const p of HISTORY_PRESETS) {
      const opt = el("option", "", p.label, doc);
      opt.value = p.value;
      opt.selected = p.days === HISTORY_DAYS_DEFAULT;
      days.appendChild(opt);
    }
    days.setAttribute("aria-describedby", "history-days-note");
    const daysNote = el("span", "muted small", "To import more later you have to link again.", doc);
    daysNote.id = "history-days-note";
    daysField.append(daysLabel, days, daysNote);
    left.appendChild(daysField);
    withHistory.addEventListener("change", refreshLink);
    const ol = el("ol", "steps", "", doc);
    for (const s of ["Open Signal on your phone.", "Go to Settings → Linked devices.",
      "Tap “Link new device” and scan this code."]) ol.appendChild(el("li", "", s, doc));
    left.appendChild(ol);
    const field = el("div", "field", "", doc);
    const l = el("label", "", "Device name shown on your phone", doc);
    l.setAttribute("for", "devname");
    const name = el("input", "", "", doc);
    name.id = "devname";
    name.type = "text";
    name.maxLength = 64;
    name.value = "signal-web";
    field.append(l, name);
    left.append(field, el("div", "note ok",
      "Your keys are sent from your phone end-to-end encrypted to this browser. The relay and server only see ciphertext.", doc));
    const status = el("p", "muted", "", doc);
    left.appendChild(status);
    const right = el("div", "stack center", "", doc);
    const qrBox = el("div", "qrbox", "", doc);
    const btn = el("button", "secondary", "", doc);
    btn.setAttribute("type", "button");
    btn.addEventListener("click", () => {
      const deviceName = name.value.trim().slice(0, 64);
      st.linkStatus = "waiting";
      st.qr = null;
      refreshLink();
      const h = withHistory.checked;
      // Not `??`: a preset's null (everything) is a choice, not a missing value.
      const preset = HISTORY_PRESETS.find((p) => p.value === days.value);
      const historyDays = preset ? preset.days : HISTORY_DAYS_DEFAULT;
      send(deviceName ? { t: "startLinking", deviceName, withHistory: h, historyDays }
        : { t: "startLinking", withHistory: h, historyDays });
    });
    right.append(qrBox, el("span", "muted small", "The code is generated locally and never leaves this device unencrypted.", doc), btn);
    sec.append(left, right);
    ui = { qrBox, linkStatus: status, linkBtn: btn, withHistory, historyDays: days };
    refreshLink();
    return sec;
  }

  function refreshLink(): void {
    if (st.screen !== "link" || !ui.qrBox || !ui.linkStatus || !ui.linkBtn) return;
    ui.qrBox.replaceChildren(st.qr ? renderQr(st.qr, doc) : el("div", "qr-empty", "", doc));
    ui.linkStatus.textContent =
      st.linkStatus === "error" ? "Linking failed. Get a new code and try again."
        : st.linkStatus === "waiting"
          ? (st.qr ? "Waiting for your phone to scan the code…" : "Generating code…")
          : "Choose a name, then show the code.";
    ui.linkBtn.textContent = st.linkStatus === "idle" ? "Show code" : "New code";
    ui.linkBtn.disabled = st.linkStatus === "waiting";
    // The choice goes with the code: fixed while a code is shown.
    if (ui.withHistory) ui.withHistory.disabled = st.linkStatus === "waiting";
    // The window only applies with history.
    if (ui.historyDays) ui.historyDays.disabled = st.linkStatus === "waiting" || !ui.withHistory?.checked;
  }

  // ---- chats ---------------------------------------------------------------
  function chatsScreen(): HTMLElement {
    const shell = el("div", "chats", "", doc);
    const aside = el("aside", "side", "", doc);
    const head = el("div", "side-head", "", doc);
    const lock = el("button", "ghost", "", doc);
    lock.setAttribute("type", "button");
    lock.setAttribute("aria-label", LAYOUT_TEXT.lock);
    // In phone and tablet the text is visually hidden (refreshLayout): the icon alone shows.
    const lockLabel = el("span", "", LAYOUT_TEXT.lock, doc);
    lock.append(lockIcon(), lockLabel);
    lock.addEventListener("click", () => {
      revokeAll();
      wipeSending();
      picturesLocked = true;
      refreshDrafts();
      refreshMessages(false);
      send({ t: "lock" });
    });
    // Sun in dark (switch to light), moon in light (switch to dark). Not optimistic:
    // the icon follows the shell's "theme" update once the vault has stored the choice.
    const themeToggle = el("button", "ghost theme-toggle", "", doc);
    themeToggle.setAttribute("type", "button");
    themeToggle.addEventListener("click", () => { send({ t: "setTheme", mode: st.theme === "dark" ? "light" : "dark" }); });
    // One button for off and the three contents (facts 6.13). It shows only what the shell
    // last reported: a click only asks, and further clicks wait for the answers.
    const notifyToggle = el("button", "ghost notify-toggle", "", doc);
    notifyToggle.setAttribute("type", "button");
    notifyToggle.addEventListener("click", () => cycleNotify());
    const notifyNote = el("div", "notify-note", "", doc);
    notifyNote.setAttribute("role", "status");
    notifyNote.hidden = true;
    // Names the state a click led to (touch has no hover); in the DOM before it is filled.
    const notifyStatus = el("div", "notify-status", "", doc);
    notifyStatus.setAttribute("role", "status");
    const reset = el("button", "ghost reset-entry", "Reset", doc);
    reset.setAttribute("type", "button");
    reset.setAttribute("aria-label", "Reset signal-web data");
    // The shell asks for the confirmation in its own dialog.
    reset.addEventListener("click", () => send({ t: "resetData" }));
    // The settings entry of the media picker (the same dialog as the card after the import).
    const mediaEntry = el("button", "ghost media-entry", MEDIA_TEXT.entry, doc);
    mediaEntry.setAttribute("type", "button");
    mediaEntry.setAttribute("aria-label", MEDIA_TEXT.title);
    mediaEntry.addEventListener("click", () => openMediaDialog());
    const actions = el("div", "side-actions", "", doc);
    // The bell's status line hangs under the buttons as an overlay (renderer.css).
    // Phone and tablet: the theme, Media and Reset move into this ⋮ menu (hidden on desktop).
    const listOverflow = overflowButton(() => openOverflow("list", listOverflow));
    actions.append(themeToggle, notifyToggle, mediaEntry, reset, lock, listOverflow, notifyStatus);
    const listTitle = el("h1", "", LAYOUT_TEXT.desktopTitle, doc);
    head.append(listTitle, actions, notifyNote);
    const search = el("input", "search", "", doc);
    search.type = "search";
    search.placeholder = "Search";
    search.setAttribute("aria-label", "Search chats");
    search.value = st.search;
    search.addEventListener("input", () => { st.search = search.value; refreshList(); });
    const searchWrap = el("div", "pad", "", doc);
    searchWrap.appendChild(search);
    const pill = el("div", "pill", "", doc);
    pill.setAttribute("role", "status");
    const history = el("div", "history", "", doc);
    history.setAttribute("role", "status");
    history.hidden = true;
    const media = el("div", "history media-load", "", doc);
    media.setAttribute("role", "status");
    media.hidden = true;
    // "Connecting..." / "Loading..." until the stored list has loaded (refreshListStatus).
    // The one live region while the list loads: the connection pill is silenced until then
    // (refreshListStatus), so "Connecting..." -> "Loading..." is said once.
    const listStatus = loadingIndicator(doc, LOAD_TEXT.connecting, "list-status");
    const list = el("nav", "list", "", doc);
    list.setAttribute("aria-label", "Conversations");
    rowGestures(list);
    const foot = el("div", "side-foot", footerText(), doc);
    aside.append(head, searchWrap, pill, history, media, listStatus, list, foot);
    const pane = el("main", "pane", "", doc);
    // Files dropped on the open chat (messages or composer) become drafts. A file drag is
    // always swallowed (the frame never navigates to a dropped file); other drags are not.
    const canDrop = (): boolean => st.current !== null && sendStateOf(st.convs.get(st.current)) === "ok";
    pane.addEventListener("dragover", (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      if (e.dataTransfer) e.dataTransfer.dropEffect = canDrop() ? "copy" : "none";
    });
    pane.addEventListener("drop", (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      const id = st.current;
      if (id !== null && canDrop() && e.dataTransfer) addFiles(id, e.dataTransfer.files);
    });
    // The incoming call bar (plan R14): one for the whole app, whatever chat is open (or none);
    // fixed at the top, so it covers the content without moving it and adds no back level.
    const callSlot = el("div", "call-slot", "", doc);
    // A failed Decline is said in the status region (callStatus), for any known chat: the core
    // ends the ring before it sends, so the bar is gone when the failure comes. It is outside
    // the panes, so it shows with no chat open and on the phone list too.
    watchCardSwipe(callSlot);
    shell.append(aside, pane, callSlot);
    ui = {
      list, listStatus, pill, pane, footer: foot, themeToggle, notifyToggle, notifyNote, notifyStatus, history, media, mediaEntry,
      side: aside, listTitle, lockLabel, listOverflow, chats: shell, search, callSlot, callStatus,
    };
    refreshLayout();
    refreshTheme();
    refreshNotify();
    refreshPill();
    refreshListStatus();
    refreshHistory();
    refreshMediaPanel();
    refreshList();
    refreshPane();
    callDrawn = null;
    refreshCallBar();
    return shell;
  }

  function refreshTheme(): void {
    const b = ui.themeToggle;
    if (!b) return;
    const dark = st.theme === "dark";
    b.setAttribute("aria-label", dark ? "Switch to light" : "Switch to dark");
    b.replaceChildren(themeIcon(dark ? "sun" : "moon", doc));
  }

  /** Off, or what notifications show, as the shell last reported. */
  function notifyState(): "off" | NotifyContent {
    return st.notify ? st.notifyContent : "off";
  }

  /** A bell click: ask for the next state (off, count, name, message, off). */
  function cycleNotify(): void {
    if (notifyKnown.size < 2 || notifyWaits.size > 0) return;
    const from = notifyState();
    notifyFrom = from;
    st.notifyNote = "none";
    clearNotifyStatus();
    refreshNotify();
    if (from === "off") {
      // Turning on always starts at the most private content, whatever is stored.
      notifyWaits.add("setting").add("content");
      // Content first: the worker stores it before it turns notifications on.
      send({ t: "setNotifyContent", content: "count" });
      send({ t: "setNotify", on: true });
    } else if (from === "message") {
      notifyWaits.add("setting");
      send({ t: "setNotify", on: false });
    } else {
      notifyWaits.add("content");
      send({ t: "setNotifyContent", content: from === "count" ? "name" : "message" });
    }
  }

  /** The shell reported `answer`; once a click has all its answers, name a changed state. */
  function notifyAnswered(answer: "setting" | "content"): void {
    notifyWaits.delete(answer);
    refreshNotify();
    if (notifyWaits.size > 0 || notifyFrom === null) return;
    const state = notifyState();
    const changed = state !== notifyFrom;
    notifyFrom = null;
    const n = ui.notifyStatus;
    // A blocked or unsupported note says it: no overlay over that.
    if (!changed || !n || st.notifyNote !== "none") return;
    clearNotifyStatus();
    n.textContent = NOTIFY_STATE_TEXT[state];
    notifyStatusTimer = win.setTimeout?.(clearNotifyStatus, NOTIFY_STATUS_MS) ?? null;
  }

  function clearNotifyStatus(): void {
    if (notifyStatusTimer !== null) win.clearTimeout?.(notifyStatusTimer);
    notifyStatusTimer = null;
    if (ui.notifyStatus) ui.notifyStatus.textContent = "";
  }

  function refreshNotify(): void {
    const b = ui.notifyToggle;
    if (b) {
      const state = notifyState();
      b.setAttribute("title", NOTIFY_STATE_TEXT[state]);
      b.setAttribute("aria-label", NOTIFY_STATE_TEXT[state]);
      b.setAttribute("data-state", state);
      b.replaceChildren(bellIcon(BELL_ICON[state], doc));
    }
    const n = ui.notifyNote;
    if (n) {
      n.textContent = st.notifyNote === "none" ? "" : NOTIFY_TEXT[st.notifyNote];
      n.hidden = st.notifyNote === "none";
    }
  }

  /**
   * The history panel: the phase's fixed text with numbers, "Skip history" while
   * waiting, "Stop for now" while downloading, checking or importing, and Dismiss
   * once finished. Hidden when there is nothing to show.
   */
  function refreshHistory(): void {
    const box = ui.history;
    if (!box) return;
    const h = st.history;
    const nodes: HTMLElement[] = [];
    const finished = h === null || h.p.phase === "done" || h.p.phase === "failed";
    if (h && !(finished && st.historyDismissed)) {
      const line = el("p", "history-text", historyText(h.p, Date.now() - h.at), doc);
      nodes.push(line);
      const busy = st.historyBusy !== "none";
      if (h.p.phase === "waiting") {
        const skip = el("button", "secondary small", busy ? "Skipping…" : "Skip history", doc);
        skip.setAttribute("type", "button");
        skip.disabled = busy;
        skip.addEventListener("click", () => {
          if (st.historyBusy !== "none" || st.history?.p.phase !== "waiting") return;
          st.historyBusy = "skip";
          st.historyNote = null;
          refreshHistory();
          send({ t: "skipHistory" });
        });
        nodes.push(skip);
      } else if (STOPPABLE.has(h.p.phase)) {
        const stop = el("button", "secondary small", STOP_LABEL, doc);
        stop.setAttribute("type", "button");
        stop.disabled = busy;
        stop.addEventListener("click", () => {
          if (st.historyBusy !== "none" || !st.history || !STOPPABLE.has(st.history.p.phase)) return;
          st.historyBusy = "stop";
          st.historyNote = null;
          refreshHistory();
          send({ t: "stopHistory" });
        });
        nodes.push(stop);
      } else if (h.p.phase === "done" && !st.historyDismissed) {
        // The media picker's card: media of the imported history is only fetched on demand.
        const card = el("div", "media-card", "", doc);
        const open = el("button", "secondary small", MEDIA_TEXT.title, doc);
        open.setAttribute("type", "button");
        open.addEventListener("click", () => openMediaDialog());
        card.append(el("p", "", MEDIA_TEXT.card, doc), open);
        nodes.push(card);
      }
    }
    if (st.historyNote !== null && !(PAUSED_NOTES.has(st.historyNote) && st.historyDismissed)) {
      nodes.push(el("p", "history-note", st.historyNote, doc));
    }
    const done = (h !== null && finished) || (st.historyNote !== null && PAUSED_NOTES.has(st.historyNote));
    if (nodes.length > 0 && done && !st.historyDismissed) {
      const dismiss = el("button", "secondary small", "Dismiss", doc);
      dismiss.setAttribute("type", "button");
      dismiss.addEventListener("click", () => {
        st.historyDismissed = true;
        if (st.historyNote !== null && PAUSED_NOTES.has(st.historyNote)) st.historyNote = null;
        refreshHistory();
      });
      nodes.push(dismiss);
    }
    box.replaceChildren(...nodes);
    box.hidden = nodes.length === 0;
  }

  // ---- media picker ------------------------------------------------------------
  // A dialog over the renderer (like the viewer): two linked sliders over the core's
  // per-day table (counts and sizes only). The linkage is computed here, on the table.

  interface MediaDialog {
    phase: MediaPhase;
    node: HTMLElement;
    body: HTMLElement;
    load: HTMLButtonElement;
    table: MediaTable | null;
    pick: MediaPick | null;
    backfill: { done: number; total: number } | null;
    /** A fixed line under the sliders (an answer to Load), or null. */
    note: string | null;
    /** Retries asked for while waiting for Signal's time (capped at MEDIA_RETRIES). */
    retries: number;
    /** The pick came from the days slider (or is the initial one), not the size slider. */
    fromDays?: boolean | undefined;
    /** Live controls of the ready phase. */
    days?: HTMLInputElement | undefined; size?: HTMLInputElement | undefined;
    daysLabel?: HTMLElement | undefined; daysOut?: HTMLElement | undefined; sizeOut?: HTMLElement | undefined;
    capNote?: HTMLElement | undefined; noteEl?: HTMLElement | undefined;
  }
  let mediaDialog: MediaDialog | null = null;
  let mediaTimer: number | null = null;
  /** A mediaBacklog request was sent and its answer has not arrived (retries wait for it). */
  let backlogInFlight = false;
  /** The answers the last bell click still waits for; further clicks are ignored meanwhile. */
  const notifyWaits = new Set<"setting" | "content">();
  /** The state at that click, to name the new one once it is reported. */
  let notifyFrom: "off" | NotifyContent | null = null;
  /**
   * What the shell has reported this session; clicks wait for both, or that first report
   * would pass for a click's answer (the protocol has no request ids).
   */
  const notifyKnown = new Set<"setting" | "content">();
  let notifyStatusTimer: number | null = null;

  function askBacklog(): void {
    backlogInFlight = true;
    send({ t: "mediaBacklog" });
  }

  function stopMediaTimer(): void {
    if (mediaTimer !== null) win.clearInterval?.(mediaTimer);
    mediaTimer = null;
  }

  /** Waiting for Signal's time: ask again (on a timer tick or a connection event), capped. */
  function retryMediaBacklog(): void {
    const d = mediaDialog;
    if (!d || d.phase !== "waiting") return;
    if (d.retries >= MEDIA_RETRIES) {
      stopMediaTimer();
      return;
    }
    // Only one counted retry per answer: a request still in flight is not asked again.
    if (backlogInFlight) return;
    d.retries++;
    askBacklog();
    if (d.retries >= MEDIA_RETRIES) {
      stopMediaTimer();
      renderMediaDialog();
    }
  }

  /** Open the dialog (card or settings entry) and ask for the table. */
  function openMediaDialog(): void {
    if (st.screen !== "chats" || mediaDialog || viewer || reactors) return;
    const overlay = el("div", "media-dialog", "", doc);
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-modal", "true");
    overlay.setAttribute("aria-labelledby", "media-title");
    const box = el("div", "media-box", "", doc);
    const title = el("h2", "", MEDIA_TEXT.title, doc);
    title.id = "media-title";
    const body = el("div", "media-body", "", doc);
    const row = el("div", "media-actions", "", doc);
    const notNow = el("button", "secondary", MEDIA_TEXT.notNow, doc);
    notNow.setAttribute("type", "button");
    notNow.addEventListener("click", () => closeMediaDialog(true));
    const load = el("button", "primary", MEDIA_TEXT.load, doc);
    load.setAttribute("type", "button");
    load.addEventListener("click", () => {
      const d = mediaDialog;
      if (!d || d.phase !== "ready" || !d.pick || !d.table || d.pick.maxBytes <= 0) return;
      d.phase = "starting";
      d.note = null;
      st.mediaStopped = false;
      renderMediaDialog();
      send({ t: "loadMedia", days: d.pick.days, maxBytes: mediaLoadBytes(d.table, d.pick, d.fromDays !== false) });
    });
    row.append(notNow, load);
    box.append(title, body, row);
    overlay.appendChild(box);
    modalKeys(overlay, () => closeMediaDialog(true));
    doc.body.appendChild(overlay);
    root.inert = true;
    mediaDialog = { phase: "counting", node: overlay, body, load, table: null, pick: null, backfill: null, note: null, retries: 0 };
    renderMediaDialog();
    notNow.focus?.();
    askBacklog();
    reportNav();
  }

  /** Close the dialog; `refocus`: the user closed it (focus back to the settings entry). */
  function closeMediaDialog(refocus: boolean): void {
    const d = mediaDialog;
    if (!d) return;
    mediaDialog = null;
    stopMediaTimer();
    d.node.remove();
    if (!viewer && !emojiDialog) root.inert = false;
    reportNav();
    // Phone and tablet: the settings entry is in the ⋮ menu (its button is not shown).
    if (refocus) (layout.mode === "desktop" ? ui.mediaEntry : ui.listOverflow)?.focus?.();
  }

  /** Rebuild the dialog body for its phase (slider moves only update the readouts). */
  function renderMediaDialog(): void {
    const d = mediaDialog;
    if (!d) return;
    const nodes: HTMLElement[] = [];
    d.days = d.size = undefined;
    d.daysLabel = d.daysOut = d.sizeOut = d.capNote = d.noteEl = undefined;
    const line = (text: string): HTMLElement => el("p", "media-line", text, doc);
    switch (d.phase) {
      case "counting":
        nodes.push(line(MEDIA_TEXT.counting));
        break;
      case "backfill":
        nodes.push(line(mediaBackfillText(d.backfill?.done ?? 0, d.backfill?.total ?? 0)));
        break;
      case "waiting":
        nodes.push(line(d.retries >= MEDIA_RETRIES ? MEDIA_TEXT.waitingGaveUp : MEDIA_TEXT.waiting));
        break;
      case "failed":
        nodes.push(line(MEDIA_TEXT.failed));
        break;
      case "ready":
      case "starting":
        nodes.push(...mediaSliders(d));
        break;
    }
    d.body.replaceChildren(...nodes);
    refreshMediaReadouts();
  }

  /** The sliders for the table (or why there is nothing to choose). */
  function mediaSliders(d: MediaDialog): HTMLElement[] {
    const t = d.table;
    if (!t) return [];
    const max = mediaSizeMax(t);
    const out: HTMLElement[] = [];
    if (max <= 0) {
      out.push(el("p", "media-line", t.remainingCapBytes <= 0 ? MEDIA_TEXT.full : MEDIA_TEXT.empty, doc));
      d.pick = null;
      return out;
    }
    const busy = d.phase === "starting";
    // Days back.
    const daysField = el("div", "media-field", "", doc);
    const daysHead = el("div", "media-head", "", doc);
    const daysLabel = el("label", "", "", doc);
    daysLabel.setAttribute("for", "media-days");
    const daysOut = el("span", "media-out", "", doc);
    daysHead.append(daysLabel, daysOut);
    const days = el("input", "range", "", doc);
    days.id = "media-days";
    days.type = "range";
    days.setAttribute("min", "1");
    days.setAttribute("max", String(t.maxDays));
    days.setAttribute("step", "1");
    days.disabled = busy;
    days.addEventListener("input", () => {
      const cur = mediaDialog;
      if (!cur || cur.phase !== "ready" || !cur.table) return;
      cur.pick = mediaPickDays(cur.table, Number(days.value));
      cur.fromDays = true;
      cur.note = null;
      if (cur.size) cur.size.value = String(sizePos(cur.pick.maxBytes, mediaSizeMax(cur.table)));
      refreshMediaReadouts();
    });
    daysField.append(daysHead, days);
    // Size.
    const sizeField = el("div", "media-field", "", doc);
    const sizeHead = el("div", "media-head", "", doc);
    const sizeLabel = el("label", "", MEDIA_TEXT.size, doc);
    sizeLabel.setAttribute("for", "media-size");
    const sizeOut = el("span", "media-out", "", doc);
    sizeHead.append(sizeLabel, sizeOut);
    const size = el("input", "range", "", doc);
    size.id = "media-size";
    size.type = "range";
    size.setAttribute("min", "0");
    size.setAttribute("max", String(SIZE_STEPS));
    size.setAttribute("step", "1");
    size.disabled = busy;
    size.addEventListener("input", () => {
      const cur = mediaDialog;
      if (!cur || cur.phase !== "ready" || !cur.table) return;
      // The thumb stays where the user put it; the days snap, the readout is exact.
      cur.pick = mediaPickSize(cur.table, sizeAt(Number(size.value), mediaSizeMax(cur.table)));
      cur.fromDays = false;
      cur.note = null;
      if (cur.days) cur.days.value = String(cur.pick.days);
      refreshMediaReadouts();
    });
    sizeField.append(sizeHead, size);
    const capNote = el("p", "media-note", "", doc);
    const noteEl = el("p", "media-note", "", doc);
    noteEl.setAttribute("role", "status");
    out.push(daysField, sizeField, capNote, el("p", "media-note", mediaWindowText(t.maxDays), doc), noteEl);
    if (!d.pick) {
      d.pick = mediaPickDays(t, t.maxDays);
      d.fromDays = true;
    }
    days.value = String(d.pick.days);
    size.value = String(sizePos(d.pick.maxBytes, max));
    Object.assign(d, { days, size, daysLabel, daysOut, sizeOut, capNote, noteEl });
    return out;
  }

  /** Readouts, notes and the Load button from the dialog's current pick. */
  function refreshMediaReadouts(): void {
    const d = mediaDialog;
    if (!d) return;
    const p = d.pick;
    if (p && d.daysLabel && d.daysOut && d.sizeOut && d.capNote) {
      d.daysLabel.textContent = mediaDaysLabel(p.days);
      d.daysOut.textContent = mediaPeriodText(p);
      d.sizeOut.textContent = formatSize(p.maxBytes);
      d.days?.setAttribute("aria-valuetext", `${mediaDaysLabel(p.days)}: ${mediaPeriodText(p)}`);
      d.size?.setAttribute("aria-valuetext", formatSize(p.maxBytes));
      const cap = p.capped ? mediaCapText(d.table?.remainingCapBytes ?? 0) : p.tooSmall ? MEDIA_TEXT.tooSmall : "";
      d.capNote.textContent = cap;
      d.capNote.hidden = cap === "";
    }
    if (d.noteEl) {
      const note = d.phase === "starting" ? MEDIA_TEXT.starting : d.note ?? "";
      d.noteEl.textContent = note;
      d.noteEl.hidden = note === "";
    }
    d.load.disabled = d.phase !== "ready" || !p || p.maxBytes <= 0;
  }

  /** Back to choosing after an answer to Load, with `note` under the sliders. */
  function mediaChooseAgain(note: string): void {
    const d = mediaDialog;
    if (!d || d.phase !== "starting") return;
    d.phase = "ready";
    d.note = note;
    renderMediaDialog();
  }

  /** The media load panel: progress with Stop, or the outcome with Dismiss. */
  function refreshMediaPanel(): void {
    const box = ui.media;
    if (!box) return;
    const m = st.media;
    const nodes: HTMLElement[] = [];
    if (m) {
      const text = m.kind === "running" ? (m.p ? mediaProgressText(m.p) : MEDIA_TEXT.loading)
        : m.kind === "unreadable" ? MEDIA_TEXT.loading
          : m.kind === "done" ? mediaDoneText(m.kept, m.failed)
            : MEDIA_TEXT.stopped;
      nodes.push(el("p", "media-progress", text, doc));
      if (m.kind === "running" || m.kind === "unreadable") {
        const stop = el("button", "secondary small", st.mediaStopping ? MEDIA_TEXT.stopping : MEDIA_TEXT.stop, doc);
        stop.setAttribute("type", "button");
        stop.disabled = st.mediaStopping;
        stop.addEventListener("click", () => {
          if (st.mediaStopping || (st.media?.kind !== "running" && st.media?.kind !== "unreadable")) return;
          st.mediaStopping = true;
          st.mediaNote = null;
          refreshMediaPanel();
          send({ t: "stopMediaLoad" });
        });
        nodes.push(stop);
      } else {
        const dismiss = el("button", "secondary small", "Dismiss", doc);
        dismiss.setAttribute("type", "button");
        dismiss.addEventListener("click", () => {
          st.media = null;
          st.mediaNote = null;
          refreshMediaPanel();
        });
        nodes.push(dismiss);
      }
    }
    if (st.mediaNote !== null) nodes.push(el("p", "history-note", st.mediaNote, doc));
    box.replaceChildren(...nodes);
    box.hidden = nodes.length === 0;
  }

  /** A media load runs (progress known or not): the dialog's Load got its answer. */
  function mediaRunning(p: MediaLoadProgress | null): void {
    const cur = st.media;
    if (mediaDialog?.phase === "starting") closeMediaDialog(true);
    if (p === null && (cur?.kind === "running" || cur?.kind === "unreadable")) return;
    // The same numbers again change nothing (no re-render: Stop keeps its focus).
    if (p !== null && cur?.kind === "running" && cur.p !== null && sameProgress(cur.p, p)) return;
    st.media = { kind: "running", p };
    refreshMediaPanel();
  }

  function sameProgress(a: MediaLoadProgress, b: MediaLoadProgress): boolean {
    return a.done === b.done && a.total === b.total && a.bytesDone === b.bytesDone &&
      a.bytesTotal === b.bytesTotal && a.failed === b.failed;
  }

  function applyMediaState(state: MediaLoadState): void {
    switch (state) {
      case "started":
        mediaRunning(null);
        return;
      case "alreadyRunning":
        // Its progress (or "unreadable") came first; without it the job just ended.
        if (st.media?.kind === "running" || st.media?.kind === "unreadable") {
          if (mediaDialog?.phase === "starting") closeMediaDialog(true);
        } else mediaChooseAgain(MEDIA_TEXT.finished);
        return;
      case "nothingToLoad":
        mediaChooseAgain(MEDIA_TEXT.nothingToLoad);
        return;
      case "failed":
        mediaChooseAgain(MEDIA_TEXT.loadFailed);
        return;
      case "waiting": {
        // Signal's time went stale: wait for it again, then a fresh table.
        const d = mediaDialog;
        if (!d || d.phase !== "starting") return;
        d.phase = "waiting";
        d.retries = 0;
        d.pick = null;
        renderMediaDialog();
        startMediaTimer();
        return;
      }
      case "unreadable":
        if (mediaDialog?.phase === "starting") closeMediaDialog(true);
        if (st.media?.kind === "unreadable") return;
        st.media = { kind: "unreadable" };
        refreshMediaPanel();
        return;
      case "stopped":
        st.mediaStopping = false;
        st.mediaStopped = true;
        st.mediaNote = null;
        st.media = { kind: "stopped" };
        refreshMediaPanel();
        return;
      case "stopFailed":
        if (!st.mediaStopping) return;
        st.mediaStopping = false;
        st.mediaNote = MEDIA_TEXT.stopFailed;
        refreshMediaPanel();
        return;
    }
  }

  function startMediaTimer(): void {
    if (mediaTimer === null && win.setInterval) mediaTimer = win.setInterval(retryMediaBacklog, MEDIA_RETRY_MS);
  }

  function refreshPill(): void {
    if (!ui.pill) return;
    const text = { connecting: "Connecting via relay…",
      online: "Connected via relay · relay sees ciphertext only",
      offline: "Offline · reconnecting" }[st.connection];
    if (ui.pill.textContent !== text && ui.pill.getAttribute("aria-live") === "off") pillMissed = true;
    ui.pill.textContent = text;
    ui.pill.className = "pill " + st.connection;
  }

  /**
   * The list's loading line: "Connecting..." while the connection comes up (the worker loads
   * the stored list after it, so a start that never connects keeps saying so), then
   * "Loading..." until the list has loaded; hidden from then on.
   */
  function refreshListStatus(): void {
    const box = ui.listStatus;
    if (!box) return;
    box.hidden = st.listLoaded;
    // An explicit "off" overrides the pill's role=status while this line announces.
    const pill = ui.pill;
    if (pill) {
      if (!st.listLoaded) pill.setAttribute("aria-live", "off");
      else if (pill.getAttribute("aria-live") === "off") {
        pill.removeAttribute("aria-live");
        // Heard again: what changed meanwhile is said once (emptied, then filled on the next
        // tick, as the toast does, so it counts as a change).
        if (pillMissed) {
          pillMissed = false;
          const said = pill.textContent ?? "";
          if (win.setTimeout) {
            pill.textContent = "";
            pillTick = win.setTimeout(() => {
              pillTick = null;
              if (ui.pill === pill && pill.textContent === "") pill.textContent = said;
            }, 0);
          }
        }
      }
    }
    // Emptied once hidden: no stale text is left in the page.
    setLoadingText(box, st.listLoaded ? "" : st.connection === "connecting" ? LOAD_TEXT.connecting : LOAD_TEXT.loading);
  }

  /** The conversations in list order, without the search filter. */
  function orderedConvs(): Conversation[] {
    return [...st.convs.values()].filter((c) => c.id !== st.removedOpen).sort((a, b) => b.lastTs - a.lastTs || (a.id < b.id ? -1 : 1));
  }

  function sortedConvs(): Conversation[] {
    const q = st.search.trim().toLocaleLowerCase();
    // Note to Self is found by its shown title (Desktop's searchableTitle, facts 6.16).
    return orderedConvs().filter((c) => !q || (c.noteToSelf === true ? conversationTitle(c) : c.title).toLocaleLowerCase().includes(q));
  }

  function openConversation(id: string): void {
    quietly(() => openConversationNow(id));
  }

  function openConversationNow(id: string): void {
    if (st.current === id) return;
    // The new chat's slot is offered only after its openConversation (the shell drops a slot
    // for a chat it does not know as open).
    slotQuiet++;
    try {
      openConversationInner(id);
    } finally {
      slotQuiet--;
    }
    syncVoiceSlot();
  }

  function openConversationInner(id: string): void {
    // The removed chat that stayed open goes for good once it is left.
    if (st.removedOpen !== null) {
      st.convs.delete(st.removedOpen);
      st.removedOpen = null;
    }
    revokeAll();
    queue.dropCopies(st.current);
    if (st.current !== null) drafts.clear(st.current);
    st.current = id;
    // Opened again before its waiting files ran: they keep their retry copies (M11).
    queue.reopened(id);
    st.openNotes = st.laterNotes.get(id) ?? [];
    st.laterNotes.delete(id);
    st.msgs.clear();
    st.retrying.clear();
    st.removing.clear();
    st.ndOpen.clear();
    st.revealed.clear();
    st.flash = null;
    st.msgsLoading = true;
    forgetCompose();
    const c = st.convs.get(id);
    send({ t: "openConversation", id });
    // A group's state (members, title, timer) is refreshed when stale; once per open.
    if (c?.kind === "group") send({ t: "refreshGroup", convId: id });
    // Opened by the user, so seen: the core marks it read (with a read sync).
    if (c && c.unread > 0 && visible()) send({ t: "markRead", convId: id });
    if (c) st.convs.set(id, { ...c, unread: 0 });
    refreshList();
    refreshPane();
    // Phone: the list is inert now; focus to the conversation's top bar (Signal's ←).
    if (layout.mode === "phone") ui.navBack?.focus?.();
  }

  /** The phone's slide of the conversation (renderer.css). */
  const PANE_SLIDE_MS = 200;
  /** The closed chat's pane, kept on screen while it slides out: its redraw, pending. */
  let paneTeardown: { timer: number } | null = null;

  function cancelPaneTeardown(): void {
    if (paneTeardown === null) return;
    win.clearTimeout?.(paneTeardown.timer);
    paneTeardown = null;
  }

  /** Does the pane slide out now (phone, a transition: none with reduced motion)? */
  function paneSlidesOut(): boolean {
    if (layout.mode !== "phone" || !win.setTimeout || !ui.pane) return false;
    return /[1-9]/.test(win.getComputedStyle?.(ui.pane).transitionDuration ?? "0s");
  }

  /**
   * Close the open chat (phone and tablet back): the list alone in phone, the placeholder in
   * the tablet's pane. The same teardown as a switch to another chat; nothing is open after it.
   */
  function closeConversation(): void {
    quietly(closeConversationNow);
  }

  function closeConversationNow(): void {
    const id = st.current;
    if (id === null) return;
    // The removed chat that stayed open goes for good once it is left.
    if (st.removedOpen !== null) {
      st.convs.delete(st.removedOpen);
      st.removedOpen = null;
    }
    // Every overlay of the chat goes: the viewer, then (revokeAll) the ⋮ menu, the reaction
    // picker, the action sheet and the emoji dialog, with every URL and no focus restored.
    closeViewer(false);
    revokeAll();
    queue.dropCopies(id);
    drafts.clear(id);
    st.msgs.clear();
    st.retrying.clear();
    st.removing.clear();
    st.ndOpen.clear();
    st.revealed.clear();
    st.flash = null;
    st.openNotes = [];
    st.msgsLoading = false;
    forgetCompose();
    st.current = null;
    send({ t: "closeConversation" });
    syncVoiceSlot();
    refreshList();
    // The list first (data-open goes, the pane is inert), then the pane: while it slides out it
    // keeps the closed chat's nodes (nothing more is drawn into them), then shows the placeholder.
    // A redraw meanwhile (a chat opened) cancels that.
    refreshPanes();
    if (paneSlidesOut()) {
      msgSection = null;
      cancelPaneTeardown();
      const job = { timer: 0 };
      job.timer = win.setTimeout?.(() => {
        if (paneTeardown !== job) return;
        paneTeardown = null;
        refreshPane();
      }, PANE_SLIDE_MS) ?? 0;
      paneTeardown = job;
    } else {
      refreshPane();
    }
    // Focus back on the closed chat's row (the pane it was in is hidden or gone), else on the
    // search field (the row is filtered out, or the chat was removed).
    const row = rowEls.get(id);
    if (row) row.focus?.();
    else ui.search?.focus?.();
  }

  /**
   * One screen at a time in phone: the hidden one is inert (out of the tab order and the
   * accessibility tree). Tablet and desktop show both. `data-open` drives the CSS (renderer.css).
   */
  function refreshPanes(): void {
    const open = st.current !== null;
    if (ui.chats) {
      if (open) ui.chats.setAttribute("data-open", "");
      else ui.chats.removeAttribute("data-open");
    }
    const phone = layout.mode === "phone";
    if (ui.side) ui.side.inert = phone && open;
    if (ui.pane) ui.pane.inert = phone && !open;
  }

  /**
   * Typing indicators (facts 11.4): who types in each chat, in arrival order (Desktop keys
   * typers by sender, ordered by the first STARTED). At most MAX_TYPING_CHATS chats of
   * MAX_TYPERS_PER_CHAT typers; a new one past either is dropped. Shown only; cleared with the
   * chats screen (a lock) and with a removed chat. `typingEl`: the open chat's bubble, if drawn.
   */
  const typing = new Map<string, string[]>();
  // Typing indicators, Desktop's saveDraft check (composer.preload L1697-1722 @2ad75a9, facts
  // 11.2): the open composer's draft as last seen (`composingSeen`: reported, or written by the
  // renderer itself) and whether its last report was "has text". A report goes only when the
  // raw draft differs from it; nothing of the text leaves the renderer.
  let composingSeen = "";
  let composingHasText = false;
  /**
   * Write `value` to the composer programmatically (a send's clear, an edit, an emoji or a
   * mention): the last-seen draft follows, so the next keystroke is compared with what the
   * composer shows. `sent`: a send cleared it (no "empty" report is owed; Desktop sends no STOPPED
   * for a send).
   */
  function writeComposer(ta: HTMLTextAreaElement, value: string, sent = false): void {
    ta.value = value;
    if (ta === ui.composerText) composingSeen = value;
    if (sent) composingHasText = false;
  }
  /**
   * Calls (facts 12.8): the shell's last `ringing` list (known chats, ring order). Shown only:
   * the bar shows pickRing of it, every ringing chat's row the marker. `declined`: the ring
   * (chat and the worker's `seq`) whose Decline went; its button stays disabled while that chat
   * still rings that same ring, until a `ringing` list gives the chat another ring (or none) or
   * the Decline fails. `dismissed`: the rings ("convId seq") whose phone card was dismissed
   * (final review M5; phone only, the ring and marker stay). `callDrawn`: what the bar shows now
   * (redrawn only when it changes).
   */
  let calls: readonly RingView[] = [];
  let declined: { convId: string; seq: number } | null = null;
  const dismissed = new Set<string>();
  const ringKey = (r: RingView): string => `${r.convId} ${r.seq}`;
  /** The call status region's pending fill and its clearing (as the chat's toast). */
  let callStatusTick: number | null = null;
  let callStatusTimer: number | null = null;
  /** Say `text` in the call status region ("" empties it): on the next tick, so a repeat is announced; emptied after TOAST_MS. */
  function setCallStatus(text: string): void {
    const t = ui.callStatus;
    if (callStatusTick !== null) win.clearTimeout?.(callStatusTick);
    if (callStatusTimer !== null) win.clearTimeout?.(callStatusTimer);
    callStatusTick = null;
    callStatusTimer = null;
    if (!t) return;
    t.textContent = "";
    if (text === "") return;
    if (!win.setTimeout) {
      t.textContent = text;
      return;
    }
    callStatusTick = win.setTimeout(() => {
      callStatusTick = null;
      t.textContent = text;
      callStatusTimer = win.setTimeout?.(() => { callStatusTimer = null; t.textContent = ""; }, TOAST_MS) ?? null;
    }, 0);
  }
  let callDrawn: string | null = null;
  const ringingIn = (convId: string): boolean => calls.some((r) => r.convId === convId);
  /** Whether `d`'s chat still rings that same ring (its `seq`). */
  const stillRings = (d: { convId: string; seq: number }): boolean =>
    calls.some((r) => r.convId === d.convId && r.seq === d.seq);
  /**
   * The ring the bar shows: pickRing of the rings whose chat is in the list, on phone without
   * the dismissed ones (null: none).
   */
  function shownRing(): RingView | null {
    const phone = layout.mode === "phone";
    return pickRing(calls.filter((r) => st.convs.has(r.convId) && !(phone && dismissed.has(ringKey(r)))));
  }
  /**
   * Draw the bar for shownRing() (or nothing) when what it shows changed. A focused Decline or
   * Close keeps the focus on its new node; off phone, where Close is not shown, a focused Close
   * moves nowhere (never to Decline). After a dismiss (`dismissedConv`, the dismissed ring's
   * chat) with the focus in the card, the next card's Close takes it, never its Decline (a second
   * activation must not decline a caller, final re-review NB2); with no card left,
   * focusAfterCards.
   */
  function refreshCallBar(dismissedConv: string | null = null): void {
    const slot = ui.callSlot;
    if (!slot) return;
    const r = shownRing();
    const c = r !== null ? st.convs.get(r.convId) : undefined;
    const picture = r !== null ? pictures.url(r.convId) : null;
    const pressed = declined !== null && r !== null && declined.convId === r.convId && declined.seq === r.seq;
    const key = r === null || c === undefined ? "" :
      JSON.stringify([r, conversationTitle(c), c.noteToSelf === true, picture, pressed]);
    if (key === callDrawn) return;
    callDrawn = key;
    const active = doc.activeElement;
    const focused = slot.contains(active);
    const declineFocused = focused && active !== null && slot.querySelector(".call-decline") === active;
    const closeFocused = focused && active !== null && slot.querySelector(".call-dismiss") === active;
    if (r === null || c === undefined) {
      slot.replaceChildren();
      if (focused && dismissedConv !== null) focusAfterCards(dismissedConv);
      return;
    }
    const convId = r.convId;
    const bar = renderCallBar(r, c, picture, () => declineShown(), doc, (url) => brokenPicture(convId, url),
      () => dismissShown());
    const btn = bar.querySelector<HTMLButtonElement>(".call-decline");
    if (btn && pressed) btn.disabled = true;
    slot.replaceChildren(bar);
    if (focused && layout.mode === "phone" && (dismissedConv !== null || closeFocused)) {
      bar.querySelector<HTMLElement>(".call-dismiss")?.focus?.();
    } else if (declineFocused) btn?.focus?.();
  }
  /**
   * The focus after the last phone card was dismissed: the dismissed ring's row (else the search
   * field, as closing a chat does); with a chat open the list is inert, so the chat's ← (as
   * opening a chat does).
   */
  function focusAfterCards(convId: string): void {
    if (ui.side?.inert === true) {
      ui.navBack?.focus?.();
      return;
    }
    const row = rowEls.get(convId);
    if (row) row.focus?.();
    else ui.search?.focus?.();
  }
  /** Decline the call the bar shows (its button or Ctrl/Alt+Shift+D): once, until the next update. */
  function declineShown(): boolean {
    const r = st.screen === "chats" ? shownRing() : null;
    if (r === null || (declined !== null && declined.convId === r.convId && declined.seq === r.seq)) return false;
    declined = { convId: r.convId, seq: r.seq };
    setCallStatus(""); // a new try: the last failure's text goes
    send({ t: "declineCall", convId: r.convId });
    refreshCallBar();
    return true;
  }
  /**
   * Dismiss the phone card (its close control or a swipe up, final review M5; Android's heads-up
   * call card): the card hides; the ring and its row marker stay, and nothing is sent. The bar
   * then shows the next ring not dismissed, or nothing, and the Decline shortcut follows it
   * (declineShown takes shownRing(): it never declines a ring that is not shown, so a dismissed
   * ring has no Decline until it ends or the layout widens). Phone only: Desktop and tablet keep
   * their bar.
   */
  function dismissShown(): void {
    const r = st.screen === "chats" && layout.mode === "phone" ? shownRing() : null;
    if (r === null) return;
    dismissed.add(ringKey(r));
    refreshCallBar(r.convId);
  }
  /** The phone card's swipe: a primary pointer down on the card (not on its buttons). */
  let cardSwipe: { pointerId: number; x0: number; y0: number } | null = null;
  /** How far up a release must be from the press to dismiss the card (and more up than sideways). */
  const CARD_SWIPE_PX = 32;
  function watchCardSwipe(slot: HTMLElement): void {
    type P = Event & { pointerId?: number; clientX?: number; clientY?: number; isPrimary?: boolean };
    slot.addEventListener("pointerdown", (e: P) => {
      cardSwipe = null;
      const t = e.target as Element | null;
      if (layout.mode !== "phone" || e.isPrimary === false || !t || typeof t.closest !== "function" ||
        t.closest(".call-bar-inner") === null || t.closest("button") !== null) return;
      if (typeof e.pointerId !== "number" || typeof e.clientX !== "number" || typeof e.clientY !== "number") return;
      cardSwipe = { pointerId: e.pointerId, x0: e.clientX, y0: e.clientY };
    });
    slot.addEventListener("pointerup", (e: P) => {
      const g = cardSwipe;
      cardSwipe = null;
      if (!g || e.pointerId !== g.pointerId || typeof e.clientX !== "number" || typeof e.clientY !== "number") return;
      const up = g.y0 - e.clientY;
      if (up >= CARD_SWIPE_PX && up > Math.abs(e.clientX - g.x0)) dismissShown();
    });
    slot.addEventListener("pointercancel", () => { cardSwipe = null; });
  }
  /** Redraw the rows keeping a focused one focused (updates that come unasked: typing, rings). */
  function refreshListKeepingFocus(): void {
    const focused = [...rowEls].find(([, row]) => row === doc.activeElement)?.[0];
    refreshList();
    if (focused !== undefined) rowEls.get(focused)?.focus();
  }
  let typingEl: HTMLElement | null = null;
  const typersOf = (convId: string): readonly string[] =>
    st.convs.get(convId)?.noteToSelf === true ? [] : typing.get(convId) ?? [];
  function setTyping(convId: string, sender: string, on: boolean): boolean {
    const list = typing.get(convId);
    if (!on) {
      const i = list?.indexOf(sender) ?? -1;
      if (!list || i < 0) return false;
      list.splice(i, 1);
      if (list.length === 0) typing.delete(convId);
      return true;
    }
    if (list?.includes(sender)) return false;
    if (list) {
      if (list.length >= MAX_TYPERS_PER_CHAT) return false;
      list.push(sender);
    } else {
      if (typing.size >= MAX_TYPING_CHATS) return false;
      typing.set(convId, [sender]);
    }
    return true;
  }
  /** The open chat's typing bubble (null: nobody types), with names from its loaded messages. */
  function typingBubble(convId: string): HTMLElement | null {
    const senders = typersOf(convId);
    if (senders.length === 0) return null;
    const c = st.convs.get(convId);
    const names = new Map<string, string>();
    if (c?.kind === "group") for (const m of sortedMsgs()) if (m.senderName !== undefined) names.set(m.sender, m.senderName);
    return renderTypingBubble(c?.kind === "group" ? "group" : "direct", senders, names, doc);
  }
  /** Redraw only the open chat's bubble (the messages section's last child); kept at the end if it was there. */
  function refreshTypingBubble(): void {
    if (!msgSection || !st.current) return;
    const nearEnd = msgSection.scrollHeight - msgSection.scrollTop - msgSection.clientHeight <= NEAR_BOTTOM_PX;
    typingEl?.remove();
    typingEl = typingBubble(st.current);
    if (typingEl) msgSection.appendChild(typingEl);
    if (nearEnd) msgSection.scrollTop = msgSection.scrollHeight;
  }

  function refreshList(): void {
    if (!ui.list) return;
    const convs = sortedConvs();
    // Asked first, so that pictures no longer asked for are revoked before rows are drawn.
    // The unfiltered order, pinned first: a search filter changes what is drawn, not what is asked for.
    const all = splitPinned(orderedConvs());
    requestPictures([...all.pinned, ...all.rest].map((c) => c.id));
    rowEls.clear();
    const drawRow = (c: Conversation): HTMLElement => {
      // The click after a long press opens nothing (a capture listener takes it first in a browser).
      const row = renderConversationRow(c, c.id === st.current, (id) => { if (!takeSwallowedClick()) openConversation(id); }, doc,
        pictures.url(c.id), (url) => brokenPicture(c.id, url), typersOf(c.id).length > 0, ringingIn(c.id));
      rowEls.set(c.id, row);
      return row;
    };
    // Desktop's inbox (facts 7.8): with pins, "Pinned" and the pinned chats by index, then
    // "Chats" and the rest only if any; no headers without pins, nor while searching.
    const split = st.search.trim() === "" ? splitPinned(convs) : null;
    const rows: HTMLElement[] = split === null || split.pinned.length === 0
      ? convs.map(drawRow)
      : [
        renderListHead(LIST_HEAD_TEXT.pinned, doc), ...split.pinned.map(drawRow),
        ...(split.rest.length > 0 ? [renderListHead(LIST_HEAD_TEXT.chats, doc), ...split.rest.map(drawRow)] : []),
      ];
    // Before the list has loaded, its loading line says what is happening instead.
    if (rows.length === 0 && (st.listLoaded || st.convs.size)) {
      rows.push(el("p", "muted pad", st.convs.size ? "No matches." : "No chats yet.", doc));
    }
    ui.list.replaceChildren(...rows);
    refreshRowMenu();
  }

  function sortedMsgs(): Message[] {
    return [...st.msgs.values()].sort((a, b) => a.ts - b.ts || (a.id < b.id ? -1 : 1));
  }

  let msgSection: HTMLElement | null = null;

  function refreshPane(): void {
    cancelPaneTeardown();
    if (!ui.pane) return;
    refreshPanes();
    msgSection = null;
    delete ui.headAv;
    delete ui.navBack;
    delete ui.chatOverflow;
    const c = st.current ? st.convs.get(st.current) : undefined;
    if (!st.current) {
      unwatchMirror();
      ui.pane.replaceChildren(el("div", "empty", "Select a chat to start messaging.", doc));
      return;
    }
    const convId = st.current;
    const header = el("header", "pane-head", "", doc);
    // Phone only (renderer.css): back to the chat list.
    const back = el("button", "ghost nav-back", "\u2190", doc);
    back.setAttribute("type", "button");
    back.setAttribute("aria-label", LAYOUT_TEXT.back);
    back.addEventListener("click", () => closeConversation());
    ui.navBack = back;
    const title = c ? conversationTitle(c) : "Unknown";
    const titleEl = safeText(title, doc);
    titleEl.className = "title";
    titleEl.setAttribute("dir", "auto");
    const col = el("div", "col", "", doc);
    // Note to Self: Desktop's official-chat badge after the title, "Official chat" under it.
    let titleLine: HTMLElement = titleEl;
    if (c?.noteToSelf === true) {
      titleLine = el("div", "name-row", "", doc);
      titleLine.append(titleEl, officialBadge(doc));
    }
    col.append(titleLine, el("span", "muted small", conversationKind(c), doc));
    const headAv = avatarFor(convId, title);
    ui.headAv = headAv;
    const autoKeep = el("button", "toggle", LAYOUT_TEXT.keepMedia, doc);
    autoKeep.setAttribute("type", "button");
    autoKeep.addEventListener("click", () => {
      const cur = st.convs.get(convId);
      if (cur && st.current === convId) send({ t: "setAutoKeep", convId, on: !cur.autoKeep });
    });
    ui.autoKeep = autoKeep;
    refreshAutoKeep();
    // The chat's menu: Pin chat / Unpin chat, and on phone and tablet the toggle too.
    const chatOverflow = overflowButton(() => openOverflow("chat", chatOverflow));
    drawChatMenuButton(chatOverflow);
    ui.chatOverflow = chatOverflow;
    // Its menu is open (the header was drawn again for the same chat): the new ⋮ owns it.
    if (overflow?.kind === "chat") {
      overflow.opener = chatOverflow;
      chatOverflow.setAttribute("aria-expanded", "true");
    }
    header.append(back, headAv, col, autoKeep, chatOverflow);
    const parts: HTMLElement[] = [header];
    const capNotice = el("div", "note warn cap", "", doc);
    capNotice.setAttribute("role", "status");
    ui.capNotice = capNotice;
    refreshCapNotice();
    parts.push(capNotice);
    if (st.safety.has(convId)) {
      const banner = el("div", "banner", "", doc);
      banner.setAttribute("role", "status");
      const text = el("span", "grow", "", doc);
      text.append(doc.createTextNode("Your safety number with "), safeText(c ? title : "this contact", doc),
        doc.createTextNode(" changed. This can mean they reinstalled Signal or got a new phone. Compare safety numbers in Signal on your phone."));
      const dismiss = el("button", "secondary small", "Dismiss", doc);
      dismiss.setAttribute("type", "button");
      dismiss.addEventListener("click", () => { st.safety.delete(convId); refreshPane(); });
      banner.append(text, dismiss);
      parts.push(banner);
    }
    msgSection = el("section", "messages", "", doc);
    messageGestures(msgSection);
    msgSection.setAttribute("aria-label", "Messages");
    msgSection.setAttribute("aria-live", "polite");
    parts.push(msgSection);
    // A quote whose original can't be shown says so here (fixed text only).
    const toast = el("div", "toast", "", doc);
    toast.setAttribute("role", "status");
    ui.toast = toast;
    parts.push(toast);
    ui.composer = composerFor(convId, c);
    parts.push(ui.composer);
    ui.pane.replaceChildren(...parts);
    measureMirror();
    refreshMessages(true);
  }

  /**
   * The composer of `convId`, or for a group that may not send (yet) its fixed line in
   * place of it: "Loading group…", "Can't load this group" with a Retry, or a C3 line.
   */
  function composerFor(convId: string, c: Conversation | undefined): HTMLElement {
    const state = sendStateOf(c);
    delete ui.draftStrip;
    delete ui.draftStatus;
    unwatchMirror();
    delete ui.composerText;
    delete ui.composeMirror;
    delete ui.composeInput;
    delete ui.formatBar;
    fmtDismissed = null;
    delete ui.composeBar;
    delete ui.mentionBox;
    delete ui.sendBtn;
    delete ui.attachBtn;
    delete ui.emojiBox;
    delete ui.emojiBtn;
    picker = null;
    emojiComp = null;
    closeEmojiDialog(false);
    if (state !== "ok") {
      // A chat that may not send has no composer: no reply or edit either.
      replyTo = null;
      editing = null;
      mentions.reset("");
      const line = el("div", "composer state muted small", "", doc);
      line.setAttribute("role", "status");
      line.appendChild(el("span", "grow", SEND_STATE_TEXT[state], doc));
      if (state === "unavailable") {
        const retry = el("button", "secondary small", "Retry", doc);
        retry.setAttribute("type", "button");
        retry.addEventListener("click", () => {
          if (st.current === convId) send({ t: "refreshGroup", convId });
        });
        line.appendChild(retry);
      }
      return line;
    }
    const form = el("div", "composer", "", doc);
    const ta = el("textarea", "", "", doc);
    ta.rows = 1;
    ta.placeholder = "Message";
    ta.setAttribute("aria-label", "Message");
    ta.maxLength = 64 * 1024;
    const sendBtn = el("button", "send", "", doc);
    sendBtn.setAttribute("type", "button");
    sendBtn.setAttribute("aria-label", ACTION_TEXT.send);
    // Drafts: the strip above the textarea, a status line for refusals, and the hidden
    // file input the Attach button opens (no <form>: the sandbox has no allow-forms).
    const strip = el("div", "drafts", "", doc);
    strip.setAttribute("role", "group");
    strip.setAttribute("aria-label", "Attachments");
    const status = el("div", "draft-status small", "", doc);
    status.setAttribute("role", "status");
    const input = el("input", "file-input", "", doc);
    input.setAttribute("type", "file");
    input.setAttribute("multiple", "");
    input.hidden = true;
    input.tabIndex = -1;
    input.addEventListener("change", () => {
      // Copy first: clearing the value empties the live FileList.
      const files = input.files ? Array.from(input.files) : [];
      input.value = ""; // so the same file can be picked again
      addFiles(convId, files);
    });
    const attach = el("button", "attach", "", doc);
    attach.setAttribute("type", "button");
    attach.setAttribute("aria-label", "Attach files");
    attach.appendChild(attachIcon(doc));
    attach.addEventListener("click", () => {
      if (st.current === convId && sendStateOf(st.convs.get(convId)) === "ok" && editing === null) input.click();
    });
    // The reply or edit bar, and the member list of a mention being typed.
    const bar = el("div", "compose-bar", "", doc);
    bar.hidden = true;
    const mbox = el("div", "mention-box", "", doc);
    mbox.hidden = true;
    // The `:shortcode` completion's list, and the emoji picker's button (facts 6.14).
    const ebox = el("div", "emoji-box", "", doc);
    ebox.hidden = true;
    const emojiBtn = el("button", "emoji-btn", "", doc);
    emojiBtn.setAttribute("type", "button");
    emojiBtn.setAttribute("aria-label", EMOJI_TEXT.button);
    emojiBtn.setAttribute("aria-haspopup", "dialog");
    const face = el("span", "", "\u{1F642}", doc);
    face.setAttribute("aria-hidden", "true");
    emojiBtn.appendChild(face);
    emojiBtn.addEventListener("click", () => {
      if (st.current === convId && sendStateOf(st.convs.get(convId)) === "ok") openEmojiDialog(convId, ta, emojiBtn);
    });
    const submit = (): void => {
      if (sendStateOf(st.convs.get(convId)) !== "ok") return;
      if (editing !== null) { sendEdit(convId, ta); return; }
      if (drafts.list(convId).length > 0) { sendDrafts(convId, ta); return; }
      const { text, mentions: ms, styles, tooMany } = mentions.build(ta.value);
      if (!text.trim()) return;
      // Never sent with ranges cut away (only from more runs than the core takes).
      if (tooMany) { showToast(ACTION_TOAST.error); return; }
      // Too many unanswered: nothing is sent, the text stays; Desktop's general error says so.
      if (!canSendText()) { showToast(ACTION_TOAST.error); return; }
      // The pending bubble shows what the stored message will: the reply's quote as the bar
      // showed it, and each mention as "@" + the member's name.
      const p: PendingText = { token: "", convId, text, ts: Date.now(), error: null };
      const target = replyTo !== null ? st.msgs.get(replyTo) : undefined;
      if (replyTo !== null && target && target.deleted !== true) {
        p.replyTo = replyTo;
        p.quote = { ...replyQuoteOf(target, authorOf(target)), targetId: replyTo };
      }
      const ranges: RangeView[] = [];
      if (ms.length > 0) {
        p.mentions = ms;
        ranges.push(...ms.map((x) => ({ start: x.start, length: x.length, kind: "mention" as const,
          name: members?.find((mb) => mb.handle === x.member)?.name ?? ACTION_TEXT.unknownMember })));
      }
      // Its styles as the stored message will show them (only when there are any).
      if (styles.length > 0) {
        p.styles = styles;
        ranges.push(...styles.map((x) => ({ start: x.start, length: x.length, kind: x.style })));
      }
      if (ranges.length > 0) p.ranges = ranges;
      writeComposer(ta, "", true);
      mentions.reset("");
      refreshMirror();
      closePicker();
      resetEmoji();
      if (replyTo !== null) stopReply();
      pendingTexts.push(p);
      postPending(p);
      refreshMessages(true);
    };
    sendBtn.addEventListener("click", submit);
    ta.addEventListener("keydown", (e) => {
      if (e.isComposing) return;
      // Desktop's style shortcuts first (plan R4: only with a selection, else the browser's own key).
      if (formatKey(e)) { e.preventDefault(); return; }
      // Escape hides the formatting toolbar only when there is nothing else for it to close (the
      // emoji or member list, an edit, a reply): those keep their one Escape, as before.
      if (e.key === "Escape" && ui.formatBar && !picker && !emojiComp && editing === null && replyTo === null) {
        e.preventDefault();
        dismissToolbar();
        return;
      }
      if (emojiKey(e, ta)) return;
      if (pickerKey(e)) return;
      if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); submit(); }
      // After the emoji and mention lists, which take the arrows while open.
      else if (e.key === "ArrowUp" && !e.shiftKey && !e.ctrlKey && !e.altKey && !e.metaKey) {
        if (editLast()) e.preventDefault();
      }
      else if (e.key === "Escape" && (editing !== null || replyTo !== null)) {
        // Desktop: Escape leaves the edit (discard) or drops the reply.
        e.preventDefault();
        if (editing !== null) stopEdit();
        else stopReply();
        updateToolbar();
      }
    });
    // Styles travel with text cut, copied or dragged inside the composer (Desktop's editor keeps
    // formats; fix round 4): the selection's styles are kept in memory, and put back on a paste
    // or drop of the same text. Only the event's own text/plain is read, never the clipboard.
    let pastedText: string | null = null;
    const keepSelection = (): void => {
      if (typeof ta.selectionStart === "number" && typeof ta.selectionEnd === "number") {
        mentions.keepClip(ta.value, ta.selectionStart, ta.selectionEnd);
      }
    };
    ta.addEventListener("cut", keepSelection);
    ta.addEventListener("copy", keepSelection);
    ta.addEventListener("dragstart", keepSelection);
    ta.addEventListener("drop", (e) => {
      if (hasFiles(e)) return;
      try { pastedText = e.dataTransfer?.getData("text/plain") ?? null; } catch { pastedText = null; }
    });
    // Typing indicators (facts 11.2, 11.4): each change of the draft is reported, as Desktop's
    // editor reports each one (CompositionInput L693-710), while editing our message too
    // (CompositionArea L1415): "has text", or "empty" once after a reported "has text". Only for
    // a chat that may send and is not Note to Self. Only a report: the shell runs Desktop's
    // 100 ms draft debounce and 300 ms throttle on it, and the core owns every timer and send.
    // A send clears the textarea without an input event, so it reports no "empty": on purpose,
    // the core clears its timers on a send (Desktop sends no STOPPED for it).
    // Desktop's saveDraft check (composer.preload L1697-1722 @2ad75a9): a report goes when the
    // raw (untrimmed) draft differs from the last seen one (L1707-1708); whitespace only counts as
    // empty (L1697-1705) and is reported once, on the change to empty. The report is exactly
    // {t, convId, hasText}: nothing derived from the text.
    composingSeen = ta.value;
    composingHasText = false;
    const reportComposing = (): void => {
      const cur = st.convs.get(convId);
      if (st.current !== convId || sendStateOf(cur) !== "ok" || cur?.noteToSelf === true) return;
      const raw = ta.value;
      if (raw === composingSeen) return;
      composingSeen = raw;
      if (raw.trim() !== "") {
        composingHasText = true;
        send({ t: "composing", convId, hasText: true });
      } else if (composingHasText) {
        composingHasText = false;
        send({ t: "composing", convId, hasText: false });
      }
    };
    ta.addEventListener("input", (e) => {
      reportComposing();
      const kind = (e as InputEvent).inputType;
      if ((kind === "insertFromPaste" || kind === "insertFromDrop") && pastedText !== null) {
        mentions.applyClip(ta.value, caretOf(ta) ?? ta.value.length, pastedText);
      } else {
        mentions.sync(ta.value, caretOf(ta), selEndOf(ta));
      }
      pastedText = null;
      refreshMirror();
      pickerDismissed = null;
      // Desktop's emoji completion first: a token it turns into an emoji is no mention query.
      // Not while an IME composes (the text is not final yet): at its end instead.
      if ((e as InputEvent).isComposing !== true) updateEmoji(ta);
      updatePicker();
      updateToolbar();
    });
    ta.addEventListener("compositionend", () => {
      mentions.sync(ta.value, caretOf(ta), selEndOf(ta));
      refreshMirror();
      updateEmoji(ta);
      updatePicker();
    });
    ta.addEventListener("click", () => { resetEmoji(); updatePicker(); updateToolbar(); });
    ta.addEventListener("select", () => updateToolbar());
    // Back in the textarea with a selection still there (Desktop's onEditorChange on focus).
    ta.addEventListener("focus", () => updateToolbar());
    // Caret moves by keyboard (arrows, Home, End) follow too; the emoji list closes on any of them.
    ta.addEventListener("keyup", (e) => {
      if (["Home", "End", "PageUp", "PageDown"].includes((e as KeyboardEvent).key)) resetEmoji();
      updatePicker();
      updateToolbar();
    });
    ta.addEventListener("blur", (e) => {
      if (picker) closePicker();
      resetEmoji();
      // The toolbar stays while focus moves into it (Tab from the selection), else it goes.
      const to = (e as FocusEvent).relatedTarget as Node | null;
      if (!(ui.formatBar && to && ui.formatBar.contains(to))) hideToolbar();
    });
    // R5: a paste with files attaches them and pastes no text; any other paste is the textarea's.
    ta.addEventListener("paste", (e) => {
      const files = pastedFiles(e.clipboardData);
      if (files.length === 0) {
        try { pastedText = e.clipboardData?.getData("text/plain") ?? null; } catch { pastedText = null; }
        return;
      }
      e.preventDefault();
      addFiles(convId, files);
    });
    // The styled mirror behind the transparent textarea (text styles plan R5): never focused,
    // never read out, never hit (the textarea is on top).
    const inputBox = el("div", "compose-input", "", doc);
    const mirror = el("div", "compose-mirror", "", doc);
    mirror.setAttribute("aria-hidden", "true");
    mirror.setAttribute("inert", "");
    inputBox.append(mirror, ta);
    ta.addEventListener("scroll", () => { matchMirror(ta, mirror); placeToolbar(); });
    watchMirror(ta, mirror);
    form.append(bar, strip, status, mbox, ebox, input, attach, emojiBtn, inputBox, sendBtn);
    ui.composeMirror = mirror;
    ui.composeInput = inputBox;
    ui.draftStrip = strip;
    ui.draftStatus = status;
    ui.composerText = ta;
    ui.composeBar = bar;
    ui.mentionBox = mbox;
    ui.sendBtn = sendBtn;
    ui.attachBtn = attach;
    ui.emojiBox = ebox;
    ui.emojiBtn = emojiBtn;
    // Every chat has the emoji completion; a group the member list too.
    ta.setAttribute("aria-autocomplete", "list");
    // A rebuilt composer (a new title, a send state back to ok) keeps the mode: an edit gets its text again.
    const m = editing !== null ? st.msgs.get(editing) : undefined;
    if (m) fillEdit(m, ta);
    else { editing = null; mentions.reset(""); }
    refreshMirror();
    refreshBars();
    refreshDrafts();
    askMembers(convId);
    return form;
  }

  /** Add picked, pasted or dropped files to `convId` as drafts, if it is open and may send (not while editing). */
  function addFiles(convId: string, files: ArrayLike<File>): void {
    if (st.current !== convId || sendStateOf(st.convs.get(convId)) !== "ok" || editing !== null) return;
    const items: DraftFile[] = Array.from(files, (f) => ({ name: f.name, size: f.size, read: () => f.arrayBuffer() }));
    if (items.length === 0) return;
    draftStatus(convId, "");
    const done = drafts.add(convId, items);
    refreshDrafts();
    void done.then((text) => {
      if (text !== null) draftStatus(convId, text);
      if (convId === st.current) refreshDrafts();
    });
  }

  /**
   * Send the drafts of `convId` with the typed text as the caption (on the last, R3). Nothing
   * happens while a draft is still being prepared or when only blocked drafts are left.
   */
  function sendDrafts(convId: string, ta: HTMLTextAreaElement): void {
    const list = drafts.list(convId);
    // Nothing goes yet: say why, the typed text stays (M9).
    if (list.some((d) => d.state === "cleaning")) { draftStatus(convId, DRAFT_TEXT.waitReady); return; }
    if (list.every((d) => d.state === "blocked")) { draftStatus(convId, DRAFT_TEXT.removeBlocked); return; }
    const text = ta.value;
    const caption = text.trim() ? text : null;
    if (!isSendCaption(caption)) { draftStatus(convId, DRAFT_TEXT.captionTooLong); return; }
    // The caption's mentions as placeholders; the reply, mentions and styles go with the last file (the caption's).
    const built = caption === null ? null : mentions.build(text);
    if (built !== null && built.tooMany) { showToast(ACTION_TOAST.error); return; }
    const out = drafts.take(convId, built === null ? null : built.text);
    if (out.length === 0) return;
    const last = out[out.length - 1];
    if (last) {
      const quoted = replyTo !== null && st.msgs.get(replyTo)?.deleted !== true ? replyTo : null;
      if (quoted !== null) last.replyTo = quoted;
      if (built !== null && built.mentions.length > 0 && last.caption !== null) last.mentions = built.mentions;
      if (built !== null && built.styles.length > 0 && last.caption !== null) last.styles = built.styles;
    }
    if (replyTo !== null) stopReply();
    mentions.reset("");
    closePicker();
    writeComposer(ta, "", true);
    refreshMirror();
    draftStatus(convId, "");
    refreshDrafts();
    enqueue(convId, out);
  }

  /**
   * Send the composer's text as the edit of our message `editing`, with the mentions it keeps and
   * always its styles (`[]` for none: the core then leaves the spoilers to us, plan R7). Not
   * sent: an unchanged edit (Desktop's dirty check), an empty one, one that would uncover a
   * spoiler's text (the shadow guard, R7: only a Spoiler toggle-off may), or while the last one
   * waits for its answer. The edit stays until the core answers.
   */
  function sendEdit(convId: string, ta: HTMLTextAreaElement): void {
    const id = editing;
    const m = id === null ? undefined : st.msgs.get(id);
    if (id === null || !m || m.deleted === true) { stopEdit(); return; }
    if (editPending) return;
    const b = mentions.build(ta.value);
    if (b.unchanged || !b.text.trim()) return;
    // Never sent with a spoiler's text uncovered or a range cut away: the only spoiler guard (R7).
    if (b.lostSpoiler || b.tooMany) { showToast(ACTION_TOAST.error); return; }
    const a: Extract<RendererAction, { t: "edit" }> = { t: "edit", convId, msgId: id, text: b.text, styles: b.styles };
    if (b.mentions.length > 0) a.mentions = b.mentions;
    if (b.keep.length > 0) a.keep = b.keep;
    closePicker();
    editPending = send(a);
  }

  function draftStatus(convId: string, text: string): void {
    if (convId === st.current && ui.draftStatus) ui.draftStatus.textContent = text;
  }

  /** Re-render the open chat's draft strip; focus on one of its buttons stays where it was. */
  function refreshDrafts(): void {
    const strip = ui.draftStrip;
    const convId = st.current;
    if (!strip || convId === null) return;
    const active = doc.activeElement;
    const focusKey = active && strip.contains(active) ? active.getAttribute("data-focus") : null;
    const list = drafts.list(convId);
    strip.replaceChildren(...list.map((d) => renderDraft(d, {
      remove: (id) => { drafts.remove(id); refreshDrafts(); },
      quality: (id, q) => { void drafts.setQuality(id, q); refreshDrafts(); },
    }, doc)));
    strip.hidden = list.length === 0;
    syncVoiceSlot(); // drafts came or went
    if (focusKey === null) return;
    const again = [...strip.querySelectorAll<HTMLElement>("[data-focus]")].find((e) => e.getAttribute("data-focus") === focusKey);
    if (again) again.focus();
    else ui.composerText?.focus();
  }

  /** Swap the open chat's composer when its send state changed (a draft survives ok -> ok). */
  function refreshComposer(prev: Conversation | undefined): void {
    const cur = st.current ? st.convs.get(st.current) : undefined;
    if (!ui.composer || !st.current || !cur || sendStateOf(prev) === sendStateOf(cur)) return;
    // The group may no longer send: its drafts go (zero-filled, previews revoked).
    if (sendStateOf(cur) !== "ok") drafts.clear(st.current);
    const next = composerFor(st.current, cur);
    ui.composer.replaceWith(next);
    ui.composer = next;
    measureMirror();
    refreshMessages(false); // Retry is offered only while the group may send
  }

  /** The header toggle shows the conversation's autoKeep (the core's word, never optimistic). */
  function refreshAutoKeep(): void {
    const c = st.current ? st.convs.get(st.current) : undefined;
    if (!ui.autoKeep) return;
    const on = c?.autoKeep === true;
    ui.autoKeep.setAttribute("aria-pressed", on ? "true" : "false");
    ui.autoKeep.className = on ? "toggle on" : "toggle";
    if (overflow?.kind === "chat") {
      chatMenuItem(overflow.node, LAYOUT_TEXT.keepMedia)?.setAttribute("aria-checked", on ? "true" : "false");
    }
    refreshPinEntry();
  }

  /** The open chat menu's entry labelled `label` (found by its label, not its place). */
  function chatMenuItem(node: HTMLElement, label: string): HTMLElement | undefined {
    return [...node.querySelectorAll<HTMLElement>(".action-item")].find((i) => i.textContent === label);
  }

  /** Whether `convId` is pinned (the core's word: `pinned` an integer index). */
  function isPinned(convId: string): boolean {
    return Number.isInteger(st.convs.get(convId)?.pinned);
  }

  /** The open chat menu's Pin entry follows the chat's pin and whether a request is in flight. */
  function refreshPinEntry(): void {
    const item = overflow?.kind === "chat" ? overflow.pin : null;
    const convId = st.current;
    if (!item || convId === null) return;
    setEntryLabel(item, isPinned(convId) ? PIN_TEXT.unpin : PIN_TEXT.pin);
    setPinIcon(item, isPinned(convId));
    if (pinsPending.has(convId)) item.setAttribute("aria-disabled", "true");
    else item.removeAttribute("aria-disabled");
  }

  /** A Pin entry's icon follows the pin state: pin-slash while pinned (an entry without an icon gets none). */
  function setPinIcon(item: HTMLElement, pinned: boolean): void {
    const icon = item.querySelector("svg");
    const kind = pinned ? "unpin" : "pin";
    if (!icon || icon.getAttribute("data-icon") === kind) return;
    icon.replaceWith(pinIcon(kind, doc));
  }

  /** Set a menu entry's label in its own text node (an ActionEntry icon before it stays). */
  function setEntryLabel(item: HTMLElement, label: string): void {
    const t = [...item.childNodes].find((n) => n.nodeType === 3);
    if (t) t.nodeValue = label;
    else item.appendChild(doc.createTextNode(label));
  }

  /**
   * Pin or unpin `convId` (Desktop's setPinned): unpin when it is pinned; pin unless PIN_LIMIT
   * listed chats are pinned already (Desktop's PinnedConversationsFull toast, nothing sent).
   * Shown pinned only once the core's update comes (pin-after-save). One request per chat at a time.
   */
  function requestPin(convId: string): void {
    if (pinsPending.has(convId)) return;
    if (isPinned(convId)) {
      pinsPending.set(convId, false);
      send({ t: "unpinChat", convId });
      return;
    }
    // Only listed pins count (spec): the removed chat that stays open is not listed.
    if (splitPinned(orderedConvs()).pinned.length >= PIN_LIMIT) {
      setCallStatus(PIN_TEXT.full);
      return;
    }
    pinsPending.set(convId, true);
    send({ t: "pinChat", convId });
  }

  function refreshCapNotice(): void {
    const n = ui.capNotice;
    if (!n) return;
    if (st.capNotice !== "shown") {
      n.hidden = true;
      n.replaceChildren();
      return;
    }
    const dismiss = el("button", "secondary small", "Dismiss", doc);
    dismiss.setAttribute("type", "button");
    dismiss.addEventListener("click", () => { st.capNotice = "dismissed"; refreshCapNotice(); });
    n.replaceChildren(el("span", "grow", ATTACHMENT_ERROR_TEXT.capReached, doc), dismiss);
    n.hidden = false;
  }

  // Live tile elements of the rendered messages, by tileKey.
  const tileEls = new Map<string, HTMLElement>();

  /**
   * The actions every tile has, image or audio: Save, Keep, remove from kept, and Cancel of a
   * running open or keep. `stopped` runs on Cancel (the player stops waiting for bytes).
   */
  function tileActions(key: string, msgId: string, index: number, stopped?: () => void): TileActions {
    return {
      save: () => send({ t: "saveAttachment", msgId, index }),
      keep: () => {
        if (!shownAttachment(msgId, index)) return;
        const cur = st.tiles.get(key) ?? { url: null, loading: false, error: null };
        st.tiles.set(key, { ...cur, keeping: true, error: null });
        refreshTile(msgId, index);
        send({ t: "keepAttachment", msgId, index });
      },
      unkeep: () => send({ t: "unkeepAttachment", msgId, index }),
      cancel: () => {
        // Back to normal at once; the core's "cancelled" answer changes nothing more.
        const cur = st.tiles.get(key);
        if (!cur || (!cur.loading && !cur.keeping)) return;
        stopped?.();
        st.tiles.set(key, { url: cur.url, loading: false, error: null, keeping: false });
        refreshTile(msgId, index);
        send({ t: "cancelAttachment", msgId, index });
      },
    };
  }

  function tileFor(m: Message, a: AttachmentView): HTMLElement {
    const key = tileKey(m.id, a.index);
    const msgId = m.id;
    const index = a.index;
    // An audio type gets the player in place of the preview (./audio.ts); the first Play opens it.
    if (isAudioType(a.contentType)) {
      const node = renderAudioPlayer(a, audio.view(key, a), {
        ...audio.controls(key, msgId, index),
        ...tileActions(key, msgId, index, () => audio.stopWaiting(key)),
      }, doc);
      tileEls.set(key, node);
      return node;
    }
    const v: TileView = st.tiles.get(key) ?? { url: null, loading: false, error: null };
    const node = renderAttachmentTile(a, v, {
      show: () => {
        if (!shownAttachment(msgId, index)) return;
        const cur = st.tiles.get(key);
        if (cur?.url) return;
        st.tiles.set(key, { url: null, loading: true, error: null });
        refreshTile(msgId, index);
        send({ t: "openAttachment", msgId, index });
      },
      close: () => {
        dropTile(key);
        refreshTile(msgId, index);
        flushViewerFocus();
      },
      broken: (url) => brokenImage(key, msgId, index, url),
      full: () => openViewer(key, msgId, index),
      ...tileActions(key, msgId, index),
    }, doc);
    tileEls.set(key, node);
    return node;
  }

  /** Re-render one tile in place (no full message re-render, no scroll jump). */
  function refreshTile(msgId: string, index: number): void {
    const key = tileKey(msgId, index);
    const old = tileEls.get(key);
    const found = shownAttachment(msgId, index);
    if (!old || !found || !old.parentNode) return;
    // A player's control that had focus keeps it in the new tile.
    const active = doc.activeElement;
    const kept = active && old.contains(active)
      ? [".audio-play", ".audio-seek", ".audio-rate"].find((c) => (active as Element).matches?.(c)) : undefined;
    const node = tileFor(found.m, found.a);
    old.parentNode.replaceChild(node, old);
    if (kept) node.querySelector<HTMLElement>(kept)?.focus?.();
  }

  /** The not-delivered status handlers of message `m` of `convId` (open state, Retry). */
  function notDeliveredFor(convId: string, m: Message) {
    const id = m.id;
    return {
      open: st.ndOpen.has(id),
      retrying: st.retrying.has(id),
      canRetry: sendStateOf(st.convs.get(convId)) === "ok",
      toggle: () => {
        if (st.current !== convId) return;
        if (!st.ndOpen.delete(id)) st.ndOpen.add(id);
        refreshMessages(false);
      },
      retry: () => {
        if (st.current !== convId || st.retrying.has(id) || !st.msgs.has(id) ||
          sendStateOf(st.convs.get(convId)) !== "ok") return;
        st.retrying.add(id);
        refreshMessages(false);
        send({ t: "retryGroupSend", convId, messageId: id });
      },
    };
  }

  /** The open chat's sending bubble (null when not shown). */
  let sendingEl: HTMLElement | null = null;

  /**
   * A text of the open chat sent and not answered (`error` null: "Sending"), or not sent
   * (`error`: "Not sent" with Retry and Remove). Only what was typed; dropped (never kept for
   * another chat) on a chat switch, lock, wipe and every screen change.
   */
  interface PendingText {
    token: string;
    convId: string;
    text: string;
    replyTo?: string;
    mentions?: MentionOut[];
    /** Non-empty when present. */
    styles?: StyleOut[];
    ts: number;
    ranges?: RangeView[];
    quote?: QuoteView;
    error: string | null;
  }
  /** The open chat's pending texts, in the order sent. */
  let pendingTexts: PendingText[] = [];
  /**
   * Text sends posted and not answered: token -> chat (no text), at most LIMITS.pendingTexts.
   * A failure whose bubble went (another chat was opened) still says so in its chat.
   */
  const textRoutes = new Map<string, string>();

  /** 128 random bits as 32 lowercase hex characters (protocol TEXT_TOKEN); never shown. */
  function newToken(): string {
    const b = new Uint8Array(16);
    globalThis.crypto.getRandomValues(b);
    return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  }

  /** Room for one more text send in flight (else the text stays in the composer). */
  function canSendText(): boolean {
    return textRoutes.size < LIMITS.pendingTexts && pendingTexts.length < LIMITS.pendingTexts;
  }

  /** Post `p` under a fresh token; "Sending" until its answer. */
  function postPending(p: PendingText): void {
    p.token = newToken();
    p.error = null;
    const a: SendText = { t: "sendText", convId: p.convId, text: p.text, token: p.token };
    if (p.replyTo !== undefined) a.replyTo = p.replyTo;
    if (p.mentions !== undefined) a.mentions = p.mentions;
    if (p.styles !== undefined) a.styles = p.styles;
    if (send(a)) textRoutes.set(p.token, p.convId);
    else p.error = "send failed"; // no shell: nothing will answer
  }

  /**
   * A text send was answered: its pending bubble goes (done, or failed with the core's stored
   * `Failed` record) or says "Not sent" (failed, nothing stored). `stored`: the message that
   * replaces it, shown in the same render.
   */
  function textAnswered(convId: string, token: string, failed: { code: ErrorCode; message: string } | null,
    stored: Message | undefined, storedShown = false): void {
    if (textRoutes.get(token) !== convId) return;
    textRoutes.delete(token);
    const i = pendingTexts.findIndex((p) => p.token === token);
    const text = failed === null ? null : isSendRefusal(failed.code) ? SEND_STATE_TEXT[failed.code] : failed.message;
    const p = i < 0 ? undefined : pendingTexts[i];
    if (storedShown) {
      // Its stored record is shown already (it came as "messages"): only the bubble goes.
      if (p !== undefined) pendingTexts.splice(i, 1);
      if (p !== undefined && convId === st.current) refreshMessages(false);
      return;
    }
    if (p === undefined && text !== null && stored === undefined) {
      // Its bubble went with a chat switch: the chat still says it was not sent (no text).
      sendNote(convId, "Message not sent: " + text);
      return;
    }
    if (p !== undefined) {
      if (text === null || stored !== undefined) pendingTexts.splice(i, 1);
      else p.error = text;
    }
    // The stored message goes in as a "messages" one does: one render, without the bubble.
    if (stored !== undefined) apply({ t: "messages", convId, items: [stored], append: true });
    else if (p !== undefined && convId === st.current) refreshMessages(false);
  }

  /** The bubble of pending text `p` of the open chat. */
  function pendingBubble(p: PendingText): HTMLElement {
    return renderPendingText({
      text: p.text, ts: p.ts, ranges: p.ranges, quote: p.quote, error: p.error,
      retry: () => {
        if (st.current !== p.convId || p.error === null || !pendingTexts.includes(p) ||
          sendStateOf(st.convs.get(p.convId)) !== "ok" || textRoutes.size >= LIMITS.pendingTexts) return;
        postPending(p);
        refreshMessages(false);
      },
      remove: () => {
        if (st.current !== p.convId || p.error === null) return;
        pendingTexts = pendingTexts.filter((x) => x !== p);
        refreshMessages(false);
      },
    }, openLink, doc, jumpTo);
  }

  function sendingView(convId: string): SendingView | null {
    const run = queue.running(convId);
    return run && { label: run.label, size: run.size, sent: run.sent, total: run.total, waiting: queue.waiting(convId) };
  }

  /** The sending bubble of `convId`'s running send (it must have one). */
  function sendingBubble(convId: string): HTMLElement {
    const v = sendingView(convId) ?? { label: "", size: 0, sent: 0, total: 0, waiting: 0 };
    const node = renderSending(v, () => {
      if (queue.running(convId) !== null) send({ t: "cancelAttachmentSend", convId });
    }, doc, () => cancelWaiting(convId));
    sendingEl = node;
    return node;
  }

  /**
   * The name a failed message's controls use: its file name, else "Photo" for a JPEG (what a
   * cleaned photo mostly is) and "Image" for any other image type (an unchanged GIF/WebP/PNG;
   * a cleaned photo with transparency is a PNG too and reads "Image": cosmetic only).
   */
  function failedLabel(m: Message): string {
    const a = m.attachments[0];
    if (a?.fileName) return a.fileName;
    const type = a?.contentType ?? "";
    return type.startsWith("image/") && type !== "image/jpeg" ? DRAFT_TEXT.image : DRAFT_TEXT.photo;
  }

  /** "Cancel waiting files": this chat's waiting files go, zero-filled; the running send stays. */
  function cancelWaiting(convId: string): void {
    if (queue.dropWaiting(convId) > 0 && convId === st.current) refreshMessages(false);
  }

  /** The "Not sent" controls of `m` (a failed outgoing attachment message), or undefined. */
  function failedFor(convId: string, m: Message): FailedSendView | undefined {
    if (!m.outgoing || m.status !== "failed") return undefined;
    if (m.attachments.length === 0) return failedTextFor(convId, m);
    const id = m.id;
    const err = queue.failedError(convId, id);
    const mode = queue.pending(convId, id) ? "waiting" : err !== null ? "retry" : "again";
    return {
      mode,
      error: err === null ? "" : sendErrorText(err),
      removing: st.removing.has(id),
      label: failedLabel(m),
      retry: () => {
        if (st.current !== convId || !st.msgs.has(id)) return;
        if (queue.retry(convId, id)) refreshMessages(false);
      },
      remove: () => {
        // The copy goes once "messageRemoved" confirms it (a refusal keeps Retry).
        if (st.current !== convId || !st.msgs.has(id) || queue.pending(convId, id) || st.removing.has(id)) return;
        // Pending only once posted: an answer ("messageRemoved" or an error where "remove") will come.
        if (!send({ t: "removeFailedMessage", convId, messageId: id })) {
          refreshMessages(false); // the button disabled itself: enable it again
          return;
        }
        st.removing.add(id);
      },
    };
  }

  /**
   * The "Not sent" controls of our failed text `m` of a direct chat: Retry sends the same
   * message again in place (retryGroupSend, a direct conversation), Remove removes it. A group
   * message keeps "Not delivered to N" with its own Retry (notDeliveredFor).
   */
  function failedTextFor(convId: string, m: Message): FailedSendView | undefined {
    if (st.convs.get(convId)?.kind !== "direct" || m.body === "") return undefined;
    const id = m.id;
    return {
      mode: st.retrying.has(id) ? "waiting" : "retry",
      error: "",
      removing: st.removing.has(id),
      label: "",
      retry: () => {
        if (st.current !== convId || !st.msgs.has(id) || st.retrying.has(id)) return;
        st.retrying.add(id);
        refreshMessages(false);
        send({ t: "retryGroupSend", convId, messageId: id });
      },
      remove: () => {
        if (st.current !== convId || !st.msgs.has(id) || st.retrying.has(id) || st.removing.has(id)) return;
        if (!send({ t: "removeFailedMessage", convId, messageId: id })) {
          refreshMessages(false);
          return;
        }
        st.removing.add(id);
      },
    };
  }

  /** The running send of `convId` moved on: update its bubble in place, or re-render. */
  function refreshSending(convId: string): void {
    if (convId !== st.current || !msgSection) return;
    const v = sendingView(convId);
    if (v && sendingEl && sendingEl.parentNode === msgSection) updateSending(sendingEl, v);
    else refreshMessages(false);
  }

  /**
   * A fixed line at the end of the open chat (a send outcome with no message to carry it).
   * For a chat that is not open it waits until that chat opens.
   */
  function sendNote(convId: string, text: string): void {
    if (convId !== st.current) {
      if (st.screen !== "chats" || !st.convs.has(convId)) return;
      const later = st.laterNotes.get(convId) ?? [];
      later.push(text);
      st.laterNotes.set(convId, later.slice(-MAX_LATER_NOTES));
      return;
    }
    if (!msgSection) return;
    const note = el("div", "note err", text, doc);
    note.setAttribute("role", "alert");
    addNote(note);
  }

  /** Add an error note to the open chat's messages: last, but before who types (always last). */
  function addNote(note: HTMLElement): void {
    if (!msgSection) return;
    msgSection.insertBefore(note, typingEl?.parentNode === msgSection ? typingEl : null);
  }

  /** Queue files of `convId` to send (one at a time across all chats). */
  function enqueue(convId: string, items: Outgoing[]): void {
    const refused = queue.enqueue(convId, items);
    if (convId === st.current) refreshMessages(true);
    if (refused > 0) sendNote(convId, "Not sent.");
  }

  // The open chat's message nodes by id (the jump target lookup; ids never reach the DOM).
  const msgEls = new Map<string, HTMLElement>();
  // The message id of each node drawn with its actions (the touch gestures' target; never in the DOM).
  const msgIdOf = new WeakMap<HTMLElement, string>();
  // The open chat's pending text bubbles by token (focus kept across a re-render; never in the DOM).
  const pendingEls = new Map<string, HTMLElement>();
  let flashTimer: number | null = null;
  let toastTimer: number | null = null;

  let toastTick: number | null = null;

  /**
   * Announce `text` in the pane's status region. The region stays in the accessibility tree
   * (empty, it is visually hidden by CSS); it is emptied first and filled on the next tick,
   * so the same text again is announced again. Emptied after TOAST_MS.
   */
  function showToast(text: string): void {
    const t = ui.toast;
    if (!t) return;
    t.textContent = "";
    if (toastTimer !== null) win.clearTimeout?.(toastTimer);
    if (toastTick !== null) win.clearTimeout?.(toastTick);
    toastTimer = null;
    toastTick = null;
    if (!win.setTimeout) {
      t.textContent = text;
      return;
    }
    toastTick = win.setTimeout(() => {
      toastTick = null;
      t.textContent = text;
      toastTimer = win.setTimeout?.(() => { toastTimer = null; t.textContent = ""; }, TOAST_MS) ?? null;
    }, 0);
  }

  /**
   * A quote was clicked (facts 4.5): a loaded original is scrolled to and highlighted; one
   * that is not loaded does nothing (pinned: no load-around); without a target the toast
   * says the original (and group) is not found. Never switches chat.
   */
  function jumpTo(q: QuoteView): void {
    if (q.targetId !== undefined) {
      const node = msgEls.get(q.targetId);
      if (!node) return;
      node.scrollIntoView?.({ block: "center" });
      // One highlight at a time: the previous target's goes first.
      if (st.flash !== null) msgEls.get(st.flash)?.classList.remove("flash");
      st.flash = q.targetId;
      node.classList.add("flash");
      if (flashTimer !== null) win.clearTimeout?.(flashTimer);
      flashTimer = win.setTimeout ? win.setTimeout(() => {
        flashTimer = null;
        if (st.flash === q.targetId) st.flash = null;
        // The node may have been re-rendered meanwhile: clear the one shown now too.
        node.classList.remove("flash");
        if (q.targetId !== undefined) msgEls.get(q.targetId)?.classList.remove("flash");
      }, FLASH_MS) : null;
      return;
    }
    if (q.groupMissing === true) showToast(QUOTE_TEXT.groupNotFound);
    else if (q.state !== "normal") showToast(QUOTE_TEXT.notFound);
  }

  // ---- reactor list ----------------------------------------------------------
  // A dialog over the renderer (like the viewer and the media picker; Desktop anchors a
  // popover under the chips). It shows the open message's reactions as the core sent them and
  // follows each re-render of the messages: rebuilt with the new view, the selected tab kept
  // by its chip's emoji (else back to "All", as Desktop), closed when the message or its
  // reactions go. Memory only; closed on lock, screen and chat change (revokeAll).

  let reactors: {
    msgId: string; chip: number; tab: number; emoji: string | null; node: HTMLElement;
    /** The view last drawn (and its JSON, so a re-render for another message leaves the list and focus alone). */
    view: ReactionsView | null; drawn: string;
  } | null = null;

  function openReactions(msgId: string, chip: number): void {
    if (reactors || viewer || mediaDialog || !st.msgs.get(msgId)?.reactions) return;
    const overlay = el("div", "reactions-dialog", "", doc);
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-modal", "true");
    overlay.setAttribute("aria-label", REACTION_TEXT.label);
    // The backdrop closes it; a click inside does not.
    overlay.addEventListener("click", (e) => { if (e.target === overlay) closeReactions("user"); });
    // Only the selected tab is a tab stop of the tablist (roving tabindex).
    modalKeys(overlay, () => closeReactions("user"));
    doc.body.appendChild(overlay);
    root.inert = true;
    reactors = { msgId, chip, tab: -1, emoji: null, node: overlay, view: null, drawn: "" };
    drawReactions({ to: "selected" });
    reportNav();
  }

  /**
   * Where focus goes after a rebuild: the selected tab; a tab by its chip's emoji (null:
   * "All"); the Close button; the tab panel; or nowhere (focus was not in the list).
   */
  type ReactorFocus = { to: "selected" } | { to: "tab"; emoji: string | null } | { to: "close" } | { to: "panel" } | null;

  /** (Re)build the list from the stored message, then move focus as `focus` says. */
  function drawReactions(focus: ReactorFocus): void {
    const v = reactors;
    if (!v) return;
    const m = st.msgs.get(v.msgId);
    const r = m && m.deleted !== true ? m.reactions : undefined;
    if (!r) {
      closeReactions("gone");
      return;
    }
    // The selected group by its emoji; gone (or shown with another variant): "All".
    const tab = v.emoji === null ? -1 : r.chips.findIndex((c) => c.emoji === v.emoji);
    v.tab = tab;
    if (tab < 0) v.emoji = null;
    v.view = r;
    v.drawn = JSON.stringify(r);
    v.node.replaceChildren(renderReactorList(r, v.tab, {
      select: (t) => {
        if (reactors !== v) return;
        v.emoji = t >= 0 ? r.chips[t]?.emoji ?? null : null;
        // The list is rebuilt: focus moves to the chosen tab (it had it, by click or arrow).
        drawReactions({ to: "selected" });
      },
      close: () => closeReactions("user"),
    }, doc));
    if (focus === null) return;
    const tabs = v.node.querySelectorAll<HTMLElement>(".reactions-tab");
    const keys = reactorTabs(r);
    let target: HTMLElement | null | undefined;
    if (focus.to === "close") target = v.node.querySelector<HTMLElement>(".reactions-close");
    else if (focus.to === "panel") target = v.node.querySelector<HTMLElement>(".reactions-panel");
    else if (focus.to === "tab") {
      const k = focus.emoji === null ? -1 : r.chips.findIndex((c) => c.emoji === focus.emoji);
      // A tab whose group went: the selected one.
      if (focus.emoji === null || k >= 0) target = tabs[keys.indexOf(k)];
    }
    (target ?? tabs[Math.max(0, keys.indexOf(v.tab))])?.focus?.();
  }

  /** Which control of the open list has focus (as a ReactorFocus), before it is rebuilt. */
  function reactorFocus(v: NonNullable<typeof reactors>): ReactorFocus {
    const active = doc.activeElement;
    if (!((doc.hasFocus?.() ?? true) && (!active || active === doc.body || v.node.contains(active)))) return null;
    if (!active || !v.node.contains(active) || active === v.node) return { to: "selected" };
    if (active.classList.contains("reactions-close")) return { to: "close" };
    if (active.classList.contains("reactions-panel")) return { to: "panel" };
    const i = [...v.node.querySelectorAll(".reactions-tab")].indexOf(active);
    if (i < 0 || !v.view) return { to: "selected" };
    const k = reactorTabs(v.view)[i] ?? -1;
    return { to: "tab", emoji: k < 0 ? null : v.view.chips[k]?.emoji ?? null };
  }

  /** After a re-render: follow the open list's message, focus kept on the same control. */
  function refreshReactions(): void {
    const v = reactors;
    if (!v) return;
    const m = st.msgs.get(v.msgId);
    if (m && m.deleted !== true && m.reactions && JSON.stringify(m.reactions) === v.drawn) return;
    drawReactions(reactorFocus(v));
  }

  /**
   * Close the list. "user" (Escape, backdrop, Close): focus back to the chip that opened it
   * (or the first chip). "gone" (its message or reactions went): if focus was in the list, to
   * the message list, never left on body. "drop" (lock, screen or chat change): no focus moves.
   */
  function closeReactions(how: "user" | "gone" | "drop"): void {
    const v = reactors;
    if (!v) return;
    const active = doc.activeElement;
    const had = (doc.hasFocus?.() ?? true) && (!active || active === doc.body || v.node.contains(active));
    reactors = null;
    v.node.remove();
    if (!viewer && !mediaDialog && !emojiDialog) root.inert = false;
    reportNav();
    if (how === "drop" || (how === "gone" && !had)) return;
    const chips = msgEls.get(v.msgId)?.querySelectorAll<HTMLElement>(".reaction");
    const chip = how === "user" ? (chips?.[v.chip] ?? chips?.[0]) : undefined;
    if (chip) { chip.focus?.(); return; }
    if (!msgSection || !doc.body.contains(msgSection)) return;
    msgSection.setAttribute("tabindex", "-1");
    msgSection.focus?.();
  }


  // ---- message actions: menu, reaction picker, delete confirmation (facts 6.2-6.6) ------
  // One overlay at a time over the renderer (like the reactor list), memory only, closed on
  // lock, screen and chat change (revokeAll). What is offered follows Desktop's rules as the
  // view tells them (the core's canReact / canEdit / canDelete) and the renderer's clock for
  // the 24 h windows; the core checks everything again.

  /** The open overlay; `deleted`: its message was a tombstone when it opened (a delete meanwhile closes it). */
  let action: {
    kind: "menu" | "picker" | "confirm"; msgId: string; node: HTMLElement; deleted: boolean;
    /** The control of its message that gets focus back (its class). */
    returnTo: string;
  } | null = null;

  /** The open chat's send state, as far as message actions go. */
  function chatState(): ReturnType<typeof sendStateOf> {
    return sendStateOf(st.current ? st.convs.get(st.current) : undefined);
  }

  /** Our current reaction to `m` (the chip that is ours), or null. */
  function ourReaction(m: Message): string | null {
    return m.reactions?.chips.find((c) => c.mine)?.emoji ?? null;
  }

  /** Edit is offered (canEditMessage: the core's flag and 24 h from the sent time; Note to Self: any time). */
  function editable(m: Message, now: number): boolean {
    return m.deleted !== true && m.outgoing && m.canEdit === true && (m.editAnyTime === true || now < m.ts + ACTION_WINDOW_MS);
  }

  /**
   * The menu entries for `m` now, in Desktop's order (MessageContextMenu.dom.tsx): Reply
   * (canReply: a live message, not our own failed one, while the composer shows), React
   * (canReact), Edit (canEditMessage: the core's flag and 24 h from the sent time), Delete
   * (canDeleteForEveryone: the flag and 24 h), Retry Send (a failed edit), Retry Delete for
   * Everyone (a failed delete within 24 h). A group that may not send offers only what the
   * core takes there (admins-only: reactions, deletes and retries).
   */
  function entriesOf(m: Message): ActionEntry[] {
    // A call line takes no action at all (plan R4): no reply, reaction, edit, delete or download.
    if (m.call !== undefined) return [];
    const state = chatState();
    const composer = state === "ok";
    const acts = composer || state === "admins-only";
    if (m.convId !== st.current) return [];
    const out: ActionEntry[] = [];
    // Download first (MessageContextMenu.dom.tsx L77-82), whatever the chat may send, for a
    // message with exactly one attachment (a tombstone, view-once and a sticker have none
    // here): it saves as its Save does. Several save one at a time, from their tiles.
    if (m.deleted !== true && m.attachments.length === 1) {
      const id = m.id;
      const index = m.attachments[0]!.index;
      out.push({ label: SAVE_ACTION_TEXT.download, act: () => {
        closeAction("user");
        if (!st.msgs.has(id)) return;
        send({ t: "saveAttachment", msgId: id, index });
      } });
    }
    if (!acts) return out;
    const now = Date.now();
    if (m.deleted === true) {
      if (m.outgoing && m.deleteFailed === true && Math.abs(now - m.ts) <= ACTION_WINDOW_MS) {
        out.push({ label: ACTION_TEXT.retryDelete, act: () => doAction(m.id, (convId) => ({ t: "retry", convId, msgId: m.id })) });
      }
      return out;
    }
    // canReply: our own message once somebody got it (a partly delivered group message too).
    if (composer && !(m.outgoing && m.status === "failed" && m.canReact !== true)) {
      out.push({ label: ACTION_TEXT.reply, act: () => startReply(m.id) });
    }
    if (!m.outgoing || m.canReact === true) out.push({ label: ACTION_TEXT.react, act: () => openPicker(m.id) });
    // Note to Self has no window (editAnyTime; Desktop's canEditMessage).
    if (composer && editable(m, now)) {
      out.push({ label: ACTION_TEXT.edit, act: () => startEdit(m.id) });
    }
    if (m.outgoing && m.canDelete === true && Math.abs(now - m.ts) <= ACTION_WINDOW_MS) {
      out.push({ label: ACTION_TEXT.delete, act: () => openConfirm(m.id) });
    }
    if (m.outgoing && m.editFailed === true) {
      out.push({ label: ACTION_TEXT.retrySend, act: () => doAction(m.id, (convId) => ({ t: "retry", convId, msgId: m.id })) });
    }
    return out;
  }

  /** What message `m` of the open chat shows for its actions (none: no button). */
  function actionsFor(m: Message): MessageActionsView {
    const state = chatState();
    const v: MessageActionsView = {};
    if (m.call !== undefined) return v;
    if (entriesOf(m).length > 0) v.open = () => openMenu(m.id);
    const acts = state === "ok" || state === "admins-only";
    // Desktop shows icu:editFailed whenever the edit failed; the core checks the retry.
    if (m.outgoing && m.editFailed === true && m.deleted !== true) v.editFailed = () => openRetryEdit(m.id);
    if (m.outgoing && m.deleted === true && m.deleteFailed === true && acts && Math.abs(Date.now() - m.ts) <= ACTION_WINDOW_MS) {
      v.deleteFailed = () => openRetryDelete(m.id);
    }
    return v;
  }

  /** Close the menu (or picker) and post the action for `msgId` of the open chat; focus back on its button. */
  function doAction(msgId: string, make: (convId: string) => RendererAction): void {
    const convId = st.current;
    closeAction("user");
    if (convId === null || !st.msgs.has(msgId)) return;
    send(make(convId));
  }

  /** A new overlay of `kind` for `msgId` holding `box`; Escape and the backdrop close it. */
  function openOverlay(
    kind: "menu" | "picker" | "confirm", msgId: string, box: HTMLElement, cls: string, returnTo = "msg-actions",
  ): HTMLElement {
    const overlay = el("div", cls, "", doc);
    if (kind === "picker") {
      overlay.setAttribute("role", "dialog");
      overlay.setAttribute("aria-modal", "true");
      overlay.setAttribute("aria-label", ACTION_TEXT.reactToMessage);
    } else if (kind === "confirm") {
      overlay.setAttribute("role", "alertdialog");
      overlay.setAttribute("aria-modal", "true");
      // Without a title the text names it (Desktop's ResendMessageEdit has none).
      overlay.setAttribute("aria-labelledby", box.querySelector("#delete-title") ? "delete-title" : "delete-text");
      overlay.setAttribute("aria-describedby", "delete-text");
    }
    // The click a long press's release sends to the backdrop now under the finger closes nothing.
    overlay.addEventListener("click", (e) => {
      if (e.target !== overlay) return;
      if (takeSwallowedClick()) focusSheetStart();
      else closeAction("user");
    });
    modalKeys(overlay, () => closeAction("user"));
    overlay.appendChild(box);
    doc.body.appendChild(overlay);
    root.inert = true;
    action = { kind, msgId, node: overlay, deleted: st.msgs.get(msgId)?.deleted === true, returnTo };
    reportNav();
    return overlay;
  }

  function busy(): boolean {
    return action !== null || reactors !== null || viewer !== null || mediaDialog !== null || emojiDialog !== null || overflow !== null
      || rowMenu !== null;
  }

  // ---- the top bars' menus: the list's ⋮ and the chat header's menu ------------------
  // Signal Android's overflow menu: the list's (phone and tablet) holds the theme, Media and
  // Reset, the chat's "Keep media automatically" (their desktop buttons are not shown in phone
  // and tablet), then on tablet "Pin chat". On desktop the chat's is Desktop's "More Info" ⋯
  // with "Pin chat" only. One overlay like the message menu, at the sheet level; closed on
  // lock, screen and chat change (revokeAll) and when the layout changes.

  /** A ⋮ button (hidden until refreshLayout or drawChatMenuButton shows it). */
  function overflowButton(onOpen: () => void): HTMLButtonElement {
    const b = el("button", "ghost overflow", "\u22EE", doc);
    b.setAttribute("type", "button");
    b.setAttribute("aria-label", LAYOUT_TEXT.moreOptions);
    b.setAttribute("aria-haspopup", "menu");
    b.setAttribute("aria-expanded", "false");
    b.hidden = true;
    b.addEventListener("click", () => onOpen());
    return b;
  }

  /**
   * Draw the chats screen for the layout, in place (idempotent): the list's title, the Lock
   * button's text and the ⋮ buttons. The CSS does the rest (renderer.css, phone and tablet).
   */
  function refreshLayout(): void {
    const desktop = layout.mode === "desktop";
    if (ui.listTitle) ui.listTitle.textContent = desktop ? LAYOUT_TEXT.desktopTitle : LAYOUT_TEXT.appTitle;
    ui.lockLabel?.classList.toggle("vh", !desktop);
    if (ui.listOverflow) ui.listOverflow.hidden = desktop;
    if (ui.chatOverflow) drawChatMenuButton(ui.chatOverflow);
    // A menu drawn for another layout goes: its entries are that layout's (desktop has no list
    // ⋮ and keeps Keep media a header button).
    if (overflow !== null && overflow.mode !== layout.mode) closeOverflow(false);
    refreshPanes();
    // A closed chat sliding out stays usable outside phone (no inert pane): drawn away at once.
    if (paneTeardown !== null && layout.mode !== "phone") refreshPane();
  }

  /**
   * The chat header's menu button for the layout: Desktop's "More Info" ⋯ (ConversationHeader
   * L402-411, symbol "more") on desktop, Android's "More options" ⋮ on phone and tablet.
   */
  function drawChatMenuButton(b: HTMLButtonElement): void {
    const desktop = layout.mode === "desktop";
    b.textContent = desktop ? "\u22EF" : "\u22EE";
    b.setAttribute("aria-label", desktop ? PIN_TEXT.moreInfo : LAYOUT_TEXT.moreOptions);
    // On desktop the removed, unpinned open chat's menu would be empty (openOverflow): no button
    // (final review 8).
    const convId = st.current;
    b.hidden = desktop && convId !== null && convId === st.removedOpen && !isPinned(convId);
  }

  /** Open the ⋮ menu of the list's top bar (phone and tablet) or of the open chat's header. */
  function openOverflow(kind: "list" | "chat", opener: HTMLElement): void {
    if (st.screen !== "chats" || (kind === "list" && layout.mode === "desktop") || busy()) return;
    let entries: ActionEntry[];
    if (kind === "list") {
      // Named for the theme it switches to; not optimistic, as the toggle.
      const toLight = st.theme === "dark";
      entries = [
        { label: toLight ? LAYOUT_TEXT.lightTheme : LAYOUT_TEXT.darkTheme, act: () => {
          closeOverflow(true);
          send({ t: "setTheme", mode: toLight ? "light" : "dark" });
        } },
        { label: MEDIA_TEXT.entry, act: () => quietly(() => { closeOverflow(false); openMediaDialog(); }) },
        // The shell asks for the confirmation in its own dialog.
        { label: "Reset", act: () => { closeOverflow(true); send({ t: "resetData" }); } },
      ];
    } else {
      const convId = st.current;
      if (convId === null) return;
      entries = [];
      // Desktop keeps it a header button; Android's conversation menu has no pin (phone).
      if (layout.mode !== "desktop") {
        entries.push({ label: LAYOUT_TEXT.keepMedia, act: () => {
          closeOverflow(true);
          const cur = st.convs.get(convId);
          if (cur && st.current === convId) send({ t: "setAutoKeep", convId, on: !cur.autoKeep });
        } });
      }
      // Desktop's header menu (ConversationHeader L906-917), every listed chat (facts 7.9 DIFFERS):
      // the removed chat that stays open is not listed, so it may only be unpinned (the worker
      // refuses to pin it; the account may still hold its pin).
      if (layout.mode !== "phone" && (convId !== st.removedOpen || isPinned(convId))) {
        // Desktop's symbol "pin" / "pin-slash" (ConversationHeader L906-917) before the label.
        entries.push({ label: isPinned(convId) ? PIN_TEXT.unpin : PIN_TEXT.pin, icon: () => pinIcon(isPinned(convId) ? "unpin" : "pin", doc), act: () => {
          if (pinsPending.has(convId)) return; // disabled until its answer comes
          closeOverflow(true);
          if (st.current === convId) requestPin(convId);
        } });
      }
      if (entries.length === 0) return; // nothing to offer (desktop, a removed unpinned chat)
    }
    const box = renderActionMenu(entries, doc);
    box.setAttribute("aria-label", kind === "chat" && layout.mode === "desktop" ? PIN_TEXT.moreInfo : LAYOUT_TEXT.moreOptions);
    // The list's Reset names what it resets, as the desktop button does.
    if (kind === "list") {
      [...box.querySelectorAll<HTMLElement>("[role=menuitem]")].find((i) => i.textContent === "Reset")
        ?.setAttribute("aria-label", "Reset signal-web data");
    }
    let pin: HTMLElement | null = null;
    if (kind === "chat") {
      const item = chatMenuItem(box, LAYOUT_TEXT.keepMedia);
      item?.setAttribute("role", "menuitemcheckbox");
      item?.setAttribute("aria-checked", st.convs.get(st.current ?? "")?.autoKeep === true ? "true" : "false");
      pin = chatMenuItem(box, PIN_TEXT.pin) ?? chatMenuItem(box, PIN_TEXT.unpin) ?? null;
    }
    const overlay = el("div", "overflow-menu", "", doc);
    overlay.addEventListener("click", (e) => { if (e.target === overlay) closeOverflow(true); });
    modalKeys(overlay, () => closeOverflow(true));
    overlay.appendChild(box);
    doc.body.appendChild(overlay);
    root.inert = true;
    overflow = { kind, node: overlay, opener, mode: layout.mode, pin };
    refreshPinEntry();
    opener.setAttribute("aria-expanded", "true");
    box.querySelector<HTMLElement>("button")?.focus?.();
    reportNav();
  }

  /** Close the ⋮ menu; `refocus` (a user close): focus back on its ⋮ (the one now shown). */
  function closeOverflow(refocus: boolean): void {
    const o = overflow;
    if (!o) return;
    overflow = null;
    o.node.remove();
    o.opener.setAttribute("aria-expanded", "false");
    if (!viewer && !mediaDialog && !reactors && !emojiDialog && !action && !rowMenu) root.inert = false;
    reportNav();
    if (!refocus) return;
    // The chat's header may have been drawn again meanwhile: its current ⋮.
    const back = doc.body.contains(o.opener) ? o.opener : o.kind === "list" ? ui.listOverflow : ui.chatOverflow;
    back?.focus?.();
  }

  // ---- the chat list's row menu (pin from web Task 6, facts 7.9) ----------------------------
  // Desktop's chat-list context menu (LeftPaneConversationListItemContextMenu: right click, the
  // ContextMenu key, Shift+F10) on desktop and tablet, with its one entry signal-web has, "Pin
  // chat" / "Unpin chat", at the pointer. On the phone Android's long-press popup
  // (ConversationListFragment L1422-1494, SignalContextMenu): "Pin" / "Unpin" with the pin icon,
  // 12 px in from the row's start and 12 px under it. Every listed row, search results too.

  /** Room kept between a clamped menu and the window's edge. */
  const ROW_MENU_EDGE_PX = 8;
  /** Android's SignalContextMenu offsets from the row (offsetX/offsetY 12 dp, L1492-1494). */
  const ROW_MENU_OFFSET_PX = 12;

  /** The chat whose drawn row `t` is in (the list's own rows only), or null. */
  function rowConvOf(t: EventTarget | null): { convId: string; row: HTMLElement } | null {
    const row = (t as HTMLElement | null)?.closest?.(".conv") as HTMLElement | null | undefined;
    if (!row) return null;
    for (const [convId, r] of rowEls) if (r === row) return { convId, row };
    return null;
  }

  /** The row menu's entry for `convId` now: the layout's label and the pin or pin-slash icon. */
  function rowMenuEntry(convId: string): ActionEntry {
    const pinned = isPinned(convId);
    const phone = layout.mode === "phone";
    const act = (): void => {
      if (pinsPending.has(convId)) return; // disabled until its answer comes
      closeRowMenu(true);
      requestPin(convId);
    };
    // Desktop's AxoContextMenu.Item symbol "pin" / "pin-slash"; Android's symbol_pin_24 / symbol_pin_slash_24.
    const icon = (): SVGElement => pinIcon(pinned ? "unpin" : "pin", doc);
    if (!phone) return { label: pinned ? PIN_TEXT.unpin : PIN_TEXT.pin, act, icon };
    return { label: pinned ? PIN_TEXT.phoneUnpin : PIN_TEXT.phonePin, act, icon };
  }

  /**
   * Open the row menu of `convId` on `row`. `at`: the pointer (desktop and tablet open there);
   * null (a keyboard menu) anchors it under the row. The phone always anchors it to the row.
   */
  function openRowMenu(convId: string, row: HTMLElement, at: { x: number; y: number } | null): void {
    if (st.screen !== "chats" || busy() || rowEls.get(convId) !== row) return;
    const box = renderActionMenu([rowMenuEntry(convId)], doc);
    box.setAttribute("aria-label", LAYOUT_TEXT.moreOptions);
    const overlay = el("div", "row-menu", "", doc);
    // The click a long press's release sends to the layer now under the finger closes nothing
    // (the capture listener takes it first in a browser).
    overlay.addEventListener("click", (e) => {
      if (e.target !== overlay) return;
      if (takeSwallowedClick()) return;
      closeRowMenu(true);
    });
    // Never the browser's menu over this one. With a mouse (no touch) a right click outside closes
    // it, as Desktop's (Radix) menu does on an outside press. With touch it closes nothing: Android
    // sends its own long-press contextmenu to the layer now under the finger, right after our
    // timer opened the popup.
    overlay.addEventListener("contextmenu", (e) => {
      e.preventDefault();
      if (!layout.touch && e.target === overlay) closeRowMenu(true);
    });
    modalKeys(overlay, () => closeRowMenu(true));
    overlay.appendChild(box);
    doc.body.appendChild(overlay);
    root.inert = true;
    rowMenu = { convId, node: overlay, row };
    rowMenuAt = at;
    placeRowMenu(box, row, at);
    refreshRowMenu();
    box.querySelector<HTMLElement>("[role=menuitem]")?.focus?.();
    reportNav();
  }

  /** Set the menu box's --x / --y: at the pointer, or by the row; clamped inside the window. */
  function placeRowMenu(box: HTMLElement, row: HTMLElement, at: { x: number; y: number } | null): void {
    const rectOf = (n: HTMLElement): DOMRect | null => typeof n.getBoundingClientRect === "function" ? n.getBoundingClientRect() : null;
    const r = rectOf(row);
    const own = rectOf(box);
    const w = own?.width ?? 0;
    const h = own?.height ?? 0;
    let x: number;
    let y: number;
    if (layout.mode === "phone") {
      // SignalContextMenu.show: under the row; above it when there is no room; else centred on it.
      const top = r?.top ?? 0;
      const bottom = r?.bottom ?? 0;
      const ih = win.innerHeight ?? 0;
      x = (r?.left ?? 0) + ROW_MENU_OFFSET_PX;
      y = bottom + ROW_MENU_OFFSET_PX;
      if (ih > 0 && y + h > ih) {
        y = top - h - ROW_MENU_OFFSET_PX >= 0 ? top - h - ROW_MENU_OFFSET_PX : (top + bottom) / 2 - h / 2;
      }
    } else if (at !== null) {
      x = at.x;
      y = at.y;
    } else {
      x = r?.left ?? 0;
      y = r?.bottom ?? 0;
    }
    // Inside the window (no size known, as in a test document: as computed).
    const iw = win.innerWidth ?? 0;
    const ih = win.innerHeight ?? 0;
    if (iw > 0) x = Math.max(ROW_MENU_EDGE_PX, Math.min(x, iw - w - ROW_MENU_EDGE_PX));
    if (ih > 0) y = Math.max(ROW_MENU_EDGE_PX, Math.min(y, ih - h - ROW_MENU_EDGE_PX));
    box.style.setProperty("--x", `${Math.round(x)}px`);
    box.style.setProperty("--y", `${Math.round(y)}px`);
  }

  /**
   * After the list was drawn (or a pin answer): the row menu follows its chat's row (a redraw
   * makes a new node), its pin state and whether a request is in flight; a chat no longer drawn
   * (removed, filtered out) closes it.
   */
  function refreshRowMenu(): void {
    const m = rowMenu;
    if (!m) return;
    const row = rowEls.get(m.convId);
    if (!row) { closeRowMenu(false); return; }
    if (m.row !== row) m.row.removeAttribute("data-menu-open");
    m.row = row;
    // The phone draws the row selected while its popup shows (Android's view.setSelected, L1438).
    if (layout.mode === "phone") row.setAttribute("data-menu-open", "");
    const item = m.node.querySelector<HTMLElement>("[role=menuitem]");
    if (!item) return;
    setEntryLabel(item, rowMenuEntry(m.convId).label);
    setPinIcon(item, isPinned(m.convId));
    if (pinsPending.has(m.convId)) item.setAttribute("aria-disabled", "true");
    else item.removeAttribute("aria-disabled");
  }

  /** Close the row menu; `refocus` (a user close): focus back on its row (its current node). */
  function closeRowMenu(refocus: boolean): void {
    const m = rowMenu;
    if (!m) return;
    rowMenu = null;
    rowMenuAt = null;
    m.node.remove();
    m.row.removeAttribute("data-menu-open");
    rowEls.get(m.convId)?.removeAttribute("data-menu-open");
    if (!viewer && !mediaDialog && !reactors && !emojiDialog && !action && !overflow) root.inert = false;
    reportNav();
    if (!refocus) return;
    const row = rowEls.get(m.convId) ?? (doc.body.contains(m.row) ? m.row : null);
    row?.focus?.();
  }

  function openMenu(msgId: string): void {
    const m = st.msgs.get(msgId);
    if (!m || busy()) return;
    const entries = entriesOf(m);
    if (entries.length === 0) {
      // What it offered lapsed (a 24 h window ended): the button goes, focus to the list.
      refreshMessages(false);
      if (msgSection && doc.body.contains(msgSection)) {
        msgSection.setAttribute("tabindex", "-1");
        msgSection.focus?.();
      }
      return;
    }
    const o = openOverlay("menu", msgId, renderActionMenu(entries, doc), "action-menu");
    o.querySelector<HTMLElement>("[role=menuitem]")?.focus?.();
  }

  function openPicker(msgId: string): void {
    quietly(() => openPickerNow(msgId));
  }

  function openPickerNow(msgId: string): void {
    closeAction("drop");
    const m = st.msgs.get(msgId);
    if (!m || m.deleted === true || busy()) return;
    const current = ourReaction(m);
    const box = renderReactionPicker(current, (emoji, remove) => {
      doAction(msgId, (convId) => ({ t: "react", convId, msgId, emoji, remove }));
    }, doc, () => openMoreEmoji(msgId, current, () => openPicker(msgId)));
    const o = openOverlay("picker", msgId, box, "react-picker");
    const buttons = [...o.querySelectorAll<HTMLElement>(".react-emoji")];
    (buttons.find((b) => b.getAttribute("aria-pressed") === "true") ?? buttons[0])?.focus?.();
  }

  /**
   * The reaction picker's "More" (Desktop's FunEmojiPicker with closeOnSelect and This
   * Message): the emoji picker in the picker's (or the touch sheet's) place; a pick reacts with
   * any emoji of the table (the one that is ours already takes it back), Escape goes `back` (to
   * the six, or to the sheet).
   */
  function openMoreEmoji(msgId: string, current: string | null, back: () => void): void {
    const v = action;
    const m = st.msgs.get(msgId);
    if (!v || (v.kind !== "picker" && v.kind !== "menu") || v.msgId !== msgId || !m) return;
    const p = renderEmojiPicker({
      label: EMOJI_TEXT.more,
      skinTone: st.emoji.skinTone,
      recents: [...st.emoji.recents],
      messageEmojis: (m.reactions?.chips ?? []).map((c) => c.emoji),
      closeOnSelect: true,
      onSelect: (emoji) => {
        if (action !== v) return;
        if (isTableEmoji(emoji)) send({ t: "useEmoji", emoji });
        doAction(msgId, (convId) => ({ t: "react", convId, msgId, emoji, remove: emoji === current }));
      },
      onSkinTone: (tone) => send({ t: "setSkinTone", tone }),
      onClose: () => {
        if (action !== v) return;
        back();
        action?.node.querySelector<HTMLElement>(".react-more")?.focus?.();
      },
    }, doc);
    v.node.setAttribute("aria-label", EMOJI_TEXT.more);
    v.node.replaceChildren(p.node);
    p.focus();
  }

  // ---- touch: long press, the action sheet, swipe to reply ------------------------------
  // Only with the shell's `touch` (a coarse pointer in phone or tablet) and a touch pointer;
  // a desktop or fine-pointer window keeps the "…" menu (renderer.css hides it on touch).
  // A long press opens the sheet (Signal Android's: the reaction row over the actions), a
  // swipe right replies. One finger at a time; a re-render of the messages, a lock, a screen
  // or chat change ends a gesture with nothing done. Memory only, never in the DOM.

  const LONG_PRESS_MS = 500;
  const MOVE_SLOP_PX = 10;
  const SWIPE_REPLY_PX = 64;
  const SWIPE_MAX_PX = 96;
  /** A press closer to the left edge starts nothing: that zone is the system's back gesture. */
  const EDGE_PX = 24;

  type Pointer = Event & { pointerId: number; pointerType: string; clientX: number; clientY: number; isPrimary?: boolean };
  /** A touch pointer's event while touch interactions are on. */
  const touchPointer = (e: Event): e is Pointer => layout.touch && (e as Partial<Pointer>).pointerType === "touch";

  let gesture: {
    id: string; node: HTMLElement; pointerId: number; x0: number; y0: number; timer: number | null;
    mode: "pending" | "swipe" | "scroll" | "pressed";
  } | null = null;
  /** A press on a chat row (`convId`'s): a long press opens its row menu and swallows its click. */
  let rowPress: { convId: string; pointerId: number; x0: number; y0: number; timer: number | null } | null = null;
  /** A long press fired: the click that follows its release is not a tap. */
  let swallowClick = false;
  /** The pointer of that long press, until its release (then the swallow lasts SWALLOW_MS). */
  let swallowPointer: number | null = null;
  /** How long after the long press's release its own click may still come. */
  const SWALLOW_MS = 100;
  /** The primary touch pointer that is down now (any press, a gesture or not), or null. */
  let touchDown: number | null = null;

  /** End the message gesture: its timer and translation go, nothing is done. */
  function endGesture(): void {
    const g = gesture;
    if (!g) return;
    gesture = null;
    if (g.timer !== null) win.clearTimeout?.(g.timer);
    g.node.style.removeProperty("--swipe");
    g.node.classList.remove("swiping");
  }

  function endRowPress(): void {
    const p = rowPress;
    rowPress = null;
    if (p && p.timer !== null) win.clearTimeout?.(p.timer);
  }

  /** The click after a long press: swallowed once (true). */
  function takeSwallowedClick(): boolean {
    const was = swallowClick;
    clearSwallow();
    return was;
  }

  function clearSwallow(): void {
    swallowClick = false;
    swallowPointer = null;
  }

  /** A long press of `pointerId` fired: its release's click is swallowed. */
  function armSwallow(pointerId: number): void {
    swallowClick = true;
    swallowPointer = pointerId;
  }

  /** The touch sheet's first control: our reaction, the first emoji, else the first entry. */
  function focusSheetStart(): void {
    // The row menu's popup (opened by a long press): its entry, not the layer.
    if (rowMenu) { rowMenu.node.querySelector<HTMLElement>("[role=menuitem]")?.focus?.(); return; }
    const o = action?.node;
    if (!o || !o.classList.contains("action-sheet")) return;
    const buttons = [...o.querySelectorAll<HTMLElement>(".react-emoji")];
    (buttons.find((b) => b.getAttribute("aria-pressed") === "true") ?? buttons[0] ?? o.querySelector<HTMLElement>("[role=menuitem]"))?.focus?.();
  }

  /** The message node (drawn now, with its actions) that `t` is in, inside `section`. */
  function gestureNode(t: EventTarget | null, section: HTMLElement): HTMLElement | null {
    for (let n = t as HTMLElement | null; n && n !== section; n = n.parentElement) {
      const id = msgIdOf.get(n);
      if (id !== undefined) return msgEls.get(id) === n ? n : null;
    }
    return null;
  }

  /** A swipe right replies only where the menu offers Reply. */
  function canSwipeReply(msgId: string): boolean {
    const m = st.msgs.get(msgId);
    return m !== undefined && entriesOf(m).some((e) => e.label === ACTION_TEXT.reply);
  }

  /**
   * A new press: any open one ends (one whose end was lost too), the swallowed click is
   * forgotten. A second finger (not the primary pointer) starts nothing; nor does a press in
   * the system's back zone.
   */
  function newPress(e: Pointer): boolean {
    clearSwallow();
    endGesture();
    endRowPress();
    return e.isPrimary !== false && e.clientX >= EDGE_PX;
  }

  /** The gestures of the open chat's message list. */
  function messageGestures(section: HTMLElement): void {
    section.addEventListener("pointerdown", (e) => {
      if (!touchPointer(e) || !newPress(e)) return;
      const node = gestureNode(e.target, section);
      const id = node ? msgIdOf.get(node) : undefined;
      if (!node || id === undefined) return;
      const g: NonNullable<typeof gesture> = { id, node, pointerId: e.pointerId, x0: e.clientX, y0: e.clientY, timer: null, mode: "pending" };
      gesture = g;
      g.timer = win.setTimeout?.(() => {
        g.timer = null;
        if (gesture !== g || g.mode !== "pending") return;
        longPress(g);
      }, LONG_PRESS_MS) ?? null;
    });
    section.addEventListener("pointermove", (e) => {
      const g = gesture;
      if (!g || !touchPointer(e) || e.pointerId !== g.pointerId) return;
      const dx = e.clientX - g.x0;
      const dy = e.clientY - g.y0;
      if (g.mode === "pending") {
        if (Math.abs(dx) <= MOVE_SLOP_PX && Math.abs(dy) <= MOVE_SLOP_PX) return;
        // Sideways and clearly more than down: a swipe; anything else is a scroll (the browser's).
        if (!(dx > MOVE_SLOP_PX && Math.abs(dx) > 2 * Math.abs(dy) && canSwipeReply(g.id))) {
          g.mode = "scroll";
          endGesture();
          return;
        }
        g.mode = "swipe";
        if (g.timer !== null) win.clearTimeout?.(g.timer);
        g.timer = null;
        g.node.classList.add("swiping");
      }
      if (g.mode === "swipe") g.node.style.setProperty("--swipe", `${Math.min(Math.max(dx, 0), SWIPE_MAX_PX)}px`);
    });
    section.addEventListener("pointerup", (e) => {
      const g = gesture;
      if (!g || !touchPointer(e) || e.pointerId !== g.pointerId) return;
      const reply = g.mode === "swipe" && e.clientX - g.x0 >= SWIPE_REPLY_PX;
      endGesture();
      if (reply && msgEls.get(g.id) === g.node && canSwipeReply(g.id)) startReply(g.id);
    });
    section.addEventListener("pointercancel", (e) => {
      if (gesture && (e as Partial<Pointer>).pointerId === gesture.pointerId) endGesture();
    });
    // A right click or an accessibility long-click (and Android's own long press, before our
    // timer): the sheet of that message, once (busy() keeps a second one out).
    section.addEventListener("contextmenu", (e) => {
      if (!layout.touch) return;
      e.preventDefault();
      const g = gesture;
      const node = gestureNode(e.target, section);
      if (g && g.mode === "pending" && node === g.node) { longPress(g); return; }
      const id = node ? msgIdOf.get(node) : undefined;
      if (id === undefined) return;
      // Any other gesture is over (a swipe's translation, a press pending elsewhere): its
      // release starts nothing.
      endGesture();
      // A finger still down (a press that started no gesture, as in the edge zone): the click
      // of its release is swallowed as after a long press.
      if (touchDown !== null) armSwallow(touchDown);
      openSheet(id);
    });
  }

  /** The press `g` became a long press: the sheet opens, the click of its release is swallowed. */
  function longPress(g: NonNullable<typeof gesture>): void {
    g.mode = "pressed";
    armSwallow(g.pointerId);
    // The sheet takes over (the list goes inert, its pointerup may never come here).
    endGesture();
    openSheet(g.id);
  }

  /**
   * The chat list's gestures: a touch long press on a row opens its row menu (Android's popup on
   * the phone) and swallows the click that follows, so the chat does not open; a move past
   * MOVE_SLOP_PX first is a scroll (the browser's) and opens nothing. A contextmenu on a row (a
   * right click, the ContextMenu key, Shift+F10; Android's own long press) opens it in every layout.
   */
  function rowGestures(list: HTMLElement): void {
    list.addEventListener("pointerdown", (e) => {
      if (!touchPointer(e) || !newPress(e)) return;
      const hit = rowConvOf(e.target);
      if (!hit) return;
      const p: NonNullable<typeof rowPress> = { convId: hit.convId, pointerId: e.pointerId, x0: e.clientX, y0: e.clientY, timer: null };
      rowPress = p;
      p.timer = win.setTimeout?.(() => {
        p.timer = null;
        if (rowPress === p) rowLongPress(p);
      }, LONG_PRESS_MS) ?? null;
    });
    list.addEventListener("pointermove", (e) => {
      const p = rowPress;
      if (!p || !touchPointer(e) || e.pointerId !== p.pointerId) return;
      if (Math.abs(e.clientX - p.x0) > MOVE_SLOP_PX || Math.abs(e.clientY - p.y0) > MOVE_SLOP_PX) endRowPress();
    });
    for (const t of ["pointerup", "pointercancel"]) {
      list.addEventListener(t, (e) => { if (rowPress && (e as Partial<Pointer>).pointerId === rowPress.pointerId) endRowPress(); });
    }
    list.addEventListener("contextmenu", (e) => {
      const hit = rowConvOf(e.target);
      // Outside a row: touch keeps the browser's menu away (as before); desktop leaves it alone.
      if (!hit) {
        if (layout.touch) e.preventDefault();
        return;
      }
      e.preventDefault();
      const p = rowPress;
      if (p && p.convId === hit.convId) { rowLongPress(p); return; }
      endRowPress();
      // A finger still down (a press that started no gesture, as in the edge zone): the click
      // of its release is swallowed as after a long press.
      if (touchDown !== null) armSwallow(touchDown);
      const m = e as MouseEvent;
      // A keyboard menu has no pointer: (0, 0), or button -1.
      const keyboard = m.button === -1 || (m.clientX === 0 && m.clientY === 0);
      openRowMenu(hit.convId, hit.row, keyboard ? null : { x: m.clientX, y: m.clientY });
    });
  }

  /** The row press `p` became a long press: its row's menu opens, the click of its release is swallowed. */
  function rowLongPress(p: NonNullable<typeof rowPress>): void {
    armSwallow(p.pointerId);
    endRowPress();
    const row = rowEls.get(p.convId);
    if (row) openRowMenu(p.convId, row, { x: p.x0, y: p.y0 });
  }

  // The click a long press ends with (on the message, or on the sheet now under the finger) is
  // not a tap. Any key, or the next press, forgets it.
  doc.addEventListener("click", (e) => {
    if (!takeSwallowedClick()) return;
    e.preventDefault();
    e.stopPropagation();
    // Its mousedown focused the overlay: back to the sheet's first control.
    focusSheetStart();
  }, true);
  doc.addEventListener("keydown", () => clearSwallow(), true);
  // Desktop's IncomingCallBar shortcut (L295-308): Control+Shift+D on macOS, Alt+Shift+D elsewhere
  // (getControlOrAltKey, useKeyboardShortcuts.dom.tsx L11-13), exact modifiers as tinykeys, the key
  // or its physical code; also with the composer focused; only while a bar shows.
  doc.addEventListener("keydown", (e) => {
    const mac = isMac();
    if (!e.shiftKey || e.metaKey || e.ctrlKey !== mac || e.altKey === mac) return;
    if (e.key !== "d" && e.key !== "D" && e.code !== "KeyD") return;
    if (!declineShown()) return;
    e.preventDefault();
    e.stopPropagation();
  }, true);
  // Only the release's own click is swallowed: a short window after that pointer's up or cancel.
  // Focus goes to the sheet's first control (the finger was still down when it opened).
  const released = (e: Event): void => {
    if (swallowPointer === null || (e as Partial<Pointer>).pointerId !== swallowPointer) return;
    swallowPointer = null;
    focusSheetStart();
    if (!win.setTimeout) { swallowClick = false; return; }
    win.setTimeout(() => { if (swallowPointer === null) swallowClick = false; }, SWALLOW_MS);
  };
  const lifted = (e: Event): void => {
    if ((e as Partial<Pointer>).pointerId === touchDown) touchDown = null;
  };
  for (const t of ["pointerup", "pointercancel"]) {
    doc.addEventListener(t, released, true);
    doc.addEventListener(t, lifted, true);
  }
  // A second finger anywhere ends a press (a pinch is no long press, no swipe).
  doc.addEventListener("pointerdown", (e) => {
    if (!touchPointer(e)) return;
    if (e.isPrimary !== false) { touchDown = e.pointerId; return; }
    endGesture();
    endRowPress();
  }, true);

  /**
   * The touch action sheet of `msgId` (Signal Android's long press): the reaction row (when
   * React is offered) over the menu's other entries, as one bottom sheet at the sheet level.
   * Nothing to offer: nothing opens.
   */
  function openSheet(msgId: string): void {
    quietly(() => openSheetNow(msgId));
  }

  function openSheetNow(msgId: string): void {
    const m = st.msgs.get(msgId);
    if (!m || busy()) return;
    const all = entriesOf(m);
    const reacts = all.some((e) => e.label === ACTION_TEXT.react);
    const entries = all.filter((e) => e.label !== ACTION_TEXT.react);
    if (!reacts && entries.length === 0) return;
    const box = el("div", "sheet-box", "", doc);
    if (reacts) {
      const current = ourReaction(m);
      box.appendChild(renderReactionPicker(current, (emoji, remove) => {
        doAction(msgId, (convId) => ({ t: "react", convId, msgId, emoji, remove }));
      }, doc, () => openMoreEmoji(msgId, current, () => quietly(() => {
        closeAction("drop");
        openSheetNow(msgId);
      }))));
    }
    if (entries.length > 0) box.appendChild(renderActionMenu(entries, doc));
    const o = openOverlay("menu", msgId, box, "action-sheet");
    o.setAttribute("role", "dialog");
    o.setAttribute("aria-modal", "true");
    o.setAttribute("aria-label", ACTION_TEXT.more);
    focusSheetStart();
  }

  /** A confirmation for `msgId`: Cancel closes it, the action runs `act`; focus starts on Cancel. */
  function confirm(msgId: string, v: ConfirmView, act: () => void, returnTo = "msg-actions"): void {
    quietly(() => {
      closeAction("drop");
      if (!st.msgs.has(msgId) || busy()) return;
      const box = renderConfirm(v, () => closeAction("user"), act, doc);
      const o = openOverlay("confirm", msgId, box, "delete-confirm", returnTo);
      o.querySelector<HTMLElement>("button")?.focus?.();
    });
  }

  /** Delete for everyone (DeleteMessagesModal with one message). */
  function openConfirm(msgId: string): void {
    confirm(msgId, { title: ACTION_TEXT.deleteTitle, text: ACTION_TEXT.deleteText, action: ACTION_TEXT.deleteForEveryone, look: "danger" },
      () => doAction(msgId, (convId) => ({ t: "delete", convId, msgId })));
  }

  /** Our failed edit's details (MessageMetadata's EditError): "Send again" retries it. */
  function openRetryEdit(msgId: string): void {
    confirm(msgId, { title: null, text: ACTION_TEXT.resendEditText, action: ACTION_TEXT.sendAgain, look: "danger" },
      () => doAction(msgId, (convId) => ({ t: "retry", convId, msgId })), "meta-failed");
  }

  /** Our failed delete's details (MessageMetadata's DeleteError): "Try again" retries it. */
  function openRetryDelete(msgId: string): void {
    confirm(msgId, { title: ACTION_TEXT.retryDeleteTitle, hiddenTitle: true, text: ACTION_TEXT.retryDeleteText, action: ACTION_TEXT.tryAgain,
      look: "primary" }, () => doAction(msgId, (convId) => ({ t: "retry", convId, msgId })), "meta-failed");
  }

  /**
   * Close the open overlay. "user": focus back on its message's "More actions" button (or the
   * message list once that is gone). "compose": the caller focuses the composer. "gone" (its
   * message went): to the message list if focus was in it. "drop" (lock, screen or chat
   * change, or the next overlay opens): no focus moves.
   */
  function closeAction(how: "user" | "compose" | "gone" | "drop"): void {
    const v = action;
    if (!v) return;
    const active = doc.activeElement;
    const had = (doc.hasFocus?.() ?? true) && (!active || active === doc.body || v.node.contains(active));
    action = null;
    v.node.remove();
    if (!viewer && !mediaDialog && !reactors && !emojiDialog) root.inert = false;
    reportNav();
    if (how === "drop" || how === "compose" || (how === "gone" && !had)) return;
    // A touch sheet was opened by a long press, not by the "…": the message list instead.
    const hidden = v.returnTo === "msg-actions" && v.node.classList.contains("action-sheet");
    const b = how === "user" && !hidden ? msgEls.get(v.msgId)?.querySelector<HTMLElement>("." + v.returnTo) : null;
    if (b) { b.focus?.(); return; }
    if (!msgSection || !doc.body.contains(msgSection)) return;
    msgSection.setAttribute("tabindex", "-1");
    msgSection.focus?.();
  }

  // ---- reply and edit modes, mentions (facts 6.2-6.4) -------------------------------------
  // The open chat's composer mode: a reply to a shown message, an edit of our own, or neither;
  // the open group's members for mentions (asked once per open), the mentions typed so far and
  // the member list. Memory only: dropped on chat switch, lock, wipe and screen change.

  let replyTo: string | null = null;
  let editing: string | null = null;
  /** The edit was sent and the core has not answered: the edit stays (a refusal keeps the text). */
  let editPending = false;
  /** The member list was closed with Escape at this "@": a caret move alone does not reopen it. */
  let pickerDismissed: { at: number; query: string } | null = null;
  let members: MemberView[] | null = null;
  let membersAsked = false;
  const mentions = new Mentions();
  let picker: { items: MemberView[]; active: number; at: number; end: number; query: string } | null = null;

  function forgetCompose(): void {
    // The open chat's pending texts (what was typed) go; their answers still route (textRoutes).
    pendingTexts = [];
    replyTo = null;
    editing = null;
    editPending = false;
    pickerDismissed = null;
    members = null;
    membersAsked = false;
    mentions.reset("");
    picker = null;
    emojiComp = null;
  }

  /** The name a reply bar shows for `m`'s author: "You", the group sender, else the chat's title. */
  function authorOf(m: Message): string {
    if (m.outgoing) return ACTION_TEXT.you;
    if (m.senderName !== undefined) return m.senderName;
    const c = st.convs.get(m.convId);
    return c?.kind === "direct" ? conversationTitle(c) : ACTION_TEXT.unknownMember;
  }

  /** What the bar shows (the mode and the quote), to redraw it only when that changed. */
  let barDrawn = "";
  function barKey(): string {
    const m = replyTo !== null ? st.msgs.get(replyTo) : undefined;
    return JSON.stringify([replyTo, editing, m ? replyQuoteOf(m, authorOf(m)) : null]);
  }

  /** Re-render the composer's reply or edit bar, the send button's name and the Attach button. */
  function refreshBars(): void {
    const bar = ui.composeBar;
    barDrawn = barKey();
    if (!bar) return;
    const m = replyTo !== null ? st.msgs.get(replyTo) : undefined;
    if (replyTo !== null && m) bar.replaceChildren(renderReplyBar(replyQuoteOf(m, authorOf(m)), () => { stopReply(); ui.composerText?.focus?.(); }, doc));
    else if (editing !== null) bar.replaceChildren(renderEditBar(() => { stopEdit(); ui.composerText?.focus?.(); }, doc));
    else bar.replaceChildren();
    bar.hidden = bar.childNodes.length === 0;
    ui.sendBtn?.setAttribute("aria-label", editing !== null ? ACTION_TEXT.sendEdited : ACTION_TEXT.send);
    if (ui.attachBtn) ui.attachBtn.disabled = editing !== null;
    syncVoiceSlot(); // a reply or an edit began or ended
  }

  function startReply(msgId: string): void {
    closeAction("compose");
    const m = st.msgs.get(msgId);
    if (!m || m.deleted === true || !ui.composerText) return;
    if (editing !== null) stopEdit();
    replyTo = msgId;
    refreshBars();
    ui.composerText.focus?.();
  }

  function stopReply(): void {
    replyTo = null;
    refreshBars();
  }

  // ---- voice notes: the Send slot the shell's mic covers (R3) -------------------------------
  // The renderer never records: it only says whether its Send slot is free (the composer empty,
  // no drafts, no edit, no overlay, a chat that may send), with the reply a voice note would
  // quote. While it offers the slot, its Send button keeps its box but is not shown (.slot), so
  // the composer's layout does not move under the shell's button.
  /**
   * Is the Send button where the shell's constants put the mic? Not in desktop's narrow window,
   * where the chat wraps under the list and the chats screen scrolls: no slot is offered there
   * (the Send button stays as it was).
   */
  function sendSlotFixed(): boolean {
    const side = ui.side;
    const pane = ui.pane;
    if (layout.mode !== "desktop" || !side || !pane || typeof pane.getBoundingClientRect !== "function") return true;
    return pane.getBoundingClientRect().top <= side.getBoundingClientRect().top;
  }

  function syncVoiceSlot(): void {
    if (slotQuiet > 0) return;
    const convId = st.screen === "chats" ? st.current : null;
    const ta = ui.composerText;
    const show = convId !== null && ta !== undefined && ui.sendBtn !== undefined && ta.value === "" &&
      drafts.list(convId).length === 0 && editing === null && sendStateOf(st.convs.get(convId)) === "ok" && !busy() &&
      sendSlotFixed();
    const reply = show && replyTo !== null && st.msgs.get(replyTo)?.deleted !== true ? replyTo : null;
    ui.sendBtn?.classList.toggle("slot", show);
    // Nothing offered is the shell's default: a chat's slot is posted when offered, and taken
    // back (show: false) only once it was.
    const key = convId === null || !show ? "" : JSON.stringify([convId, reply]);
    if (key === slotKey) return;
    if (slotShown && slotConv !== null && (!show || slotConv !== convId)) send({ t: "voiceSlot", convId: slotConv, show: false });
    slotConv = convId;
    slotKey = key;
    slotShown = show;
    if (convId !== null && show) send(reply === null ? { t: "voiceSlot", convId, show } : { t: "voiceSlot", convId, show, replyTo: reply });
  }

  /**
   * The composer text of our message `m` for an edit (Desktop's setMessageToEdit keeps every
   * body range): the body with each mention as "@Name" (its U+FFFC without a name). The ranges
   * the core lists in `editRanges` (offsets and kinds only) are followed by `mentions` and kept
   * by their place: a kept mention needs no member list and names whom it named; a mention the
   * core does not list (its member left) is plain text, as Desktop's draft makes it.
   */
  function fillEdit(m: Message, ta: HTMLTextAreaElement): void {
    const er = m.editRanges ?? [];
    const named = new Map<number, { length: number; name: string }>();
    for (const r of validRanges(m.body, m.ranges ?? [])) if (r.kind === "mention") named.set(r.start, { length: r.length, name: r.name });
    const keepAt = new Map<number, number>();
    for (const r of er) if (r.kind === "mention") keepAt.set(r.start, r.length);
    const starts = [...new Set([...named.keys(), ...keepAt.keys()])].sort((a, b) => a - b);
    let value = "";
    let pos = 0;
    const shown: EditMention[] = [];
    for (const start of starts) {
      if (start < pos) continue;
      const n = named.get(start);
      const length = keepAt.get(start) ?? n?.length ?? 1;
      value += m.body.slice(pos, start);
      const text = n ? "@" + n.name : m.body.slice(start, start + length);
      shown.push({ at: value.length, text, from: start, length, keep: keepAt.has(start) });
      value += text;
      pos = start + length;
    }
    value += m.body.slice(pos);
    writeComposer(ta, value);
    mentions.edit(value, m.body, er, shown);
    refreshMirror();
  }

  /** The composer holds something Desktop calls a draft (hasDraft: text, files or a quote). */
  function hasDraft(): boolean {
    const convId = st.current;
    if (editing !== null || convId === null) return false;
    return (ui.composerText?.value ?? "") !== "" || drafts.list(convId).length > 0 || replyTo !== null;
  }

  /** Edit our message `msgId`; over a draft Desktop asks first (TOGGLE_DISCARD_DRAFT_DIALOG). */
  function startEdit(msgId: string): void {
    if (hasDraft()) {
      confirm(msgId, { title: ACTION_TEXT.discardDraftTitle, text: ACTION_TEXT.discardDraftText, action: ACTION_TEXT.discardDraft,
        look: "danger" }, () => {
        closeAction("compose");
        const convId = st.current;
        if (convId !== null) drafts.clear(convId);
        if (ui.composerText) writeComposer(ui.composerText, "");
        mentions.reset("");
        refreshMirror();
        replyTo = null;
        refreshDrafts();
        beginEdit(msgId);
      });
      return;
    }
    beginEdit(msgId);
  }

  /**
   * ArrowUp in the composer (Desktop's maybeEditMessage, facts 6.9): edit the message
   * Desktop's selector picks, if Edit is offered for it, unless there is a draft, an overlay
   * or an edit already. Returns whether it did (else the key moves the caret).
   */
  function editLast(): boolean {
    const convId = st.current;
    if (convId === null || editing !== null || busy() || hasDraft()) return false;
    // A message on its way (or one that failed before it was stored) is newer than any
    // listed: never edit an older one in its place. textRoutes outlives a chat switch.
    if (pendingTexts.some((p) => p.convId === convId) || [...textRoutes.values()].includes(convId)) return false;
    // A new file's message is listed only after its upload, though it is named at the start.
    // A retry keeps its message's id and timestamp: it never becomes the newest, so it holds
    // nothing (also when that message is outside the loaded window).
    const run = queue.running(convId);
    const newRun = run !== null && !(run.messageId !== null && queue.pending(convId, run.messageId));
    if (queue.waitingNew(convId) > 0 || (newRun && (run.messageId === null || !st.msgs.has(run.messageId)))) return false;
    const now = Date.now();
    const msgs = sortedMsgs().filter((x) => x.convId === convId && x.outgoing);
    // Note to Self (no 24 h window): the core offers reactions there, never delete for everyone.
    const self = msgs.some((x) => x.editAnyTime === true || (x.canReact === true && x.canDelete !== true));
    // Desktop's getLastEditableMessageId: canEditMessage, which leaves the edit limit out.
    const m = msgs.reverse().find((x) => x.deleted !== true && x.body !== "" && (self || now < x.ts + ACTION_WINDOW_MS));
    if (!m || !editable(m, now)) return false;
    beginEdit(m.id);
    return true;
  }

  function beginEdit(msgId: string): void {
    closeAction("compose");
    const m = st.msgs.get(msgId);
    const ta = ui.composerText;
    if (!m || m.deleted === true || !m.outgoing || !ta) return;
    replyTo = null;
    editing = msgId;
    editPending = false;
    closePicker();
    fillEdit(m, ta);
    refreshBars();
    ta.focus?.();
  }

  /** Leave the edit: the composer is empty again (Desktop's discard). */
  function stopEdit(): void {
    editing = null;
    editPending = false;
    closePicker();
    if (ui.composerText) writeComposer(ui.composerText, "");
    mentions.reset("");
    refreshMirror();
    refreshBars();
  }

  /** The reply or edit target went (removed, deleted, unloaded): its bar goes too. */
  function checkCompose(): void {
    const live = (id: string | null): boolean => {
      const m = id === null ? undefined : st.msgs.get(id);
      return m !== undefined && m.deleted !== true;
    };
    if (replyTo !== null && !live(replyTo)) stopReply();
    if (editing !== null && !live(editing)) stopEdit();
    // Its message went, or was deleted for everyone meanwhile: what it offered no longer applies.
    const target = action ? st.msgs.get(action.msgId) : undefined;
    if (action && (!target || (target.deleted === true) !== action.deleted)) closeAction("gone");
  }

  /** Ask for the open group's members once per open (no network: the core reads its store). */
  function askMembers(convId: string): void {
    const c = st.convs.get(convId);
    if (membersAsked || c?.kind !== "group" || convId !== st.current) return;
    membersAsked = true;
    send({ t: "members", convId });
  }

  /**
   * Toggle `style` on the composer's selection (Desktop's toggleForStyle; plan R4: nothing for a
   * collapsed caret or a newline-only selection). False when nothing changed.
   */
  function formatSelection(style: StyleKind): boolean {
    const ta = ui.composerText;
    if (!ta || typeof ta.selectionStart !== "number" || typeof ta.selectionEnd !== "number") return false;
    const changed = mentions.toggleStyle(ta.value, ta.selectionStart, ta.selectionEnd, style);
    refreshMirror();
    if (ui.formatBar) showToolbar();
    return changed;
  }

  /** macOS (plan R10): the shortcuts take ⌘ and show as "⌘B"; elsewhere Ctrl. */
  function isMac(): boolean {
    const p: unknown = win.navigator?.platform;
    return typeof p === "string" && /Mac|iPhone|iPad/.test(p);
  }

  /**
   * Desktop's style shortcuts (`menu.dom.tsx` L109-115, through tinykeys) on the composer's
   * selection: $mod+B bold, $mod+I italic, $mod+E monospace, $mod+Shift+X strikethrough,
   * $mod+Shift+B spoiler. As tinykeys: the key is `e.key`, case-insensitive (the typed letter,
   * so Dvorak's Ctrl+C stays copy); $mod is ⌘ on macOS, else Ctrl; any other modifier (Alt, the
   * other of ⌘ and Ctrl) or a Shift that does not match is not the shortcut. True when it is the
   * shortcut on a usable selection (then the caller prevents the browser's key), even when the
   * run cap refused the toggle; false (the browser's key runs) with no such selection (R4).
   */
  function formatKey(e: KeyboardEvent): boolean {
    const mac = isMac();
    if (!(mac ? e.metaKey : e.ctrlKey) || (mac ? e.ctrlKey : e.metaKey) || e.altKey) return false;
    const typed = typeof e.key === "string" ? e.key.toUpperCase() : "";
    const style = TOOLBAR_STYLES.find((s) => {
      const k = STYLE_SHORTCUTS[s];
      return typed === k.key && e.shiftKey === k.shift;
    });
    const ta = ui.composerText;
    if (style === undefined || !ta || !formatRange(ta)) return false;
    formatSelection(style);
    return true;
  }

  /** The selection Escape dismissed the toolbar for (it stays hidden until the selection changes). */
  let fmtDismissed: { start: number; end: number } | null = null;
  /** The pressed styles and platform the shown toolbar was drawn for. */
  let fmtLook = "";

  /** The composer's selection, when the toolbar may show for it (non-empty, not newline-only: plan R4). */
  function formatRange(ta: HTMLTextAreaElement): { start: number; end: number } | null {
    const a = ta.selectionStart, b = ta.selectionEnd;
    if (typeof a !== "number" || typeof b !== "number" || a >= b || b > ta.value.length) return null;
    if (/^[\r\n]+$/.test(ta.value.slice(a, b))) return null;
    return { start: a, end: b };
  }

  /**
   * Show, refresh or hide the formatting toolbar for the composer's selection (Desktop's
   * FormatMenu, L157-186): while the textarea (or the toolbar itself) has focus and the selection
   * is non-empty and not newline-only, and Escape did not dismiss it for this selection.
   */
  function updateToolbar(): void {
    const ta = ui.composerText;
    if (!ta) { hideToolbar(); return; }
    const focused = doc.activeElement === ta || (ui.formatBar?.contains(doc.activeElement) ?? false);
    const r = formatRange(ta);
    if (fmtDismissed && !(r && r.start === fmtDismissed.start && r.end === fmtDismissed.end)) fmtDismissed = null;
    if (!focused || !r || fmtDismissed) { hideToolbar(); return; }
    showToolbar();
  }

  /** Draw the toolbar for the selection's styles (keeping focus on its button) and place it. */
  function showToolbar(): void {
    const ta = ui.composerText;
    const box = ui.composeInput;
    const r = ta ? formatRange(ta) : null;
    if (!ta || !box || !r) { hideToolbar(); return; }
    const old = ui.formatBar;
    const on = mentions.styles.active(r.start, r.end);
    const mac = isMac();
    const look = TOOLBAR_STYLES.filter((s) => on.has(s)).join(" ") + (mac ? " mac" : "");
    // The same buttons: only placed again (a drag of the selection fires many changes).
    if (old && old.parentNode === box && fmtLook === look) { placeToolbar(); return; }
    const active = doc.activeElement;
    const had = old && active && old.contains(active) ? active.className : null;
    const bar = renderFormatToolbar(on, mac, (s) => { formatSelection(s); }, doc);
    fmtLook = look;
    if (old && old.parentNode === box) box.replaceChild(bar, old);
    else { old?.remove(); box.appendChild(bar); }
    ui.formatBar = bar;
    if (had) {
      const b = bar.querySelector<HTMLElement>("." + had);
      if (b) { bar.querySelectorAll("button").forEach((x) => x.setAttribute("tabindex", x === b ? "0" : "-1")); b.focus?.(); }
    }
    bar.addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      e.preventDefault();
      dismissToolbar();
      ui.composerText?.focus?.();
    });
    bar.addEventListener("focusout", (e) => {
      const to = (e as FocusEvent).relatedTarget as Node | null;
      if (to && (bar.contains(to) || to === ui.composerText)) return;
      if (ui.formatBar === bar) hideToolbar();
    });
    placeToolbar();
  }

  function hideToolbar(): void {
    ui.formatBar?.remove();
    delete ui.formatBar;
  }

  /** Escape: hide the toolbar until the selection changes. */
  function dismissToolbar(): void {
    const ta = ui.composerText;
    fmtDismissed = ta ? formatRange(ta) : null;
    hideToolbar();
  }

  /**
   * Place the toolbar (plan R9) by CSSOM `--fmt-x`/`--fmt-y`, in px from the composer input's box:
   * centred over the selection's first line in the mirror (a Range over its text), above it, or
   * below the line when the window has less than the toolbar's height plus 8 px above it; its x
   * clamped inside the composer. Nothing is set when the browser gives no rects.
   */
  function placeToolbar(): void {
    const bar = ui.formatBar;
    const ta = ui.composerText;
    const mirror = ui.composeMirror;
    const box = ui.composeInput;
    if (!bar || !ta || !mirror || !box) return;
    const r = formatRange(ta);
    if (!r) return;
    const line = firstLineRect(mirror, r.start, r.end);
    if (!line) return;
    const own = bar.getBoundingClientRect();
    const ib = box.getBoundingClientRect();
    const cb = (ui.composer ?? box).getBoundingClientRect();
    const GAP = 8;
    const top = line.top - own.height - GAP >= 0 ? line.top - own.height - GAP : line.bottom + GAP;
    const left = Math.max(cb.left, Math.min(line.left + line.width / 2 - own.width / 2, cb.right - own.width));
    bar.style.setProperty("--fmt-x", `${Math.round(left - ib.left)}px`);
    bar.style.setProperty("--fmt-y", `${Math.round(top - ib.top)}px`);
  }

  /** The window rect of the first line of the mirror's text [a, b) (null without layout). */
  function firstLineRect(mirror: HTMLElement, a: number, b: number): { left: number; top: number; bottom: number; width: number } | null {
    if (typeof doc.createRange !== "function" || typeof doc.createTreeWalker !== "function") return null;
    const w = doc.createTreeWalker(mirror, 4 /* NodeFilter.SHOW_TEXT */);
    let at = 0;
    let start: [Node, number] | null = null;
    let end: [Node, number] | null = null;
    for (let n = w.nextNode(); n; n = w.nextNode()) {
      const len = (n as Text).data.length;
      if (!start && a < at + len) start = [n, a - at];
      if (b <= at + len) { end = [n, b - at]; break; }
      at += len;
    }
    if (!start || !end) return null;
    const range = doc.createRange();
    try {
      range.setStart(start[0], start[1]);
      range.setEnd(end[0], end[1]);
    } catch { return null; }
    if (typeof range.getClientRects !== "function") return null;
    const all = Array.from(range.getClientRects());
    // Zero-width rects (the end of the line before a soft wrap) are no line; only they: the first.
    const wide = all.filter((x) => x.width > 0);
    const rects = wide.length > 0 ? wide : all.slice(0, 1);
    const first = rects[0];
    if (!first) return null;
    // The first line: every rect overlapping the first one vertically (several styled pieces,
    // whose boxes may differ in height).
    const same = rects.filter((x) => x.top < first.bottom && first.top < x.bottom);
    const left = Math.min(...same.map((x) => x.left));
    const right = Math.max(...same.map((x) => x.right));
    return {
      left, top: Math.min(...same.map((x) => x.top)), bottom: Math.max(...same.map((x) => x.bottom)), width: right - left,
    };
  }

  /**
   * The probe's and single characters' widths for `measureStyleLook` (LookWidths: an LRU bounded
   * by entries and key bytes; never whole lines). Cleared on a composer build and when the
   * document's fonts finish loading; `measureStyleLook` also clears it when the probe's own
   * width (measured on every redraw) changes, e.g. a font or zoom change.
   */
  const lookWidths = new LookWidths();
  const fonts = (doc as Document & { fonts?: { addEventListener?: (t: string, f: () => void) => void; ready?: Promise<unknown> } }).fonts;
  const fontsChanged = (): void => { lookWidths.clear(); refreshMirror(); };
  try {
    fonts?.addEventListener?.("loadingdone", fontsChanged);
    fonts?.ready?.then(fontsChanged, () => {});
  } catch { /* no font events: the probe check still re-measures */ }

  /**
   * How the mirror draws bold, italic and monospace for this draft (R5): `measureStyleLook` on the
   * draft's own styled text. Each batch of widths is one hidden `span.look-probe` per request in
   * the mirror, appended together and read after one layout, then removed (fails closed: neutral
   * while the mirror is not laid out).
   */
  function mirrorLook(mirror: HTMLElement, value: string, spans: readonly DraftSpan[]): StyleLook {
    const neutral: StyleLook = { bold: "neutral", italic: "neutral", monospace: "neutral" };
    if (!mirror.isConnected) return neutral;
    return measureStyleLook((reqs) => {
      const probes = reqs.map((r) => {
        const probe = el("span", ["look-probe", ...r.classes].join(" "), r.text, doc);
        probe.setAttribute("aria-hidden", "true");
        return probe;
      });
      try {
        for (const p of probes) mirror.appendChild(p);
        return probes.map((p) => p.getBoundingClientRect().width);
      } finally {
        for (const p of probes) p.remove();
      }
    }, lookSamples(value, spans), lookWidths);
  }

  /**
   * Draw the composer's text, its style runs and mentions in the mirror behind the textarea, at
   * the textarea's scroll position. Runs only for the text they follow: a composer cleared
   * without its runs (they are reset with it everywhere) is drawn plain.
   */
  function refreshMirror(): void {
    const ta = ui.composerText;
    const mirror = ui.composeMirror;
    if (!ta || !mirror) return;
    const value = ta.value;
    const same = mentions.text === value;
    const spans = same ? mentions.styles.list() : [];
    const look = mirrorLook(mirror, value, spans);
    mirror.replaceChildren(...renderDraftMirror(value, spans, same ? mentions.mentionSpans() : [], look, doc));
    matchMirror(ta, mirror);
    syncVoiceSlot(); // the text changed (typed, sent, cleared)
  }

  /**
   * The mirror takes the textarea's computed line height, and its right padding grows by the
   * textarea's scrollbar while one shows (the textarea's own box stays as it was; fix round 1),
   * so both wrap alike; then the textarea's scroll position.
   */
  function matchMirror(ta: HTMLTextAreaElement, mirror: HTMLElement): void {
    const cs = doc.defaultView?.getComputedStyle?.(ta);
    const px = (v: string | undefined): number => { const n = parseFloat(v ?? ""); return Number.isFinite(n) ? n : 0; };
    if (cs) {
      if (cs.lineHeight) mirror.style.setProperty("line-height", cs.lineHeight);
      const bar = ta.offsetWidth - ta.clientWidth - px(cs.borderLeftWidth) - px(cs.borderRightWidth);
      if (Number.isFinite(bar) && bar > 0) mirror.style.setProperty("padding-right", `${px(cs.paddingRight) + bar}px`);
      else mirror.style.removeProperty("padding-right");
    }
    mirror.scrollTop = ta.scrollTop;
  }

  /** What re-matches the open composer's mirror on a resize (null: none). */
  let mirrorResize: { disconnect(): void } | null = null;

  /**
   * Re-match the mirror whenever the textarea's size changes, e.g. a window resize that shows or
   * hides its scrollbar with no input or scroll (fix round 2): a ResizeObserver on the textarea,
   * else the window's resize. One at a time; it goes with the composer (unwatchMirror).
   */
  function watchMirror(ta: HTMLTextAreaElement, mirror: HTMLElement): void {
    unwatchMirror();
    const view = doc.defaultView as (Window & { ResizeObserver?: typeof ResizeObserver }) | null;
    const update = (): void => {
      if (ui.composerText !== ta) { unwatchMirror(); return; }
      matchMirror(ta, mirror);
    };
    if (view?.ResizeObserver) {
      const ro = new view.ResizeObserver(update);
      ro.observe(ta);
      mirrorResize = ro;
    } else if (view && typeof view.addEventListener === "function") {
      view.addEventListener("resize", update);
      mirrorResize = { disconnect: () => view.removeEventListener("resize", update) };
    }
  }

  function unwatchMirror(): void {
    mirrorResize?.disconnect();
    mirrorResize = null;
  }

  /** A new composer is in the document: its looks are measured afresh (R5), then it is drawn. */
  function measureMirror(): void {
    lookWidths.clear();
    refreshMirror();
  }

  /** Where the caret is (undefined when the browser does not say). */
  function caretOf(ta: HTMLTextAreaElement): number | undefined {
    return typeof ta.selectionStart === "number" ? ta.selectionStart : undefined;
  }

  /** Where the selection ends (undo selects the text it restores; undefined when not said). */
  function selEndOf(ta: HTMLTextAreaElement): number | undefined {
    return typeof ta.selectionEnd === "number" ? ta.selectionEnd : undefined;
  }

  function closePicker(): void {
    picker = null;
    drawPicker();
  }

  /** Draw the member list (or nothing) and point the composer at its selected option. */
  function drawPicker(): void {
    const box = ui.mentionBox;
    const ta = ui.composerText;
    if (!box || !ta) return;
    if (!picker) {
      box.replaceChildren();
      box.hidden = true;
      ta.removeAttribute("aria-controls");
      ta.removeAttribute("aria-activedescendant");
      return;
    }
    const p = picker;
    box.replaceChildren(renderMentionList(p.items, p.active, (i) => pickMember(i), doc));
    box.hidden = false;
    ta.setAttribute("aria-controls", "mention-list");
    ta.setAttribute("aria-activedescendant", "mention-opt-" + String(p.active));
  }

  /** After a change of the text or caret: open, filter or close the member list (groups only). */
  function updatePicker(): void {
    const ta = ui.composerText;
    const c = st.current ? st.convs.get(st.current) : undefined;
    if (!ta || c?.kind !== "group" || members === null || members.length === 0) { if (picker) closePicker(); return; }
    const caret = caretOf(ta) ?? ta.value.length;
    const q = mentionQuery(ta.value.slice(0, caret));
    if (q && pickerDismissed !== null && pickerDismissed.at === q.at && pickerDismissed.query === q.query) return;
    const items = q ? matchMembers(members, q.query) : [];
    if (!q || items.length === 0) { if (picker) closePicker(); return; }
    const same = picker !== null && picker.query === q.query && picker.at === q.at;
    picker = { items, active: same && picker ? Math.min(picker.active, items.length - 1) : 0, at: q.at, end: caret, query: q.query };
    drawPicker();
  }

  function pickMember(i: number): void {
    const ta = ui.composerText;
    const p = picker;
    const m = p?.items[i];
    if (!ta || !p || !m) return;
    const r = mentions.insert(ta.value, p.at, p.end, m);
    writeComposer(ta, r.value);
    refreshMirror();
    ta.setSelectionRange?.(r.caret, r.caret);
    closePicker();
    ta.focus?.();
  }

  // A caret moved by any means (keyboard, pointer, selection): the member list follows it; the
  // emoji list closes when the caret leaves where it was opened (Desktop's onSelectionChange).
  doc.addEventListener("selectionchange", () => {
    const ta = ui.composerText;
    if (!ta || doc.activeElement !== ta) return;
    if (emojiComp && caretOf(ta) !== undefined && caretOf(ta) !== emojiComp.caret) resetEmoji();
    updatePicker();
    updateToolbar();
  });

  /** The member list's keys in the composer; true when the key was the list's. */
  function pickerKey(e: KeyboardEvent): boolean {
    const p = picker;
    if (!p) return false;
    const n = p.items.length;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      p.active = (p.active + (e.key === "ArrowDown" ? 1 : n - 1)) % n;
      drawPicker();
    } else if (e.key === "Enter" || e.key === "Tab") {
      pickMember(p.active);
    } else if (e.key === "Escape") {
      pickerDismissed = { at: p.at, query: p.query };
      closePicker();
    } else return false;
    e.preventDefault();
    return true;
  }

  // ---- the `:shortcode` completion and the emoji picker (facts 6.14) ----------------------
  // Desktop's quill emoji completion (quill/emoji/completion.dom.tsx) on the textarea, and its
  // FunEmojiPicker. Memory only: the results go with the text; the picker closes on lock,
  // screen and chat change. Recents and the skin tone are the shell's (the vault's).

  /** The completion's results, the selected one, and the caret they were computed at. */
  let emojiComp: { parents: string[]; active: number; caret: number } | null = null;

  /** The default skin tone in force (Desktop: `emojiSkinToneDefault ?? SkinTone.None`). */
  const toneNow = (): SkinTone => st.emoji.skinTone ?? 0;

  function drawEmoji(): void {
    const box = ui.emojiBox;
    const ta = ui.composerText;
    if (!box || !ta) return;
    const c = emojiComp;
    if (!c) {
      if (box.hidden) return;
      box.replaceChildren();
      box.hidden = true;
      if (ta.getAttribute("aria-controls") === "emoji-list") {
        ta.removeAttribute("aria-controls");
        ta.removeAttribute("aria-activedescendant");
      }
      return;
    }
    const items = c.parents.map((p) => ({ emoji: variantOf(p, toneNow()), label: completionLabel(p) }));
    box.replaceChildren(renderEmojiCompletion(items, c.active, (i) => {
      if (!emojiComp) return;
      emojiComp.active = i;
      completeEmoji(ta);
    }, doc));
    box.hidden = false;
    ta.setAttribute("aria-controls", "emoji-list");
    ta.setAttribute("aria-activedescendant", "emoji-opt-" + String(c.active));
  }

  function resetEmoji(): void {
    if (!emojiComp) return;
    emojiComp = null;
    drawEmoji();
  }

  /**
   * After a change of the text (`justPressedColon`: ":" is being typed): Desktop's
   * onTextChange. True when it put an emoji in.
   */
  function updateEmoji(ta: HTMLTextAreaElement, justPressedColon = false): boolean {
    const caret = caretOf(ta) ?? ta.value.length;
    const a = emojiAction(ta.value, caret, justPressedColon);
    if (a.kind === "insert") {
      putEmoji(ta, a.at, a.end, variantOf(a.parent, toneNow()), false);
      return true;
    }
    if (a.kind === "results") {
      // Desktop keeps the selected index where it fits (L207).
      const active = Math.min(a.parents.length - 1, emojiComp?.active ?? 0);
      emojiComp = { parents: a.parents, active, caret };
      if (picker) closePicker();
      drawEmoji();
      return false;
    }
    resetEmoji();
    return false;
  }

  /** Put `emoji` in place of [at, end) of the composer (mentions follow), then the caret after it. */
  function putEmoji(ta: HTMLTextAreaElement, at: number, end: number, emoji: string, space: boolean): void {
    const r = mentions.replace(ta.value, at, end, space ? emoji + " " : emoji);
    writeComposer(ta, r.value);
    refreshMirror();
    ta.setSelectionRange?.(r.caret, r.caret);
    emojiComp = null;
    drawEmoji();
    // Desktop's onSelectEmoji: the emoji is used (recents).
    if (isTableEmoji(emoji)) send({ t: "useEmoji", emoji });
    pickerDismissed = null;
    updatePicker();
  }

  /** Enter, Tab or a click on a result (Desktop's completeEmoji): it replaces ":token", then a space. */
  function completeEmoji(ta: HTMLTextAreaElement): void {
    const c = emojiComp;
    const parent = c?.parents[c.active];
    const range = completionRange(ta.value, caretOf(ta) ?? ta.value.length);
    if (!c || parent === undefined || !range) { resetEmoji(); return; }
    putEmoji(ta, range.at, range.end, variantOf(parent, toneNow()), true);
    ta.focus?.();
  }

  /** The completion's keys in the composer (Desktop's bindings, L78-96 and CompositionInput L503-583); true when handled. */
  function emojiKey(e: KeyboardEvent, ta: HTMLTextAreaElement): boolean {
    if (e.key === ":" && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const start = ta.selectionStart;
      if (typeof start === "number" && start !== ta.selectionEnd) return false;
      if (!updateEmoji(ta, true)) return false;
      e.preventDefault(); // the colon is part of the shortcode, not typed
      return true;
    }
    const c = emojiComp;
    if (!c) return false;
    const n = c.parents.length;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      c.active = (c.active + (e.key === "ArrowDown" ? 1 : n - 1)) % n;
      drawEmoji();
    } else if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      resetEmoji();
      return false; // the caret still moves
    } else if ((e.key === "Enter" && !e.shiftKey) || e.key === "Tab") {
      completeEmoji(ta);
    } else if (e.key === "Escape") {
      resetEmoji();
    } else return false;
    e.preventDefault();
    return true;
  }

  /** The composer's emoji picker (Desktop's FunPicker, emoji tab), or null. */
  let emojiDialog: { node: HTMLElement; picker: EmojiPicker; convId: string } | null = null;

  function openEmojiDialog(convId: string, ta: HTMLTextAreaElement, opener: HTMLElement): void {
    if (busy() || emojiDialog) return;
    // Where the emoji go: the selection when it opened (Desktop's lastSelectionRange), then after each.
    let at = typeof ta.selectionStart === "number" ? ta.selectionStart : ta.value.length;
    let end = typeof ta.selectionEnd === "number" ? ta.selectionEnd : at;
    resetEmoji();
    if (picker) closePicker();
    const overlay = el("div", "emoji-overlay", "", doc);
    const p = renderEmojiPicker({
      label: opener.getAttribute("aria-label") ?? EMOJI_TEXT.button,
      skinTone: st.emoji.skinTone,
      recents: [...st.emoji.recents],
      closeOnSelect: false,
      onSelect: (emoji, close) => {
        if (emojiDialog?.node !== overlay || st.current !== convId || ui.composerText !== ta) { closeEmojiDialog(false); return; }
        const r = mentions.replace(ta.value, at, end, emoji);
        writeComposer(ta, r.value);
        refreshMirror();
        at = end = r.caret;
        ta.setSelectionRange?.(r.caret, r.caret);
        if (isTableEmoji(emoji)) send({ t: "useEmoji", emoji });
        if (close) closeEmojiDialog(true);
      },
      onSkinTone: (tone) => send({ t: "setSkinTone", tone }),
      onClose: () => closeEmojiDialog(true),
    }, doc);
    // The backdrop closes it; a click inside does not.
    overlay.addEventListener("click", (e) => { if (e.target === overlay) closeEmojiDialog(true); });
    modalKeys(overlay, () => closeEmojiDialog(true));
    overlay.appendChild(p.node);
    doc.body.appendChild(overlay);
    root.inert = true;
    emojiDialog = { node: overlay, picker: p, convId };
    p.focus();
    reportNav();
  }

  /** Close the composer's picker; `refocus`: back to the composer (Desktop's setComposerFocus). */
  function closeEmojiDialog(refocus: boolean): void {
    const d = emojiDialog;
    if (!d) return;
    emojiDialog = null;
    d.node.remove();
    if (!viewer && !mediaDialog && !reactors && !action) root.inert = false;
    reportNav();
    if (refocus && st.current === d.convId) ui.composerText?.focus?.();
  }

  function richFor(m: Message): RichHandlers {
    return {
      revealed: st.revealed.get(m.id) ?? new Set(),
      reveal: (i) => {
        if (!st.msgs.has(m.id)) return;
        const set = st.revealed.get(m.id) ?? new Set<number>();
        set.add(i);
        st.revealed.set(m.id, set);
      },
      jump: jumpTo,
      openReactions: (chip) => openReactions(m.id, chip),
    };
  }

  /**
   * The focused control inside a message of the list, as (message id, class, index), or null;
   * `pending`: the id is a pending text's token (its bubble in pendingEls).
   */
  function focusedControl(): { id: string; cls: string; i: number; pending: boolean } | null {
    const a = doc.activeElement as HTMLElement | null | undefined;
    if (!a || !msgSection || !msgSection.contains(a) || a === msgSection) return null;
    for (const [els, pending] of [[msgEls, false], [pendingEls, true]] as const) {
      for (const [id, node] of els) {
        if (!node.contains(a)) continue;
        const cls = (a.getAttribute("class") ?? "").split(" ")[0] ?? "";
        if (cls === "") return { id, cls: "", i: -1, pending };
        const i = [...node.querySelectorAll<HTMLElement>("." + cls)].indexOf(a);
        return { id, cls, i, pending };
      }
    }
    return null;
  }

  /** Focus the same control of the same message in the rebuilt list, else the list itself. */
  function restoreFocus(was: { id: string; cls: string; i: number; pending: boolean }): void {
    const node = (was.pending ? pendingEls : msgEls).get(was.id);
    const again = node && was.cls !== "" ? node.querySelectorAll<HTMLElement>("." + was.cls)[was.i] : undefined;
    if (again) { again.focus?.(); return; }
    if (!msgSection) return;
    msgSection.setAttribute("tabindex", "-1");
    msgSection.focus?.();
  }

  function refreshMessages(scrollToEnd: boolean): void {
    if (!msgSection || !st.current) return;
    const convId = st.current;
    const msgs = sortedMsgs();
    const nodes: HTMLElement[] = [];
    // The messages section is the live region here.
    if (st.msgsLoading) nodes.push(loadingIndicator(doc, LOAD_TEXT.loading, "msgs-loading", false));
    const first = msgs[0];
    if (first) {
      const more = el("button", "more", "Load older messages", doc);
      more.setAttribute("type", "button");
      more.addEventListener("click", () => send({ t: "loadMore", convId, before: first.ts }));
      nodes.push(more);
    }
    // The control focused in a message (its id, the control's class and position among those of
    // its message), to be focused again in the rebuilt node; replaceChildren destroys it.
    const was = focusedControl();
    // Every node is replaced: a long press or swipe on one of them ends with nothing done.
    endGesture();
    tileEls.clear();
    msgEls.clear();
    pendingEls.clear();
    for (const id of st.revealed.keys()) if (!st.msgs.has(id)) st.revealed.delete(id);
    sendingEl = null;
    const run = queue.running(convId);
    // A run starts at an incoming message with a name whose predecessor in the sorted list
    // is outgoing or from another sender (a sending bubble or the waiting row never counts).
    let prev: Message | undefined;
    for (const m of msgs) {
      if (m.call !== undefined) {
        // A call-history line: its own row, no gestures (no msgIdOf), no menu or reactions; the
        // next incoming message starts a new run.
        const node = renderCallLine(m, Date.now(), doc);
        msgEls.set(m.id, node);
        if (st.flash === m.id) node.classList.add("flash");
        nodes.push(node);
        prev = undefined;
        continue;
      }
      const startsRun = !m.outgoing && m.senderName !== undefined && (prev === undefined || prev.outgoing || prev.sender !== m.sender);
      const senderName = startsRun ? m.senderName : undefined;
      prev = m;
      // The running send's stored message shows as sending, not "Not sent" (R1).
      // A message deleted for everyone is always a plain tombstone: no sending bubble, no controls.
      let node: HTMLElement;
      if (m.deleted === true) node = renderMessage(m, openLink, doc, undefined, undefined, undefined, senderName, undefined, actionsFor(m));
      else if (run !== null && m.id === run.messageId) node = sendingBubble(convId);
      else {
        node = renderMessage(m, openLink, doc, (a) => tileFor(m, a), notDeliveredFor(convId, m), failedFor(convId, m), senderName,
          richFor(m), actionsFor(m));
      }
      msgEls.set(m.id, node);
      // The sending bubble has no actions (no "…"): no gestures either.
      if (run === null || m.id !== run.messageId || m.deleted === true) msgIdOf.set(node, m.id);
      if (st.flash === m.id) node.classList.add("flash");
      nodes.push(node);
    }
    if (run !== null && sendingEl === null) nodes.push(sendingBubble(convId));
    else if (run === null && queue.waiting(convId) > 0) {
      nodes.push(renderWaiting(queue.waiting(convId), () => cancelWaiting(convId), doc));
    }
    // The texts sent and not answered, in the order sent, after everything stored.
    for (const p of pendingTexts) {
      if (p.convId !== convId) continue;
      const node = pendingBubble(p);
      pendingEls.set(p.token, node);
      nodes.push(node);
    }
    // Outcomes that happened while this chat was closed (the list is a polite live region).
    for (const text of st.openNotes) nodes.push(el("div", "note err", text, doc));
    // Who types, always last (Desktop: under the newest page, which is always loaded here).
    typingEl = typingBubble(convId);
    if (typingEl) nodes.push(typingEl);
    msgSection.replaceChildren(...nodes);
    if (was) restoreFocus(was);
    if (scrollToEnd) msgSection.scrollTop = msgSection.scrollHeight;
    refreshReactions();
    checkCompose();
    // A reply bar shows the quoted message as it is now (an edit changes its excerpt); redrawn
    // only when it changed, so focus on its Close button stays.
    if (replyTo !== null && barKey() !== barDrawn) refreshBars();
  }

  // ---- static screens ------------------------------------------------------
  function staticScreen(title: string, text: string, cls: string): HTMLElement {
    const card = el("section", "card narrow " + cls, "", doc);
    card.setAttribute("role", "alert");
    card.append(el("h1", "", title, doc), el("p", "", text, doc));
    return card;
  }

  /** Back to the start: nothing of a previous session (chats, messages, drafts) survives. */
  function resetSession(): void {
    revokeAll();
    st.emoji = { skinTone: null, recents: [] };
    queue.clearAll();
    drafts.clearAll();
    st.capNotice = "none";
    st.convs.clear();
    st.msgs.clear();
    st.retrying.clear();
    st.removing.clear();
    st.laterNotes.clear();
    st.openNotes = [];
    textRoutes.clear();
    pendingTexts = [];
    st.revealed.clear();
    st.flash = null;
    st.ndOpen.clear();
    st.safety.clear();
    st.current = null;
    st.search = "";
    st.qr = null;
    st.history = null;
    st.historyBusy = "none";
    st.historyNote = null;
    st.historyDismissed = false;
    st.historyHalted = false;
    st.media = null;
    st.mediaStopping = false;
    st.mediaNote = null;
    st.mediaStopped = false;
    backlogInFlight = false;
    stopCountdown();
    st.linkStatus = "idle";
    st.connection = "connecting";
    st.listLoaded = false;
    st.msgsLoading = false;
    st.pair = { ...PAIR_START };
    msgSection = null;
  }

  function show(screen: Screen): void {
    closeMediaDialog(false);
    // The shell forgets requests in flight off the chats screen.
    if (screen !== "chats") backlogInFlight = false;
    if (screen !== "chats") {
      notifyWaits.clear();
      notifyFrom = null;
      notifyKnown.clear();
    }
    clearNotifyStatus();
    revokeAll();
    tileEls.clear();
    // Off the chats screen the session (and its uploads) ended: nothing of the queue stays.
    if (screen !== "chats") {
      queue.clearAll();
      drafts.clearAll();
      st.laterNotes.clear();
      st.openNotes = [];
      textRoutes.clear();
    }
    sendingEl = null;
    forgetPictures();
    forgetCompose();
    picturesLocked = false;
    rowEls.clear();
    st.screen = screen;
    coreNote?.remove();
    coreNote = null;
    pillMissed = false;
    if (pillTick !== null) win.clearTimeout?.(pillTick);
    pillTick = null;
    // The composer goes with the screen: its mirror's resize watcher too.
    unwatchMirror();
    ui = {};
    msgSection = null;
    let view: HTMLElement;
    switch (screen) {
      case "pair": resetSession(); view = pairScreen(); break;
      case "link": st.linkStatus = "idle"; st.qr = null; view = linkScreen(); break;
      case "chats": view = chatsScreen(); break;
      case "otherTab":
        view = staticScreen("signal-web is open in another tab",
          "Only one tab can be connected at a time. Close this tab and use the other one.", "warn");
        break;
      case "integrityAlert":
        view = staticScreen("App code could not be verified",
          "A service worker update did not match the signed release. Do not pair with your vault. Close all signal-web tabs and report this.", "danger");
        break;
    }
    root.replaceChildren(view);
  }

  function apply(u: ViewUpdate): void {
    applyNow(u);
    // Whatever it changed (the screen, the chat, its send state, a reply, an overlay), the
    // shell learns whether the Send slot is free for its mic.
    syncVoiceSlot();
  }

  function applyNow(u: ViewUpdate): void {
    switch (u.t) {
      case "coreFailed":
        // The worker raised an error mid-session (shell-issued): Desktop's general error, once,
        // above the screen, whether or not a chat is open. The screen's own state stays.
        if (st.screen === null || coreNote) return;
        coreNote = el("div", "note err core-failed", ACTION_TOAST.error, doc);
        coreNote.setAttribute("role", "alert");
        // A full-width bar above the panes (outside the .app flex row), below the build banner.
        doc.body.insertBefore(coreNote, root);
        return;
      case "wipe":
        // The shell removes this frame in a later task (lock, stop, unlink): zero-fill first,
        // stop any audio and revoke every blob URL. Nothing stays loading.
        revokeAll();
        pinsPending.clear(); // no pin answer comes after a lock
        reported = [];
        startup.remove();
        st.listLoaded = true;
        st.msgsLoading = false;
        refreshListStatus();
        wipeSending();
        refreshDrafts();
        refreshMessages(false);
        return;
      case "screen": {
        // integrityAlert is final: nothing can leave it.
        if (st.screen === "integrityAlert") return;
        // The shell collapses its history when the chats screen goes: nothing is reported.
        // Drawn again on chats: what closed is reported (the shell keeps its entries).
        const again = st.screen === "chats" && u.screen === "chats";
        // Typing is of this session's chats screen only (a lock leaves it).
        if (u.screen !== "chats") typing.clear();
        // So are rings (a lock ends them all; the shell sends the next list).
        if (u.screen !== "chats") {
          calls = [];
          declined = null;
          dismissed.clear();
          setCallStatus("");
          // No pin answer comes after a lock or off the chats screen.
          pinsPending.clear();
        }
        navQuiet++;
        try {
          show(u.screen);
        } finally {
          navQuiet--;
        }
        if (!again) reported = [];
        reportNav();
        return;
      }
      case "notice":
        if (ui.notice) {
          ui.notice.textContent = NOTICES[u.notice];
          ui.notice.hidden = false;
        }
        return;
      case "release":
        st.release = u.version;
        st.channel = u.channel;
        st.signer = u.signer;
        refreshBuild();
        return;
      case "buildRefused":
        st.refused = u.kind === "mismatch" ? { kind: "mismatch", channel: u.channel, signer: u.signer } : { kind: "failed" };
        refreshBuild();
        return;
      case "qr":
        st.qr = u.modules;
        st.linkStatus = "waiting";
        refreshLink();
        return;
      case "pairOffer":
        if (st.screen !== "pair" || st.pair.stage === "closed") return;
        st.qr = u.modules;
        refreshPair();
        return;
      case "pairSas":
        if (st.screen !== "pair" || st.pair.stage === "closed") return;
        st.pair = { ...st.pair, stage: st.pair.stage === "waiting" ? "waiting" : "compare", sas: u.sas };
        refreshPair();
        return;
      case "pairState":
        if (st.screen !== "pair") return;
        if (u.state === "closed") st.pair = { ...PAIR_START, stage: "closed", reason: u.reason };
        else if (u.state === "awaitingApproval") {
          if (st.pair.stage !== "closed") st.pair = { ...st.pair, stage: "waiting" };
        } else {
          st.qr = null;
          st.pair = { ...PAIR_START };
        }
        refreshPair();
        return;
      case "linkStatus":
        st.linkStatus = u.status;
        refreshLink();
        return;
      case "conversations":
        for (const c of u.items) {
          // The core's conversationUpdated answers a pin or unpin in flight once the chat's pin
          // state reaches the target (an index-only change, another chat's unpin, does not).
          if (pinsPending.get(c.id) === Number.isInteger(c.pinned)) pinsPending.delete(c.id);
          if (c.id === st.removedOpen) st.removedOpen = null; // a new message brought it back
          const prev = st.convs.get(c.id);
          st.convs.set(c.id, c.id === st.current ? { ...c, unread: 0 } : c);
          if (prev && c.id === st.current && (prev.title !== c.title || prev.noteToSelf !== c.noteToSelf)) refreshPane();
          else if (c.id === st.current) refreshComposer(prev);
        }
        if (u.complete === true) st.listLoaded = true;
        if (ui.chatOverflow) drawChatMenuButton(ui.chatOverflow); // the removed open chat came back
        refreshAutoKeep();
        refreshListStatus();
        refreshList();
        refreshCallBar(); // the ringing chat's title or picture may have changed
        return;
      case "messages":
        if (u.convId !== st.current) return;
        // Only the answer to the open request ends its "Loading..." (not a live message).
        if (u.first === true) st.msgsLoading = false;
        // An update of a message that is not loaded (an older page, or one an import changed)
        // is dropped: inserted, it would sit out of context and break "Load older".
        if (u.update === true) {
          const loaded = u.items.filter((m) => st.msgs.has(m.id));
          if (loaded.length === 0) return;
          u = { ...u, items: loaded };
        }
        // Measured before the re-render: was the view (nearly) at the end?
        const nearEnd = msgSection !== null &&
          msgSection.scrollHeight - msgSection.scrollTop - msgSection.clientHeight <= NEAR_BOTTOM_PX;
        // Our delete for everyone gave up (the flag appears): said once, as Desktop's toast.
        let deleteGaveUp = false;
        for (const m of u.items) {
          if (m.outgoing && m.deleteFailed === true && st.msgs.has(m.id) && st.msgs.get(m.id)?.deleteFailed !== true) deleteGaveUp = true;
        }
        for (const m of u.items) {
          // An edit hides its spoilers again (Desktop resets on hasNewEdit): new text or ranges,
          // or the first edit (the flag flips). The view has no edit counter, so a later edit
          // that keeps both body and ranges keeps the reveal (it shows the same text).
          const old = st.msgs.get(m.id);
          if (old && (old.body !== m.body || old.edited !== m.edited || !sameRanges(old.ranges, m.ranges))) {
            st.revealed.delete(m.id);
          }
          st.msgs.set(m.id, m);
        }
        if (st.msgs.size > MAX_MESSAGES) {
          const drop = sortedMsgs().slice(0, st.msgs.size - MAX_MESSAGES);
          for (const m of drop) st.msgs.delete(m.id);
        }
        // A finished keep: the tile leaves its "Keeping…" state.
        for (const m of u.items) {
          for (const a of m.attachments) {
            const key = tileKey(m.id, a.index);
            const t = st.tiles.get(key);
            if (a.kept && t?.keeping) st.tiles.set(key, { ...t, keeping: false });
          }
        }
        pruneTiles();
        // An addition follows to the end as before; an update (edit, delete, receipt, keep)
        // only when the view was already there, so reading older messages is not interrupted.
        refreshMessages(u.update === true ? nearEnd : u.append);
        flushViewerFocus();
        if (deleteGaveUp) showToast(ACTION_TOAST.deleteFailed);
        // New incoming messages while the conversation is open and visible.
        if (u.append && u.items.some((m) => !m.outgoing && m.status === "received")) markSeen();
        return;
      case "typing":
        // Shown only: never a badge, unread change or notification.
        if (st.screen !== "chats" || !setTyping(u.convId, u.sender, u.on)) return;
        // The rows are drawn anew: a focused row keeps the focus (typing comes unasked).
        refreshListKeepingFocus();
        if (u.convId === st.current) refreshTypingBubble();
        return;
      case "ringing":
        // Calls (facts 12.8): shown only, never a badge, unread change or notification here.
        if (st.screen !== "chats") return;
        calls = u.calls;
        // A Decline in flight stays pressed while its chat still rings that ring (another
        // chat's change must not allow a second one); the chat's next ring (a new `seq`, as
        // the core rings its older ring after a Decline) can be declined (final review M3).
        if (declined !== null && !stillRings(declined)) declined = null;
        // A dismissed card stays dismissed only while its ring rings.
        for (const k of [...dismissed]) if (!calls.some((r) => ringKey(r) === k)) dismissed.delete(k);
        refreshListKeepingFocus();
        refreshCallBar();
        return;
      case "declineFailed":
        // Said in the chats screen's status region for any known chat (Desktop has no decline
        // error): the core ended the ring before sending, so it is usually no longer listed.
        if (st.screen !== "chats" || !st.convs.has(u.convId)) return;
        if (declined?.convId === u.convId) {
          declined = null; // an early refusal while it still rings: the button works again
          refreshCallBar();
        }
        // "no call": the caller hung up first; the call is over, so nothing is said (final
        // review M4; Desktop shows nothing).
        if (u.code !== "no call") setCallStatus(ACTION_TOAST.error);
        return;
      case "pinFailed":
        // Answered: the toggle works again. Said in the chats screen's status region (Desktop's
        // toasts: PinnedConversationsFull for the limit, Toast--error for anything else).
        pinsPending.delete(u.convId);
        if (st.screen !== "chats" || !st.convs.has(u.convId)) return;
        refreshPinEntry();
        refreshRowMenu();
        setCallStatus(u.code === "full" ? PIN_TEXT.full : ACTION_TOAST.error);
        return;
      case "pinDone":
        // Resolved (final review 9): the toggle works again. Nothing else: the pin state shown is
        // only ever the core's update (pin-after-save), which may not come (the removed open
        // chat's; an account that already said so).
        if (!pinsPending.delete(u.convId)) return;
        refreshPinEntry();
        refreshRowMenu();
        return;
      case "messageRemoved": {
        queue.forget(u.convId, u.messageId);
        if (u.convId === st.current) st.removing.delete(u.messageId);
        if (u.convId === st.current && st.msgs.delete(u.messageId)) {
          pruneTiles();
          refreshMessages(false);
          flushViewerFocus();
        }
        refreshList();
        return;
      }
      case "conversationRemoved": {
        // Deleted on the phone (Desktop keeps a synced delete's open chat open, empty).
        // Sends already running or waiting are not cancelled (R7); their notes stay.
        typing.delete(u.convId);
        if (u.convId !== st.current) {
          st.convs.delete(u.convId);
          refreshList();
          refreshCallBar(); // a bar for it goes (the shell's next list ends the ring)
          return;
        }
        // Its failed messages are gone: so are their retry copies.
        queue.dropCopies(u.convId);
        st.removedOpen = u.convId;
        const c = st.convs.get(u.convId);
        if (c) st.convs.set(u.convId, { ...c, unread: 0, lastTs: 0 });
        revokeAll();
        st.msgs.clear();
        st.retrying.clear();
        st.removing.clear();
        st.ndOpen.clear();
        st.revealed.clear();
        st.openNotes = [];
        st.flash = null;
        st.msgsLoading = false;
        refreshList();
        refreshPane();
        if (ui.chatOverflow) drawChatMenuButton(ui.chatOverflow);
        return;
      }
      case "historyProgress": {
        if (st.historyHalted) return;
        stopCountdown();
        st.history = { p: u, at: Date.now() };
        // A pending skip/stop stays pending (its answer clears it), unless the
        // transfer ended by itself meanwhile.
        if (u.phase === "done" || u.phase === "failed") st.historyBusy = "none";
        if (st.historyBusy === "none") st.historyNote = null;
        st.historyDismissed = false;
        if (u.phase === "waiting" && win.setInterval) countdown = win.setInterval(refreshHistory, 30_000);
        refreshHistory();
        return;
      }
      case "historyAction": {
        if (st.historyBusy !== (u.action === "skip" ? "skip" : "stop")) return;
        st.historyBusy = "none";
        if (u.ok) {
          stopCountdown();
          st.historyHalted = true;
          st.history = null;
          st.historyDismissed = false;
          // A skip ends the transfer for good; a stop continues next time.
          st.historyNote = u.action === "stop" ? HISTORY_NOTES.stopped : null;
        } else {
          st.historyNote = u.action === "skip" ? HISTORY_NOTES.skipFailed : HISTORY_NOTES.stopFailed;
        }
        refreshHistory();
        return;
      }
      case "historyHalted": {
        // The transfer of this session ended unfinished (a refused skip after the
        // download began): no stale phase with a Stop button for a job that is gone.
        stopCountdown();
        st.historyBusy = "none";
        st.historyHalted = true;
        st.history = null;
        st.historyDismissed = false;
        st.historyNote = HISTORY_NOTES.halted;
        refreshHistory();
        return;
      }
      case "attachment": {
        // Only bytes a tile of the open conversation is waiting for, of an image type
        // this renderer decodes; anything else is dropped without creating a URL.
        const found = shownAttachment(u.msgId, u.index);
        const key = tileKey(u.msgId, u.index);
        const t = st.tiles.get(key);
        if (isAudioType(u.contentType) || (found && isAudioType(found.a.contentType))) {
          // Audio, or bytes for a player: only a waiting player takes them (audio.receive);
          // anything else is zero-filled, as the picture path does.
          if (!audio.receive(key, u.msgId, u.index, u.contentType, u.bytes)) new Uint8Array(u.bytes).fill(0);
          return;
        }
        const type = imageType(u.contentType);
        if (!found || !t || !t.loading || t.url !== null || type === null || imageType(found.a.contentType) === null) {
          new Uint8Array(u.bytes).fill(0); // unclaimed: zero-filled, as the audio path does
          return;
        }
        // new Blob() copies the bytes at once: the transferred buffer is zero-filled after it
        // (the Blob's own copy is the browser's: it goes with the revoked URL, facts 10.4).
        const url = URL.createObjectURL(new Blob([u.bytes], { type }));
        new Uint8Array(u.bytes).fill(0);
        st.tiles.set(key, { url, loading: false, error: null });
        refreshTile(u.msgId, u.index);
        return;
      }
      case "attachmentError": {
        const found = shownAttachment(u.msgId, u.index);
        if (!found) return;
        // The answer to the user's own cancel: the click already put the tile back,
        // and a new Show or Keep since then must not be reset by this late answer.
        if (u.code === "cancelled") return;
        const key = tileKey(u.msgId, u.index);
        const t = st.tiles.get(key);
        // Our own failed message: mostly one never sent, whose placeholder has no file on the
        // CDN ("no longer available", not "not in transferred history"). The view does not say
        // whether it came from the history import, so an imported failed one reads the same
        // (DIFFERS, facts 6.15).
        const code = u.code === "unavailable" && found.m.outgoing && found.m.status === "failed" ? "gone" : u.code;
        audio.stopWaiting(key);
        st.tiles.set(key, { url: t?.url ?? null, loading: false, error: code, keeping: false });
        refreshTile(u.msgId, u.index);
        return;
      }
      case "picture":
        // Only for an id of the latest request, on the chats screen; anything else is wiped.
        if (st.screen !== "chats" || !picturesAsked.has(u.convId)) {
          if (u.bytes) new Uint8Array(u.bytes).fill(0);
          return;
        }
        if (pictures.set(u.convId, u.bytes)) repaintPicture(u.convId);
        return;
      case "navLevel":
        followNavLevel(u.level);
        return;
      case "voiceState":
        // The shell's strip closed after a voice note went: the reply it quoted is done (as a send).
        if (u.state === "idle" && u.sent && st.screen === "chats" && replyTo !== null) {
          stopReply();
          ui.composerText?.focus?.();
        }
        return;
      case "layout": {
        // Only the attributes: renderer.css switches on them (no inline style).
        const was = layout.mode;
        const wasTouch = layout.touch;
        layout = { mode: u.mode, touch: u.touch };
        // The shell has no entries on desktop (it collapsed them); from desktop, the open
        // levels get theirs. Phone <-> tablet keeps them.
        if (u.mode === "desktop" || was === "desktop") reported = [];
        if (u.mode === "desktop") delete doc.documentElement.dataset.layout;
        else doc.documentElement.dataset.layout = u.mode;
        if (u.touch) doc.documentElement.dataset.touch = "true";
        else delete doc.documentElement.dataset.touch;
        if (!u.touch) {
          endGesture();
          endRowPress();
          clearSwallow();
          touchDown = null;
          // The touch sheet has no style without touch (renderer.css): it closes as by the user.
          if (action?.node.classList.contains("action-sheet")) closeAction("user");
        }
        // The row menu's look and place are the layout's (Desktop's menu at the pointer, the
        // phone's popup at the row): it goes with any layout change.
        if (was !== u.mode || wasTouch !== u.touch) closeRowMenu(false);
        refreshLayout();
        // A card dismissed on phone shows again on tablet or desktop (their bar is unchanged).
        refreshCallBar();
        if (was === "desktop" && u.mode !== "desktop") reportNav();
        return;
      }
      case "theme":
        // Only the attribute: the colours are in renderer.css (no inline style).
        doc.documentElement.setAttribute("data-theme", u.mode);
        st.theme = u.mode;
        refreshTheme();
        return;
      case "notifySetting":
        st.notify = u.on;
        if (u.on) st.notifyNote = "none";
        notifyKnown.add("setting");
        notifyAnswered("setting");
        return;
      case "emojiPrefs": {
        // Parsed already on the port; checked again for direct callers. An open picker keeps
        // what it showed (Desktop freezes the recents while it is open).
        const v = parseViewUpdate(u);
        if (v?.t !== "emojiPrefs") return;
        st.emoji = { skinTone: v.skinTone, recents: [...v.recents] };
        if (emojiComp) drawEmoji();
        return;
      }
      case "notifyContent":
        // Parsed already on the port; checked again for direct callers.
        if (!(NOTIFY_CONTENTS as readonly string[]).includes(u.content)) return;
        st.notifyContent = u.content;
        notifyKnown.add("content");
        notifyAnswered("content");
        return;
      case "notifyBlocked":
      case "notifyUnsupported":
        st.notify = false;
        st.notifyNote = u.t === "notifyBlocked" ? "blocked" : "unsupported";
        clearNotifyStatus(); // the shell's "off" may have come first and named it
        notifyAnswered("setting");
        return;
      case "openChat":
        // The shell posts it for a known conversation only; opened as a row click does.
        if (st.screen === "chats") openConversation(u.convId);
        return;
      case "keepCapReached":
        if (st.capNotice !== "none") return;
        st.capNotice = "shown";
        refreshCapNotice();
        return;
      case "identityChanged":
        st.safety.add(u.convId);
        if (u.convId === st.current) refreshPane();
        return;
      case "connection":
        st.connection = u.state;
        refreshPill();
        refreshListStatus();
        if (u.state === "online") retryMediaBacklog();
        return;
      case "mediaBacklog": {
        backlogInFlight = false;
        const d = mediaDialog;
        if (!d || (d.phase !== "counting" && d.phase !== "backfill" && d.phase !== "waiting")) return;
        if (u.status === "waiting") {
          if (d.phase === "waiting") return; // unchanged: no re-render
          d.phase = "waiting";
          startMediaTimer();
        } else if (u.status === "failed") {
          stopMediaTimer();
          d.phase = "failed";
        } else {
          stopMediaTimer();
          d.phase = "ready";
          d.table = { days: u.days, remainingCapBytes: u.remainingCapBytes, maxDays: u.maxDays };
          d.pick = null;
        }
        renderMediaDialog();
        return;
      }
      case "mediaBackfill": {
        const d = mediaDialog;
        if (!d || (d.phase !== "counting" && d.phase !== "backfill")) return;
        if (d.phase === "backfill" && d.backfill?.done === u.done && d.backfill.total === u.total) return;
        d.phase = "backfill";
        d.backfill = { done: u.done, total: u.total };
        renderMediaDialog();
        return;
      }
      case "mediaLoadProgress":
        if (st.mediaStopped) return;
        mediaRunning({ t: "mediaLoadProgress", done: u.done, total: u.total, bytesDone: u.bytesDone,
          bytesTotal: u.bytesTotal, failed: u.failed });
        return;
      case "mediaLoadDone":
        if (st.mediaStopped) return;
        if (mediaDialog?.phase === "starting") closeMediaDialog(true);
        st.mediaStopping = false;
        st.mediaNote = null;
        st.media = { kind: "done", kept: u.kept, failed: u.failed };
        refreshMediaPanel();
        return;
      case "mediaLoadState":
        applyMediaState(u.state);
        return;
      case "attachmentSendStarted":
        queue.onStarted(u.convId, u.messageId);
        if (u.convId === st.current) refreshMessages(false);
        return;
      case "attachmentProgress":
        // Also without a started before it (a malformed id was dropped): messageId stays null.
        queue.onProgress(u.convId, u.sent, u.total);
        refreshSending(u.convId);
        return;
      case "attachmentSendDone": {
        const was = queue.running(u.convId) !== null;
        queue.onDone(u.convId);
        if (st.current !== null) refreshMessages(false);
        if (was && u.notSaved) sendNote(u.convId, "Sent, but not saved on this device.");
        return;
      }
      case "attachmentSendFailed": {
        const out = queue.onFailed(u.convId, u.error, u.notSaved);
        if (st.current !== null) refreshMessages(false);
        if (out?.note) sendNote(out.convId, out.note);
        return;
      }
      case "retryDone":
        if (u.convId === st.current && st.retrying.delete(u.messageId)) refreshMessages(false);
        return;
      case "textSendDone":
        textAnswered(u.convId, u.token, null, u.message);
        return;
      case "textSendFailed":
        textAnswered(u.convId, u.token, { code: u.code, message: u.message }, u.record, u.recordShown === true);
        return;
      case "actionDone":
        // The local effect (the reaction, the edit, the wipe) comes as "messages"; a sent edit
        // leaves the edit mode.
        if (u.action === "edit" && u.convId === st.current && editing === u.msgId && editPending) stopEdit();
        return;
      case "actionFailed": {
        // A refused edit keeps its text (and the edit mode).
        if (u.action === "edit" && u.convId === st.current && editing === u.msgId) editPending = false;
        // A fixed toast per code, for the open chat only; never a retry state (facts 6.9).
        if (u.convId !== st.current || st.screen !== "chats") return;
        const text = actionErrorText(u.action, u.error, st.msgs.get(u.msgId)?.deleted === true);
        if (text !== null) showToast(text);
        return;
      }
      case "members":
        // Only the open group's answer; a failed one keeps the list we have.
        if (u.convId !== st.current || st.screen !== "chats") return;
        if ("items" in u) members = u.items;
        updatePicker();
        return;
      case "error":
        // No screen yet: the worker could not load the core (shell.ts maps a failed worker
        // script to the same error). The error replaces the startup "Loading...".
        if (st.screen === null) {
          if (u.where !== "core" || !startup.isConnected) return;
          const note = el("div", "note err", "", doc);
          note.setAttribute("role", "alert");
          note.append(doc.createTextNode("Error: "), safeText(u.message, doc));
          startup.replaceWith(note);
          return;
        }
        // A removal refusal (its own where): the pending ones can be tried again. No other
        // error touches them (a failed text send says nothing about a removal).
        if (u.where === "remove" && st.removing.size > 0) {
          st.removing.clear();
          refreshMessages(false);
        }
        if (u.where === "link") {
          st.linkStatus = "error";
          refreshLink();
        } else if (msgSection) {
          const note = el("div", "note err", "", doc);
          note.setAttribute("role", "alert");
          const text = u.where === "send" && isSendRefusal(u.code) ? SEND_STATE_TEXT[u.code] : u.message;
          // A removal refusal is a fixed text of its own (no "Message not sent: ").
          if (u.where !== "remove") note.appendChild(doc.createTextNode(u.where === "send" ? "Message not sent: " : "Error: "));
          note.appendChild(safeText(text, doc));
          addNote(note);
        }
        return;
    }
  }

  win.addEventListener("message", (e: MessageEvent) => {
    // Accept exactly one port, from the parent (the shell), then ignore the window channel.
    if (port || e.source !== win.parent) return;
    const p = e.ports?.[0];
    if (!p || e.ports.length !== 1) return;
    port = p;
    port.onmessage = (ev: MessageEvent) => {
      const u = parseViewUpdate(ev.data);
      if (u) apply(u);
    };
  });

  return { apply, enqueue, formatSelection };
}
