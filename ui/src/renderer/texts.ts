// SPDX-License-Identifier: AGPL-3.0-only
// Fixed user-visible texts shared by the DOM builders (render.ts) and the pure modules
// (compose.ts), so the pure ones need no DOM code. Every text here is static English.

import {
  MAX_SEND_ATTACHMENT_BYTES, type ActionError, type ActionKind, type AttachmentSendError, type CallView, type NotKept, type RingView,
  type SendState,
} from "../protocol.js";
import { formatSize } from "../bytes.js";
import { CONNECTING_TEXT, LOADING_TEXT } from "../loading.js";
import { SAVE_TEXT } from "../save.js";

/**
 * Desktop's save strings (facts 6.15), defined in ../save.ts because the shell's save dialogs
 * use them too: the message menu's Download and the viewer's Save.
 */
export const SAVE_ACTION_TEXT = Object.freeze({ download: SAVE_TEXT.download, save: SAVE_TEXT.save });

/**
 * Desktop's loading strings (facts 6.11), defined in ../loading.ts because the shell page
 * shows "Loading..." too: `icu:loading` until the core is ready, the chat list has loaded and
 * a chat's first page arrived (Desktop has no string of its own for messages);
 * `icu:connecting` in the chat list until the connection is up.
 */
export const LOAD_TEXT = Object.freeze({ loading: LOADING_TEXT, connecting: CONNECTING_TEXT });

/** What a group chat shows in place of the composer, per sendState (constraint C3). */
export const SEND_STATE_TEXT: Readonly<Record<Exclude<SendState, "ok">, string>> = Object.freeze({
  loading: "Loading group…",
  unavailable: "Can't load this group",
  "not-member": "You're not a member of this group.",
  "admins-only": "Only admins can send messages.",
  pending: "Accept the invite on your phone to send messages.",
  ended: "This group has ended.",
});

/** Why our own copy of a sent attachment is not kept (constraint C3), as a muted line. */
export const NOT_KEPT_TEXT: Readonly<Record<NotKept, string>> = Object.freeze({
  full: "Not kept on this device (storage full). Available for about 45 days.",
  noCopy: "Not kept on this device. Available for about 45 days.",
});

/**
 * A text just sent that the core has not answered yet: Desktop's outgoing status
 * `icu:AxoOutgoingStatus.Sending` "Sending" (_locales/en/messages.json L66-69), in the place
 * of "Sent" after the time (MessageMetadata.dom.tsx: the status after the timestamp).
 */
export const PENDING_TEXT = Object.freeze({ sending: "Sending" });

/** A failed outgoing attachment message whose bytes are gone (constraint C1). */
export const ATTACH_AGAIN_TEXT = "Not sent. Attach the file again to resend.";

/** Fixed text per send error ("" for cancelled: "Not sent" says it all). */
export function sendErrorText(code: AttachmentSendError): string {
  switch (code) {
    case "network": return "No connection. Try again.";
    case "too-large": return "This file is too large to send.";
    case "identity changed": return "Safety number changed. Check it, then try again.";
    case "locked": return "Unlock to send.";
    case "not-member": case "admins-only": case "pending": case "ended": return SEND_STATE_TEXT[code];
    case "cancelled": return "";
    default: return "Couldn't send. Try again.";
  }
}

/** Fixed texts of the send queue's waiting files. */
export const QUEUE_TEXT = Object.freeze({
  /** Drops this chat's files waiting to send (the running one keeps its own Cancel). */
  cancelWaiting: "Cancel waiting files",
  /** The line shown while this chat's files wait behind another chat's upload. */
  waitingLine: (n: number): string => `${n} ${n === 1 ? "file" : "files"} waiting to send`,
  /** The sending bubble's count of this chat's files behind it. */
  moreWaiting: (n: number): string => `${n} more waiting`,
});

/** Fixed texts of the draft strip and its refusals (R4, R7, C2, unchanged files). */
export const DRAFT_TEXT = Object.freeze({
  tooMany: "At most 10 files at a time.",
  /** R7: the limit in the app's formatSize ("Files up to 102.2 MB can be sent."). */
  tooLarge: `Files up to ${formatSize(MAX_SEND_ATTACHMENT_BYTES)} can be sent.`,
  empty: "This file is empty.",
  unreadable: "This file can't be read.",
  captionTooLong: "Caption too long.",
  /** The renderer's memory budget for drafts and queued sends is used up. */
  overBudget: "Send or remove some files first.",
  /** Nothing is held, yet the batch does not fit the budget: some of it was added. */
  tooLargeTogether: "These files are too large together. Add fewer at a time.",
  unchanged: "Sent unchanged. Files can contain hidden details, like location.",
  /** C2: a still image the browser cannot decode is blocked, never sent unchanged. */
  blocked: "This photo format can't be cleaned. Save it as JPEG and try again.",
  preparing: "Preparing…",
  /** Send pressed while a draft is still being read or cleaned (the typed text stays). */
  waitReady: "Wait until the files are ready.",
  /** Send pressed when only drafts that can't be sent are left (the typed text stays). */
  removeBlocked: "Remove the files that can't be sent first.",
  photo: "Photo",
  /** A failed message's unnamed image that is not a JPEG (GIF, WebP, PNG; sent unchanged, mostly). */
  image: "Image",
  file: "File",
});

/** The notes under the notification bell when the browser blocks or cannot show notifications. */
export const NOTIFY_TEXT = Object.freeze({
  blocked: "Notifications are blocked in this browser.",
  unsupported: "Notifications can't be shown in this browser.",
});

/**
 * The notification bell's four states (facts 6.13): its hover text, aria-label and status line.
 * DIFFERS from Desktop's "Show" select (owner ruling 2026-12-22).
 */
export const NOTIFY_STATE_TEXT = Object.freeze({
  off: "Notifications off",
  count: "Notifications: no name or content. Your device only learns that a message arrived.",
  name: "Notifications: name only. Your device's system can see and store the sender's name, outside the encrypted vault.",
  message: "Notifications: name and content. Your device's system can see and store the sender's name and the message text, outside the encrypted vault.",
});

/** The meta-line marker of an edited message. */
export const EDITED_TEXT = "Edited";

/** What a message deleted for everyone shows in place of its content. */
export const DELETED_TEXT = "This message was deleted";

/**
 * Replies, mentions and spoilers: Desktop's English strings (`_locales/en/messages.json`,
 * Desktop 8.42.0-alpha.1; docs/protocol/signal-facts.md 4.9).
 */
export const QUOTE_TEXT = Object.freeze({
  /** icu:originalMessageNotFound: under a quote whose original is not stored or deleted; the jump toast. */
  notFound: "Original message not found",
  /** icu:Quote__original-message-and-group-not-found: a private reply whose group is not stored. */
  groupNotFound: "Original message and group not found",
  /** icu:Quote__unknown-group: after the author of such a private reply. */
  unknownGroup: "Unknown group",
  /** icu:quote--donation: a gift-badge quote. */
  donation: "Donation",
  /** The " · " between the author and the group title (Quote.dom.tsx `&middot;`). */
  separator: " · ",
});

/** Type labels of a quoted attachment without text (Desktop's `getTypeLabel`); "file" shows its name. */
export const QUOTE_ATTACHMENT_TEXT = Object.freeze({
  photo: "Photo", // icu:photo
  video: "Video", // icu:video
  gif: "GIF", // icu:message--getDescription--gif
  audio: "Audio", // icu:audio
  voice: "Voice Message", // icu:voiceMessage
});

/**
 * The audio player: Desktop's English strings (`_locales/en/messages.json`, Desktop
 * 8.42.0-alpha.1). The rate texts get their "×" from CSS (PlaybackRateButton.scss L52-53).
 */
export const AUDIO_TEXT = Object.freeze({
  play: "Play audio attachment", // icu:MessageAudio--play (L7646)
  pause: "Pause audio attachment", // icu:MessageAudio--pause (L7650)
  slider: "Playback time of audio attachment", // icu:MessageAudio--slider (L7662)
  rate1: "1", // icu:MessageAudio--playbackRate1 (L7666)
  rate1p5: "1.5", // icu:MessageAudio--playbackRate1p5 (L7670)
  rate2: "2", // icu:MessageAudio--playbackRate2 (L7674)
  ratep5: ".5", // icu:MessageAudio--playbackRatep5 (L7678)
});

/** icu:MessageTextRenderer--spoiler--label: the accessible name of a hidden spoiler. */
export const SPOILER_LABEL = "Spoiler";

/**
 * Reactions: Desktop's English strings (`_locales/en/messages.json`, Desktop 8.42.0-alpha.1;
 * docs/protocol/signal-facts.md 5.12). The "+N" chip and the counts are no strings (a literal
 * "+" and a number, `Message.dom.tsx` L589).
 */
export const REACTION_TEXT = Object.freeze({
  /** icu:Message__reaction-emoji-label--you: a chip we are in. */
  you: (emoji: string): string => `You reacted with ${emoji}`,
  /** icu:Message__reaction-emoji-label--single: a chip of one other person. */
  single: (title: string, emoji: string): string => `${title} reacted with ${emoji}`,
  /** icu:Message__reaction-emoji-label--many: a chip of several (the count is always above 1). */
  many: (count: number, emoji: string): string => `${count} ${count === 1 ? "person" : "people"} reacted with ${emoji}`,
  /** icu:ReactionViewer__Label: the reactor list's accessible name. */
  label: "Reactions",
  /** icu:ReactionsViewer--all, then thin space, middle dot, thin space and the count (ReactionViewer.dom.tsx L229). */
  all: (count: number): string => `All\u2009·\u2009${count}`,
  /**
   * The "+N" chip's accessible name (DIFFERS, facts 5.9): the literal "+N" (no string, as its
   * visible text) and the labels above of the first three groups it stands for, ", "-separated.
   */
  more: (count: number, labels: readonly string[]): string => [`+${count}`, ...labels.slice(0, 3)].join(", "),
  /** icu:close: the reactor list's close button (also the image viewer's). */
  close: "Close",
});

/**
 * Message actions, the reply and edit bars, the reaction picker and the delete confirmation:
 * Desktop's English strings (`_locales/en/messages.json`, Desktop 8.42.0-alpha.1;
 * docs/protocol/signal-facts.md 6.9). The mention picker has no strings (member names only).
 */
export const ACTION_TEXT = Object.freeze({
  /** icu:messageContextMenuButton: the per-message actions button and its menu. */
  more: "More actions",
  /** icu:MessageContextMenu__reply */
  reply: "Reply",
  /** icu:MessageContextMenu__react */
  react: "React",
  /** icu:edit */
  edit: "Edit",
  /** icu:MessageContextMenu__deleteMessage */
  delete: "Delete",
  /** icu:retrySend: a failed edit (the menu entry and the bubble's button). */
  retrySend: "Retry Send",
  /** icu:retryDeleteForEveryone */
  retryDelete: "Retry Delete for Everyone",
  /** icu:reactToMessage: the reaction picker's accessible name (Desktop: its react button's). */
  reactToMessage: "React to Message",
  /** icu:Reactions--remove: our current emoji in the picker. */
  removeReaction: "Remove reaction",
  /** icu:close: the reply bar's close button. */
  close: "Close",
  /** icu:CompositionInput__editing-message: the edit bar's title. */
  editing: "Edit message",
  /** icu:CompositionArea__edit-action--discard */
  discard: "Discard message",
  /** icu:CompositionArea__edit-action--send: the send button's name while editing. */
  sendEdited: "Send edited message",
  /** icu:DeleteMessagesModal--title-2 with one message. */
  deleteTitle: "Delete selected message?",
  /** icu:DeleteMessagesModal--description with one message. */
  deleteText: "Who would you like to delete this message for?",
  /** icu:DeleteMessagesModal--deleteForEveryone */
  deleteForEveryone: "Delete for everyone",
  /** icu:cancel */
  cancel: "Cancel",
  /** icu:editFailed: our failed edit's metadata button. */
  editFailed: "Edit failed, click for details",
  /** icu:ResendMessageEdit__body */
  resendEditText: "This edit could not be sent. Check your connection and try again",
  /** icu:ResendMessageEdit__button */
  sendAgain: "Send again",
  /** icu:deleteFailedClickForDetails: our failed delete's metadata button while a retry is possible. */
  deleteFailedDetails: "Delete failed, click for details",
  /** icu:deleteFailed: the same once no retry is possible. */
  deleteFailed: "Delete failed",
  /** icu:retryDeleteForEveryone--title (screen readers only). */
  retryDeleteTitle: "Retry failed delete?",
  /** icu:retryDeleteForEveryone--body */
  retryDeleteText: "Message failed to delete. Check your connection and try again.",
  /** icu:retryDeleteForEveryone--tryAgain */
  tryAgain: "Try again",
  /** icu:DiscardDraftDialog__title */
  discardDraftTitle: "Discard draft?",
  /** icu:DiscardDraftDialog__description */
  discardDraftText: "This action can't be undone.",
  /** icu:discard (the dialog's action; that it reads icu:discard is INFERRED, the component is not in the checkout). */
  discardDraft: "Discard",
  /** The send button's name (signal-web's existing text). */
  send: "Send",
  /** icu:you: the reply bar's author for our own message (facts 4.9, as the core's quotes). */
  you: "You",
  /** signal-web's names::UNKNOWN_MEMBER: a group message's author without a name. */
  unknownMember: "Unknown member",
});

/** Toasts of failed actions (Desktop's ToastManager texts; facts 6.9). */
export const ACTION_TOAST = Object.freeze({
  /** icu:ToastManager__CannotEditMessage_24: an edit the core refuses (Desktop's CannotEditMessage). */
  cannotEdit: "Edits can only be applied within 24 hours from the time you sent this message.",
  /** icu:deleteForEveryoneFailed */
  deleteFailed: "Failed to delete message for everyone. Please retry later.",
  /** icu:Reactions--error */
  reactionFailed: "Failed to send reaction. Please try again.",
  /** icu:Toast--error: anything else ("send failed", a full queue, a bad mention, ...). */
  error: "An error has occurred",
});

/** An edit refusal Desktop shows as CannotEditMessage (`sendEditedMessage.preload.ts` L91-99). */
const CANNOT_EDIT: ReadonlySet<ActionError> = new Set<ActionError>(["too old", "too many edits", "not editable", "not own message", "bad target"]);

/**
 * The toast for a failed action, or null for none ("locked": the lock screen follows). A
 * refused group action says why as the composer would; `deleting` says a retry is of a delete.
 * Every failure, a rate-limited one ("send failed") included, is a toast, never a retry state.
 */
export function actionErrorText(action: ActionKind, error: ActionError, deleting: boolean): string | null {
  if (error === "locked") return null;
  if (error === "group ended") return SEND_STATE_TEXT.ended;
  if (error === "not a member") return SEND_STATE_TEXT["not-member"];
  if (error === "pending") return SEND_STATE_TEXT.pending;
  switch (action) {
    case "react": return ACTION_TOAST.reactionFailed;
    case "delete": return ACTION_TOAST.deleteFailed;
    case "edit": return CANNOT_EDIT.has(error) ? ACTION_TOAST.cannotEdit : ACTION_TOAST.error;
    case "retry": return deleting ? ACTION_TOAST.deleteFailed : ACTION_TOAST.error;
  }
}

/**
 * The emoji picker and the `:shortcode` completion (facts 6.14): Desktop's strings
 * (_locales/en/messages.json, Desktop 8.42.0-alpha.1), keys and lines in the comments.
 */
export const EMOJI_TEXT = Object.freeze({
  /** icu:FunButton__Label--EmojiPicker (L4333): the composer's button; it names the picker it opens. */
  button: "Add an Emoji",
  /** icu:Reactions--more (L4753): the reaction picker's "More"; it names the picker it opens. */
  more: "More",
  /** icu:FunPanelEmojis__SearchLabel (L4057). */
  searchLabel: "Search emoji",
  /** icu:FunPanelEmojis__SearchPlaceholder (L4061). */
  searchPlaceholder: "Search emoji",
  /** icu:FunPanelEmojis__SubNavLabel (L4065). */
  navLabel: "Emoji Categories",
  /** icu:FunPanelEmojis__SearchResults__EmptyHeading (L4105), then 🙁 (presentation). */
  empty: "No emoji found",
  /** icu:FunPanelEmojis__SkinTonePicker__SelectSkinToneForSelectedEmoji (L4109), {emojiName} isolated as Desktop's i18n does. */
  selectToneFor: (emojiName: string): string => `Select skin tone for \u2068${emojiName}\u2069`,
  /** icu:FunPanelEmojis__ChangeSkinToneButtonLabel (L4113). */
  changeTone: "Change Skin Tone Preference",
  /** icu:FunPanelEmojis__SkinTonePicker__LongPressAccessibilityDescription (L4117). */
  longPress: "Long press to select skin tone",
  /** icu:FunPanelEmojis__SkinTonePicker__ChooseDefaultLabel (L4121). */
  chooseDefault: "Choose your default skintone",
  /** icu:FunSkinTones__List (L4301). */
  toneList: "Skin tone",
  /** icu:FunSkinTones__ListItem--None/Light/MediumLight/Medium/MediumDark/Dark (L4305-4328), by tone index. */
  tones: Object.freeze(["None", "Light skin tone", "Medium-light skin tone", "Medium skin tone", "Medium-dark skin tone", "Dark skin tone"] as const),
  /** Section titles: icu:FunPanelEmojis__SectionTitle--* (L4125-4168). */
  section: Object.freeze({
    SearchResults: "Search Results",
    ThisMessage: "This Message",
    Recents: "Recently Used",
    SMILIES_AND_PEOPLE: "Smileys & People",
    ANIMALS_AND_NATURE: "Animals & Nature",
    FOOD_AND_DRINK: "Food & Drink",
    TRAVEL_AND_PLACES: "Travel & Places",
    ACTIVITIES: "Activities",
    OBJECTS: "Objects",
    SYMBOLS: "Symbols",
    FLAGS: "Flags",
  }),
  /** The category bar: icu:FunPanelEmojis__SubNavCategoryLabel--* (L4069-4104). */
  nav: Object.freeze({
    Recents: "Recently Used",
    SMILIES_AND_PEOPLE: "Smileys & People",
    ANIMALS_AND_NATURE: "Animals & Nature",
    FOOD_AND_DRINK: "Food & Drink",
    TRAVEL_AND_PLACES: "Travel & Places",
    ACTIVITIES: "Activities",
    OBJECTS: "Objects",
    SYMBOLS: "Symbols",
    FLAGS: "Flags",
  }),
});

/**
 * The phone and tablet top bars (Signal Android's): the list's title, the ⋮ overflow
 * button and the names of the theme item in its menu (the theme it switches to).
 */
export const LAYOUT_TEXT = Object.freeze({
  /** The chat list's title in phone and tablet (desktop keeps "Chats"). */
  appTitle: "Signal",
  desktopTitle: "Chats",
  moreOptions: "More options",
  lightTheme: "Light theme",
  darkTheme: "Dark theme",
  keepMedia: "Keep media automatically",
  lock: "Lock",
  /** The phone's ← in the conversation's top bar (back to the chat list). */
  back: "Back",
});

/**
 * Pinning a chat (facts 7.9): Desktop's strings (_locales/en/messages.json at 2ad75a9d) on
 * desktop and tablet, Android's (res/values/strings.xml at c05596c6) on the phone layout.
 */
export const PIN_TEXT = Object.freeze({
  /** icu:pinConversation (L706-709): the header menu's and the list row menu's entry. */
  pin: "Pin chat",
  /** icu:unpinConversation (L710-713). */
  unpin: "Unpin chat",
  /** Android ConversationListFragment_pin (L762): the phone's row menu. */
  phonePin: "Pin",
  /** Android ConversationListFragment_unpin (L763). */
  phoneUnpin: "Unpin",
  /**
   * icu:pinnedConversations--max (L714-717); Android's conversation_list__you_can_only_pin_up_to_d_chats
   * (L4074) says the same with PIN_LIMIT 4.
   */
  full: "You can only pin up to 4 chats",
  /** icu:moreInfo (L1597-1600): the desktop header's "⋯" menu button (ConversationHeader L402-411). */
  moreInfo: "More Info",
});

/**
 * The composer's formatting toolbar and shortcuts (Desktop's FormatMenu,
 * `_locales/en/messages.json` @ 2ad75a9d; facts 9.2).
 */
export const FORMAT_TEXT = Object.freeze({
  /** icu:FormatMenu__ToolbarLabel (L4649). */
  toolbar: "Text formatting",
  label: Object.freeze({
    bold: "Mark selected text as bold", // icu:Keyboard--composer--bold (L4605)
    italic: "Mark selected text as italic", // icu:Keyboard--composer--italic (L4609)
    strikethrough: "Mark selected text as strikethrough", // icu:Keyboard--composer--strikethrough (L4613)
    monospace: "Mark selected text as monospace", // icu:Keyboard--composer--monospace (L4617)
    spoiler: "Mark selected text as a spoiler", // icu:Keyboard--composer--spoiler (L4621)
  }),
  /** icu:FormatMenu--guide--bold … --spoiler (L4629-4645). */
  guide: Object.freeze({
    bold: "Bold",
    italic: "Italic",
    strikethrough: "Strikethrough",
    monospace: "Monospace",
    spoiler: "Spoiler",
  }),
  ctrl: "Ctrl", // icu:Keyboard--Key--ctrl (L4561)
  shift: "Shift", // icu:Keyboard--Key--shift (L4573)
});

/**
 * Our own conversation (facts 6.16): Desktop's `icu:noteToSelf` as its title everywhere, and
 * `icu:ConversationHero--signal-official-chat-title`, which Desktop's header shows under it
 * (the header only: its chat list row has no second line here, as Desktop's empty chat).
 */
export const NOTE_TO_SELF_TEXT = Object.freeze({ title: "Note to Self", official: "Official chat" });

/**
 * The chat list's section headers when chats are pinned (facts 7.8): Desktop's
 * `icu:LeftPane--pinned` "Pinned" (_locales/en/messages.json L466-469) and `icu:LeftPane--chats`
 * "Chats" (L470-473); Android's `conversation_list__pinned` / `conversation_list__chats`
 * (strings.xml L4071-4072).
 */
export const LIST_HEAD_TEXT = Object.freeze({ pinned: "Pinned", chats: "Chats" });

/**
 * Typing indicators (facts 11.4): Desktop's `icu:typingAlt` "Typing animation for this chat"
 * (_locales/en/messages.json L1305-1308), the title and label of every animation; the overflow
 * avatar's label `icu:TypingBubble__avatar--overflow-count` (L12114-12117) and its text "+N"
 * (Android `ConversationTypingView__plus_d`, strings.xml L819).
 */
export const TYPING_TEXT = Object.freeze({
  alt: "Typing animation for this chat",
  overflow: (n: number): string => (n === 1 ? `${n} other is typing.` : `${n} others are typing.`),
  plus: (n: number): string => `+${n}`,
});

/**
 * Calls (facts 12.8): the incoming call bar and the row marker. Desktop's `icu:incomingAudioCall`
 * "Incoming voice call" (_locales/en/messages.json L5165), `icu:incomingVideoCall` (L5169) and
 * `icu:declineCall` "Decline" (L5113); signal-web's own "Answer on your phone" (it cannot take
 * calls: in place of Desktop's accept buttons) and "Incoming call" (the marker's name, the
 * notification's body).
 */
export const CALL_TEXT_UI = Object.freeze({
  incomingVoice: "Incoming voice call",
  incomingVideo: "Incoming video call",
  decline: "Decline",
  answerOnPhone: "Answer on your phone",
  marker: "Incoming call",
  /** icu:close: the phone card's close control (final review M5; hides the card, the ring goes on). */
  close: "Close",
});

/**
 * A call line's text: Desktop's `getDirectCallNotificationText` (ts/util/callingNotification.std.ts
 * L36-99) for a direct line; for a group line its `getGroupCallNotificationText` (L101-145)
 * without the peek (plan R3: the "started" text for ringing, started and joined; the ended texts
 * for missed, declined and accepted).
 */
export function callLineText(v: CallView): string {
  const kind = v.video ? "video" : "voice";
  if (v.group) {
    switch (v.status) {
      case "missed": return "Missed video call"; // icu:CallHistory__DescriptionVideoCall--Missed (L12014)
      case "declined": return "Declined video call"; // icu:CallHistory__DescriptionVideoCall--Declined (L12022)
      // icu:acceptedIncomingVideoCall (L5129) / icu:acceptedOutgoingVideoCall (L5145)
      case "accepted": return v.incoming ? "Incoming video call" : "Outgoing video call";
      default:
        if (!v.incoming) return "You started a video call"; // icu:calling__call-notification__started-by-you (L5361)
        // icu:calling__call-notification__started (L5365) / …__started-by-someone (L5357)
        return v.creatorName !== undefined ? `${v.creatorName} started a video call` : "A video call was started";
    }
  }
  switch (v.status) {
    // icu:incomingAudioCall / icu:acceptedIncomingAudioCall (L5125) and their video ones;
    // icu:outgoingAudioCall (L5173) / icu:acceptedOutgoingAudioCall (L5141) and their video ones
    case "pending":
    case "accepted":
      return v.incoming ? `Incoming ${kind} call` : `Outgoing ${kind} call`;
    // icu:declinedIncomingAudioCall (L5117) / icu:missedOrDeclinedOutgoingAudioCall (L5149) and video
    case "declined":
      return v.incoming ? `Declined ${kind} call` : `Unanswered ${kind} call`;
    // icu:missedIncomingAudioCall (L5133) / icu:missedOrDeclinedOutgoingAudioCall and video
    default:
      return v.incoming ? `Missed ${kind} call` : `Unanswered ${kind} call`;
  }
}

/**
 * A group ring's bar text: Desktop's `GroupCallMessage` (IncomingCallBar.dom.tsx L105-200), the
 * `icu:incomingGroupCall__ringing-*` strings (L5181-5197) by how many other members it rings:
 * none, 1, 2, 3, more ("and {remaining, plural, one {# other} other {# others}}", remaining =
 * othersCount − 2). Names are data: the caller shows the result as text only.
 */
export function groupRingText(r: RingView): string {
  // A valid group ring names everyone it counts (protocol parseRingView); the fallbacks are signal-web's names::UNKNOWN_MEMBER.
  const unknown = ACTION_TEXT.unknownMember;
  const ringer = r.ringerName ?? unknown;
  const count = r.othersCount ?? 0;
  const [first = unknown, second = unknown] = r.others ?? [];
  if (count <= 0) return `${ringer} is calling you`;
  if (count === 1) return `${ringer} is calling you and ${first}`;
  if (count === 2) return `${ringer} is calling you, ${first}, and ${second}`;
  if (count === 3) return `${ringer} is calling you, ${first}, ${second}, and 1 other`;
  // Past 3 the remaining count is at least 2: ICU's `other` form.
  return `${ringer} is calling you, ${first}, ${second}, and ${count - 2} others`;
}
