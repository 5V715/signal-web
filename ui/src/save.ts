// SPDX-License-Identifier: AGPL-3.0-only
// Saving attachments to disk (startup speed, Task 7): Desktop's strings and its dangerous
// file type check, shared by the shell (which does every save, after its own confirm) and the
// renderer (which only asks). The renderer's texts.ts re-exports the strings.

/** Desktop's English strings (_locales/en/messages.json; docs/protocol/signal-facts.md 6.15). */
export const SAVE_TEXT = Object.freeze({
  /** icu:MessageContextMenu__download (L1633-1636): the message menu's entry. */
  download: "Download",
  /** icu:save (L2145-2148): the lightbox's save button and the dialogs' save button. */
  save: "Save",
  /** icu:SaveMultiDialog__title (L12162-12165): the title of the dialog that saves several. */
  saveAll: "Save attachments",
  /** icu:dangerousFileType (L1023-1026): a file type Desktop never saves (isFileDangerous). */
  dangerous: "Attachment type not allowed for security reasons",
  /** icu:close (L6409-6411) */
  close: "Close",
  /** icu:cancel (L1448-1450) */
  cancel: "Cancel",
});

/** Desktop's `DANGEROUS_FILE_TYPES` (ts/util/isFileDangerous.std.ts), verbatim. */
const DANGEROUS_FILE_TYPES =
  /\.(ADE|ADP|APK|BAT|CAB|CHM|CMD|COM|CPL|DIAGCAB|DLL|DMG|EXE|HTA|INF|INS|ISP|JAR|JS|JSE|LIB|LNK|MDE|MHT|MSC|MSI|MSP|MST|NSH|PIF|PS1|PSC1|PSM1|PSRC|REG|SCR|SCT|SETTINGCONTENT-MS|SHB|SYS|VB|VBE|VBS|VXD|WSC|WSF|WSH)(\.|\s)*?$/i;

/** Desktop's `isFileDangerous`: the name ends in an executable or script type. */
export function isFileDangerous(fileName: string): boolean {
  return DANGEROUS_FILE_TYPES.test(fileName);
}
