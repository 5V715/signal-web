// SPDX-License-Identifier: AGPL-3.0-only
// Loading indicators shared by the shell page and the renderer (startup-speed Task 2):
// Desktop's strings and one DOM builder (textContent and fixed attributes only). The
// renderer's texts.ts re-exports the strings; src/loading.css styles them in both documents.

/** Desktop `icu:loading` (_locales/en/messages.json L442-445). */
export const LOADING_TEXT = "Loading...";
/** Desktop `icu:connecting` (_locales/en/messages.json L1130-1133). */
export const CONNECTING_TEXT = "Connecting...";

let labels = 0;

/**
 * `text` and an indeterminate progress bar (role=progressbar without aria-valuenow, as ARIA
 * has it for an unknown amount) named by that text through aria-labelledby, so it is said
 * once. `live`: the box is a polite `role="status"`; false where another live region already
 * announces it (the messages section, the chat list's connection pill). The bar is drawn and
 * animated by CSS (`.progress.indeterminate`), not shown under prefers-reduced-motion. `cls`
 * is added to the box's class.
 */
export function loadingIndicator(doc: Document, text: string, cls = "", live = true): HTMLElement {
  const box = doc.createElement("div");
  box.className = cls ? "loading " + cls : "loading";
  if (live) box.setAttribute("role", "status");
  const label = doc.createElement("span");
  label.className = "loading-text";
  // A fixed prefix and a counter: unique in the document, never built from content.
  label.id = "loading-label-" + String(++labels);
  label.textContent = text;
  const bar = doc.createElement("div");
  bar.className = "progress indeterminate";
  bar.setAttribute("role", "progressbar");
  bar.setAttribute("aria-labelledby", label.id);
  bar.appendChild(doc.createElement("div")).className = "progress-fill";
  box.append(label, bar);
  return box;
}

/** Change the text of a `loadingIndicator` in place (its live region stays the same node). */
export function setLoadingText(box: HTMLElement, text: string): void {
  const label = box.querySelector(".loading-text");
  if (label && label.textContent !== text) label.textContent = text;
}
