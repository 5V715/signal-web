// SPDX-License-Identifier: AGPL-3.0-only
// Loading indicators shared by the shell page and the renderer (startup-speed Task 2):
// Desktop's strings and one DOM builder (textContent and fixed attributes only). The
// renderer's texts.ts re-exports the strings.

/** Desktop `icu:loading` (_locales/en/messages.json L442-445). */
export const LOADING_TEXT = "Loading...";
/** Desktop `icu:connecting` (_locales/en/messages.json L1130-1133). */
export const CONNECTING_TEXT = "Connecting...";

/**
 * A polite status with `text` and an indeterminate progress bar named by the same text
 * (role=progressbar without aria-valuenow, as ARIA has it for an unknown amount). The bar
 * is drawn and animated by CSS (`.progress.indeterminate`), still under
 * prefers-reduced-motion. `cls` is added to the status's class.
 */
export function loadingIndicator(doc: Document, text: string, cls = ""): HTMLElement {
  const box = doc.createElement("div");
  box.className = cls ? "loading " + cls : "loading";
  box.setAttribute("role", "status");
  const label = doc.createElement("span");
  label.className = "loading-text";
  label.textContent = text;
  const bar = doc.createElement("div");
  bar.className = "progress indeterminate";
  bar.setAttribute("role", "progressbar");
  bar.setAttribute("aria-label", text);
  bar.appendChild(doc.createElement("div")).className = "progress-fill";
  box.append(label, bar);
  return box;
}

/** Change the text of a `loadingIndicator` in place (its live region stays the same node). */
export function setLoadingText(box: HTMLElement, text: string): void {
  const label = box.querySelector(".loading-text");
  if (label && label.textContent !== text) label.textContent = text;
  box.querySelector(".progress")?.setAttribute("aria-label", text);
}
