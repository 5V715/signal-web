// SPDX-License-Identifier: AGPL-3.0-only
// Test DOM: linkedom document installed as the global `document`.
import { parseHTML } from "linkedom";

export function installDom() {
  const { document, window } = parseHTML("<!doctype html><html><head></head><body></body></html>");
  globalThis.document = document;
  return { document, window };
}

/** All elements below (and including) `node`, depth first. */
export function elements(node) {
  const out = [];
  const walk = (n) => {
    if (n.nodeType === 1) out.push(n);
    for (const c of n.childNodes ?? []) walk(c);
  };
  walk(node);
  return out;
}

/** Concatenated text of a node list. */
export const textOf = (nodes) => nodes.map((n) => n.textContent).join("");
