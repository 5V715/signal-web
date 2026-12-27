// SPDX-License-Identifier: AGPL-3.0-only
// The one rule for byte labels (shell and renderer): decimal units computed from the
// byte count.
const UNITS = ["kB", "MB", "GB", "TB"];
/**
 * A byte count as short text in decimal units (1 kB = 1000 B, 1 MB = 1000 kB, …),
 * one decimal: "512 B", "2.0 kB", "1.5 MB", "1.1 GB" (for 2^30 bytes). Anything that
 * is not a non-negative number reads as 0 B; fractions are cut.
 */
export function formatSize(n) {
    const b = Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
    if (b < 1000)
        return `${b} B`;
    let v = b / 1000;
    let u = 0;
    // Move up a unit also when rounding to one decimal would show 1000.0.
    while (Math.round(v * 10) >= 10_000 && u < UNITS.length - 1) {
        v /= 1000;
        u++;
    }
    return `${v.toFixed(1)} ${UNITS[u]}`;
}
