// SPDX-License-Identifier: AGPL-3.0-only
// Playback time text, shared by the renderer's audio player and the shell's voice strip.
// Pure: no DOM, no imports.
/**
 * Desktop's `durationToPlaybackText` (ts/util/durationToPlaybackText.std.ts L9-27): `m:ss`,
 * or `h:mm:ss` from one hour; "" for a negative or non-finite value (`isValidDuration`).
 */
export function playbackText(seconds) {
    if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0)
        return "";
    const hours = Math.floor(seconds / 3600);
    let minutes = Math.floor((seconds % 3600) / 60).toString();
    let secs = Math.floor(seconds % 60).toString();
    if (hours !== 0 && minutes.length < 2)
        minutes = `0${minutes}`;
    if (secs.length < 2)
        secs = `0${secs}`;
    return hours ? `${hours}:${minutes}:${secs}` : `${minutes}:${secs}`;
}
