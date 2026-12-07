/**
 * Display-only defence against Unicode spoofing in hostile evidence values (security review 2026-12-07).
 *
 * Evidence text is attacker controlled. A bidirectional override (U+202E) or an invisible character makes a value read
 * differently from what it is: `invoice‮fdp.exe` is shown as "invoiceexe.pdf". React escapes HTML but passes these
 * characters through, so an analyst could be misled about a file name, host or command line.
 *
 * revealInvisible replaces each such character with a visible marker like [U+202E]. It is applied only where a value is
 * displayed; the stored evidence, its SHA-256 and anything copied or exported stay unchanged.
 */

// Bidi marks, embeddings, overrides and isolates; zero-width and invisible formatting characters; the byte order mark.
const INVISIBLE = /[؜​-‏‪-‮⁠-⁤⁦-⁩﻿]/g;

export function revealInvisible(text: string): string;
export function revealInvisible(text: string | null | undefined): string | null | undefined;
export function revealInvisible(text: string | null | undefined): string | null | undefined {
  if (!text) return text;
  return text.replace(INVISIBLE, (ch) => `[U+${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}]`);
}
