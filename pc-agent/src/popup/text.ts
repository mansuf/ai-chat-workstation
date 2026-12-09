/**
 * Dialog text preparation shared by the zenity, osascript, WinForms and terminal backends: a review
 * panel shows untrusted code and a model-written description, and both end up in spawn arguments,
 * stdin payloads and environment strings.
 */

/** A review dialog is no place for 100 KB of code. */
export const MAX_POPUP_SNIPPET_CHARS = 4000;

/** Cap on model-written descriptions so they cannot push code off-screen or bloat dialogs (AUD-V15-M14). */
export const MAX_POPUP_DESCRIPTION_CHARS = 500;

/**
 * C0 controls (except TAB \u0009 and LF \u000A), DEL (\u007F), C1 controls (\u0080-\u009F),
 * Unicode line/paragraph separators (\u2028, \u2029), and Unicode BiDi Trojan Source formatting
 * controls (\u061C, \u200E, \u200F, \u202A-\u202E, \u2066-\u2069) (AUD-H10, AUD-V15-M14,
 * AUD-V20-L13).
 */
const UNSAFE_POPUP_CHARS = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u061C\u200E\u200F\u2028-\u202E\u2066-\u2069]/g;

/**
 * Explicitly warns the human reviewer with the real shown vs total byte and character counts when
 * a snippet exceeds MAX_POPUP_SNIPPET_CHARS so truncation is never silent (AUD-V15-H01).
 */
export function truncationWarning(codeSnippet: string): string | null {
  if (codeSnippet.length <= MAX_POPUP_SNIPPET_CHARS) return null;
  const shown = codeSnippet.slice(0, MAX_POPUP_SNIPPET_CHARS);
  const shownBytes = Buffer.byteLength(shown, "utf8");
  const totalBytes = Buffer.byteLength(codeSnippet, "utf8");
  return `WARNING: truncated — showing ${shownBytes} of ${totalBytes} bytes (${shown.length} of ${codeSnippet.length} chars)`;
}

export function clampSnippet(codeSnippet: string): string {
  const warning = truncationWarning(codeSnippet);
  if (warning === null) return codeSnippet;
  return `${codeSnippet.slice(0, MAX_POPUP_SNIPPET_CHARS)}\n[${warning}]`;
}

/**
 * Plain text only. Strips C0 controls (NUL, bell, ESC, bare CR), DEL, C1 controls (such as 8-bit
 * CSI \u009B) and Unicode BiDi formatting characters that can visually reorder code in a review
 * dialog (AUD-H10, AUD-V15-M14). Tab and newline survive so code keeps its layout, and nothing is
 * escaped: the dialogs render literals, and zenity uses --no-markup (or escapes on fallback).
 */
export function plainText(value: string): string {
  return value.replace(UNSAFE_POPUP_CHARS, "");
}

/**
 * Single-line sanitized description: strips unsafe controls/BiDi, collapses newlines into spaces
 * so untrusted model text cannot forge extra panel headers or push the code off-screen, and caps
 * length at MAX_POPUP_DESCRIPTION_CHARS (AUD-V15-M14).
 */
export function formatPopupDescription(value: string | null | undefined): string | null {
  if (typeof value !== "string") return null;
  const flattened = plainText(value).replace(/\n+/g, " ").trim();
  if (flattened === "") return null;
  if (flattened.length <= MAX_POPUP_DESCRIPTION_CHARS) return flattened;
  return `${flattened.slice(0, MAX_POPUP_DESCRIPTION_CHARS)}... [truncated, ${flattened.length} chars total]`;
}
