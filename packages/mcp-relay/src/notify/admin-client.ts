/** Fire-and-forget push to admin-server's internal event feed. Never blocks or fails a request. */
import type { InternalEvent } from "@ai-chat-workstation/shared";
import {
  ADMIN_INTERNAL_EVENTS_PATH,
  internalHeaders,
  isAllowedInternalTargetUrl,
} from "@ai-chat-workstation/shared";
import { ADMIN_SERVER_INTERNAL_URL, INTERNAL_API_SECRET } from "../env.ts";

const TIMEOUT_MS = 3_000;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
let warnedNonLoopback = false;

/**
 * Validates that the configured internal admin-server URL points strictly to a loopback host over
 * HTTP(S) with no embedded credentials (Invariant 7, AUD-V20-L12).
 */
export function isLoopbackInternalUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    if (parsed.username !== "" || parsed.password !== "") return false;
    return LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}

export async function notifyAdmin(event: InternalEvent): Promise<void> {
  if (!INTERNAL_API_SECRET) return;
  if (!isAllowedInternalTargetUrl(ADMIN_SERVER_INTERNAL_URL, process.env.INTERNAL_ALLOWED_PEERS)) {
    if (!warnedNonLoopback) {
      warnedNonLoopback = true;
      console.error("[notify-admin] refusing to send internal event to disallowed ADMIN_SERVER_INTERNAL_URL");
    }
    return;
  }
  const body = JSON.stringify(event);
  try {
    const res = await fetch(`${ADMIN_SERVER_INTERNAL_URL}${ADMIN_INTERNAL_EVENTS_PATH}`, {
      method: "POST",
      headers: internalHeaders(INTERNAL_API_SECRET, "POST", ADMIN_INTERNAL_EVENTS_PATH, body),
      body,
      redirect: "error",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!res.ok) {
      // AUD-V15-L07: log status and event type only (never headers, body, or secrets).
      console.warn(`[notify-admin] event=${event.type} returned HTTP ${res.status}`);
    }
    await res.body?.cancel().catch(() => {});
  } catch {
    // admin-server being down must not break MCP traffic; the DB row stays authoritative.
  }
}
