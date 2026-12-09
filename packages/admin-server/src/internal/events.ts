/** Relay -> admin push channel: loopback peer gate, header pre-check, bounded body read, HMAC, then fan out to SSE clients. */
import {
  INTERNAL_NONCE_HEADER,
  INTERNAL_SIGNATURE_HEADER,
  INTERNAL_TIMESTAMP_HEADER,
  UUID_PATTERN,
  createReplayGuard,
  verifyInternalRequest,
  type InternalEvent,
  type InternalEventType,
} from "@ai-chat-workstation/shared";
import { adminEnv } from "../env.ts";
import { ApiError, json, readRequestText } from "../http.ts";
import { hub } from "../realtime/hub.ts";
import { internalPeerProblem } from "./peer-guard.ts";

const EVENT_TYPES = new Set<InternalEventType>(["approval.request", "approval.closed", "workstation.status"]);
/** A captured loopback request must not be replayable for the rest of its timestamp window. */
const replayGuard = createReplayGuard();
/** Bound inbound internal event payloads before reading into memory (AUD-V15-M15). */
export const MAX_INTERNAL_EVENT_BYTES = 256 * 1024;

function failure(status: number, code: string, message: string): Response {
  return json({ ok: false, error: { code, message } }, status);
}

export function parseInternalEvent(rawBody: string): InternalEvent | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object") return null;
  const candidate = parsed as { type?: unknown; ownerUserId?: unknown; payload?: unknown };
  if (typeof candidate.type !== "string" || !EVENT_TYPES.has(candidate.type as InternalEventType)) return null;
  if (typeof candidate.ownerUserId !== "string") return null;
  const ownerUserId = candidate.ownerUserId.trim().toLowerCase();
  if (!UUID_PATTERN.test(ownerUserId)) return null;
  if (!candidate.payload || typeof candidate.payload !== "object" || Array.isArray(candidate.payload)) return null;
  return {
    type: candidate.type as InternalEventType,
    ownerUserId,
    payload: candidate.payload as Record<string, unknown>,
  };
}

export async function handleInternalEvents(req: Request, peer: string): Promise<Response> {
  // First, ahead of the method check, the body read and the HMAC: that is the one order both ends of
  // the channel obey (invariant 7, AUD-NEW-M03).
  const peerProblem = internalPeerProblem(req, peer);
  if (peerProblem !== null) return failure(403, "forbidden_peer", peerProblem);

  if (req.method !== "POST") return failure(405, "method_not_allowed", "internal events accept POST only");

  // Reject missing secret or missing HMAC headers BEFORE reading the body so an unauthenticated
  // caller cannot force body buffering (AUD-V15-M15).
  const secret = adminEnv().internalSecret;
  if (!secret) return failure(401, "unauthorized", "internal secret not configured");
  if (!req.headers.get(INTERNAL_TIMESTAMP_HEADER) || !req.headers.get(INTERNAL_SIGNATURE_HEADER)) {
    return failure(401, "unauthorized", "missing internal auth headers");
  }
  if (!req.headers.get(INTERNAL_NONCE_HEADER)) {
    return failure(401, "unauthorized", "missing or malformed nonce");
  }

  let rawBody: string;
  try {
    rawBody = await readRequestText(req, MAX_INTERNAL_EVENT_BYTES);
  } catch (err) {
    if (err instanceof ApiError && err.status === 413) {
      return failure(413, "payload_too_large", err.message);
    }
    return failure(400, "invalid_body", "could not read request body");
  }

  const url = new URL(req.url);
  const verdict = verifyInternalRequest(secret, {
    method: req.method,
    pathWithQuery: url.pathname + url.search,
    headers: req.headers,
    rawBody,
  });
  if (!verdict.ok) return failure(401, "unauthorized", verdict.reason);
  if (!replayGuard(verdict.nonce)) return failure(401, "unauthorized", "replayed request");

  const event = parseInternalEvent(rawBody);
  if (!event) {
    return failure(400, "invalid_event", "body must be { type, ownerUserId, payload } with a valid UUID ownerUserId");
  }
  await hub.publish(event);
  return json({ ok: true, data: { clients: hub.clientCount() } });
}
