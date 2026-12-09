/**
 * /internal/events is HMAC-authenticated and loopback-only by default (invariant 7). Operators
 * running separate container networks (Docker bridge, Swarm, Kubernetes) may explicitly configure
 * `INTERNAL_ALLOWED_PEERS` (comma-separated IPs or CIDRs, e.g. `172.18.0.0/16`). Forwarding
 * headers are always refused before the body is read.
 */
import { evaluateInternalPeer } from "@ai-chat-workstation/shared";

/** Why this request may not use the internal API, or null when it is an allowed direct peer. */
export function internalPeerProblem(
  req: Request,
  peer: string,
  allowedPeers: string | undefined = process.env.INTERNAL_ALLOWED_PEERS,
): string | null {
  return evaluateInternalPeer(req, peer, allowedPeers);
}
