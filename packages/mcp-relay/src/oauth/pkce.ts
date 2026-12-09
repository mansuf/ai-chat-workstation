/** RFC 7636 S256 only. Everything here fails closed: bad input is simply not valid. */
import { createHash, timingSafeEqual } from "node:crypto";

/** verifier/challenge charset and length from RFC 7636 §4.1/§4.2. */
const PKCE_VALUE_RE = /^[A-Za-z0-9\-._~]{43,128}$/;

export function validCodeChallenge(challenge: unknown): boolean {
  return typeof challenge === "string" && PKCE_VALUE_RE.test(challenge);
}

export function validCodeVerifier(verifier: unknown): boolean {
  return typeof verifier === "string" && PKCE_VALUE_RE.test(verifier);
}

export function isPkceMethodSupported(method: unknown): boolean {
  return method === "S256";
}

export function pkceS256(verifier: string): string {
  return createHash("sha256").update(verifier, "ascii").digest("base64url");
}

export function verifyPkceS256(verifier: unknown, challenge: unknown): boolean {
  if (!validCodeVerifier(verifier) || !validCodeChallenge(challenge)) return false;
  const expected = Buffer.from(pkceS256(verifier as string), "ascii");
  const actual = Buffer.from(challenge as string, "ascii");
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}
