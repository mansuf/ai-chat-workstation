import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

/** Opaque bearer material. base64url keeps it safe in URLs and form bodies. */
export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

export function newUuid(): string {
  return crypto.randomUUID();
}

export function constantTimeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a, "utf8");
  const right = Buffer.from(b, "utf8");
  return left.length === right.length && timingSafeEqual(left, right);
}
