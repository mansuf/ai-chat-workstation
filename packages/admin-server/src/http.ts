/** Minimal API kernel: typed errors, a segment router, security headers and bounded zod-backed body parsing. */
import { z } from "zod";
import type { AdminSession } from "./auth/session.ts";

/** Hardening headers sent on every non-HTML response (/api/*, /health, /api/events, /internal/events; AUD-V15-L10). */
export const API_SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
};

/** Default request body cap for ordinary JSON API routes (AUD-V15-M01, AUD-V15-M15). */
export const DEFAULT_MAX_BODY_BYTES = 1 * 1024 * 1024;
/** Elevated cap for multi-file global skill uploads (up to 50 files x 256 KiB plus JSON overhead). */
export const MAX_SKILL_BODY_BYTES = 16 * 1024 * 1024;
/** Elevated cap for multi-file global MCP uploads (same per-folder file cap as skills). */
export const MAX_MCP_BODY_BYTES = 16 * 1024 * 1024;

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly headers?: HeadersInit;

  constructor(status: number, code: string, message: string, headers?: HeadersInit) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    if (headers !== undefined) this.headers = headers;
  }
}

/**
 * Formats an unhandled or DB error into a concise single-line structured summary (`route`, `code`,
 * `errno`, `sqlState`, `message`) so transient MySQL/network faults never dump multi-line Bun source
 * snippets or raw stacks to stdout (PROD-V20-02).
 */
export function formatErrorSummary(
  err: unknown,
  context?: { method?: string; route?: string },
): string {
  const fields: string[] = [];
  if (context?.method && context?.route) {
    fields.push(`route=${context.method} ${context.route}`);
  } else if (context?.route) {
    fields.push(`route=${context.route}`);
  }
  if (err && typeof err === "object") {
    const record = err as {
      name?: unknown;
      code?: unknown;
      errno?: unknown;
      sqlState?: unknown;
      message?: unknown;
    };
    const hasCode = typeof record.code === "string" && record.code !== "";
    if (hasCode) fields.push(`code=${record.code}`);
    if (typeof record.errno === "number" || (typeof record.errno === "string" && record.errno !== "")) {
      fields.push(`errno=${String(record.errno)}`);
    }
    if (typeof record.sqlState === "string" && record.sqlState !== "") {
      fields.push(`sqlState=${record.sqlState}`);
    }
    if (!hasCode && typeof record.name === "string" && record.name !== "") {
      fields.push(`name=${record.name}`);
    }
    const rawMessage = typeof record.message === "string" ? record.message : String(err);
    const message = rawMessage.replace(/[\r\n]+/g, " ").trim().slice(0, 300);
    fields.push(`message=${JSON.stringify(message)}`);
  } else {
    const message = String(err).replace(/[\r\n]+/g, " ").trim().slice(0, 300);
    fields.push(`message=${JSON.stringify(message)}`);
  }
  return fields.join(" ");
}

export function json(body: unknown, status = 200, headers: HeadersInit = {}): Response {
  const merged = new Headers(headers);
  for (const [name, value] of Object.entries(API_SECURITY_HEADERS)) {
    merged.set(name, value);
  }
  merged.set("cache-control", "no-store");
  return Response.json(body, { status, headers: merged });
}

export function jsonError(status: number, code: string, message: string, headers: HeadersInit = {}): Response {
  return json({ error: { code, message } }, status, headers);
}

export interface Ctx {
  req: Request;
  url: URL;
  params: Record<string, string>;
  session: AdminSession | null;
  ip: string;
}

export function authed(ctx: Ctx): AdminSession {
  if (!ctx.session) throw new ApiError(401, "unauthenticated", "login required");
  return ctx.session;
}

export interface ParseBodyOptions {
  maxBytes?: number;
}

/**
 * Reads a request body as UTF-8 while enforcing a strict streaming byte cap so an unauthenticated or
 * misbehaving caller cannot force the server to buffer an arbitrarily large payload into RAM.
 */
export async function readRequestText(req: Request, maxBytes: number): Promise<string> {
  const declared = req.headers.get("content-length");
  if (declared !== null) {
    const declaredBytes = Number(declared.trim());
    if (Number.isFinite(declaredBytes) && declaredBytes > maxBytes) {
      await req.body?.cancel().catch(() => {});
      throw new ApiError(413, "payload_too_large", `request body exceeds ${maxBytes} bytes`);
    }
  }

  const stream = req.body;
  if (!stream) return "";

  const reader = stream.getReader();
  const decoder = new TextDecoder("utf-8");
  const parts: string[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new ApiError(413, "payload_too_large", `request body exceeds ${maxBytes} bytes`);
      }
      parts.push(decoder.decode(value, { stream: true }));
    }
    parts.push(decoder.decode());
    return parts.join("");
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Lock already released or stream cancelled.
    }
  }
}

function isJsonContentType(header: string | null): boolean {
  if (!header) return false;
  const mediaType = header.split(";")[0]?.trim().toLowerCase() ?? "";
  return mediaType === "application/json";
}

export async function parseBody<S extends z.ZodType>(
  ctx: Ctx,
  schema: S,
  options: ParseBodyOptions = {},
): Promise<z.infer<S>> {
  // Requiring application/json blocks cross-site no-cors simple POSTs (text/plain, form-urlencoded)
  // before the body is buffered or any handler runs (AUD-V15-M01).
  if (!isJsonContentType(ctx.req.headers.get("content-type"))) {
    throw new ApiError(415, "unsupported_media_type", "Content-Type must be application/json");
  }

  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BODY_BYTES;
  let text: string;
  try {
    text = await readRequestText(ctx.req, maxBytes);
  } catch (err) {
    if (err instanceof ApiError) throw err;
    throw new ApiError(400, "invalid_json", "request body could not be read");
  }

  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new ApiError(400, "invalid_json", "request body must be valid JSON");
  }
  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    const details = parsed.error.issues
      .map((issue) => `${issue.path.join(".") || "body"}: ${issue.message}`)
      .join("; ");
    throw new ApiError(422, "validation_failed", details.slice(0, 500));
  }
  return parsed.data;
}

export type Handler = (ctx: Ctx) => Promise<Response>;

export type RouteMatch = { handler: Handler; params: Record<string, string> } | { allow: string[] };

/** Exact-segment router: `/api/workstations/:id/rotate-token`. No regex, no dependency. */
export class Router {
  private readonly routes: { method: string; segments: string[]; handler: Handler }[] = [];

  add(method: string, pattern: string, handler: Handler): this {
    this.routes.push({ method, segments: pattern.split("/"), handler });
    return this;
  }

  get(pattern: string, handler: Handler): this {
    return this.add("GET", pattern, handler);
  }

  post(pattern: string, handler: Handler): this {
    return this.add("POST", pattern, handler);
  }

  patch(pattern: string, handler: Handler): this {
    return this.add("PATCH", pattern, handler);
  }

  put(pattern: string, handler: Handler): this {
    return this.add("PUT", pattern, handler);
  }

  delete(pattern: string, handler: Handler): this {
    return this.add("DELETE", pattern, handler);
  }

  match(method: string, pathname: string): RouteMatch | null {
    const parts = pathname.split("/");
    const allowed: string[] = [];
    for (const route of this.routes) {
      if (route.segments.length !== parts.length) continue;
      const params: Record<string, string> = {};
      let matched = true;
      for (let index = 0; index < parts.length; index++) {
        const segment = route.segments[index]!;
        if (segment.startsWith(":")) params[segment.slice(1)] = safeDecode(parts[index] ?? "");
        else if (segment !== parts[index]) {
          matched = false;
          break;
        }
      }
      if (!matched) continue;
      if (route.method === method) return { handler: route.handler, params };
      allowed.push(route.method);
    }
    return allowed.length > 0 ? { allow: [...new Set(allowed)] } : null;
  }
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}
