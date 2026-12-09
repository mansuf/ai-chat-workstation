/** Serves the built admin web app from `packages/admin-web/dist` (monorepo/Docker) or `./web` (published npm package). */
import { existsSync, realpathSync, statSync } from "node:fs";
import { relative, resolve, sep } from "node:path";

function resolveDefaultWebDist(): string {
  const candidates = [
    resolve(import.meta.dir, "./web"),
    resolve(import.meta.dir, "../dist/web"),
    resolve(import.meta.dir, "../../admin-web/dist"),
  ];
  for (const dir of candidates) {
    if (existsSync(resolve(dir, "index.html"))) return dir;
  }
  return resolve(import.meta.dir, "../../admin-web/dist");
}

const DIST = resolveDefaultWebDist();

const CACHE_IMMUTABLE = "public, max-age=31536000, immutable";
const CACHE_NONE = "no-store";

/**
 * Browser hardening for the console (AUD-M18). The built SPA (inspect packages/admin-web/dist)
 * loads one external module and one external stylesheet and contains no inline <script>; the only
 * inline style is the approval countdown's `style="width: N%"`, so styles — never scripts — need
 * 'unsafe-inline'. `connect-src 'self'` still covers fetch and the EventSource on /api/events.
 */
export const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "content-security-policy": [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "form-action 'self'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
  ].join("; "),
};

/** Every document the console loads — HTML, SPA fallback, assets — carries the same headers. */
export function withSecurityHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) headers.set(name, value);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".map": "application/json",
  ".txt": "text/plain; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".ttf": "font/ttf",
  ".webmanifest": "application/manifest+json",
};

function notFound(message = "admin web build not found"): Response {
  return Response.json(
    { error: { code: "not_found", message } },
    { status: 404, headers: { "cache-control": CACHE_NONE } },
  );
}

function mimeType(filePath: string): string {
  const dot = filePath.lastIndexOf(".");
  const extension = dot >= 0 ? filePath.slice(dot).toLowerCase() : "";
  return MIME_TYPES[extension] ?? "application/octet-stream";
}

interface ResolvedAsset {
  filePath: string;
  /** Canonical POSIX-style path relative to the real dist directory (used to derive Cache-Control). */
  relativePath: string;
}

function realDistDir(distDir: string): string | null {
  try {
    return realpathSync(distDir);
  } catch {
    return null;
  }
}

/**
 * Traversal and symlink guard (AUD-V15-L10): the lexical path must stay strictly inside `distDir`,
 * its canonical `realpathSync` target must stay strictly inside the real `distDir`, and it must be
 * a regular file. Deriving `relativePath` from the canonical target ensures paths such as
 * `/assets/%2e%2e/index.html` resolve to `index.html` and never receive immutable cache headers.
 */
export function resolveStaticAsset(pathname: string, distDir: string = DIST): ResolvedAsset | null {
  if (/[\u0000-\u001f\u007f]/.test(pathname)) return null;
  const rawRelative = pathname.replace(/^\/+/, "");
  if (rawRelative === "") return null;

  const resolved = resolve(distDir, rawRelative);
  if (!resolved.startsWith(`${distDir}${sep}`)) return null;

  const realDist = realDistDir(distDir);
  if (!realDist) return null;

  let realFile: string;
  try {
    realFile = realpathSync(resolved);
  } catch {
    return null;
  }
  if (!realFile.startsWith(`${realDist}${sep}`)) return null;

  try {
    if (!statSync(realFile).isFile()) return null;
  } catch {
    return null;
  }

  const canonicalRelative = relative(realDist, realFile).split(sep).join("/");
  return { filePath: realFile, relativePath: canonicalRelative };
}

async function fileResponse(filePath: string, cacheControl: string): Promise<Response | null> {
  const file = Bun.file(filePath);
  if (!(await file.exists())) return null;
  return new Response(file, { headers: { "content-type": mimeType(filePath), "cache-control": cacheControl } });
}

function safeDecode(value: string): string | null {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

export async function serveStatic(req: Request, url: URL, distDir: string = DIST): Promise<Response> {
  return withSecurityHeaders(await serveFile(req, url, distDir));
}

async function serveFile(req: Request, url: URL, distDir: string): Promise<Response> {
  if (req.method !== "GET" && req.method !== "HEAD") {
    return Response.json(
      { error: { code: "method_not_allowed", message: "static assets are read-only" } },
      { status: 405, headers: { allow: "GET, HEAD", "cache-control": CACHE_NONE } },
    );
  }

  const pathname = safeDecode(url.pathname);
  if (pathname === null) return notFound();

  const asset = resolveStaticAsset(pathname, distDir);
  if (asset) {
    const cacheControl = asset.relativePath.startsWith("assets/") ? CACHE_IMMUTABLE : CACHE_NONE;
    const response = await fileResponse(asset.filePath, cacheControl);
    if (response) return response;
  }

  // Missing hashed assets must return JSON 404 rather than HTML index.html to avoid text/html MIME errors on stale chunks.
  if (pathname.startsWith("/assets/")) {
    return notFound("static asset not found");
  }

  // SPA fallback: any other path is rendered by the client router.
  const indexAsset = resolveStaticAsset("/index.html", distDir);
  const index = indexAsset ? await fileResponse(indexAsset.filePath, CACHE_NONE) : null;
  return index ?? notFound();
}
