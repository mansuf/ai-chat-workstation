/**
 * Secret gate for server configuration. A value that is empty, a published placeholder or too
 * short must stop the process before it listens: both servers accept a signed internal request
 * with whatever INTERNAL_API_SECRET they hold, so a repo-known key is a published HMAC key.
 *
 * The length policy is per secret (AUD-H05). INTERNAL_API_SECRET is the HMAC key between the two
 * servers and keeps the 32-character minimum. BOOTSTRAP_ADMIN_PASSWORD is a human password, so it
 * gets MIN_PASSWORD_LENGTH. AI_REVIEW_API_KEY is a bearer token to the upstream AI reviewer whose format the
 * provider owns, so only "configured" is enforced. Applying the HMAC minimum to the last two
 * crashed the boot for ordinary operator values.
 *
 * `secretProblem` is deliberately identical to packages/admin-server/src/secrets.ts: the two servers
 * share no code by design, and tests/admin-server-helpers.test.ts fails if the copies drift apart.
 */

/** Published in deploy/mcp-relay/.env.example and deploy/mcp-admin/.env.example. */
export const PUBLISHED_PLACEHOLDERS: readonly string[] = [
  "REPLACE_WITH_openssl_rand_hex_32",
  "CHANGE_ME_BEFORE_FIRST_START",
  "CHANGE_ME_DB_PASSWORD",
  "sk-REPLACE_WITH_9ROUTER_KEY",
  "sk-REPLACE_WITH_SUMOPOD_KEY",
  "sk-REPLACE_WITH_AI_REVIEW_KEY",
  "sk-REPLACE_WITH_JEV_KEY",
  "change-me-hmac-shared-secret",
  "change-this-before-first-run",
];

export const MIN_SECRET_LENGTH = 32;

/** Admin password floor: long enough to resist guessing, short enough to type from a vault. */
export const MIN_PASSWORD_LENGTH = 12;

/** Catches a placeholder embedded in a longer value, such as a password inside DATABASE_URL. */
const PLACEHOLDER_TOKEN = /REPLACE_WITH|CHANGE_ME|CHANGE-ME|change-me/i;

function placeholderProblem(name: string, secret: string): string | null {
  if (PUBLISHED_PLACEHOLDERS.includes(secret) || PLACEHOLDER_TOKEN.test(secret)) {
    return `${name} still contains a placeholder published in the repository`;
  }
  return null;
}

function tooShort(name: string, secret: string, minimum: number): string | null {
  return secret.length < minimum ? `${name} is shorter than ${minimum} characters` : null;
}

/** Why this value may not be used as a secret, or null when it is acceptable. */
export function secretProblem(name: string, value: string | null | undefined): string | null {
  const secret = (value ?? "").trim();
  if (secret === "") return `${name} is not set`;
  return placeholderProblem(name, secret) ?? tooShort(name, secret, MIN_SECRET_LENGTH);
}

/** Same gate with the admin-password minimum: a password is not an HMAC key. */
export function passwordProblem(name: string, value: string | null | undefined): string | null {
  const secret = (value ?? "").trim();
  if (secret === "") return `${name} is not set`;
  return placeholderProblem(name, secret) ?? tooShort(name, secret, MIN_PASSWORD_LENGTH);
}

/**
 * Bearer credential for an upstream API: the provider owns the format, so a short key is none of our
 * business — only an unset or published one is.
 */
export function credentialProblem(name: string, value: string | null | undefined): string | null {
  const secret = (value ?? "").trim();
  if (secret === "") return `${name} is not set`;
  return placeholderProblem(name, secret);
}

/**
 * A DSN can never work empty; a DSN still carrying a repository placeholder means its password is
 * published, which only refuses a production boot (AUD-H05).
 */
export function databaseUrlProblem(value: string | null | undefined, production = false): string | null {
  const url = (value ?? "").trim();
  if (url === "") {
    return "DATABASE_URL is not set: point it at MySQL, e.g. mysql://user:password@host:3306/ai_chat_workstation";
  }
  const problem = placeholderProblem("DATABASE_URL", url);
  if (problem === null) return null;
  return production ? `${problem}: replace the MySQL password` : null;
}

/** Returns the secret, or throws when it is unusable. Call before the server starts listening. */
export function assertSecret(name: string, value: string | null | undefined): string {
  const problem = secretProblem(name, value);
  if (problem !== null) throw new Error(problem);
  return (value ?? "").trim();
}

/** Optional secret: unset is allowed, present-but-weak is not. */
export function assertOptionalSecret(name: string, value: string | null | undefined): string | null {
  if ((value ?? "").trim() === "") return null;
  return assertSecret(name, value);
}

/** Optional admin password: unset is allowed, present-but-weak is not. */
export function assertOptionalPassword(name: string, value: string | null | undefined): string | null {
  if ((value ?? "").trim() === "") return null;
  const problem = passwordProblem(name, value);
  if (problem !== null) throw new Error(problem);
  return (value ?? "").trim();
}

/** Optional upstream credential: unset is allowed, empty-after-trim is not. */
export function assertOptionalCredential(name: string, value: string | null | undefined): string | null {
  if ((value ?? "").trim() === "") return null;
  const problem = credentialProblem(name, value);
  if (problem !== null) throw new Error(problem);
  return (value ?? "").trim();
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

/**
 * Validates PUBLIC_BASE_URL before the relay listens (AUD-V15-L12). It feeds OAuth metadata,
 * resource binding, consent cookie Secure flag and Origin/Host checks, so a malformed URL,
 * embedded credentials, query/fragment, or plain HTTP in production must fail boot immediately.
 */
export function publicBaseUrlProblem(value: string | null | undefined, production = false): string | null {
  const raw = (value ?? "").trim();
  if (raw === "") return "PUBLIC_BASE_URL is not set";
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return "PUBLIC_BASE_URL must be a valid absolute http(s) URL";
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return "PUBLIC_BASE_URL must use http:// or https://";
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return "PUBLIC_BASE_URL must not contain credentials";
  }
  if (parsed.search !== "" || raw.includes("?")) {
    return "PUBLIC_BASE_URL must not contain a query string";
  }
  if (parsed.hash !== "" || raw.includes("#")) {
    return "PUBLIC_BASE_URL must not contain a fragment";
  }
  const host = parsed.hostname.toLowerCase();
  if (production && parsed.protocol !== "https:" && !LOOPBACK_HOSTS.has(host)) {
    return "PUBLIC_BASE_URL must use https:// in production (unless loopback)";
  }
  return null;
}

/** Returns the normalised PUBLIC_BASE_URL or throws when it is unusable. */
export function assertPublicBaseUrl(value: string | null | undefined, production = false): string {
  const problem = publicBaseUrlProblem(value, production);
  if (problem !== null) throw new Error(problem);
  return (value ?? "").trim().replace(/\/+$/, "");
}
