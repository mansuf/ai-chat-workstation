/**
 * Argon2id password and token hashing through Bun's built-in implementation, guarded by a single
 * process-wide concurrency semaphore so concurrent auth and non-auth hashing routes can never OOM
 * the 512 MiB admin container (AUD-V15-M01, AUD-V20-M04).
 */
import { randomToken, sha256Hex } from "../helpers.ts";
import { ApiError } from "../http.ts";

export { randomToken, sha256Hex };

/**
 * Argon2id allocates 64 MiB per concurrent call; bounding concurrency to 2 (plus a small wait queue)
 * keeps peak hashing memory well inside the 512 MiB container budget (AUD-V15-M01, AUD-V20-M04).
 */
export const MAX_CONCURRENT_ARGON2 = 2;
export const MAX_QUEUED_ARGON2 = 4;
export const ARGON2_WAIT_TIMEOUT_MS = 1_500;

export class SemaphoreBusyError extends Error {
  constructor() {
    super("too many concurrent authentication requests; retry shortly");
    this.name = "SemaphoreBusyError";
  }
}

/** Bounded concurrency semaphore with bounded wait queue; rejects with SemaphoreBusyError when saturated. */
export function createConcurrencyLimiter(
  maxConcurrent: number = MAX_CONCURRENT_ARGON2,
  maxQueue: number = MAX_QUEUED_ARGON2,
  waitTimeoutMs: number = ARGON2_WAIT_TIMEOUT_MS,
): <T>(fn: () => Promise<T>) => Promise<T> {
  let active = 0;
  const queue: Array<{
    resolve: () => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout>;
  }> = [];

  const release = (): void => {
    active -= 1;
    const next = queue.shift();
    if (!next) return;
    clearTimeout(next.timer);
    active += 1;
    next.resolve();
  };

  const acquire = (): Promise<void> => {
    if (active < maxConcurrent) {
      active += 1;
      return Promise.resolve();
    }
    if (queue.length >= maxQueue) {
      return Promise.reject(new SemaphoreBusyError());
    }
    return new Promise<void>((resolve, reject) => {
      const entry = {
        resolve,
        reject,
        timer: setTimeout(() => {
          const index = queue.indexOf(entry);
          if (index >= 0) queue.splice(index, 1);
          reject(new SemaphoreBusyError());
        }, waitTimeoutMs),
      };
      entry.timer.unref?.();
      queue.push(entry);
    });
  };

  return async <T>(fn: () => Promise<T>): Promise<T> => {
    await acquire();
    try {
      return await fn();
    } finally {
      release();
    }
  };
}

/** Shared Argon2id semaphore covering every `hashPassword` and `verifyPassword` call in admin-server. */
export const runArgon2 = createConcurrencyLimiter();

export function hashPassword(plain: string): Promise<string> {
  return runArgon2(() => Bun.password.hash(plain, { algorithm: "argon2id" }));
}

/**
 * Hashes a password or high-entropy secret on an API route, mapping semaphore saturation to HTTP
 * 503 `auth_busy` with `Retry-After: 1` (AUD-V20-M04).
 */
export async function hashSecretOrBusy(plain: string): Promise<string> {
  try {
    return await hashPassword(plain);
  } catch (err) {
    if (err instanceof SemaphoreBusyError) {
      throw new ApiError(503, "auth_busy", err.message, { "retry-after": "1" });
    }
    throw err;
  }
}

/** Fail closed: a malformed stored hash must never authenticate anybody, while semaphore busy still propagates. */
export function verifyPassword(plain: string, hash: string): Promise<boolean> {
  return runArgon2(async () => {
    try {
      return await Bun.password.verify(plain, hash);
    } catch {
      return false;
    }
  });
}
