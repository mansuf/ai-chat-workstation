/**
 * The tools.grep match loop. It lives in its own module because it runs in a worker: a user-supplied
 * regex can backtrack catastrophically (ReDoS), and no time check between lines can interrupt one
 * test() call, so the deadline has to come from outside this loop (AUD-M18a).
 */
export interface GrepRequest {
  pattern: string;
  caseSensitive: boolean;
  files: string[];
  limit: number;
  maxFileBytes: number;
  fileBudgetMs: number;
}

/** Cap per matched line so a single huge minified line cannot explode worker IPC memory (AUD-V20-L13). */
export const MAX_GREP_LINE_CHARS = 2000;

export interface GrepMatch {
  path: string;
  line: number;
  text: string;
}

export async function matchFiles(
  request: GrepRequest,
  onProgress?: (matches: GrepMatch[]) => void,
): Promise<GrepMatch[]> {
  const regex = new RegExp(request.pattern, request.caseSensitive ? "" : "i");
  const matches: GrepMatch[] = [];

  for (const file of request.files) {
    if (matches.length >= request.limit) break;
    const before = matches.length;
    let text: string;
    try {
      const blob = Bun.file(file);
      if (blob.size > request.maxFileBytes) continue;
      text = await blob.text();
    } catch {
      continue;
    }
    if (text.includes("\u0000")) continue;

    const lines = text.split(/\r?\n/);
    const startedAt = Date.now();
    for (let index = 0; index < lines.length && matches.length < request.limit; index += 1) {
      // Checked between lines: this bounds a slow pattern across a file, not a single line.
      if (Date.now() - startedAt > request.fileBudgetMs) break;
      const line = lines[index];
      if (!regex.test(line)) continue;
      const truncatedText =
        line.length > MAX_GREP_LINE_CHARS
          ? `${line.slice(0, MAX_GREP_LINE_CHARS)}…[truncated, ${line.length} chars]`
          : line;
      matches.push({ path: file, line: index + 1, text: truncatedText });
    }
    if (onProgress && matches.length !== before) onProgress(matches);
  }

  return matches;
}
