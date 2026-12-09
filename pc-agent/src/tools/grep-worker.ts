/** Worker entry for tools.grep. The deadline lives in search.ts; this side only reports progress. */
import { matchFiles, type GrepRequest } from "./grep-match.ts";

self.onmessage = (event: MessageEvent) => {
  const request = event.data as GrepRequest;
  void matchFiles(request, (matches) => self.postMessage({ matches })).then(
    (matches) => self.postMessage({ matches, done: true }),
    () => self.postMessage({ matches: [], done: true }),
  );
};
