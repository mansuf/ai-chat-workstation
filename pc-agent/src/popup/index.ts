/**
 * Native, non-blocking review dialog. Returns immediately with a handle so the WSS loop keeps
 * running; `dismiss()` kills the dialog when the Admin Web UI decides first.
 */
import { createInterface } from "node:readline/promises";
import type { ApprovalPopupPayload } from "@ai-chat-workstation/shared";
import { childEnv } from "../tools/env.ts";
import { killTree } from "../tools/proc.ts";
import { showLinuxPopup } from "./linux.ts";
import { showMacosPopup } from "./macos.ts";
import { clampSnippet, formatPopupDescription, plainText, truncationWarning } from "./text.ts";
import { showWindowsPopup } from "./windows.ts";

export interface PopupDecision {
  status: "approved" | "rejected";
  reason: string;
}

export interface PopupHandle {
  id: string;
  /** Resolves to null when the dialog was dismissed or could not be shown. */
  decision: Promise<PopupDecision | null>;
  dismiss(): void;
}

interface PopupDescriptor {
  executable: string;
  args: string[];
  env: Record<string, string>;
  stdin?: string;
}

function headerText(value: string): string {
  return plainText(value).replace(/\n+/g, " ");
}

/**
 * What the reviewer sees, on every platform and in the terminal fallback. The code snippet is
 * always placed ABOVE the model-written description (which is flattened to a single capped line)
 * so untrusted prose can never push the actual code off-screen or forge panel markers (AUD-H10,
 * AUD-M04, AUD-V15-H01, AUD-V15-M14).
 */
export function popupText(payload: ApprovalPopupPayload): string {
  // Every field here is untrusted (the description and code are model-written) and the result
  // becomes an argv/env/stdin value of the dialog process, so each string is filtered to plain text:
  // one NUL would make Bun.spawn throw and the reviewer would see no request at all (AUD-H10).
  const lines = [
    `Tool: ${headerText(payload.toolName)}`,
    `Workstation: ${headerText(payload.workstationId)}`,
    `Request: ${headerText(payload.executionId)}`,
    `Active folder: ${headerText(payload.activeFolder)}`,
    `Expires: ${headerText(payload.expiresAt)}`,
  ];
  const cleanedCode = plainText(payload.codeSnippet);
  const warning = truncationWarning(cleanedCode);
  // Code comes above description so untrusted description text cannot hide the code block.
  lines.push("", "--- requested code ---");
  if (warning !== null) lines.push(warning);
  lines.push(clampSnippet(cleanedCode));

  const description = formatPopupDescription(payload.description);
  if (description !== null) lines.push("", `Description: ${description}`);
  return lines.join("\n");
}

function descriptorFor(payload: ApprovalPopupPayload): PopupDescriptor | null {
  if (process.platform === "win32") return showWindowsPopup(payload);
  const text = popupText(payload);
  if (process.platform === "darwin") return showMacosPopup(text);
  return showLinuxPopup(text);
}

/**
 * Scans dialog stdout top-down so the first verdict line always wins. Scanning bottom-up let a
 * multi-line rejection reason containing a line like `APPROVE` override the leading `REJECT:`
 * verdict (AUD-V15-L11).
 */
export function parseDecision(stdout: string): PopupDecision | null {
  const lines = stdout.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index].trim();
    if (line === "") continue;
    if (line === "APPROVE") return { status: "approved", reason: "" };
    if (line.startsWith("REJECT:")) {
      const first = line.slice("REJECT:".length);
      const rest = lines.slice(index + 1).join("\n").trimEnd();
      return { status: "rejected", reason: rest === "" ? first : `${first}\n${rest}` };
    }
  }
  return null;
}

function makeHandle(id: string, launch: (settle: (decision: PopupDecision | null) => void) => () => void): PopupHandle {
  let settleOnce: (decision: PopupDecision | null) => void = () => {};
  const decision = new Promise<PopupDecision | null>((resolve) => {
    let settled = false;
    settleOnce = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
  });
  const cleanup = launch(settleOnce);
  return { id, decision, dismiss: () => { settleOnce(null); cleanup(); } };
}

/**
 * One prompt at a time: two approvals in flight would interleave on the same process.stdin and the
 * operator could answer the wrong request (AUD-H10). The queue is a promise chain, not a timer.
 */
let promptQueue: Promise<unknown> = Promise.resolve();

function queuePrompt<T>(job: () => Promise<T>): Promise<T> {
  const run = promptQueue.then(job, job);
  promptQueue = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

function launchTerminal(payload: ApprovalPopupPayload, settle: (decision: PopupDecision | null) => void): () => void {
  if (!process.stdin.isTTY) {
    settle(null);
    return () => {};
  }
  let active: { close: () => void } | null = null;
  let cancelled = false;
  void queuePrompt(async () => {
    if (cancelled) return;
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    active = rl;
    try {
      // The operator must see what they approve: description and code, always (AUD-H10).
      process.stdout.write(`\n${popupText(payload)}\n`);
      const answer = (await rl.question("[review] approve this code? (y/N) ")).trim().toLowerCase();
      if (answer === "y" || answer === "yes") {
        settle({ status: "approved", reason: "" });
        return;
      }
      const reason = (await rl.question("[review] rejection reason (optional): ")).trim();
      settle({ status: "rejected", reason });
    } catch {
      settle(null);
    } finally {
      active = null;
      rl.close();
    }
  });
  return () => {
    cancelled = true;
    try {
      active?.close();
    } catch {
      // already closed
    }
  };
}

function launchGui(descriptor: PopupDescriptor, settle: (decision: PopupDecision | null) => void): () => void {
  const hasStdin = descriptor.stdin !== undefined;
  let child: Bun.Subprocess<"ignore" | "pipe", "pipe", "ignore"> | undefined;
  try {
    child = Bun.spawn({
      cmd: [descriptor.executable, ...descriptor.args],
      env: childEnv(descriptor.env),
      stdin: hasStdin ? "pipe" : "ignore",
      stdout: "pipe",
      stderr: "ignore",
      // Detached on POSIX so the dialog gets its own process group and killTree(-pid) takes the
      // window with it instead of leaving an orphan dialog on screen (AUD-H10). On Windows,
      // detached breaks inherited stdin/stdout pipes and taskkill /T reaches the tree without it.
      detached: process.platform !== "win32",
    });
    if (hasStdin && child.stdin && typeof child.stdin !== "number") {
      child.stdin.write(descriptor.stdin as string);
      child.stdin.end();
    }
  } catch {
    if (child && child.exitCode === null && child.signalCode === null) {
      try {
        killTree(child.pid);
      } catch {
        // already exited
      }
    }
    settle(null);
    return () => {};
  }
  const spawned = child;
  void (async () => {
    try {
      const output = await new Response(spawned.stdout).text();
      await spawned.exited;
      settle(parseDecision(output));
    } catch {
      settle(null);
    }
  })();
  return () => {
    // The pid is only meaningful while the dialog lives: a reused pid must never be signalled.
    if (spawned.exitCode !== null || spawned.signalCode !== null) return;
    try {
      killTree(spawned.pid);
    } catch {
      // already exited
    }
  };
}

export function showApprovalPopup(payload: ApprovalPopupPayload): PopupHandle {
  const descriptor = descriptorFor(payload);
  if (!descriptor) return makeHandle(payload.id, (settle) => launchTerminal(payload, settle));
  return makeHandle(payload.id, (settle) => launchGui(descriptor, settle));
}
