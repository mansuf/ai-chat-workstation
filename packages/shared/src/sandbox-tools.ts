/**
 * Single source of truth for the sandbox `tools` API exposed by `execute_code`.
 * The relay renders this into the MCP tool description; the PC agent implements it.
 * Keep the two in lockstep — AI chat clients write code against exactly this surface.
 */

export const SANDBOX_TOOL_NAMES = [
  "readFile",
  "writeFile",
  "editFile",
  "multiEdit",
  "deleteFile",
  "moveFile",
  "mkdir",
  "listDir",
  "stat",
  "glob",
  "grep",
  "bash",
  "procStart",
  "procList",
  "procStatus",
  "procOutput",
  "procInput",
  "procStop",
  "procKill",
] as const;

export type SandboxToolName = (typeof SANDBOX_TOOL_NAMES)[number];

export const SANDBOX_TOOLS_DOCUMENTATION = `## Sandbox runtime
Code runs in an isolated QuickJS WASM VM: no Bun, process, require, import, fetch, fs or
network access. Only console.log/warn/error and the async \`tools\` object exist.
TypeScript is allowed (types are stripped). Top-level \`return\` returns a value to the caller.
All paths are resolved against the workstation's active folder and every access is
scope-checked; a path outside it throws.

## tools API (all async)
tools.readFile({ path, startLine?, endLine? })
  -> { path, content, totalLines, truncated }
tools.writeFile({ path, content, overwrite?, append? })
  -> { path, bytesWritten }            // overwrite defaults to true, append appends
tools.editFile({ path, target, replacement, replaceAll? })
  -> { path, replacements }            // literal match, throws when target is absent
tools.multiEdit({ path, edits: [{ target, replacement }] })
  -> { path, replacements }            // applied in order, atomically
tools.deleteFile({ path, recursive? })
  -> { path, deleted }
tools.moveFile({ from, to })
  -> { from, to }
tools.mkdir({ path })
  -> { path, created }                 // recursive
tools.listDir({ path?, maxDepth? })
  -> { path, entries: [{ name, path, isDir, sizeBytes }] }
tools.stat({ path })
  -> { path, isFile, isDir, isSymlink, sizeBytes, mtimeMs }
tools.glob({ pattern, cwd?, maxResults? })
  -> { cwd, matches: string[] }        // Bun.Glob, relative paths, "**/*.ts" style
tools.grep({ pattern, path?, glob?, caseSensitive?, maxResults? })
  -> { matches: [{ path, line, text }] }   // regex search over files
tools.bash({ command, cwd?, description?, background?, timeoutMs?, env? })
  -> { kind: "foreground", exitCode, stdout: { text, truncated }, stderr: { text, truncated } }
  |  { kind: "background", procId, pid }
tools.procStart({ command, cwd?, env?, description? })
  -> { kind: "background", procId, pid }   // same policy as bash: blocked commands are enforced when
  // enabled and cwd is scope-checked; tools.bash({ ..., background: true }) is the older alias
tools.procList()
  -> { procs: [{ procId, pid, command, cwd, status, exitCode, signal, startedAt, endedAt, uptimeMs }] }
tools.procStatus({ procId, tailLines? })
  -> { procId, pid, command, cwd, status, exitCode, signal, startedAt, endedAt, uptimeMs,
       stdout, stderr, stdoutTruncated, stderrTruncated }
tools.procOutput({ procId, tailLines? })
  -> { procId, status, exitCode, stdout, stderr, stdoutTruncated, stderrTruncated, endedAt, uptimeMs }
tools.procInput({ procId, input }) -> { procId, written }
tools.procStop({ procId, graceMs? })
  -> { procId, stopped, stillRunning, status, exitCode }
  // SOFT kill: SIGTERM (POSIX) or taskkill /T without /F (Windows) over the tree, then waits up to
  // graceMs (default 3000, max 15000). Never escalates to a hard kill: stopped: false means it survived.
tools.procKill({ procId, signal? })
  -> { procId, killed, status, signal }
  // HARD kill: SIGKILL (POSIX) or taskkill /T /F (Windows) over the whole tree; \`signal\` is an optional
  // override kept for backward compatibility, the default is a forced kill.
// status: running | stopping (soft stop in flight) | exited | stopped (soft stop landed) | killed.
// exitCode is null while the child runs and when a signal ended it; endedAt and signal are null while it
// runs. tailLines keeps only the last N lines of each stream, and a *Truncated flag means the output cap
// cut that stream.

## Rules
- Background jobs belong to your connector, not to one run: they keep running after execute_code
  returns, and a later run can list, read, feed and stop them. Only a timeout, a disconnect,
  procStop (graceful) or procKill (forced) ends one; procStop never escalates to procKill.
- A blocked-command policy is enforced before every \`bash\` call when enabled for the workstation; blocked commands throw.
- Prefer \`editFile\`/\`multiEdit\` over rewriting whole files.
- Return a small JSON-serialisable summary of what you did; stdout/stderr already reach the user.
`;

/** Rendered tool description for the `execute_code` MCP tool. */
export function executeCodeToolDescription(): string {
  return [
    "Execute TypeScript/JavaScript in the user's workstation sandbox and return its result.",
    "Use it for file system work, code edits, searching, shell commands and process management.",
    "",
    SANDBOX_TOOLS_DOCUMENTATION,
  ].join("\n");
}
