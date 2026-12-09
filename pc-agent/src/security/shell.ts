/** Shell preference resolution, the quote-aware tokenizer and the command gate run before every spawn. */
import { existsSync } from "node:fs";
import { DEFAULT_BLOCKED_COMMANDS, isCommandBlocked, type ShellPreference } from "@ai-chat-workstation/shared";

export interface ResolvedShell {
  executable: string;
  /** Arguments that precede the command string. */
  args: string[];
  kind: ShellPreference["shell"];
  /** True when the configured shell was unavailable and a platform default was substituted. */
  fallback: boolean;
}

const GIT_BASH_CANDIDATES = [
  "C:\\Program Files\\Git\\bin\\bash.exe",
  "C:\\Program Files (x86)\\Git\\bin\\bash.exe",
];

interface ShellSpec {
  executable: string;
  args: string[];
  kind: ShellPreference["shell"];
}

function executableExists(command: string): boolean {
  if (/[\\/]/.test(command)) return existsSync(command);
  return Bun.which(command) !== null;
}

function platformDefault(): ResolvedShell {
  if (process.platform === "win32") {
    return { executable: "powershell.exe", args: ["-NoProfile", "-NonInteractive", "-Command"], kind: "powershell", fallback: true };
  }
  return { executable: "/bin/sh", args: ["-c"], kind: "bash", fallback: true };
}

function candidate(pref: ShellPreference): ShellSpec | null {
  switch (pref.shell) {
    case "pwsh":
      return { executable: Bun.which("pwsh") ?? "pwsh", args: ["-NoProfile", "-NonInteractive", "-Command"], kind: "pwsh" };
    case "powershell":
      return { executable: Bun.which("powershell.exe") ?? Bun.which("powershell") ?? "powershell.exe", args: ["-NoProfile", "-NonInteractive", "-Command"], kind: "powershell" };
    case "cmd":
      return { executable: Bun.which("cmd.exe") ?? "cmd.exe", args: ["/d", "/s", "/c"], kind: "cmd" };
    case "git-bash": {
      const explicit = GIT_BASH_CANDIDATES.find(existsSync);
      const found = explicit ?? Bun.which("bash");
      return found ? { executable: found, args: ["-lc"], kind: "git-bash" } : null;
    }
    case "bash": {
      const found = Bun.which("bash") ?? ["/bin/bash", "/usr/bin/bash"].find(existsSync);
      return found ? { executable: found, args: ["-lc"], kind: "bash" } : null;
    }
    case "zsh": {
      const found = Bun.which("zsh") ?? ["/bin/zsh", "/usr/bin/zsh"].find(existsSync);
      return found ? { executable: found, args: ["-lc"], kind: "zsh" } : null;
    }
    case "custom": {
      const customPath = pref.customPath?.trim();
      if (!customPath) return null;
      return { executable: customPath, args: pref.args && pref.args.length > 0 ? [...pref.args] : ["-c"], kind: "custom" };
    }
    default:
      return null;
  }
}

/**
 * "Automatic" is a choice, not a broken one: the admin default for a fresh workstation is custom with
 * no path, meaning "let the agent choose". platformDefault() always stamps fallback: true, so whether
 * anything was actually substituted is decided at the resolveShell boundary, where the preference is
 * still in view.
 */
function isAutomatic(pref: ShellPreference | null | undefined): boolean {
  if (pref === null || pref === undefined) return true;
  return pref.shell === "custom" && (pref.customPath ?? "").trim() === "";
}

export function resolveShell(pref: ShellPreference | null | undefined): ResolvedShell {
  if (pref && typeof pref.shell === "string") {
    const spec = candidate(pref);
    if (spec && executorUsable(spec)) return { ...spec, fallback: false };
  }
  // fallback means "the operator asked for a shell this machine could not provide" (the warning the
  // console renders, AUD-NEW-M06), never "no preference has arrived yet": an automatic choice that
  // lands on the platform default substituted nothing.
  return { ...platformDefault(), fallback: !isAutomatic(pref) };
}

function executorUsable(spec: ShellSpec): boolean {
  try {
    return executableExists(spec.executable);
  } catch {
    return false;
  }
}

export interface ShellCommand {
  cmd: string[];
  /**
   * True when the argv must reach the OS verbatim. cmd.exe with /s strips the first and last quote
   * of the /c string, so the whole command is handed over wrapped in one more pair; passing that
   * through Bun's normal argument escaping would turn the pair into backslash-escaped quotes and cmd
   * would run the literal text instead (AUD-M18b).
   */
  verbatim: boolean;
}

/** The argv for one spawn, including the cmd.exe quoting the audit calls out. */
export function shellCommand(shell: ResolvedShell, command: string): ShellCommand {
  if (shell.kind === "cmd") {
    return { cmd: [shell.executable, ...shell.args, '"' + command + '"'], verbatim: true };
  }
  return { cmd: [shell.executable, ...shell.args, command], verbatim: false };
}

/** Defaults and per-workstation custom patterns are combined when blocked-command enforcement is enabled. */
export function effectiveBlockedPatterns(configured: string[] | null | undefined): string[] {
  return [...DEFAULT_BLOCKED_COMMANDS, ...(configured ?? []).filter((p) => typeof p === "string" && p.trim() !== "")];
}

export interface ShellWord {
  /** After quote removal and shell escape removal (the POSIX reading). */
  value: string;
  /** With backslashes kept, so a Windows path is not mangled (the Windows reading). */
  raw: string;
}

export interface ShellSegment {
  words: ShellWord[];
  /** stdin comes from a pipe, a file or a heredoc, so the policy cannot read the program. */
  stdinRedirected: boolean;
}

export interface ShellScan {
  segments: ShellSegment[];
  /** Raw source text of every command substitution and every subshell group, in order. */
  nestedText: string[];
  /** Set when the text cannot be tokenised with confidence; the gate must refuse. */
  error: string | null;
}

/** A literal backtick. A named constant keeps the character out of the comparisons below. */
const BACKTICK = "\u0060";

/**
 * Reads a balanced "( ... )" group starting at the open paren: quote-aware and nesting-aware, so a
 * substitution that contains quotes or another substitution still ends at its own close paren.
 */
function readParenGroup(text: string, openIndex: number): { inner: string; end: number } | null {
  let depth = 0;
  let index = openIndex;
  while (index < text.length) {
    const ch = text[index];
    if (ch === "'") {
      const close = text.indexOf("'", index + 1);
      if (close === -1) return null;
      index = close + 1;
      continue;
    }
    if (ch === '"') {
      index += 1;
      let closed = false;
      while (index < text.length) {
        if (text[index] === "\\") {
          index += 2;
          continue;
        }
        if (text[index] === '"') {
          closed = true;
          index += 1;
          break;
        }
        index += 1;
      }
      if (!closed) return null;
      continue;
    }
    if (ch === BACKTICK) {
      const tick = readBacktick(text, index);
      if (tick === null) return null;
      index = tick.end;
      continue;
    }
    if (ch === "\\") {
      index += 2;
      continue;
    }
    if (ch === "(") {
      depth += 1;
      index += 1;
      continue;
    }
    if (ch === ")") {
      depth -= 1;
      if (depth === 0) return { inner: text.slice(openIndex + 1, index), end: index + 1 };
      index += 1;
      continue;
    }
    index += 1;
  }
  return null;
}

/**
 * Reads a balanced "{ ... }" group starting at the open brace: quote-aware and nesting-aware, so a
 * POSIX brace group or PowerShell scriptblock containing quotes, substitutions or nested braces
 * still ends at its own close brace (AUD-V15-H05).
 */
function readBraceGroup(text: string, openIndex: number): { inner: string; end: number } | null {
  let depth = 0;
  let index = openIndex;
  while (index < text.length) {
    const ch = text[index];
    if (ch === "'") {
      const close = text.indexOf("'", index + 1);
      if (close === -1) return null;
      index = close + 1;
      continue;
    }
    if (ch === '"') {
      index += 1;
      let closed = false;
      while (index < text.length) {
        if (text[index] === "\\") {
          index += 2;
          continue;
        }
        if (text[index] === '"') {
          closed = true;
          index += 1;
          break;
        }
        index += 1;
      }
      if (!closed) return null;
      continue;
    }
    if (ch === BACKTICK) {
      const tick = readBacktick(text, index);
      if (tick === null) return null;
      index = tick.end;
      continue;
    }
    if (ch === "\\") {
      index += 2;
      continue;
    }
    if (ch === "{") {
      depth += 1;
      index += 1;
      continue;
    }
    if (ch === "}") {
      depth -= 1;
      if (depth === 0) return { inner: text.slice(openIndex + 1, index), end: index + 1 };
      index += 1;
      continue;
    }
    index += 1;
  }
  return null;
}

/** POSIX pipeline negation and shell control-flow keywords that precede a command in the same segment. */
const SHELL_PREFIX_KEYWORDS = new Set([
  "!",
  "if",
  "then",
  "elif",
  "else",
  "do",
  "while",
  "until",
  "fi",
  "done",
  "coproc",
]);

/**
 * Distinguishes harmless brace literals ("{}", "src/{a,b}", "HEAD@{1}", "{1..10}") in argument
 * position from POSIX brace groups and PowerShell scriptblocks ("{ bash -c ...; }", "& { cmd /c ... }").
 */
function isBraceExpansionInner(inner: string, attached: boolean): boolean {
  if (attached) return !/[\s;|&$`'"()]/.test(inner);
  if (inner === "") return true;
  return /^[^{}\s;|&$`'"()]+$/.test(inner) && (inner.includes(",") || inner.includes(".."));
}

function readBacktick(text: string, openIndex: number): { inner: string; end: number } | null {
  let index = openIndex + 1;
  while (index < text.length) {
    if (text[index] === "\\") {
      index += 2;
      continue;
    }
    if (text[index] === BACKTICK) return { inner: text.slice(openIndex + 1, index), end: index + 1 };
    index += 1;
  }
  return null;
}

/** A double-quoted run: escapes only \ " $ and the backtick; substitutions stay active. */
function readDoubleQuoted(
  text: string,
  start: number,
  nestedText: string[],
): { value: string; raw: string; end: number } | null {
  let value = "";
  let raw = "";
  let index = start + 1;
  while (index < text.length) {
    const ch = text[index];
    if (ch === '"') return { value, raw, end: index + 1 };
    if (ch === "\\") {
      if (index + 1 >= text.length) return null;
      const next = text[index + 1];
      if (next === '"' || next === "\\" || next === "$" || next === BACKTICK) {
        value += next;
        raw += "\\" + next;
        index += 2;
        continue;
      }
      value += ch;
      raw += ch;
      index += 1;
      continue;
    }
    if (ch === "$" && text[index + 1] === "(") {
      const group = readParenGroup(text, index + 1);
      if (group === null) return null;
      nestedText.push(group.inner);
      const literal = text.slice(index, group.end);
      value += literal;
      raw += literal;
      index = group.end;
      continue;
    }
    if (ch === BACKTICK) {
      const tick = readBacktick(text, index);
      if (tick === null) return null;
      nestedText.push(tick.inner);
      const literal = text.slice(index, tick.end);
      value += literal;
      raw += literal;
      index = tick.end;
      continue;
    }
    value += ch;
    raw += ch;
    index += 1;
  }
  return null;
}

function skipSpaces(text: string, start: number): number {
  let index = start;
  while (index < text.length && (text[index] === " " || text[index] === "\t")) index += 1;
  return index;
}

/** Walks over one word without interpreting it: redirect targets and herestrings are discarded. */
function skipWord(text: string, start: number): number {
  let index = start;
  while (index < text.length) {
    const ch = text[index];
    if (ch === "'") {
      const close = text.indexOf("'", index + 1);
      if (close === -1) return text.length;
      index = close + 1;
      continue;
    }
    if (ch === '"') {
      index += 1;
      while (index < text.length && text[index] !== '"') index += text[index] === "\\" ? 2 : 1;
      index += 1;
      continue;
    }
    if (ch === "\\") {
      index += 2;
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") return index;
    if (ch === ";" || ch === "&" || ch === "|" || ch === ">" || ch === "<" || ch === "(" || ch === ")") return index;
    index += 1;
  }
  return index;
}

/** The delimiter of a heredoc, with its quotes removed: <<'EOF' ends at a line reading EOF. */
function readDelimiterWord(text: string, start: number): { value: string; end: number } | null {
  let value = "";
  let index = start;
  while (index < text.length) {
    const ch = text[index];
    if (ch === "'" || ch === '"') {
      const close = text.indexOf(ch, index + 1);
      if (close === -1) return null;
      value += text.slice(index + 1, close);
      index = close + 1;
      continue;
    }
    if (ch === "\\") {
      value += text[index + 1] ?? "";
      index += 2;
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") break;
    if (ch === ";" || ch === "&" || ch === "|" || ch === ">" || ch === "<") break;
    value += ch;
    index += 1;
  }
  return { value, end: index };
}

/**
 * Collects the substitutions inside a word the tokeniser discards (a redirect target, a herestring).
 * The word itself is data, but "$(shutdown)" in it is still a command, so it must not be skipped.
 */
function collectNestedInRange(text: string, from: number, to: number, nestedText: string[]): string | null {
  let index = from;
  while (index < to) {
    const ch = text[index];
    if (ch === "\\") {
      index += 2;
      continue;
    }
    if (ch === "'") {
      const close = text.indexOf("'", index + 1);
      index = close === -1 ? to : close + 1;
      continue;
    }
    if (ch === "$" && text[index + 1] === "(") {
      const group = readParenGroup(text, index + 1);
      if (group === null) return "unterminated command substitution";
      nestedText.push(group.inner);
      index = group.end;
      continue;
    }
    if (ch === BACKTICK) {
      const tick = readBacktick(text, index);
      if (tick === null) return "unterminated command substitution";
      nestedText.push(tick.inner);
      index = tick.end;
      continue;
    }
    index += 1;
  }
  return null;
}

/** Skips a heredoc body: the body is data, never a command, so it is not tokenised. */
function skipHeredocBody(text: string, start: number, delimiter: string): number | null {
  let index = start;
  while (index <= text.length) {
    const newline = text.indexOf("\n", index);
    const lineEnd = newline === -1 ? text.length : newline;
    const line = text.slice(index, lineEnd).replace(/\r$/, "");
    if (line === delimiter || line.replace(/^\t+/, "") === delimiter) {
      return newline === -1 ? text.length : newline + 1;
    }
    if (newline === -1) return null;
    index = newline + 1;
  }
  return null;
}

/**
 * One pass, no shell execution, no environment access (AUD-H03). Quotes, escapes, substitutions,
 * subshell groups, redirects and heredocs are recognised so the checks below see words, not text;
 * anything that cannot be tokenised with confidence comes back as an error and the gate refuses.
 */
export function scanShell(command: string): ShellScan {
  const segments: ShellSegment[] = [];
  const nestedText: string[] = [];
  const fail = (error: string): ShellScan => ({ segments, nestedText, error });
  if (typeof command !== "string" || command.trim() === "") return { segments, nestedText, error: null };
  if (command.includes("\0")) return fail("command contains a NUL byte");

  // A backslash-newline joins two lines: "rm \" + newline + " -rf /" is one command, not two.
  const text = command.replace(/\\\r?\n/g, "");

  let segment: ShellSegment = { words: [], stdinRedirected: false };
  let value = "";
  let raw = "";
  let inWord = false;
  const heredocs: string[] = [];

  const begin = (): void => {
    if (inWord) return;
    inWord = true;
    value = "";
    raw = "";
  };
  const endWord = (): void => {
    if (!inWord) return;
    segment.words.push({ value, raw });
    inWord = false;
    value = "";
    raw = "";
  };
  const flush = (nextStdin: boolean): void => {
    endWord();
    if (segment.words.length > 0 || segment.stdinRedirected) segments.push(segment);
    segment = { words: [], stdinRedirected: nextStdin };
  };
  const append = (chars: string, rawChars: string): void => {
    begin();
    value += chars;
    raw += rawChars;
  };

  let index = 0;
  while (index < text.length) {
    const ch = text[index];

    if (ch === "'") {
      // Everything up to the next single quote is literal: no escapes, no substitution, no separator.
      const close = text.indexOf("'", index + 1);
      if (close === -1) return fail("unterminated single quote");
      const literal = text.slice(index + 1, close);
      append(literal, literal);
      index = close + 1;
      continue;
    }

    if (ch === '"') {
      const quoted = readDoubleQuoted(text, index, nestedText);
      if (quoted === null) return fail("unterminated double quote");
      append(quoted.value, quoted.raw);
      index = quoted.end;
      continue;
    }

    if (ch === "\\") {
      if (index + 1 >= text.length) return fail("trailing line continuation");
      append(text[index + 1], ch + text[index + 1]);
      index += 2;
      continue;
    }

    if (ch === "$" && text[index + 1] === "(") {
      const group = readParenGroup(text, index + 1);
      if (group === null) return fail("unterminated command substitution");
      nestedText.push(group.inner);
      const literal = text.slice(index, group.end);
      append(literal, literal);
      index = group.end;
      continue;
    }

    if (ch === "$" && text[index + 1] === "{") {
      // Parameter expansion "${VAR:-default}" stays one word, while nested substitutions inside it
      // are still extracted so "$(rm -rf /)" cannot hide inside a default value.
      const group = readBraceGroup(text, index + 1);
      if (group === null) return fail("unterminated parameter expansion");
      const error = collectNestedInRange(text, index + 2, group.end - 1, nestedText);
      if (error !== null) return fail(error);
      const literal = text.slice(index, group.end);
      append(literal, literal);
      index = group.end;
      continue;
    }

    if (ch === BACKTICK) {
      const tick = readBacktick(text, index);
      if (tick === null) return fail("unterminated command substitution");
      nestedText.push(tick.inner);
      const literal = text.slice(index, tick.end);
      append(literal, literal);
      index = tick.end;
      continue;
    }

    if (ch === "(") {
      // A subshell group is a nested shell: its text is re-parsed and the group separates the outer
      // command, so "(rm -rf /)" reaches the same checks as a standalone line.
      const group = readParenGroup(text, index);
      if (group === null) return fail("unterminated subshell group");
      nestedText.push(group.inner);
      flush(false);
      index = group.end;
      continue;
    }

    if (ch === ")") return fail("unbalanced close parenthesis");

    if (ch === "{") {
      // POSIX brace groups ("{ bash -c '...'; }") and PowerShell scriptblocks ("& { cmd /c ... }",
      // "ForEach-Object { ... }") hold runnable code; only empty "{}" and simple brace expansions
      // in argument position remain ordinary words (AUD-V15-H05).
      const group = readBraceGroup(text, index);
      if (group === null) return fail("unterminated brace group");
      const atCommandPosition = !inWord && segment.words.every((w) => SHELL_PREFIX_KEYWORDS.has(w.value));
      if (!atCommandPosition && isBraceExpansionInner(group.inner, inWord)) {
        const literal = text.slice(index, group.end);
        append(literal, literal);
        index = group.end;
        continue;
      }
      nestedText.push(group.inner);
      if (atCommandPosition) {
        flush(false);
      } else {
        endWord();
      }
      index = group.end;
      continue;
    }

    if (ch === "}") return fail("unbalanced close brace");

    if (ch === " " || ch === "\t") {
      endWord();
      index += 1;
      continue;
    }

    if (ch === "\n" || ch === "\r") {
      flush(false);
      index += ch === "\r" && text[index + 1] === "\n" ? 2 : 1;
      for (const delimiter of heredocs) {
        const body = skipHeredocBody(text, index, delimiter);
        if (body === null) return fail("unterminated heredoc");
        index = body;
      }
      heredocs.length = 0;
      continue;
    }

    if (ch === ";") {
      flush(false);
      index += 1;
      continue;
    }

    if (ch === "&") {
      if (text[index + 1] === "&") {
        flush(false);
        index += 2;
        continue;
      }
      if (text[index + 1] === ">") {
        // Bash "&> target" / "&>> target" redirects stdout and stderr.
        endWord();
        index += text[index + 2] === ">" ? 3 : 2;
        const target = skipSpaces(text, index);
        const targetEnd = skipWord(text, target);
        const error = collectNestedInRange(text, target, targetEnd, nestedText);
        if (error !== null) return fail(error);
        index = targetEnd;
        continue;
      }
      const atCommandPosition = !inWord && segment.words.every((w) => SHELL_PREFIX_KEYWORDS.has(w.value));
      if (atCommandPosition) {
        // Single "&" at command position is PowerShell's call operator, never a POSIX/CMD separator
        // (AUD-V15-H05). "& (expr)" resolves the verb dynamically and must fail closed; "& { ... }"
        // executes a scriptblock that must be inspected; "& 'Start-Process'" unwraps to the verb.
        const after = skipSpaces(text, index + 1);
        if (text[after] === "(") {
          return fail("dynamic PowerShell call operator expression cannot be inspected");
        }
        if (text[after] === "{") {
          const group = readBraceGroup(text, after);
          if (group === null) return fail("unterminated brace group");
          nestedText.push(group.inner);
          flush(false);
          index = group.end;
          continue;
        }
        index = after;
        continue;
      }
      flush(false);
      index += 1;
      continue;
    }

    if (ch === "." && !inWord && segment.words.every((w) => SHELL_PREFIX_KEYWORDS.has(w.value))) {
      // PowerShell's dot-sourcing operator ". (expr)" / ". { ... }" behaves like "&"; ordinary
      // paths ("./script.sh", "../run.sh") and POSIX ". ./env.sh" are unaffected.
      const next = text[index + 1];
      if (next === " " || next === "\t" || next === "(" || next === "{") {
        const after = skipSpaces(text, index + 1);
        if (text[after] === "(") {
          return fail("dynamic PowerShell call operator expression cannot be inspected");
        }
        if (text[after] === "{") {
          const group = readBraceGroup(text, after);
          if (group === null) return fail("unterminated brace group");
          nestedText.push(group.inner);
          flush(false);
          index = group.end;
          continue;
        }
      }
    }

    if (ch === "|") {
      // A pipe, and "||" with it, feeds the next segment's stdin.
      flush(true);
      index += text[index + 1] === "|" ? 2 : 1;
      continue;
    }

    if (ch === ">") {
      // "2>": the descriptor belongs to the redirect, not to the command.
      if (inWord && /^\d+$/.test(value)) {
        inWord = false;
        value = "";
        raw = "";
      } else {
        endWord();
      }
      index += text[index + 1] === ">" ? 2 : 1;
      if (text[index] === "&") {
        index += 1;
        while (index < text.length && /[0-9A-Za-z-]/.test(text[index])) index += 1;
      } else {
        const target = skipSpaces(text, index);
        const targetEnd = skipWord(text, target);
        const error = collectNestedInRange(text, target, targetEnd, nestedText);
        if (error !== null) return fail(error);
        index = targetEnd;
      }
      continue;
    }

    if (ch === "<") {
      if (text.startsWith("<<<", index)) {
        segment.stdinRedirected = true;
        const herestring = skipSpaces(text, index + 3);
        const herestringEnd = skipWord(text, herestring);
        const error = collectNestedInRange(text, herestring, herestringEnd, nestedText);
        if (error !== null) return fail(error);
        index = herestringEnd;
        continue;
      }
      if (text.startsWith("<<", index)) {
        let cursor = index + 2;
        if (text[cursor] === "-") cursor += 1;
        const delimiter = readDelimiterWord(text, skipSpaces(text, cursor));
        if (delimiter === null || delimiter.value === "") return fail("unterminated heredoc");
        heredocs.push(delimiter.value);
        segment.stdinRedirected = true;
        index = delimiter.end;
        continue;
      }
      segment.stdinRedirected = true;
      endWord();
      const source = skipSpaces(text, index + 1);
      const sourceEnd = skipWord(text, source);
      const error = collectNestedInRange(text, source, sourceEnd, nestedText);
      if (error !== null) return fail(error);
      index = sourceEnd;
      continue;
    }

    append(ch, ch);
    index += 1;
  }
  flush(false);
  // A heredoc header with no terminator means the input was truncated: refuse rather than guess.
  if (heredocs.length > 0) return fail("unterminated heredoc");
  return { segments, nestedText, error: null };
}

/** Both readings of a verb, never a guess: the gate must not have to know which shell will run it. */
function verbCandidates(word: ShellWord): string[] {
  const out = new Set<string>();
  const add = (text: string): void => {
    const base = text.split("/").pop() ?? text;
    const name = base.toLowerCase().replace(/\.(exe|cmd|bat|ps1)$/, "");
    if (name !== "") out.add(name);
  };
  add(word.value.replace(/\\/g, "/"));
  if (word.raw !== word.value) {
    for (const part of word.raw.split(/[\\/]+/)) add(part);
  }
  return [...out];
}

const POSIX_SHELL_VERBS = new Set(["sh", "bash", "zsh", "dash", "ksh", "ash", "hush"]);
const SHELL_VERBS = new Set(["cmd", ...POSIX_SHELL_VERBS]);
/**
 * A wrapper runs its own argument as the command, so the verb the gate has to judge is the word
 * behind it — never the wrapper's name. Stripped iteratively, because wrappers nest.
 */
const WRAPPER_VERBS = new Set([
  "env",
  "sudo",
  "doas",
  "nohup",
  "time",
  "nice",
  "ionice",
  "chrt",
  "stdbuf",
  "setsid",
  "timeout",
  "xargs",
  "command",
  "builtin",
  "exec",
]);
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;
/** A wrapper's own operand: a timeout duration, a priority, a file descriptor. Never a verb. */
const WRAPPER_NUMBER = /^\d+(?:[.,]\d+)?[a-z]{0,2}$/;
const MAX_NESTING = 3;
const INFO_FLAGS = new Set(["-v", "-V", "--version", "-h", "--help", "-?"]);
/** Python's "-v" enables verbose mode and opens a REPL; "-V" is the version flag. */
const PYTHON_INFO_FLAGS = new Set(["-V", "--version", "-h", "--help"]);
/** POSIX shells treat "-v" and "-h" as shell options that still read stdin. */
const SHELL_INFO_FLAGS = new Set(["--version", "--help"]);

/** R-A: shells. An inline switch carries a command string; a bare shell reads it from stdin. */
const SHELL_VALUE_OPTIONS = new Set(["-o", "-O", "--rcfile", "--init-file"]);

/** R-B: interpreters. Inline-code switches count only inside the leading option run unless an unknown flag precedes them. */
interface InterpreterRule {
  inline: (option: string) => boolean;
  interactive?: (option: string) => boolean;
  /** Option that supplies the execution target (e.g. Python "-m <module>"). */
  targetOption?: (option: string) => "next" | "attached" | null;
  /** Option that selects a non-stdin execution mode (e.g. PHP "-S <addr:port>") while keeping flag scanning active. */
  serverOption?: (option: string) => "next" | "attached" | null;
  /** Known boolean flags that do not consume the following argument (AUD-V20-H05). */
  knownBoolFlag?: (option: string) => boolean;
  value: ReadonlySet<string>;
  infoFlags?: ReadonlySet<string>;
}

function isLongSwitch(option: string, name: string): boolean {
  return option === name || option.startsWith(name + "=");
}

/**
 * True when an operand names stdin (literal "-" or an OS stdin pseudo-file such as /dev/stdin,
 * /dev/fd/0, /proc/self/fd/0, /proc/thread-self/fd/0, or Windows CONIN$) (AUD-V20-H05).
 */
function isStdinOperand(value: string): boolean {
  if (value === "-") return true;
  const normalized = value.replace(/\\/g, "/").replace(/\/+/g, "/").replace(/\/\.\//g, "/");
  const lower = normalized.toLowerCase();
  if (
    lower === "/dev/stdin" ||
    lower === "/dev/fd/0" ||
    /^\/proc\/(?:self|thread-self|\d+)\/fd\/0$/.test(lower)
  ) {
    return true;
  }
  if (/^(?:\/(?:[?.]\/)?)?conin\$$/i.test(lower)) {
    return true;
  }
  return false;
}

/**
 * An attached inline switch carries the code in the same word: "python -cpass" is "python -c pass",
 * "node -e1" is "node -e 1". The separate-argument rule has to apply to the attached spelling too.
 */
function isAttachedInlineSwitch(option: string, switches: string): boolean {
  return option.length > 2 && option.startsWith("-") && !option.startsWith("--") && switches.includes(option[1]);
}

const NODE_BOOL_FLAGS = new Set([
  "-v",
  "--version",
  "-h",
  "--help",
  "--no-warnings",
  "--trace-warnings",
  "--trace-deprecation",
  "--no-deprecation",
  "--throw-deprecation",
  "--watch",
  "--test",
  "--experimental-strip-types",
  "--experimental-transform-types",
  "--enable-source-maps",
  "--preserve-symlinks",
  "--preserve-symlinks-main",
  "--no-addons",
  "--expose-gc",
  "--inspect",
  "--inspect-brk",
  "--check",
  "-c",
]);

const BUN_BOOL_FLAGS = new Set([
  "-v",
  "--version",
  "-h",
  "--help",
  "-b",
  "--bun",
  "--smol",
  "--hot",
  "--watch",
  "--no-clear-screen",
  "--prefer-offline",
  "--prefer-latest",
  "--silent",
  "--no-install",
]);

const PYTHON_RULE: InterpreterRule = {
  inline: (option) => isLongSwitch(option, "--command") || /^-[bBdEiIOPqRsStuvx3]*c/.test(option),
  interactive: (option) => /^-[bBdEOIPqRsStuvx3]*i/.test(option),
  targetOption: (option) => (option === "-m" ? "next" : option.startsWith("-m") && option.length > 2 ? "attached" : null),
  knownBoolFlag: (option) => /^-[bBdEOPqRsStuvVx3]+$/.test(option) || PYTHON_INFO_FLAGS.has(option),
  value: new Set(["-W", "-X", "--check-hash-based-pycs"]),
  infoFlags: PYTHON_INFO_FLAGS,
};
const NODE_RULE: InterpreterRule = {
  inline: (option) =>
    option === "-e" ||
    option === "-p" ||
    isLongSwitch(option, "--eval") ||
    isLongSwitch(option, "--print") ||
    (!option.startsWith("--") && !/^-[rC]/.test(option) && /^-[a-z]*[ep]/.test(option)) ||
    isAttachedInlineSwitch(option, "ep"),
  interactive: (option) =>
    option === "-i" || isLongSwitch(option, "--interactive") || (!option.startsWith("--") && /^-[a-z]*i$/.test(option)),
  knownBoolFlag: (option) => NODE_BOOL_FLAGS.has(option),
  value: new Set([
    "-r",
    "--require",
    "--loader",
    "--import",
    "--input-type",
    "--conditions",
    "-C",
    "--env-file",
    "--env-file-if-exists",
    "--inspect-port",
    "--max-old-space-size",
    "--title",
    "--cpu-prof-dir",
    "--cpu-prof-name",
    "--heap-prof-dir",
    "--heap-prof-name",
    "--diagnostic-dir",
    "--redirect-warnings",
    "--dns-result-order",
    "--openssl-config",
    "--tls-cipher-list",
    "--icu-data-dir",
    "--watch-path",
    "--test-name-pattern",
    "--test-reporter",
    "--test-reporter-destination",
  ]),
};
const BUN_RULE: InterpreterRule = {
  inline: (option) =>
    option === "-e" ||
    option === "-p" ||
    isLongSwitch(option, "--eval") ||
    isLongSwitch(option, "--print") ||
    (!option.startsWith("--") && !/^-[rcd]/.test(option) && /^-[a-z]*[ep]/.test(option)) ||
    isAttachedInlineSwitch(option, "ep"),
  knownBoolFlag: (option) => BUN_BOOL_FLAGS.has(option),
  value: new Set([
    "-r",
    "--preload",
    "-c",
    "--config",
    "--cwd",
    "--env-file",
    "-d",
    "--define",
    "--conditions",
    "--loader",
    "--external",
    "--tsconfig-override",
    "--port",
    "--inspect",
    "--inspect-wait",
    "--inspect-brk",
    "--main-fields",
    "--extension-order",
    "--jsx-factory",
    "--jsx-fragment",
    "--jsx-import-source",
    "--jsx-runtime",
  ]),
};
const DENO_RULE: InterpreterRule = {
  inline: (option) => isLongSwitch(option, "--eval") || isLongSwitch(option, "--print"),
  value: new Set(["-c", "--config", "--import-map", "--lock", "--env-file", "--location", "--seed", "--v8-flags", "--log-level", "-L"]),
};
const PERL_RULE: InterpreterRule = {
  inline: (option) =>
    option === "-e" ||
    option === "-E" ||
    isLongSwitch(option, "--eval") ||
    (!option.startsWith("--") && !/^-[IMmFCDd]/.test(option) && /^-[a-zA-Z0-7]*[eE]/.test(option)) ||
    isAttachedInlineSwitch(option, "eE"),
  value: new Set(["-I", "-M", "-m", "-x", "-0", "-F"]),
};
const RUBY_RULE: InterpreterRule = {
  inline: (option) =>
    option === "-e" ||
    isLongSwitch(option, "--eval") ||
    (!option.startsWith("--") && !/^-[IrCKEx]/.test(option) && /^-[a-zA-Z]*e/.test(option)) ||
    isAttachedInlineSwitch(option, "e"),
  value: new Set(["-I", "-r", "-C", "-E", "-F", "-K", "-x", "--encoding", "--external-encoding", "--internal-encoding"]),
};
const PHP_RULE: InterpreterRule = {
  inline: (option) =>
    option === "-r" ||
    isLongSwitch(option, "--run") ||
    isLongSwitch(option, "--eval") ||
    option === "-B" ||
    isLongSwitch(option, "--process-begin") ||
    option === "-R" ||
    isLongSwitch(option, "--process-code") ||
    option === "-F" ||
    isLongSwitch(option, "--process-file") ||
    option === "-E" ||
    isLongSwitch(option, "--process-end") ||
    isAttachedInlineSwitch(option, "rBRE"),
  interactive: (option) => option === "-a" || isLongSwitch(option, "--interactive"),
  serverOption: (option) => (option === "-S" ? "next" : option.startsWith("-S") && option.length > 2 ? "attached" : null),
  value: new Set(["-c", "-d", "-z", "-t", "-f"]),
};

const INTERPRETER_RULES = new Map<string, InterpreterRule>([
  ["python", PYTHON_RULE],
  ["python2", PYTHON_RULE],
  ["python3", PYTHON_RULE],
  ["py", PYTHON_RULE],
  ["node", NODE_RULE],
  ["nodejs", NODE_RULE],
  ["bun", BUN_RULE],
  ["deno", DENO_RULE],
  ["perl", PERL_RULE],
  ["ruby", RUBY_RULE],
  ["php", PHP_RULE],
]);

/**
 * R-C: PowerShell accepts any unambiguous prefix of a parameter name, slash prefixes and Unicode
 * dashes, and executes positional arguments as -Command rather than -File (AUD-V15-H05). Deny by
 * default and allow only these explicit ASCII spellings with an explicit -File / -f target or info
 * query.
 */
const POWERSHELL_INFO_FLAGS = new Set(["-v", "-version", "--version", "-h", "-help", "--help", "-?"]);
const POWERSHELL_FLAGS = new Set(["-noprofile", "-noninteractive", "-nologo", ...POWERSHELL_INFO_FLAGS]);
const POWERSHELL_VALUE_OPTIONS = new Set([
  "-executionpolicy",
  "-ep",
  "-windowstyle",
  "-w",
  "-workingdirectory",
  "-wd",
]);
const POWERSHELL_FILE_OPTIONS = new Set(["-file", "-f"]);
const UNICODE_DASH = /^[\u2010-\u2015\u2212\uFE63\uFF0D]/;

/** R-D: delete verbs. PowerShell aliases del/erase/rd/rmdir/ri all map to Remove-Item. */
const DELETE_VERBS = new Set(["rm", "rmdir", "rd", "del", "erase", "remove-item", "ri"]);
const CMD_DELETE_VERBS = new Set(["del", "erase", "rd", "rmdir"]);
/**
 * R-F: verbs that launch another process or job whose payload is invisible to the policy
 * (AUD-NEW-L04, AUD-V15-H05).
 */
const SPAWN_VERBS = new Set([
  "start-process",
  "saps",
  "invoke-command",
  "icm",
  "start",
  "invoke-item",
  "ii",
  "invoke-cimmethod",
  "invoke-wmimethod",
  "iwmi",
  "start-job",
  "sajb",
]);
/** Verbs that evaluate arbitrary dynamic code strings at run time (AUD-V15-H05). */
const EVAL_VERBS = new Set(["eval", "iex", "invoke-expression"]);
/** Verbs whose arguments carry an embedded subcommand that must be unwrapped and inspected. */
const SUBCOMMAND_VERBS = new Set(["wsl", "busybox", "find"]);

const FLAG = /^(?:--?|[\u2010-\u2015\u2212\uFE63\uFF0D])[a-z-]+$/i;

/** A filesystem root, however the shell spells it: / ~ * /* C: C:\ C:/ C:\* C:\*.* */
function isRoot(target: string): boolean {
  return (
    target === "/" ||
    target === "~" ||
    target === "~/*" ||
    target === "*" ||
    /^\/+\*?$/.test(target) ||
    /^[A-Za-z]:[\\/]?$/.test(target) ||
    /^[A-Za-z]:[\\/]\*(?:\.\*)?$/.test(target)
  );
}

/**
 * Both readings, like the verb: a backslash is an escape in a POSIX shell and a separator in a
 * Windows path, so "rm -rf C:\*" is a root wipe in one of them and the gate must not guess.
 */
function isRootTarget(word: ShellWord): boolean {
  return isRoot(word.value) || isRoot(word.raw);
}

/**
 * The .NET type whose Start method spawns a process. PowerShell auto-imports the System namespace,
 * so both [System.Diagnostics.Process] and [Diagnostics.Process] resolve to it.
 */
const PROCESS_TYPE = "diagnostics.process";

function namesProcessType(word: ShellWord): boolean {
  return word.value.toLowerCase().includes(PROCESS_TYPE) || word.raw.toLowerCase().includes(PROCESS_TYPE);
}

function isDynamicWord(word: ShellWord): boolean {
  return word.value.includes("$") || word.value.includes("%") || word.value.includes(BACKTICK);
}

function isRecursiveForce(words: ShellWord[], candidates: string[]): boolean {
  const flags = words
    .filter((word) => FLAG.test(word.value))
    .map((word) => word.value.replace(UNICODE_DASH, "-").toLowerCase());
  const recursive = flags.some((flag) => flag === "--recursive" || /^-[a-z]*r/.test(flag));
  const force = flags.some((flag) => flag === "--force" || /^-[a-z]*f/.test(flag));
  if (recursive && force) return true;
  if (candidates.some((name) => CMD_DELETE_VERBS.has(name))) {
    const slashFlags = words.map((word) => word.value.toLowerCase()).filter((v) => /^\/[a-z]+$/.test(v));
    if (slashFlags.includes("/s") && (slashFlags.includes("/f") || slashFlags.includes("/q"))) return true;
  }
  return false;
}

function inlineCodeRefusal(verb: string, option: string): Error {
  return new Error(
    'command refused: "' + verb + " " + option + '" runs code the blocked-command policy cannot inspect; put it in a script file and run that instead',
  );
}

function stdinRefusal(verb: string): Error {
  return new Error(
    'command refused: "' + verb + '" reads the program from stdin, which the blocked-command policy cannot inspect; run a script file instead',
  );
}

/** R-A (Windows cmd.exe): skip leading slash options before /c or /k so "cmd /d /c ..." still inspects the payload. */
function checkCmdVerb(verb: string, rest: ShellWord[], depth: number, visit?: (nested: string) => void): void {
  const options: string[] = [];
  for (let index = 0; index < rest.length; index += 1) {
    const option = rest[index].value;
    if (/^\/[ck]/i.test(option)) {
      const keepOpen = option[1].toLowerCase() === "k";
      const attached = option.length > 2 ? option.slice(2) : "";
      const tailWords = rest.slice(index + 1);
      if (attached !== "") {
        if (tailWords.length === 0) {
          visit?.(attached.trim());
          inspect(attached, depth + 1, visit);
        } else {
          const combined: ShellWord[] = [{ value: attached, raw: attached }, ...tailWords];
          const joined = combined.map((w) => w.raw).join(" ").trim();
          visit?.(joined);
          inspectSegment({ words: combined, stdinRedirected: false }, depth + 1, visit);
          if (joined.includes("^")) {
            const deescaped = deescapeCmdCarets(joined);
            if (deescaped !== joined) {
              visit?.(deescaped);
              inspect(deescaped, depth + 1, visit);
            }
          }
          if (/[\s;|&$`'"(){}]/.test(attached)) inspect(attached, depth + 1, visit);
        }
      } else if (tailWords.length === 0) {
        throw stdinRefusal(verb);
      } else if (tailWords.length === 1) {
        const payload = tailWords[0].value;
        if (payload.trim() === "") throw stdinRefusal(verb);
        visit?.(payload.trim());
        inspect(payload, depth + 1, visit);
      } else {
        const joined = tailWords.map((w) => w.raw).join(" ").trim();
        visit?.(joined);
        inspectSegment({ words: tailWords, stdinRedirected: false }, depth + 1, visit);
        if (joined.includes("^")) {
          const deescaped = deescapeCmdCarets(joined);
          if (deescaped !== joined) {
            visit?.(deescaped);
            inspect(deescaped, depth + 1, visit);
          }
        }
        const first = tailWords[0].value;
        if (
          /[;|&$`'"(){}]/.test(first) ||
          /\s-/.test(first) ||
          (/\s/.test(first) && !/^(?:[A-Za-z]:[\\/]|[\\/])/.test(first))
        ) {
          inspect(first, depth + 1, visit);
        }
      }
      if (keepOpen) throw stdinRefusal(verb);
      return;
    }
    if (option.startsWith("/")) {
      options.push(option.toLowerCase());
      continue;
    }
    // Non-switch operand without /c: cmd.exe ignores it and starts an interactive stdin shell.
    throw stdinRefusal(verb);
  }
  if (options.length > 0 && options.every((option) => option === "/?")) return;
  throw stdinRefusal(verb);
}

/** R-A (POSIX shells). Left to right, stopping at the script operand: flags after it belong to the script. */
function checkPosixShellVerb(verb: string, rest: ShellWord[], depth: number, visit?: (nested: string) => void): void {
  let index = 0;
  let hasInline = false;
  let inlinePayload: string | null = null;
  let script: ShellWord | null = null;
  const options: string[] = [];
  for (; index < rest.length; index += 1) {
    const option = rest[index].value;
    if (option === "--") {
      script = rest[index + 1] ?? null;
      break;
    }
    if (option === "--command") {
      hasInline = true;
      inlinePayload = rest[index + 1]?.value ?? null;
      break;
    }
    if (option.startsWith("--command=")) {
      hasInline = true;
      inlinePayload = option.slice("--command=".length);
      break;
    }
    if (/^-[A-Za-z]*c[A-Za-z]*$/.test(option)) {
      hasInline = true;
      inlinePayload = rest[index + 1]?.value ?? null;
      break;
    }
    // POSIX -s explicitly reads commands from stdin even when operands follow (they become $1..).
    if (/^-[A-Za-z]*s[A-Za-z]*$/.test(option)) {
      throw stdinRefusal(verb);
    }
    if ((option.startsWith("-") && option !== "-") || /^\+[A-Za-z]+$/.test(option)) {
      options.push(option);
      if (SHELL_VALUE_OPTIONS.has(option) || /^[-+][A-Za-z]*[oO]$/.test(option)) index += 1;
      continue;
    }
    script = rest[index];
    break;
  }
  if (hasInline) {
    if (inlinePayload === null || inlinePayload === "") throw stdinRefusal(verb);
    visit?.(inlinePayload.trim());
    inspect(inlinePayload, depth + 1, visit);
    return;
  }
  if (script !== null) {
    if (isStdinOperand(script.value) || isStdinOperand(script.raw)) throw stdinRefusal(verb);
    return;
  }
  // Every option is an info flag: "bash --version" is answerable without reading a program.
  if (options.length > 0 && options.every((option) => SHELL_INFO_FLAGS.has(option))) return;
  throw stdinRefusal(verb);
}

/** R-C (PowerShell). Require explicit allowlisted ASCII flags and an explicit -File / -f target (or info flag). */
function checkPowerShellVerb(verb: string, rest: ShellWord[]): void {
  const options: string[] = [];
  for (let index = 0; index < rest.length; index += 1) {
    const rawOption = rest[index].value;
    const option = rawOption.toLowerCase();
    if (UNICODE_DASH.test(rawOption) || rawOption.startsWith("/")) {
      throw new Error(
        'command refused: "' +
          verb +
          " " +
          rawOption +
          '" is not an allowlisted PowerShell switch; PowerShell accepts slash and Unicode-dash parameter prefixes that the blocked-command policy cannot enumerate',
      );
    }
    if (!option.startsWith("-")) {
      // PowerShell runs positional arguments as -Command, not -File (AUD-V15-H05).
      throw new Error(
        'command refused: "' +
          verb +
          " " +
          rawOption +
          '" passes a positional command string to PowerShell; pass an explicit -File <script.ps1> instead',
      );
    }
    if (POWERSHELL_FILE_OPTIONS.has(option)) {
      const targetWord = rest[index + 1];
      const target = targetWord?.value;
      if (target === undefined || target === "" || isStdinOperand(target) || isStdinOperand(targetWord.raw)) {
        throw stdinRefusal(verb);
      }
      // Everything after -File <script> belongs to the script, not to PowerShell.
      return;
    }
    if (POWERSHELL_VALUE_OPTIONS.has(option)) {
      if (index + 1 >= rest.length) throw stdinRefusal(verb);
      options.push(option);
      index += 1;
      continue;
    }
    if (POWERSHELL_FLAGS.has(option)) {
      options.push(option);
      continue;
    }
    throw new Error(
      'command refused: "' + verb + " " + rawOption + '" is not an allowlisted PowerShell switch; PowerShell accepts any unambiguous abbreviation of a parameter name, so the blocked-command policy cannot enumerate this',
    );
  }
  if (options.length > 0 && options.every((option) => POWERSHELL_INFO_FLAGS.has(option))) return;
  throw stdinRefusal(verb);
}

/**
 * R-B. Scans the leading option run, and continues scanning all arguments before "--" whenever an
 * unrecognized leading flag appeared so a value-taking flag unknown to this table (e.g.
 * `node --input-type module -e ...`, `bun --define A=1 -e ...`, or any future CLI switch) can never
 * mask an inline-eval switch or stdin pseudo-file operand behind its argument (AUD-V20-H05).
 */
function checkInterpreterVerb(verb: string, rest: ShellWord[], rule: InterpreterRule, stdinRedirected: boolean): void {
  let index = 0;
  let operand: string | null = null;
  let operandRaw: string | null = null;
  let hasNonStdinTarget = false;
  let afterUnknownFlag = false;
  let nonFlagCount = 0;
  const options: string[] = [];
  for (; index < rest.length; index += 1) {
    const word = rest[index];
    const option = word.value;
    if (option === "--") {
      const afterDash = rest[index + 1];
      if (operand === null) {
        operand = afterDash?.value ?? null;
        operandRaw = afterDash?.raw ?? null;
      } else if (afterDash && (isStdinOperand(afterDash.value) || isStdinOperand(afterDash.raw))) {
        throw stdinRefusal(verb);
      }
      break;
    }
    if (option.startsWith("-") && option.length > 1) {
      if (rule.inline(option)) throw inlineCodeRefusal(verb, option);
      if (rule.interactive?.(option)) throw stdinRefusal(verb);
      if (operand === null) {
        const targetKind = rule.targetOption?.(option) ?? null;
        if (targetKind === "next") {
          const targetWord = rest[index + 1];
          operand = targetWord?.value ?? null;
          operandRaw = targetWord?.raw ?? null;
          break;
        }
        if (targetKind === "attached") {
          operand = option.slice(2);
          operandRaw = word.raw.slice(2);
          break;
        }
        const serverKind = rule.serverOption?.(option) ?? null;
        if (serverKind !== null) {
          hasNonStdinTarget = true;
          options.push(option);
          if (serverKind === "next") index += 1;
          continue;
        }
        options.push(option);
        if (rule.value.has(option)) {
          index += 1;
          continue;
        }
        if (!option.includes("=") && !rule.knownBoolFlag?.(option)) {
          afterUnknownFlag = true;
        }
      }
      continue;
    }
    if (isStdinOperand(option) || isStdinOperand(word.raw)) throw stdinRefusal(verb);
    nonFlagCount += 1;
    if (operand === null) {
      operand = option;
      operandRaw = word.raw;
      if (verb === "deno" && operand === "eval") throw inlineCodeRefusal(verb, operand);
      if (verb === "deno" && operand === "repl") throw stdinRefusal(verb);
      if (verb === "deno" && operand === "run") {
        for (let k = index + 1; k < rest.length; k += 1) {
          if (rest[k].value === "--") {
            const after = rest[k + 1];
            if (after && (isStdinOperand(after.value) || isStdinOperand(after.raw))) throw stdinRefusal(verb);
            break;
          }
          if (isStdinOperand(rest[k].value) || isStdinOperand(rest[k].raw)) throw stdinRefusal(verb);
        }
      }
      if (!afterUnknownFlag) break;
    } else {
      if (verb === "deno" && option === "eval") throw inlineCodeRefusal(verb, option);
      if (verb === "deno" && option === "repl") throw stdinRefusal(verb);
    }
  }
  if (operand !== null && (isStdinOperand(operand) || (operandRaw !== null && isStdinOperand(operandRaw)))) {
    throw stdinRefusal(verb);
  }
  if (verb === "deno" && operand === "eval") throw inlineCodeRefusal(verb, operand);
  if (verb === "deno" && operand === "repl") throw stdinRefusal(verb);
  if (afterUnknownFlag && stdinRedirected && nonFlagCount <= 1 && !hasNonStdinTarget) {
    throw stdinRefusal(verb);
  }
  if (operand !== null || hasNonStdinTarget) return;
  const allowedInfo = rule.infoFlags ?? INFO_FLAGS;
  if (options.length > 0 && options.every((option) => allowedInfo.has(option))) return;
  // Always refuse when no script operand was given: procStart attaches a writable stdin pipe, so
  // "python3 -u", "node --no-warnings", "perl -w", "ruby -w", "bun --smol" open a REPL (AUD-V15-H05).
  throw stdinRefusal(verb);
}

const WSL_INFO_FLAGS = new Set([
  "-l",
  "--list",
  "-v",
  "--version",
  "--status",
  "-h",
  "--help",
  "--verbose",
  "-q",
  "--quiet",
  "--all",
  "--running",
  "--online",
]);
const WSL_VALUE_OPTIONS = new Set([
  "-d",
  "--distribution",
  "--distribution-id",
  "-u",
  "--user",
  "--cd",
  "--shell-type",
]);
const WSL_EXEC_OPTIONS = new Set(["-e", "--exec", "--"]);

function checkWslVerb(
  verb: string,
  rest: ShellWord[],
  stdinRedirected: boolean,
  depth: number,
  visit?: (nested: string) => void,
): void {
  const options: string[] = [];
  let sub: ShellWord[] | null = null;
  let explicitExec = false;
  for (let index = 0; index < rest.length; index += 1) {
    const option = rest[index].value;
    const lower = option.toLowerCase();
    if (WSL_EXEC_OPTIONS.has(lower)) {
      explicitExec = true;
      sub = rest.slice(index + 1);
      break;
    }
    if (lower.startsWith("--exec=")) {
      explicitExec = true;
      const head = option.slice("--exec=".length);
      sub = head === "" ? rest.slice(index + 1) : [{ value: head, raw: head }, ...rest.slice(index + 1)];
      break;
    }
    if (WSL_VALUE_OPTIONS.has(lower)) {
      options.push(lower);
      index += 1;
      continue;
    }
    if (
      lower.startsWith("--distribution=") ||
      lower.startsWith("--distribution-id=") ||
      lower.startsWith("--user=") ||
      lower.startsWith("--cd=") ||
      lower.startsWith("--shell-type=")
    ) {
      options.push(lower);
      continue;
    }
    if (option.startsWith("-") && option !== "-") {
      options.push(lower);
      continue;
    }
    sub = rest.slice(index);
    break;
  }
  if (sub !== null) {
    if (sub.length === 0) throw stdinRefusal(verb);
    if (!explicitExec && sub.length === 1 && /[\s;|&$`'"(){}]/.test(sub[0].value)) {
      visit?.(sub[0].value.trim());
      inspect(sub[0].value, depth + 1, visit);
      return;
    }
    visit?.(sub.map((w) => w.raw).join(" ").trim());
    inspectSegment({ words: sub, stdinRedirected }, depth + 1, visit);
    return;
  }
  if (options.length > 0 && options.every((option) => WSL_INFO_FLAGS.has(option))) return;
  throw stdinRefusal(verb);
}

const BUSYBOX_INFO_FLAGS = new Set(["-h", "--help", "--list", "--list-full", "--list-modules", "-v", "--version"]);

function checkBusyboxVerb(
  rest: ShellWord[],
  stdinRedirected: boolean,
  depth: number,
  visit?: (nested: string) => void,
): void {
  if (rest.length === 0) return;
  if (BUSYBOX_INFO_FLAGS.has(rest[0].value)) return;
  visit?.(rest.map((w) => w.raw).join(" "));
  inspectSegment({ words: rest, stdinRedirected }, depth + 1, visit);
}

const FIND_EXEC_FLAGS = new Set(["-exec", "-execdir", "-ok", "-okdir"]);
const FIND_VALUE_OPTIONS = new Set([
  "-name",
  "-iname",
  "-path",
  "-ipath",
  "-wholename",
  "-iwholename",
  "-regex",
  "-iregex",
  "-lname",
  "-ilname",
  "-printf",
]);

/** Inspects every -exec / -execdir / -ok / -okdir subcommand up to ";" or "{} +" (AUD-V15-H05). */
function checkFindVerb(rest: ShellWord[], depth: number, visit?: (nested: string) => void): void {
  for (let index = 0; index < rest.length; index += 1) {
    const flag = rest[index].value;
    if (FIND_VALUE_OPTIONS.has(flag)) {
      index += 1;
      continue;
    }
    if (!FIND_EXEC_FLAGS.has(flag)) continue;
    const start = index + 1;
    let end = start;
    while (end < rest.length) {
      const value = rest[end].value;
      if (value === ";") break;
      if (value === "+" && end > start && rest[end - 1].value === "{}") break;
      end += 1;
    }
    const sub = rest.slice(start, end);
    if (sub.length === 0) {
      throw new Error('command refused: "find ' + flag + '" has no command the blocked-command policy can inspect');
    }
    visit?.(sub.map((w) => w.raw).join(" "));
    inspectSegment({ words: sub, stdinRedirected: false }, depth + 1, visit);
    index = end;
  }
}

function checkVerb(
  verb: string,
  rest: ShellWord[],
  stdinRedirected: boolean,
  depth: number,
  visit?: (nested: string) => void,
): void {
  if (verb === "cmd") {
    checkCmdVerb(verb, rest, depth, visit);
    return;
  }
  if (POSIX_SHELL_VERBS.has(verb)) {
    checkPosixShellVerb(verb, rest, depth, visit);
    return;
  }
  if (verb === "pwsh" || verb === "powershell") {
    checkPowerShellVerb(verb, rest);
    return;
  }
  const rule = INTERPRETER_RULES.get(verb);
  if (rule) {
    checkInterpreterVerb(verb, rest, rule, stdinRedirected);
    return;
  }
  if (verb === "wsl") {
    checkWslVerb(verb, rest, stdinRedirected, depth, visit);
    return;
  }
  if (verb === "busybox") {
    checkBusyboxVerb(rest, stdinRedirected, depth, visit);
    return;
  }
  if (verb === "find") {
    checkFindVerb(rest, depth, visit);
  }
}

/** True when one reading of the word is a verb this gate has a rule for. */
function isPolicyVerb(word: ShellWord): boolean {
  return verbCandidates(word).some(
    (name) =>
      SHELL_VERBS.has(name) ||
      INTERPRETER_RULES.has(name) ||
      DELETE_VERBS.has(name) ||
      SPAWN_VERBS.has(name) ||
      EVAL_VERBS.has(name) ||
      SUBCOMMAND_VERBS.has(name) ||
      WRAPPER_VERBS.has(name) ||
      name === "pwsh" ||
      name === "powershell",
  );
}

/**
 * Strips every shell control-flow keyword ("!", "if", "then", ...), assignment, wrapper prefix and
 * wrapper option run, so the word that reaches the rules is the verb that will actually run.
 * Iterative, because wrappers and keywords nest ("if true; then ! nice -n 5 timeout 10 bash").
 *
 * A flag's value is skipped too, unless it is itself a verb this gate judges or dynamically
 * expanded: "env -i bash" must not lose "bash" to "-i". Only a wrapper-prefixed position is
 * stripped, so a later word is never promoted to verb — 'git commit -m "bash fixes"' keeps "git".
 */
function stripWrappers(words: ShellWord[]): ShellWord[] {
  let rest = words;
  for (;;) {
    const head: ShellWord | undefined = rest[0];
    if (head === undefined) return rest;
    if (SHELL_PREFIX_KEYWORDS.has(head.value) || ASSIGNMENT.test(head.raw)) {
      rest = rest.slice(1);
      continue;
    }
    const headCandidates = verbCandidates(head);
    if (!headCandidates.some((name) => WRAPPER_VERBS.has(name))) return rest;
    const isEnv = headCandidates.includes("env");
    rest = rest.slice(1);
    while (rest.length > 0) {
      const word = rest[0];
      if (ASSIGNMENT.test(word.raw) || WRAPPER_NUMBER.test(word.value)) {
        rest = rest.slice(1);
        continue;
      }
      if (word.value === "--") {
        rest = rest.slice(1);
        break;
      }
      if (!word.value.startsWith("-") || word.value === "-") break;
      if (
        isEnv &&
        (word.value === "-S" || isLongSwitch(word.value, "--split-string") || /^-[i0v]*S/.test(word.value))
      ) {
        // GNU env -S parses its own escape/expansion syntax (\_, ${VAR}, \c) before exec (AUD-V15-H05).
        throw new Error(
          'command refused: "env ' + word.value + '" splits and expands a command string the blocked-command policy cannot inspect; pass arguments directly instead',
        );
      }
      rest = rest.slice(1);
      const value: ShellWord | undefined = rest[0];
      if (value !== undefined && !value.value.startsWith("-") && !isPolicyVerb(value) && !isDynamicWord(value)) {
        rest = rest.slice(1);
      }
    }
  }
}

function inspectSegment(segment: ShellSegment, depth: number, visit?: (nested: string) => void): void {
  if (depth > MAX_NESTING) {
    throw new Error(
      "command refused: nesting is deeper than " + MAX_NESTING + " levels, so the blocked-command policy cannot inspect it",
    );
  }
  const words = stripWrappers(segment.words);
  if (words.length === 0) return;
  // When a prefix keyword ("!", "then", "do") or wrapper ("nice", "timeout", "FOO=1") was stripped,
  // re-run the pattern visitor on the unwrapped command so command-position patterns still match.
  if (words.length < segment.words.length) {
    visit?.(words.map((w) => w.raw).join(" ").trim());
  }

  // PowerShell dot-sourcing of a policy verb (". 'Start-Process' calc", ". iex 'whoami'"): only
  // unwrap bare names without path separators so POSIX ". ./env.sh" keeps working untouched.
  if (
    words[0].value === "." &&
    words[0].raw === "." &&
    words.length > 1 &&
    !/[\\/]/.test(words[1].raw) &&
    isPolicyVerb(words[1])
  ) {
    inspectSegment({ words: words.slice(1), stdinRedirected: segment.stdinRedirected }, depth + 1, visit);
    return;
  }

  const candidates = verbCandidates(words[0]);
  const rest = words.slice(1);

  // R-E: the verb is expanded at run time, so no reading of the text can judge it.
  if (candidates.some((name) => name.includes("$") || name.includes("%") || name.includes(BACKTICK))) {
    throw new Error(
      'command refused: "' + words[0].value + '" is resolved at run time, so the blocked-command policy cannot judge it; run the literal command instead',
    );
  }

  // R-D: flag order, long flags, PowerShell aliases and stray separators all resolve to the same meaning.
  if (
    candidates.some((name) => DELETE_VERBS.has(name)) &&
    isRecursiveForce(rest, candidates) &&
    rest.some(isRootTarget)
  ) {
    throw new Error('command refused: "' + words[0].value + '" deletes a filesystem root recursively');
  }

  // R-F: a verb that launches a process or evaluates dynamic code the policy cannot inspect.
  if (candidates.some((name) => SPAWN_VERBS.has(name))) {
    throw new Error('command refused: "' + words[0].value + '" launches another process that the blocked-command policy cannot inspect');
  }
  if (candidates.some((name) => EVAL_VERBS.has(name))) {
    throw new Error('command refused: "' + words[0].value + '" evaluates dynamic code that the blocked-command policy cannot inspect');
  }
  // "[System.Diagnostics.Process]::Start(...)" and "[Diagnostics.Process]::Start(...)" reach here
  // as one verb word (path-qualified and quoted spellings included), so any use of the type at verb
  // position is refused: this layer cannot tell a harmless member from Process.Start.
  if (candidates.some((name) => name.includes(PROCESS_TYPE))) {
    throw new Error('command refused: "' + words[0].value + '" names the .NET Process type, whose Start method launches another process that the blocked-command policy cannot inspect');
  }
  if (candidates.some((name) => name === "new-object") && rest.some(namesProcessType)) {
    throw new Error('command refused: "' + words[0].value + '" creates the .NET Process type, whose Start method launches another process that the blocked-command policy cannot inspect');
  }

  for (const name of candidates) checkVerb(name, rest, segment.stdinRedirected, depth, visit);
}

/**
 * Strips PowerShell backtick escape sequences outside single quotes so obfuscated arguments and
 * subcommands (e.g. ``Remove-Item -Recurse -Force `C`:\*`` or ``reg a`d`d ...``) are evaluated
 * alongside the POSIX reading (AUD-V20-H05).
 */
function deescapePowerShellBackticks(text: string): string {
  if (!text.includes(BACKTICK)) return text;
  let out = "";
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      out += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      out += ch;
      continue;
    }
    if (!inSingle && ch === BACKTICK) {
      if (i + 1 >= text.length) continue;
      const next = text[i + 1];
      if (next === "\r" && text[i + 2] === "\n") {
        i += 2;
        continue;
      }
      if (next === "\n") {
        i += 1;
        continue;
      }
      if (next === BACKTICK) {
        i += 1;
        continue;
      }
      if (inDouble && next === '"') {
        if (out.endsWith("\\")) out += "\\";
        out += '"';
        inDouble = false;
        i += 1;
        continue;
      }
      out += next;
      i += 1;
      continue;
    }
    out += ch;
  }
  return out;
}

/**
 * Strips Windows cmd.exe unquoted caret (`^`) escape sequences so obfuscated commands (e.g.
 * `cmd /c d^el /s /f /q C:\*` or caret-split persistence commands) are evaluated in their
 * de-escaped form alongside the raw text (AUD-V20-H05).
 */
function deescapeCmdCarets(text: string): string {
  if (!text.includes("^")) return text;
  let out = "";
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      out += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      out += ch;
      continue;
    }
    if (!inSingle && !inDouble && ch === "^") {
      if (i + 1 >= text.length) continue;
      if (text[i + 1] === "\r" && text[i + 2] === "\n") {
        i += 2;
        continue;
      }
      if (text[i + 1] === "\n") {
        i += 1;
        continue;
      }
      out += text[i + 1];
      i += 1;
      continue;
    }
    out += ch;
  }
  return out;
}

function inspectDirect(command: string, depth: number, visit?: (nested: string) => void): void {
  if (typeof command !== "string" || command.trim() === "") return;
  if (depth > MAX_NESTING) {
    throw new Error(
      "command refused: nesting is deeper than " + MAX_NESTING + " levels, so the blocked-command policy cannot inspect it",
    );
  }
  const scan = scanShell(command);
  if (scan.error !== null) throw new Error("command refused: " + scan.error);

  for (const segment of scan.segments) {
    inspectSegment(segment, depth, visit);
  }

  for (const nested of scan.nestedText) {
    visit?.(nested.trim());
    inspect(nested, depth + 1, visit);
  }
}

/**
 * The shape check. Every segment is checked against R-D/R-E/R-F/R-A/R-B/R-C, and every nested text
 * (substitution, subshell group, brace group, shell -c payload) is re-parsed at depth + 1, so a
 * payload cannot hide behind another shell. PowerShell backtick and Windows cmd.exe caret escapes
 * are also normalized and inspected alongside the raw form (AUD-V20-H05).
 */
function inspect(command: string, depth: number, visit?: (nested: string) => void): void {
  if (typeof command !== "string" || command.trim() === "") return;
  inspectDirect(command, depth, visit);

  const psDeescaped = deescapePowerShellBackticks(command);
  if (psDeescaped !== command) {
    visit?.(psDeescaped.trim());
    inspectDirect(psDeescaped, depth, visit);
  }

  const caretDeescaped = deescapeCmdCarets(command);
  if (caretDeescaped !== command && caretDeescaped !== psDeescaped) {
    visit?.(caretDeescaped.trim());
    inspectDirect(caretDeescaped, depth, visit);
  }

  if (psDeescaped !== command && caretDeescaped !== command) {
    const both = deescapeCmdCarets(psDeescaped);
    if (both !== command && both !== psDeescaped && both !== caretDeescaped) {
      visit?.(both.trim());
      inspectDirect(both, depth, visit);
    }
  }
}

/** Kept: tests call it with one argument. */
export function assertCommandShape(command: string, depth = 0): void {
  inspect(command, depth);
}

/**
 * The single entry point, run before every spawn (foreground and background). The pattern list is
 * advisory text matching; the shape check is what a new spelling cannot walk past. Both refuse.
 */
export function assertCommandAllowed(command: string, patterns: string[]): void {
  const match = isCommandBlocked(command, patterns);
  if (match.blocked) {
    throw new Error("command blocked by workstation policy (pattern: " + (match.pattern ?? "unknown") + ")");
  }
  // Every text the shape check re-parses is run through the pattern list too, so a payload behind
  // "bash -c" cannot hide from a pattern that only matches at command position (AUD-H03).
  inspect(command, 0, (nested) => {
    const inner = isCommandBlocked(nested, patterns);
    if (inner.blocked) {
      throw new Error("command blocked by workstation policy (pattern: " + (inner.pattern ?? "unknown") + ")");
    }
  });
}
