/** Literal, scope-checked text edits. Nothing is written until every edit has matched. */
import { statSync } from "node:fs";
import { resolveScopedPath } from "@ai-chat-workstation/shared";
import type { Scope } from "./scope.ts";

/** Hard ceiling before reading a file into memory for editFile / multiEdit (AUD-V15-M12). */
export const MAX_EDIT_FILE_BYTES = 5 * 1024 * 1024;

function assertEditableFileSize(filePath: string, displayPath: string): void {
  const info = statSync(filePath);
  if (!info.isFile()) throw new Error("not a file: " + displayPath);
  if (info.size > MAX_EDIT_FILE_BYTES) {
    throw new Error(
      `file ${displayPath} is ${info.size} bytes, exceeding the ${MAX_EDIT_FILE_BYTES}-byte edit limit`,
    );
  }
}

/**
 * readFile hands the model LF while a Windows file is still CRLF on disk, so a multi-line edit used
 * to miss every time (AUD-H09). Matching runs on an LF projection and the replacement is spliced back
 * into the original text at the mapped offsets: the file keeps its own line endings instead of being
 * rewritten to LF behind the user's back.
 */
interface Projection {
  lf: string;
  /** Source index of every projected character, plus one sentinel for the end of the text. */
  offset: number[];
}

function project(text: string): Projection {
  const chars: string[] = [];
  const offset: number[] = [];
  for (let index = 0; index < text.length; index += 1) {
    const ch = text[index];
    if (ch === "\r" && text[index + 1] === "\n") {
      chars.push("\n");
      offset.push(index);
      index += 1;
      continue;
    }
    chars.push(ch);
    offset.push(index);
  }
  offset.push(text.length);
  return { lf: chars.join(""), offset };
}

function inFileLineEndings(value: string, crlf: boolean): string {
  const lf = value.replace(/\r\n/g, "\n");
  return crlf ? lf.replace(/\n/g, "\r\n") : lf;
}

/** Needles arrive in LF too, for the same reason the file was read in LF. */
function needleOf(target: string): string {
  return target.replace(/\r\n/g, "\n");
}

interface Range {
  start: number;
  end: number;
}

function findMatches(projection: Projection, needle: string): Range[] {
  const matches: Range[] = [];
  if (needle === "") return matches;
  let index = projection.lf.indexOf(needle);
  while (index !== -1) {
    matches.push({ start: projection.offset[index], end: projection.offset[index + needle.length] });
    index = projection.lf.indexOf(needle, index + needle.length);
  }
  return matches;
}

function applyMatches(text: string, matches: Range[], replacement: string): string {
  let out = text;
  for (let index = matches.length - 1; index >= 0; index -= 1) {
    out = out.slice(0, matches[index].start) + replacement + out.slice(matches[index].end);
  }
  return out;
}

export async function editFile(opts: {
  scope: Scope;
  path: string;
  target: string;
  replacement: string;
  replaceAll?: boolean;
}): Promise<{ path: string; replacements: number }> {
  if (opts.target === "") throw new Error("target must be a non-empty string");
  const file = resolveScopedPath(opts.path, opts.scope);
  assertEditableFileSize(file, opts.path);
  const text = await Bun.file(file).text();

  const matches = findMatches(project(text), needleOf(opts.target));
  if (matches.length === 0) throw new Error("target not found in " + opts.path);
  if (matches.length > 1 && opts.replaceAll !== true) {
    throw new Error("target matches " + matches.length + " times in " + opts.path + "; pass replaceAll or a longer target");
  }

  const selected = opts.replaceAll === true ? matches : matches.slice(0, 1);
  const replacement = inFileLineEndings(opts.replacement, text.includes("\r\n"));
  await Bun.write(file, applyMatches(text, selected, replacement));
  return { path: file, replacements: selected.length };
}

export async function multiEdit(opts: {
  scope: Scope;
  path: string;
  edits: { target: string; replacement: string }[];
}): Promise<{ path: string; replacements: number }> {
  if (opts.edits.length === 0) throw new Error("edits must contain at least one { target, replacement } entry");
  const file = resolveScopedPath(opts.path, opts.scope);
  assertEditableFileSize(file, opts.path);
  const original = await Bun.file(file).text();
  const crlf = original.includes("\r\n");
  let text = original;
  let replacements = 0;

  for (const [index, edit] of opts.edits.entries()) {
    if (edit.target === "") throw new Error("edits[" + index + "].target must be a non-empty string");
    const matches = findMatches(project(text), needleOf(edit.target));
    if (matches.length === 0) {
      throw new Error("edits[" + index + "].target not found in " + opts.path + "; no changes were written");
    }
    if (matches.length > 1) {
      // Refusing beats silently editing the first of several: the model must say which one it means.
      throw new Error(
        "edits[" + index + "].target matches " + matches.length + " times in " + opts.path + "; make it unique — no changes were written",
      );
    }
    text = applyMatches(text, matches, inFileLineEndings(edit.replacement, crlf));
    replacements += 1;
  }

  await Bun.write(file, text);
  return { path: file, replacements };
}
