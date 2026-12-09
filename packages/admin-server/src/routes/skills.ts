/**
 * The RELAY HOST's global skill library (never a PC agent's local skills), forwarded over the loopback
 * channel (v1.5.0 Item 5). The relay's store owns path and quota rules and answers 422/409 with
 * the precise reason; this layer validates the route slug and request caps upfront so malformed
 * segments never turn into 502 signature mismatches or oversized payloads.
 */
import {
  MAX_SKILL_FILE_BYTES,
  MAX_SKILL_FILES,
  validateSkillName,
} from "@ai-chat-workstation/shared";
import { z } from "zod";
import { ApiError, MAX_SKILL_BODY_BYTES, authed, json, parseBody, type Ctx } from "../http.ts";
import { relayCall, relayClient, userGlobalSkillPath } from "../relay-client.ts";

export { userGlobalSkillPath };

export const MAX_SKILL_NAME_CHARS = 128;
/** One relative path inside a skill folder: bounded, and far past any real reference file name. */
const MAX_SKILL_FILE_PATH_CHARS = 512;

/**
 * MAX_SKILL_FILE_BYTES is a byte cap and this is a character cap, so the check can only ever be looser:
 * UTF-8 bytes never fall below the character count, and the store rejects the real budget it measures.
 */
const skillFileContentSchema = z.string().max(MAX_SKILL_FILE_BYTES);
const skillFilePathSchema = z.string().trim().min(1).max(MAX_SKILL_FILE_PATH_CHARS);

export const skillFilesSchema = z
  .record(skillFilePathSchema, skillFileContentSchema)
  .refine((files) => Object.keys(files).length <= MAX_SKILL_FILES, {
    message: `a skill may hold at most ${MAX_SKILL_FILES} files`,
  });

export const createGlobalSkillSchema = z.object({
  name: z.string().trim().min(1).max(MAX_SKILL_NAME_CHARS),
  content: skillFileContentSchema,
  files: skillFilesSchema.optional(),
});

/** deleteFiles is bounded by the shared per-skill file cap: a skill cannot hold more files than that. */
export const updateGlobalSkillSchema = z.object({
  content: skillFileContentSchema.optional(),
  files: skillFilesSchema.optional(),
  deleteFiles: z.array(skillFilePathSchema).max(MAX_SKILL_FILES).optional(),
});

/** Validate `:name` route params with the shared slug rule before signing a relay path (AUD-V15-L10). */
function requireSkillName(raw: string | undefined): string {
  try {
    return validateSkillName(raw ?? "");
  } catch (err) {
    throw new ApiError(400, "invalid_skill_name", err instanceof Error ? err.message : "invalid skill name");
  }
}

export async function listGlobalSkills(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  return json(await relayClient.listUserGlobalSkills(session.userId, relayCall));
}

export async function getGlobalSkill(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const name = requireSkillName(ctx.params.name);
  const filePath = ctx.url.searchParams.get("filePath")?.trim() ?? "";
  // Only a real path travels: an empty filePath would ask the store to read a file named nothing.
  const detail = await relayClient.readUserGlobalSkill(
    session.userId,
    name,
    filePath === "" ? undefined : filePath,
    relayCall,
  );
  return json(detail);
}

export async function createGlobalSkill(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const body = await parseBody(ctx, createGlobalSkillSchema, { maxBytes: MAX_SKILL_BODY_BYTES });
  return json(await relayClient.addUserGlobalSkill(session.userId, body, relayCall));
}

export async function updateGlobalSkill(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const name = requireSkillName(ctx.params.name);
  const body = await parseBody(ctx, updateGlobalSkillSchema, { maxBytes: MAX_SKILL_BODY_BYTES });
  return json(await relayClient.updateUserGlobalSkill(session.userId, name, body, relayCall));
}

export async function deleteGlobalSkill(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const name = requireSkillName(ctx.params.name);
  return json(await relayClient.removeUserGlobalSkill(session.userId, name, relayCall));
}
