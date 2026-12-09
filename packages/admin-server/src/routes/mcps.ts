/**
 * Per-user Global MCP server definitions stored on the relay host (executed strictly on PC-Agent,
 * never on the relay — Invariant 15). Mirrors `routes/skills.ts` and validates slugs, manifest JSON,
 * relative supporting file paths, and per-file budgets upfront before signing a loopback relay call.
 */
import {
  MAX_MCP_FILE_BYTES,
  MAX_MCP_FILES,
  McpValidationError,
  assertMcpFileBudget,
  isMcpManifestPath,
  parseMcpManifest,
  validateMcpName,
  validateMcpRelativePath,
  type McpFileMap,
} from "@ai-chat-workstation/shared";
import { z } from "zod";
import { ApiError, MAX_MCP_BODY_BYTES, authed, json, parseBody, type Ctx } from "../http.ts";
import { relayCall, relayClient } from "../relay-client.ts";

export const MAX_MCP_NAME_CHARS = 128;
const MAX_MCP_FILE_PATH_CHARS = 512;

const mcpFileContentSchema = z.string().max(MAX_MCP_FILE_BYTES);
const mcpFilePathSchema = z.string().trim().min(1).max(MAX_MCP_FILE_PATH_CHARS);

export const mcpFilesSchema = z
  .record(mcpFilePathSchema, mcpFileContentSchema)
  .refine((files) => Object.keys(files).length <= MAX_MCP_FILES, {
    message: `an MCP folder may hold at most ${MAX_MCP_FILES} files`,
  });

export const createGlobalMcpSchema = z.object({
  name: z.string().trim().min(1).max(MAX_MCP_NAME_CHARS),
  manifest: mcpFileContentSchema,
  files: mcpFilesSchema.optional(),
});

export const updateGlobalMcpSchema = z
  .object({
    manifest: mcpFileContentSchema.optional(),
    files: mcpFilesSchema.optional(),
    deleteFiles: z.array(mcpFilePathSchema).max(MAX_MCP_FILES).optional(),
  })
  .refine(
    (body) => body.manifest !== undefined || body.files !== undefined || body.deleteFiles !== undefined,
    { message: "at least one of manifest, files, or deleteFiles must be provided" },
  );

function requireMcpNameParam(raw: string | undefined): string {
  try {
    return validateMcpName(raw ?? "");
  } catch (err) {
    throw new ApiError(400, "invalid_mcp_name", err instanceof Error ? err.message : "invalid MCP name");
  }
}

function validateSupportingFiles(files: McpFileMap): McpFileMap {
  const normalized: McpFileMap = {};
  for (const [rawPath, content] of Object.entries(files)) {
    if (isMcpManifestPath(rawPath)) {
      throw new McpValidationError("invalid_path", 'supporting files must not overwrite "mcp.json"');
    }
    const relPath = validateMcpRelativePath(rawPath);
    if (isMcpManifestPath(relPath)) {
      throw new McpValidationError("invalid_path", 'supporting files must not overwrite "mcp.json"');
    }
    assertMcpFileBudget(content, relPath);
    normalized[relPath] = content;
  }
  return normalized;
}

function validateDeleteFiles(paths: string[]): string[] {
  return paths.map((rawPath) => {
    if (isMcpManifestPath(rawPath)) {
      throw new McpValidationError("invalid_path", 'deleteFiles must not target "mcp.json"');
    }
    const relPath = validateMcpRelativePath(rawPath);
    if (isMcpManifestPath(relPath)) {
      throw new McpValidationError("invalid_path", 'deleteFiles must not target "mcp.json"');
    }
    return relPath;
  });
}

function mapMcpError(err: unknown): never {
  if (err instanceof McpValidationError) {
    throw new ApiError(422, err.code, err.message);
  }
  throw err;
}

export async function listGlobalMcps(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  return json(await relayClient.listUserGlobalMcps(session.userId, relayCall));
}

export async function getGlobalMcp(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const name = requireMcpNameParam(ctx.params.name);
  const rawFilePath = ctx.url.searchParams.get("filePath")?.trim() ?? "";
  let filePath: string | undefined;
  if (rawFilePath !== "") {
    try {
      filePath = validateMcpRelativePath(rawFilePath);
    } catch (err) {
      throw new ApiError(400, "invalid_mcp_path", err instanceof Error ? err.message : "invalid MCP file path");
    }
  }
  const detail = await relayClient.readUserGlobalMcp(session.userId, name, filePath, relayCall);
  return json(detail);
}

export async function createGlobalMcp(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const body = await parseBody(ctx, createGlobalMcpSchema, { maxBytes: MAX_MCP_BODY_BYTES });

  let name: string;
  let files: McpFileMap | undefined;
  try {
    name = validateMcpName(body.name);
    parseMcpManifest(body.manifest);
    files = body.files !== undefined ? validateSupportingFiles(body.files) : undefined;
  } catch (err) {
    mapMcpError(err);
  }

  const created = await relayClient.addUserGlobalMcp(
    session.userId,
    { name, manifest: body.manifest, ...(files !== undefined ? { files } : {}) },
    relayCall,
  );
  return json(created, 201);
}

export async function updateGlobalMcp(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const name = requireMcpNameParam(ctx.params.name);
  const body = await parseBody(ctx, updateGlobalMcpSchema, { maxBytes: MAX_MCP_BODY_BYTES });

  let files: McpFileMap | undefined;
  let deleteFiles: string[] | undefined;
  try {
    if (body.manifest !== undefined) parseMcpManifest(body.manifest);
    if (body.files !== undefined) files = validateSupportingFiles(body.files);
    if (body.deleteFiles !== undefined) deleteFiles = validateDeleteFiles(body.deleteFiles);
  } catch (err) {
    mapMcpError(err);
  }

  const updated = await relayClient.updateUserGlobalMcp(
    session.userId,
    name,
    {
      ...(body.manifest !== undefined ? { manifest: body.manifest } : {}),
      ...(files !== undefined ? { files } : {}),
      ...(deleteFiles !== undefined ? { deleteFiles } : {}),
    },
    relayCall,
  );
  return json(updated);
}

export async function deleteGlobalMcp(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const name = requireMcpNameParam(ctx.params.name);
  return json(await relayClient.removeUserGlobalMcp(session.userId, name, relayCall));
}
