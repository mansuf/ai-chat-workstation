/**
 * Global skill store on the relay, against a real filesystem. skills/store.ts freezes
 * path.resolve(GLOBAL_SKILLS_DIR) at import time, so the root comes from the preload
 * (tests/setup-env.ts) and this file imports the very module instance it allocated.
 *
 * The root is shared with every other test file in the run (one process, one module registry),
 * tests/relay-mcp.test.ts writes into it too, and the order is not ours to choose. So: every
 * skill here carries the "qa2store-" prefix, no assertion counts the whole listing, and afterAll
 * removes what this file created so a rerun starts clean. The AUD-NEW-M05 quota case is the one
 * writer of bulk fixtures (MAX_GLOBAL_SKILLS folders) and removes them in a finally of its own,
 * because a leak there would refuse every later add in the run.
 */
import { afterAll, describe, expect, mock, spyOn, test } from "bun:test";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmdirSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  MAX_GLOBAL_SKILLS,
  MAX_GLOBAL_SKILLS_TOTAL_BYTES,
  MAX_SKILL_FILES,
  MAX_SKILL_FILE_BYTES,
  assertSkillFileBudget,
  assertSkillFileCount,
  parseSkillFrontmatter,
  validateSkillName,
  validateSkillRelativePath,
} from "../packages/shared/src/skills.ts";
import {
  SkillStoreError,
  addGlobalSkill,
  globalQuotaProblem,
  listGlobalSkills,
  readGlobalSkill,
  removeGlobalSkill,
  storeUsage,
  updateGlobalSkill,
} from "../packages/mcp-relay/src/skills/store.ts";
import { internalHeaders, RELAY_INTERNAL_PATHS } from "../packages/shared/src/internal-api.ts";
import { INTERNAL_API_SECRET } from "../packages/mcp-relay/src/env.ts";
import { TEST_GLOBAL_SKILLS_DIR } from "./setup-env.ts";

const SKILLS_ROOT = TEST_GLOBAL_SKILLS_DIR;
const OWNER_ID = "11111111-1111-4111-8111-111111111111";
const USER_SKILLS_ROOT = path.join(SKILLS_ROOT, OWNER_ID);
const PREFIX = "qa2store";
/** Another folder inside the user's root but outside any skill: the target of the planted-link case. */
const ELSEWHERE = path.join(USER_SKILLS_ROOT, "qa2store-elsewhere");
/** Sibling of the root: nothing may ever be created here. */
const VICTIM = path.join(path.dirname(SKILLS_ROOT), "qa2store-escape-victim");

const slug = (name: string): string => PREFIX + "-" + name;
const folderOf = (name: string): string => path.join(USER_SKILLS_ROOT, slug(name));

const markdown = (title: string): string =>
  [
    "---",
    "description: " + title + " skill",
    "tags: [relay, global]",
    "version: 0.1.0",
    "---",
    "# " + title,
    "",
    "Body.",
    "",
  ].join("\n");

/** The store throws SkillStoreError with a code; the MCP layer answers with the code, never the text. */
async function rejectionCode(work: () => Promise<unknown>): Promise<string> {
  try {
    await work();
  } catch (err) {
    if (err instanceof SkillStoreError) return err.code;
    throw err;
  }
  throw new Error("expected the call to be rejected, but it resolved");
}

/** Names and sizes only: the point of a refused update is that every byte stayed where it was. */
function snapshotFolder(folder: string): string[] {
  return readdirSync(folder)
    .sort()
    .map((name) => name + ":" + statSync(path.join(folder, name)).size);
}

/** Directory symlink, falling back to a Windows junction (which needs no Developer Mode). */
function linkDirectory(target: string, linkPath: string): boolean {
  try {
    symlinkSync(target, linkPath, "dir");
    return true;
  } catch {
    if (process.platform !== "win32") return false;
  }
  const made = Bun.spawnSync({ cmd: ["cmd", "/c", "mklink", "/J", linkPath, target], stdout: "ignore", stderr: "ignore" });
  return made.exitCode === 0;
}

/**
 * Drops the link itself, never what it points at. A Windows junction is a directory reparse point, so
 * rmdir is the removal that cannot descend; unlink is what a POSIX symlink needs. The self-referential
 * link the S1 case builds would make a blind recursive rm walk its own ancestor at run teardown.
 */
function unlinkDirectoryLink(linkPath: string): void {
  try {
    if (process.platform === "win32") {
      rmdirSync(linkPath);
      return;
    }
    unlinkSync(linkPath);
  } catch {
    try {
      unlinkSync(linkPath);
    } catch {
      // The preload's temp root is removed on exit; a failed unlink must not fail the test.
    }
  }
}

afterAll(async () => {
  rmSync(VICTIM, { recursive: true, force: true });
  let listing: Awaited<ReturnType<typeof listGlobalSkills>> = [];
  try {
    listing = await listGlobalSkills(OWNER_ID);
  } catch {
    // Best effort: a failed teardown must not fail the run.
  }
  for (const skill of listing) {
    if (!skill.name.startsWith(PREFIX)) continue;
    try {
      await removeGlobalSkill(OWNER_ID, skill.name);
    } catch {
      // Already gone or unreadable: the next run prefixes its own slugs anyway.
    }
  }
  rmSync(ELSEWHERE, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  // Everything left in the root is a fixture of this run, and the preload cannot remove it: bun test
  // runs no exit hook. This file is the last writer of the store in the run (relay-mcp sorts first),
  // so the teardown happens here; the preload's stale-root prune is the backstop when it does not.
  rmSync(SKILLS_ROOT, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

describe("global skills: add, list, read", () => {
  test("the store is rooted where the preload pointed GLOBAL_SKILLS_DIR", async () => {
    expect(process.env.GLOBAL_SKILLS_DIR).toBe(SKILLS_ROOT);
    const name = slug("root");
    await addGlobalSkill(OWNER_ID, { name, content: markdown("Root") });
    expect(existsSync(path.join(USER_SKILLS_ROOT, name, "SKILL.md"))).toBe(true);
    expect(existsSync(path.join(process.cwd(), "data", "skills"))).toBe(false);
  });

  test("adds a skill folder and lists it with the global summary shape", async () => {
    const name = slug("add");
    const content = markdown("Add");
    const summary = await addGlobalSkill(OWNER_ID, { name, content, files: { "references/api.md": "api-reference" } });

    expect(summary.name).toBe(name);
    expect(summary.scope).toBe("global");
    expect(summary.description).toBe("Add skill");
    expect(summary.tags).toEqual(["relay", "global"]);
    expect(summary.version).toBe("0.1.0");
    // The slug, never the absolute folder: an MCP client must not learn the host's layout.
    expect(summary.path).toBe(name);
    expect(path.isAbsolute(summary.path)).toBe(false);
    expect(summary.files).toEqual(["SKILL.md", "references/api.md"]);
    expect(summary.workstationId).toBeNull();
    expect(summary.updatedAt).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);

    const listed = (await listGlobalSkills(OWNER_ID)).find((skill) => skill.name === name);
    expect(listed).toMatchObject({ name, scope: "global", path: name, workstationId: null });
    expect(listed?.files).toEqual(["SKILL.md", "references/api.md"]);
    expect(readFileSync(path.join(folderOf("add"), "SKILL.md"), "utf8")).toBe(content);
    expect(readFileSync(path.join(folderOf("add"), "references", "api.md"), "utf8")).toBe("api-reference");
  });

  test("reads SKILL.md and one supporting file by relative path", async () => {
    const name = slug("read");
    const content = markdown("Read");
    await addGlobalSkill(OWNER_ID, { name, content, files: { "references/api.md": "read-api" } });

    const detail = await readGlobalSkill(OWNER_ID, name);
    expect(detail.content).toBe(content);
    expect(detail.filePath).toBeUndefined();
    expect(detail.fileContent).toBeUndefined();

    const withFile = await readGlobalSkill(OWNER_ID, name, "references/api.md");
    expect(withFile.content).toBe(content);
    expect(withFile.filePath).toBe("references/api.md");
    expect(withFile.fileContent).toBe("read-api");

    expect(await rejectionCode(() => readGlobalSkill(OWNER_ID, name, "references/missing.md"))).toBe("not_found");
  });
});

describe("global skills: update", () => {
  test("rewrites SKILL.md and reports the written file", async () => {
    const name = slug("update-content");
    await addGlobalSkill(OWNER_ID, { name, content: "# old\n" });

    const result = await updateGlobalSkill(OWNER_ID, { name, content: markdown("Updated") });
    expect(result.writtenFiles).toEqual(["SKILL.md"]);
    expect(result.deletedFiles).toEqual([]);
    expect(result.skill.name).toBe(name);
    expect(result.skill.description).toBe("Updated skill");
    expect(readFileSync(path.join(folderOf("update-content"), "SKILL.md"), "utf8")).toBe(markdown("Updated"));
  });

  test("adds a new supporting file and overwrites an existing one", async () => {
    const name = slug("update-files");
    await addGlobalSkill(OWNER_ID, { name, content: "# files\n", files: { "references/one.md": "one-v1" } });

    const result = await updateGlobalSkill(OWNER_ID, {
      name,
      files: { "references/one.md": "one-v2", "scripts/run.sh": "echo hi" },
    });
    expect(result.writtenFiles).toEqual(["references/one.md", "scripts/run.sh"]);
    expect(result.deletedFiles).toEqual([]);
    expect(result.skill.files).toEqual(["SKILL.md", "references/one.md", "scripts/run.sh"]);
    expect(readFileSync(path.join(folderOf("update-files"), "references", "one.md"), "utf8")).toBe("one-v2");
    expect(readFileSync(path.join(folderOf("update-files"), "scripts", "run.sh"), "utf8")).toBe("echo hi");
  });

  test("deletes a requested file and skips one that is already gone", async () => {
    const name = slug("update-delete");
    await addGlobalSkill(OWNER_ID, {
      name,
      content: "# delete\n",
      files: { "references/old.md": "old", "references/keep.md": "keep" },
    });

    const result = await updateGlobalSkill(OWNER_ID, { name, deleteFiles: ["references/old.md", "references/gone.md"] });
    expect(result.deletedFiles).toEqual(["references/old.md"]);
    expect(result.writtenFiles).toEqual([]);
    expect(result.skill.files).toEqual(["SKILL.md", "references/keep.md"]);
    expect(existsSync(path.join(folderOf("update-delete"), "references", "old.md"))).toBe(false);
    expect(existsSync(path.join(folderOf("update-delete"), "references", "keep.md"))).toBe(true);
  });

  test("refuses an update that changes nothing", async () => {
    const name = slug("update-empty");
    await addGlobalSkill(OWNER_ID, { name, content: "# empty\n" });
    expect(await rejectionCode(() => updateGlobalSkill(OWNER_ID, { name }))).toBe("invalid_request");
    expect(readFileSync(path.join(folderOf("update-empty"), "SKILL.md"), "utf8")).toBe("# empty\n");
  });
});

describe("global skills: remove and lookups", () => {
  test("removes the folder and reports a second remove as not_found", async () => {
    const name = slug("remove");
    await addGlobalSkill(OWNER_ID, { name, content: "# remove\n", files: { "references/a.md": "a" } });

    expect(await removeGlobalSkill(OWNER_ID, name)).toEqual({ name, path: name });
    expect(existsSync(folderOf("remove"))).toBe(false);
    expect(await rejectionCode(() => removeGlobalSkill(OWNER_ID, name))).toBe("not_found");
  });

  test("rejects a duplicate add with conflict and leaves the first skill intact", async () => {
    const name = slug("dup");
    await addGlobalSkill(OWNER_ID, { name, content: "# dup\n" });
    expect(await rejectionCode(() => addGlobalSkill(OWNER_ID, { name, content: "# dup again\n" }))).toBe("conflict");
    expect(readFileSync(path.join(folderOf("dup"), "SKILL.md"), "utf8")).toBe("# dup\n");
  });

  test("answers not_found for an unknown skill on read, update and remove", async () => {
    const name = slug("missing");
    expect(await rejectionCode(() => readGlobalSkill(OWNER_ID, name))).toBe("not_found");
    expect(await rejectionCode(() => updateGlobalSkill(OWNER_ID, { name, content: "# x\n" }))).toBe("not_found");
    expect(await rejectionCode(() => removeGlobalSkill(OWNER_ID, name))).toBe("not_found");
  });
});

describe("global skills: slugs and traversal", () => {
  test("rejects invalid slugs with invalid_name", async () => {
    const invalid = ["Upper", "-lead", "_lead", "a/b", "", "a".repeat(65), "..", "a.b"];
    for (const candidate of invalid) {
      expect(await rejectionCode(() => addGlobalSkill(OWNER_ID, { name: candidate, content: "# x\n" }))).toBe(
        "invalid_name",
      );
    }
    expect(await rejectionCode(() => readGlobalSkill(OWNER_ID, "Upper"))).toBe("invalid_name");
    expect(await rejectionCode(() => removeGlobalSkill(OWNER_ID, "-lead"))).toBe("invalid_name");
  });

  test("rejects traversal, absolute and control-character file paths with invalid_path", async () => {
    const name = slug("paths");
    await addGlobalSkill(OWNER_ID, { name, content: "# paths\n", files: { "references/api.md": "api" } });
    const absoluteInside = path.join(folderOf("paths"), "SKILL.md");
    const invalid = [
      "..",
      "../escape",
      "a/../../b",
      absoluteInside,
      "C:\\Windows\\win.ini",
      "a\u0000b",
      "..\\..\\x",
      "/etc/passwd",
    ];
    for (const candidate of invalid) {
      expect(await rejectionCode(() => readGlobalSkill(OWNER_ID, name, candidate))).toBe("invalid_path");
      expect(await rejectionCode(() => updateGlobalSkill(OWNER_ID, { name, files: { [candidate]: "x" } }))).toBe(
        "invalid_path",
      );
      expect(await rejectionCode(() => updateGlobalSkill(OWNER_ID, { name, deleteFiles: [candidate] }))).toBe(
        "invalid_path",
      );
    }
    // Nothing was written or deleted by the rejected calls.
    expect(readFileSync(path.join(folderOf("paths"), "references", "api.md"), "utf8")).toBe("api");
    expect(readFileSync(path.join(folderOf("paths"), "SKILL.md"), "utf8")).toBe("# paths\n");
  });

  test("refuses SKILL.md through files and through deleteFiles", async () => {
    const name = slug("skill-md");
    expect(
      await rejectionCode(() =>
        addGlobalSkill(OWNER_ID, { name, content: "# md\n", files: { "SKILL.md": "clobber" } }),
      ),
    ).toBe("invalid_path");
    expect(existsSync(folderOf("skill-md"))).toBe(false);

    await addGlobalSkill(OWNER_ID, { name, content: "# md\n" });
    expect(await rejectionCode(() => updateGlobalSkill(OWNER_ID, { name, files: { "SKILL.md": "clobber" } }))).toBe(
      "invalid_path",
    );
    expect(await rejectionCode(() => updateGlobalSkill(OWNER_ID, { name, deleteFiles: ["SKILL.md"] }))).toBe(
      "invalid_path",
    );
    expect(readFileSync(path.join(folderOf("skill-md"), "SKILL.md"), "utf8")).toBe("# md\n");
  });

  test("creates nothing outside the store root", async () => {
    rmSync(VICTIM, { recursive: true, force: true });
    const name = slug("escape");
    expect(
      await rejectionCode(() =>
        addGlobalSkill(OWNER_ID, { name, content: "# e\n", files: { "../qa2store-escape-victim/x.txt": "x" } }),
      ),
    ).toBe("invalid_path");
    expect(existsSync(folderOf("escape"))).toBe(false);

    await addGlobalSkill(OWNER_ID, { name, content: "# e\n" });
    expect(
      await rejectionCode(() =>
        updateGlobalSkill(OWNER_ID, { name, deleteFiles: ["..\\qa2store-escape-victim\\x.txt"] }),
      ),
    ).toBe("invalid_path");
    expect(await rejectionCode(() => readGlobalSkill(OWNER_ID, name, "../qa2store-escape-victim/x.txt"))).toBe(
      "invalid_path",
    );
    expect(existsSync(VICTIM)).toBe(false);
    expect(existsSync(path.join(folderOf("escape"), "..", "qa2store-escape-victim"))).toBe(false);
  });

  test("refuses a link planted in one skill that reaches another skill", async () => {
    mkdirSync(ELSEWHERE, { recursive: true });
    writeFileSync(path.join(ELSEWHERE, "secret.txt"), "not-yours", "utf8");
    const name = slug("linked");
    await addGlobalSkill(OWNER_ID, { name, content: "# linked\n" });
    const linked = linkDirectory(ELSEWHERE, path.join(folderOf("linked"), "link"));
    expect(linked).toBe(true); // a host that cannot make a link fails loudly instead of skipping
    if (!linked) return;

    expect(await rejectionCode(() => readGlobalSkill(OWNER_ID, name, "link/secret.txt"))).toBe("path_out_of_scope");
    expect(await rejectionCode(() => updateGlobalSkill(OWNER_ID, { name, files: { "link/pwned.txt": "x" } }))).toBe(
      "path_out_of_scope",
    );
    expect(existsSync(path.join(ELSEWHERE, "pwned.txt"))).toBe(false);
  });

  test("refuses a link at the store root itself, so remove and update cannot wipe it", async () => {
    const anchorSkill = slug("root-anchor");
    await addGlobalSkill(OWNER_ID, { name: anchorSkill, content: markdown("Root anchor") });

    // S1 (release-blocking) on the relay: a junction at <USER_SKILLS_ROOT>/qa2store-evil-root
    // pointing at the user root itself. resolveScopedPath answers the root, isPathInside(root, root) is
    // true, and before the leaf-is-a-link assertion a remove_skill wiped every global skill.
    const evil = folderOf("evil-root");
    rmSync(evil, { recursive: true, force: true });
    const linked = linkDirectory(USER_SKILLS_ROOT, evil);
    expect(linked).toBe(true);
    if (!linked) return;

    // The bug's precondition, pinned: the link really resolves to the user store root itself.
    expect(realpathSync(evil)).toBe(realpathSync(USER_SKILLS_ROOT));

    try {
      expect(await rejectionCode(() => removeGlobalSkill(OWNER_ID, slug("evil-root")))).toBe("path_out_of_scope");
      expect(await rejectionCode(() => updateGlobalSkill(OWNER_ID, { name: slug("evil-root"), content: "# pwn\n" }))).toBe(
        "path_out_of_scope",
      );
      expect(await rejectionCode(() => readGlobalSkill(OWNER_ID, slug("evil-root")))).toBe("path_out_of_scope");

      // The point of the S1 case: the refused delete left the root and every skill in it alone.
      expect(existsSync(USER_SKILLS_ROOT)).toBe(true);
      expect(existsSync(path.join(folderOf("root-anchor"), "SKILL.md"))).toBe(true);
      const listing = await listGlobalSkills(OWNER_ID);
      expect(listing.some((skill) => skill.name === anchorSkill)).toBe(true);
      // A name the store refuses must not be offered by the listing either.
      expect(listing.some((skill) => skill.name === slug("evil-root"))).toBe(false);
    } finally {
      unlinkDirectoryLink(evil);
    }
    // Teardown must not have walked the link either.
    expect(existsSync(USER_SKILLS_ROOT)).toBe(true);
    expect(existsSync(path.join(folderOf("root-anchor"), "SKILL.md"))).toBe(true);
  });
});

describe("global skills: file caps", () => {
  test("rejects a file over the byte cap before creating the folder", async () => {
    const oversized = "x".repeat(MAX_SKILL_FILE_BYTES + 1);
    expect(await rejectionCode(() => addGlobalSkill(OWNER_ID, { name: slug("too-big-md"), content: oversized }))).toBe(
      "file_too_large",
    );
    expect(
      await rejectionCode(() =>
        addGlobalSkill(OWNER_ID, {
          name: slug("too-big-file"),
          content: "# ok\n",
          files: { "references/big.md": oversized },
        }),
      ),
    ).toBe("file_too_large");
    expect(existsSync(folderOf("too-big-md"))).toBe(false);
    expect(existsSync(folderOf("too-big-file"))).toBe(false);
  });

  test("rejects more than MAX_SKILL_FILES files before creating the folder", async () => {
    const files: Record<string, string> = {};
    for (let index = 0; index <= MAX_SKILL_FILES; index += 1) files["notes/" + index + ".md"] = "n";
    expect(
      await rejectionCode(() => addGlobalSkill(OWNER_ID, { name: slug("too-many"), content: "# many\n", files })),
    ).toBe("too_many_files");
    expect(existsSync(folderOf("too-many"))).toBe(false);
  });

  test("accepts exactly the cap and refuses one file more on update", async () => {
    const name = slug("cap-update");
    const files: Record<string, string> = {};
    for (let index = 0; index < MAX_SKILL_FILES - 1; index += 1) files["notes/" + index + ".md"] = "n";
    const created = await addGlobalSkill(OWNER_ID, { name, content: "# cap\n", files });
    expect(created.files.length).toBe(MAX_SKILL_FILES);

    expect(await rejectionCode(() => updateGlobalSkill(OWNER_ID, { name, files: { "notes/extra.md": "n" } }))).toBe(
      "too_many_files",
    );
    const after = (await listGlobalSkills(OWNER_ID)).find((skill) => skill.name === name);
    expect(after?.files.length).toBe(MAX_SKILL_FILES);
    expect(existsSync(path.join(folderOf("cap-update"), "notes", "extra.md"))).toBe(false);
  });
});

describe("global skills: library quota (AUD-NEW-M05)", () => {
  test("globalQuotaProblem holds the folder boundary at MAX_GLOBAL_SKILLS", () => {
    expect(MAX_GLOBAL_SKILLS).toBe(200);
    expect(globalQuotaProblem({ folders: MAX_GLOBAL_SKILLS - 1, bytes: 0 }, { folders: 1, bytes: 1 })).toBeNull();
    // At the cap with nothing incoming is still a legal state; one more folder is not.
    expect(globalQuotaProblem({ folders: MAX_GLOBAL_SKILLS, bytes: 0 }, { folders: 0, bytes: 1 })).toBeNull();

    const problem = globalQuotaProblem({ folders: MAX_GLOBAL_SKILLS, bytes: 0 }, { folders: 1, bytes: 1 });
    expect(problem).toContain(MAX_GLOBAL_SKILLS + "/" + MAX_GLOBAL_SKILLS);
    expect(problem).toContain("remove a skill before adding another");
  });

  test("globalQuotaProblem holds the storage boundary at MAX_GLOBAL_SKILLS_TOTAL_BYTES", () => {
    const cap = MAX_GLOBAL_SKILLS_TOTAL_BYTES;
    expect(globalQuotaProblem({ folders: 0, bytes: cap - 1 }, { folders: 1, bytes: 1 })).toBeNull();
    expect(globalQuotaProblem({ folders: 0, bytes: cap }, { folders: 1, bytes: 0 })).toBeNull();

    const problem = globalQuotaProblem({ folders: 0, bytes: cap }, { folders: 1, bytes: 1 });
    expect(problem).toContain("storage");
    expect(problem).toContain("needs 1 more bytes");
  });

  test("addGlobalSkill refuses past the folder quota, before the first mkdir", async () => {
    const precreated: string[] = [];
    try {
      for (let index = 0; index < MAX_GLOBAL_SKILLS; index += 1) {
        const name = PREFIX + "-quota-" + index;
        mkdirSync(path.join(USER_SKILLS_ROOT, name), { recursive: true });
        precreated.push(name);
      }
      // The listing is shared, so the count is a lower bound and never an exact number.
      expect((await storeUsage(OWNER_ID)).folders).toBeGreaterThanOrEqual(MAX_GLOBAL_SKILLS);

      expect(
        await rejectionCode(() => addGlobalSkill(OWNER_ID, { name: slug("quota-refused"), content: "# refused\n" })),
      ).toBe("quota_exceeded");
      expect(existsSync(folderOf("quota-refused"))).toBe(false);
    } finally {
      for (const name of precreated) {
        rmSync(path.join(USER_SKILLS_ROOT, name), { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      }
    }
  });

  test("refuses a files key or deleteFiles entry that spells the manifest", async () => {
    const name = slug("manifest-shadow");
    // SKILL.md is written from "content", so every spelling that a case-insensitive host would fold
    // onto the manifest is refused instead of shadowing it.
    for (const key of ["skill.md", "SKILL.MD", "Skill.Md"]) {
      expect(
        await rejectionCode(() => addGlobalSkill(OWNER_ID, { name, content: "# shadow\n", files: { [key]: "clobber" } })),
      ).toBe("invalid_path");
      expect(existsSync(folderOf("manifest-shadow"))).toBe(false);
    }

    await addGlobalSkill(OWNER_ID, { name, content: "# shadow\n" });
    for (const key of ["skill.md", "SKILL.MD"]) {
      expect(await rejectionCode(() => updateGlobalSkill(OWNER_ID, { name, files: { [key]: "clobber" } }))).toBe(
        "invalid_path",
      );
    }
    expect(await rejectionCode(() => updateGlobalSkill(OWNER_ID, { name, deleteFiles: ["skill.md"] }))).toBe(
      "invalid_path",
    );

    // A supporting file that merely carries that name is ordinary content, not the manifest.
    const written = await updateGlobalSkill(OWNER_ID, { name, files: { "references/skill.md": "ref\n" } });
    expect(written.writtenFiles).toEqual(["references/skill.md"]);
    expect(readFileSync(path.join(folderOf("manifest-shadow"), "references", "skill.md"), "utf8")).toBe("ref\n");
    // Every refused call above left the manifest exactly as it was.
    expect(readFileSync(path.join(folderOf("manifest-shadow"), "SKILL.md"), "utf8")).toBe("# shadow\n");
  });
});

describe("global skills: update quota (AUD-NEW-F1)", () => {
  test("refuses an update that would cross the storage cap and leaves the folder byte-identical", async () => {
    const name = slug("f1-target");
    await addGlobalSkill(OWNER_ID, { name, content: "# target\n", files: { "references/keep.md": "keep\n" } });
    const folder = folderOf("f1-target");
    const filler = PREFIX + "-f1-filler";
    const fillerFolder = path.join(USER_SKILLS_ROOT, filler);
    try {
      // One file is enough: the store measures real bytes, so a single 64 MiB write puts the library at
      // the cap without writing 200 x 256 KiB fixtures.
      mkdirSync(fillerFolder, { recursive: true });
      writeFileSync(path.join(fillerFolder, "payload.bin"), "x".repeat(MAX_GLOBAL_SKILLS_TOTAL_BYTES));
      expect((await storeUsage(OWNER_ID)).bytes).toBeGreaterThanOrEqual(MAX_GLOBAL_SKILLS_TOTAL_BYTES);

      const before = snapshotFolder(folder);
      expect(await rejectionCode(() => updateGlobalSkill(OWNER_ID, { name, content: "# grown\n" }))).toBe(
        "quota_exceeded",
      );
      expect(snapshotFolder(folder)).toEqual(before);
      expect(readFileSync(path.join(folder, "SKILL.md"), "utf8")).toBe("# target\n");
    } finally {
      // The root is shared with the whole run: a leftover 64 MiB file would refuse every later add.
      rmSync(fillerFolder, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
    expect(existsSync(fillerFolder)).toBe(false);
  });

  test("accepts an update that stays under the storage cap", async () => {
    const name = slug("f1-update-under");
    await addGlobalSkill(OWNER_ID, { name, content: "# before\n" });

    const result = await updateGlobalSkill(OWNER_ID, {
      name,
      content: markdown("Under the cap"),
      files: { "references/extra.md": "extra\n" },
    });

    expect(result.writtenFiles).toEqual(["SKILL.md", "references/extra.md"]);
    expect(result.deletedFiles).toEqual([]);
    expect(result.skill.description).toBe("Under the cap skill");
    expect(readFileSync(path.join(folderOf("f1-update-under"), "references", "extra.md"), "utf8")).toBe("extra\n");
  });

  test("the folder cap never blocks an update", async () => {
    const name = slug("f1-update-at-folder-cap");
    await addGlobalSkill(OWNER_ID, { name, content: "# before\n" });

    const filled: string[] = [];
    try {
      // The root is shared, so top the library up to exactly MAX_GLOBAL_SKILLS rather than adding that
      // many folders blindly: past the cap the folder half of the quota would (correctly) refuse.
      const listed = (await storeUsage(OWNER_ID)).folders;
      expect(listed).toBeLessThan(MAX_GLOBAL_SKILLS);
      for (let index = 0; index < MAX_GLOBAL_SKILLS - listed; index += 1) {
        const filler = PREFIX + "-f1-fill-" + index;
        mkdirSync(path.join(USER_SKILLS_ROOT, filler), { recursive: true });
        filled.push(filler);
      }
      expect((await storeUsage(OWNER_ID)).folders).toBe(MAX_GLOBAL_SKILLS);

      // An update proposes no new folder, so the folder quota has nothing left to refuse.
      const result = await updateGlobalSkill(OWNER_ID, { name, content: markdown("At the folder cap") });
      expect(result.writtenFiles).toEqual(["SKILL.md"]);
      expect(result.skill.description).toBe("At the folder cap skill");
      expect(readFileSync(path.join(folderOf("f1-update-at-folder-cap"), "SKILL.md"), "utf8")).toBe(
        markdown("At the folder cap"),
      );
    } finally {
      for (const filler of filled) {
        rmSync(path.join(USER_SKILLS_ROOT, filler), { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
      }
    }
  });
});

describe("shared skill validators", () => {
  test("validateSkillName accepts the documented slugs and rejects everything else", () => {
    for (const valid of ["a", "0start", "alpha-1_2", "a".repeat(64), " abc "]) {
      expect(validateSkillName(valid)).toBe(valid.trim());
    }
    for (const invalid of ["", "Upper", "-lead", "_lead", "a/b", "a.b", "..", "a b", "a".repeat(65), "caf\u00e9"]) {
      expect(() => validateSkillName(invalid)).toThrow(/invalid skill name/);
    }
  });

  test("validateSkillRelativePath normalises separators and rejects absolute, control and traversal paths", () => {
    expect(validateSkillRelativePath("references/api.md")).toBe("references/api.md");
    expect(validateSkillRelativePath("references\\api.md")).toBe("references/api.md");
    expect(validateSkillRelativePath("references//api.md")).toBe("references/api.md");
    expect(validateSkillRelativePath("notes\\deep//file.md")).toBe("notes/deep/file.md");

    for (const invalid of ["", "   ", "/etc/passwd", "C:/Windows/win.ini", "c:\\x", "C:x", "a\u0000b", "a\u0007b"]) {
      expect(() => validateSkillRelativePath(invalid)).toThrow(/skill file path/);
    }
    for (const traversal of ["..", "../escape", "a/../b", "a/../../b", "..\\..\\x"]) {
      expect(() => validateSkillRelativePath(traversal)).toThrow(/must not traverse upward/);
    }
  });

  test("parseSkillFrontmatter reads inline and block tags plus quoted values", () => {
    const inline = parseSkillFrontmatter(
      [
        "---",
        'name: "alpha-skill"',
        "description: 'A quoted description'",
        "tags: [one, two]",
        "version: 1.2.0",
        "---",
        "# Title",
        "",
        "Body line.",
      ].join("\n"),
    );
    expect(inline.name).toBe("alpha-skill");
    expect(inline.description).toBe("A quoted description");
    expect(inline.tags).toEqual(["one", "two"]);
    expect(inline.version).toBe("1.2.0");
    expect(inline.body).toBe("# Title\n\nBody line.");
    expect(inline.body).not.toContain("alpha-skill");

    const block = parseSkillFrontmatter("---\ntags:\n  - alpha\n  - beta\n---\nbody\n");
    expect(block.tags).toEqual(["alpha", "beta"]);
    expect(block.body).toBe("body\n");

    // A "- item" line only belongs to tags while that block is open.
    const mixed = parseSkillFrontmatter("---\ntags: [kept]\nname: mixed\n- stray\n---\nbody\n");
    expect(mixed.tags).toEqual(["kept"]);
    expect(mixed.name).toBe("mixed");
  });

  test("parseSkillFrontmatter returns the whole text when there is no leading block", () => {
    const plain = "# Just a body\n\ntext\n";
    const parsed = parseSkillFrontmatter(plain);
    expect(parsed).toEqual({ body: plain });
    expect(parsed.name).toBeUndefined();
    expect(parsed.tags).toBeUndefined();

    const unterminated = "---\nname: x\n";
    expect(parseSkillFrontmatter(unterminated)).toEqual({ body: unterminated });
  });

  test("parseSkillFrontmatter never treats a later --- as the delimiter", () => {
    const bodyOnly = "# Title\n\n---\nnot: frontmatter\n---\n";
    expect(parseSkillFrontmatter(bodyOnly)).toEqual({ body: bodyOnly });

    const withHeader = parseSkillFrontmatter("---\nname: first\n---\nintro\n---\nafter\n");
    expect(withHeader.name).toBe("first");
    expect(withHeader.body).toBe("intro\n---\nafter\n");
    expect(withHeader.body).not.toContain("name:");
  });

  test("assertSkillFileBudget measures bytes, not characters", () => {
    const multibyte = "\u00e9".repeat(MAX_SKILL_FILE_BYTES / 2 + 1);
    expect(multibyte.length).toBeLessThan(MAX_SKILL_FILE_BYTES);
    expect(new TextEncoder().encode(multibyte).byteLength).toBeGreaterThan(MAX_SKILL_FILE_BYTES);
    expect(() => assertSkillFileBudget("references/big.md", multibyte)).toThrow(/bytes; the limit is/);

    expect(() => assertSkillFileBudget("references/at-cap.md", "a".repeat(MAX_SKILL_FILE_BYTES))).not.toThrow();
    expect(() => assertSkillFileBudget("references/over.md", "a".repeat(MAX_SKILL_FILE_BYTES + 1))).toThrow(
      /bytes; the limit is/,
    );
  });

  test("assertSkillFileCount holds the boundary at MAX_SKILL_FILES", () => {
    expect(() => assertSkillFileCount(0)).not.toThrow();
    expect(() => assertSkillFileCount(MAX_SKILL_FILES)).not.toThrow();
    expect(() => assertSkillFileCount(MAX_SKILL_FILES + 1)).toThrow(/at most 50 files/);
    expect(() => assertSkillFileCount(1.5)).toThrow(/at most 50 files/);
  });
});


/* --------------------------------------------------------------------------------------------------
 * REVISION_PLAN 4.1 Items 5 and 6: the five global-skill routes and the settings invalidation, driven
 * through the real internal route table (real HMAC headers, loopback peer) over the real store root this
 * file already owns. Slugs reuse the "qa2store-" prefix and the afterAll above removes them.
 * ----------------------------------------------------------------------------------------------- */

const settingsInvalidations = { calls: 0 };

/**
 * internal/routes.ts resolves invalidateSettings through a static import, so a module mock installed
 * before the route table loads is the only reachable seam. It delegates: the cache every other test in
 * this run reads is still the real one, and the counter is the evidence that the route really ran it.
 */
const realSettingsModule = await import("../packages/mcp-relay/src/db/settings.repo.ts");
const settingsExports = { ...realSettingsModule };
const invalidateRealSettings = settingsExports.invalidateSettings;
mock.module("../packages/mcp-relay/src/db/settings.repo.ts", () => ({
  ...settingsExports,
  invalidateSettings: (): void => {
    settingsInvalidations.calls += 1;
    invalidateRealSettings();
  },
}));
const { handleInternalRequest } = await import("../packages/mcp-relay/src/internal/routes.ts");

function internalRequest(method: string, path: string, body?: unknown): Promise<Response> {
  const url = new URL("http://127.0.0.1:8120" + path);
  const rawBody = body === undefined ? "" : JSON.stringify(body);
  // Signed over exactly what the relay verifies: the pathname plus the query string, and the raw body.
  const headers = internalHeaders(INTERNAL_API_SECRET, method, url.pathname + url.search, rawBody);
  const request = new Request(url, { method, headers, ...(rawBody === "" ? {} : { body: rawBody }) });
  return handleInternalRequest(request, url, "127.0.0.1");
}

describe("the internal global-skill routes (REVISION_PLAN 4.1 Item 5)", () => {
  test("lists the library with the shared quota numbers", async () => {
    const name = slug("route-list");
    await addGlobalSkill(OWNER_ID, { name, content: markdown("Route list") });

    const response = await internalRequest("GET", RELAY_INTERNAL_PATHS.userGlobalSkills(OWNER_ID));
    const envelope = (await response.json()) as {
      ok: boolean;
      data: { skills: Array<{ name: string }>; usage: Record<string, number> };
    };

    expect(response.status).toBe(200);
    expect(envelope.ok).toBe(true);
    // Never the whole listing: relay-mcp writes into the same root.
    expect(envelope.data.skills.some((skill) => skill.name === name)).toBe(true);
    // The console renders the quota from these numbers, so they have to be the shared constants.
    expect(envelope.data.usage.maxFolders).toBe(MAX_GLOBAL_SKILLS);
    expect(envelope.data.usage.maxBytes).toBe(MAX_GLOBAL_SKILLS_TOTAL_BYTES);
    expect(envelope.data.usage.folders).toBeGreaterThanOrEqual(1);
    expect(envelope.data.usage.bytes).toBeGreaterThan(0);
  });

  test("adds, reads, updates and removes one skill through the route", async () => {
    const name = slug("route-roundtrip");
    const content = markdown("Route round trip");

    const created = await internalRequest("POST", RELAY_INTERNAL_PATHS.userGlobalSkills(OWNER_ID), {
      name,
      content,
      files: { "references/api.md": "api-reference" },
    });
    expect(created.status).toBe(200);
    const added = (await created.json()) as { ok: boolean; data: { name: string; files: string[] } };
    expect(added.ok).toBe(true);
    expect(added.data.name).toBe(name);
    expect(added.data.files).toEqual(["SKILL.md", "references/api.md"]);
    expect(existsSync(path.join(folderOf("route-roundtrip"), "SKILL.md"))).toBe(true);

    const read = await internalRequest(
      "GET",
      RELAY_INTERNAL_PATHS.userGlobalSkill(OWNER_ID, name) + "?path=references/api.md",
    );
    expect(read.status).toBe(200);
    const detail = (await read.json()) as {
      ok: boolean;
      data: { content: string; filePath?: string; fileContent?: string };
    };
    expect(detail.data.content).toBe(content);
    expect(detail.data.filePath).toBe("references/api.md");
    expect(detail.data.fileContent).toBe("api-reference");

    const updated = await internalRequest("PUT", RELAY_INTERNAL_PATHS.userGlobalSkill(OWNER_ID, name), {
      content: markdown("Route updated"),
      files: { "references/more.md": "more" },
      deleteFiles: ["references/api.md"],
    });
    expect(updated.status).toBe(200);
    const written = (await updated.json()) as {
      ok: boolean;
      data: { writtenFiles: string[]; deletedFiles: string[]; skill: { description: string | null } };
    };
    expect(written.data.writtenFiles).toEqual(["SKILL.md", "references/more.md"]);
    expect(written.data.deletedFiles).toEqual(["references/api.md"]);
    expect(written.data.skill.description).toBe("Route updated skill");

    const removed = await internalRequest("DELETE", RELAY_INTERNAL_PATHS.userGlobalSkill(OWNER_ID, name));
    expect(removed.status).toBe(200);
    const removal = (await removed.json()) as { ok: boolean; data: { name: string } };
    expect(removal.data.name).toBe(name);
    expect(existsSync(folderOf("route-roundtrip"))).toBe(false);

    // Gone means gone: the same read is the store's not_found now.
    expect((await internalRequest("GET", RELAY_INTERNAL_PATHS.userGlobalSkill(OWNER_ID, name))).status).toBe(404);
  });

  test("maps a missing skill to 404, a duplicate to 409 and a bad name or path to 422", async () => {
    const missing = await internalRequest(
      "GET",
      RELAY_INTERNAL_PATHS.userGlobalSkill(OWNER_ID, slug("route-never-written")),
    );
    expect(missing.status).toBe(404);
    expect(await missing.json()).toMatchObject({ ok: false, error: { code: "not_found" } });

    const duplicateName = slug("route-duplicate");
    await addGlobalSkill(OWNER_ID, { name: duplicateName, content: markdown("Duplicate") });
    const duplicate = await internalRequest("POST", RELAY_INTERNAL_PATHS.userGlobalSkills(OWNER_ID), {
      name: duplicateName,
      content: markdown("Duplicate"),
    });
    expect(duplicate.status).toBe(409);
    expect(await duplicate.json()).toMatchObject({ ok: false, error: { code: "conflict" } });

    // Name and path rules live in the store, so the route must not re-type them into a 400.
    const badName = await internalRequest("POST", RELAY_INTERNAL_PATHS.userGlobalSkills(OWNER_ID), {
      name: "Not A Slug",
      content: markdown("Bad"),
    });
    expect(badName.status).toBe(422);
    expect(await badName.json()).toMatchObject({ ok: false, error: { code: "invalid_name" } });

    const traversal = await internalRequest(
      "GET",
      RELAY_INTERNAL_PATHS.userGlobalSkill(OWNER_ID, duplicateName) + "?path=../escape",
    );
    expect(traversal.status).toBe(422);
    expect(await traversal.json()).toMatchObject({ ok: false, error: { code: "invalid_path" } });
  });

  test("maps a full library to 409 and leaves the root clean", async () => {
    // The genuine over-quota fixture: empty slug-shaped folders count against the folder quota and cost
    // nothing to remove, so this test can prove the 409 without writing 64 MiB of payload.
    const before = await storeUsage(OWNER_ID);
    const fillers: string[] = [];
    try {
      for (let made = before.folders; made < MAX_GLOBAL_SKILLS; made += 1) {
        const filler = path.join(USER_SKILLS_ROOT, slug("quota-" + made));
        mkdirSync(filler, { recursive: true });
        fillers.push(filler);
      }

      const overQuota = await internalRequest("POST", RELAY_INTERNAL_PATHS.userGlobalSkills(OWNER_ID), {
        name: slug("route-over-quota"),
        content: markdown("Over quota"),
      });

      expect(overQuota.status).toBe(409);
      expect(await overQuota.json()).toMatchObject({ ok: false, error: { code: "quota_exceeded" } });
      // Refused before the first mkdir: a rejected add must leave nothing behind.
      expect(existsSync(folderOf("route-over-quota"))).toBe(false);
    } finally {
      for (const filler of fillers) rmSync(filler, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    }
  });
});

describe("the internal settings invalidation (REVISION_PLAN 4.1 Item 6)", () => {
  test("drops the relay's settings cache and says so", async () => {
    settingsInvalidations.calls = 0;
    invalidateRealSettings();
    let reads = 0;
    const fakeReader = async () => {
      reads += 1;
      return [{ key: "approval_timeout_ms", value_json: 90_000 }];
    };

    try {
      // Prime the cache through the readRows seam (AUD-V15-M10: getSettings now fails closed on DB error).
      const first = await realSettingsModule.getSettings(false, fakeReader);
      expect(first.approvalTimeoutMs).toBe(90_000);
      expect(reads).toBe(1);
      // Cache hit before invalidation.
      await realSettingsModule.getSettings(false, fakeReader);
      expect(reads).toBe(1);

      const response = await internalRequest("POST", RELAY_INTERNAL_PATHS.settingsInvalidate);

      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ ok: true, data: { invalidated: true } });
      expect(settingsInvalidations.calls).toBe(1);

      // Next read misses the dropped cache and hits the reader again.
      await realSettingsModule.getSettings(false, fakeReader);
      expect(reads).toBe(2);
    } finally {
      invalidateRealSettings();
    }
  });

  test("refuses any method other than POST and invalidates nothing", async () => {
    settingsInvalidations.calls = 0;

    const response = await internalRequest("GET", RELAY_INTERNAL_PATHS.settingsInvalidate);

    expect(response.status).toBe(405);
    expect(await response.json()).toMatchObject({ ok: false, error: { code: "method_not_allowed" } });
    expect(settingsInvalidations.calls).toBe(0);
  });
});

/* --------------------------------------------------------------------------------------------------
 * v1.6.0 Global skills store concurrency, collision and cleanup regressions (AUD-V15-M08).
 * ----------------------------------------------------------------------------------------------- */

describe("global skills: mutex serialisation, path collisions and partial cleanup (AUD-V15-M08)", () => {
  test("serialises concurrent addGlobalSkill calls on the same slug so only one wins and others get conflict", async () => {
    const name = slug("concurrent-dup");
    const outcomes = await Promise.allSettled([
      addGlobalSkill(OWNER_ID, { name, content: "# first\n" }),
      addGlobalSkill(OWNER_ID, { name, content: "# second\n" }),
      addGlobalSkill(OWNER_ID, { name, content: "# third\n" }),
    ]);

    const fulfilled = outcomes.filter((r) => r.status === "fulfilled");
    const rejected = outcomes.filter((r): r is PromiseRejectedResult => r.status === "rejected");
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(2);
    for (const err of rejected) {
      expect(err.reason).toBeInstanceOf(SkillStoreError);
      expect((err.reason as SkillStoreError).code).toBe("conflict");
    }
    expect(readFileSync(path.join(folderOf("concurrent-dup"), "SKILL.md"), "utf8")).toBe("# first\n");
  });

  test("serialises concurrent addGlobalSkill calls near the folder quota so total never overshoots MAX_GLOBAL_SKILLS", async () => {
    const fillers: string[] = [];
    try {
      const before = await storeUsage(OWNER_ID);
      expect(before.folders).toBeLessThan(MAX_GLOBAL_SKILLS);
      // Leave room for exactly 1 more folder.
      for (let i = before.folders; i < MAX_GLOBAL_SKILLS - 1; i += 1) {
        const filler = path.join(USER_SKILLS_ROOT, slug("mutex-fill-" + i));
        mkdirSync(filler, { recursive: true });
        fillers.push(filler);
      }

      const [first, second] = await Promise.allSettled([
        addGlobalSkill(OWNER_ID, { name: slug("mutex-race-a"), content: "# a\n" }),
        addGlobalSkill(OWNER_ID, { name: slug("mutex-race-b"), content: "# b\n" }),
      ]);
      const statuses = [first.status, second.status].sort();
      expect(statuses).toEqual(["fulfilled", "rejected"]);
      const loser = first.status === "rejected" ? first : (second as PromiseRejectedResult);
      expect(loser.reason).toBeInstanceOf(SkillStoreError);
      expect((loser.reason as SkillStoreError).code).toBe("quota_exceeded");
      // The rejected add left no folder behind on disk.
      const loserFolder = first.status === "rejected" ? folderOf("mutex-race-a") : folderOf("mutex-race-b");
      expect(existsSync(loserFolder)).toBe(false);
    } finally {
      for (const filler of fillers) rmSync(filler, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    }
  });

  test("rejects file/directory prefix collisions and duplicate normalised paths on add and update", async () => {
    // Prefix collision inside a single addGlobalSkill (foo as both file and parent dir).
    expect(
      await rejectionCode(() =>
        addGlobalSkill(OWNER_ID, {
          name: slug("prefix-collision"),
          content: "# collide\n",
          files: { foo: "file-body", "foo/bar.md": "nested-body" },
        }),
      ),
    ).toBe("invalid_path");
    expect(existsSync(folderOf("prefix-collision"))).toBe(false);

    // Duplicate normalised path (POSIX vs Windows separator) inside one addGlobalSkill.
    expect(
      await rejectionCode(() =>
        addGlobalSkill(OWNER_ID, {
          name: slug("dup-norm-path"),
          content: "# dup\n",
          files: { "refs/a.md": "one", "refs\\a.md": "two" },
        }),
      ),
    ).toBe("invalid_path");
    expect(existsSync(folderOf("dup-norm-path"))).toBe(false);

    // Disk collisions on updateGlobalSkill: file vs dir and dir vs file leave existing bytes intact.
    const name = slug("disk-collision");
    await addGlobalSkill(OWNER_ID, {
      name,
      content: "# disk\n",
      files: { notes: "plain file", "refs/guide.md": "nested file" },
    });
    const folder = folderOf("disk-collision");
    const before = snapshotFolder(folder);

    expect(await rejectionCode(() => updateGlobalSkill(OWNER_ID, { name, files: { "notes/sub.md": "x" } }))).toBe(
      "invalid_path",
    );
    expect(await rejectionCode(() => updateGlobalSkill(OWNER_ID, { name, files: { refs: "x" } }))).toBe("invalid_path");
    expect(snapshotFolder(folder)).toEqual(before);
    expect(readFileSync(path.join(folder, "notes"), "utf8")).toBe("plain file");
    expect(readFileSync(path.join(folder, "refs", "guide.md"), "utf8")).toBe("nested file");
  });

  test("cleans up the newly created partial folder on write error and releases the write lock", async () => {
    const name = slug("partial-cleanup");
    const realWrite = Bun.write.bind(Bun);
    let writeCount = 0;
    const writeSpy = spyOn(Bun, "write").mockImplementation(((...args: Parameters<typeof Bun.write>) => {
      writeCount += 1;
      // First write creates SKILL.md; fail the second supporting file write to simulate disk full.
      if (writeCount === 2) {
        return Promise.reject(Object.assign(new Error("no space left on device"), { code: "ENOSPC" }));
      }
      return realWrite(...args);
    }) as typeof Bun.write);

    try {
      expect(
        await rejectionCode(() =>
          addGlobalSkill(OWNER_ID, {
            name,
            content: "# partial\n",
            files: { "references/boom.md": "will fail" },
          }),
        ),
      ).toBe("io_error");
      // Partial folder created before the error must be completely removed.
      expect(existsSync(folderOf("partial-cleanup"))).toBe(false);
    } finally {
      writeSpy.mockRestore();
    }

    // Write lock was cleanly released on error: a subsequent add with the same slug succeeds.
    const recovered = await addGlobalSkill(OWNER_ID, { name, content: "# recovered\n" });
    expect(recovered.name).toBe(name);
    expect(existsSync(path.join(folderOf("partial-cleanup"), "SKILL.md"))).toBe(true);
  });
});

describe("configurable per-user global skills limits", () => {
  test("addGlobalSkill and updateGlobalSkill enforce custom folder & byte limits and clamp against host caps", async () => {
    const tempRoot = mkdtempSync(path.join(os.tmpdir(), "acw-skills-limits-"));
    const prevFolders = process.env.GLOBAL_SKILLS_MAX_FOLDERS;
    const prevBytes = process.env.GLOBAL_SKILLS_MAX_TOTAL_BYTES;
    try {
      // Custom folder limit = 2: 2 adds succeed, 3rd fails with quota_exceeded and creates no folder.
      const folderCap = { maxFolders: 2, maxBytes: 10 * 1024 * 1024 };
      await addGlobalSkill(OWNER_ID, { name: "cap-one", content: "# one\n" }, tempRoot, folderCap);
      await addGlobalSkill(OWNER_ID, { name: "cap-two", content: "# two\n" }, tempRoot, folderCap);
      expect(
        await rejectionCode(() => addGlobalSkill(OWNER_ID, { name: "cap-three", content: "# three\n" }, tempRoot, folderCap)),
      ).toBe("quota_exceeded");
      expect(existsSync(path.join(tempRoot, OWNER_ID, "cap-three"))).toBe(false);

      // Custom byte limit on updateGlobalSkill: growing past custom maxBytes fails with quota_exceeded.
      const tightBytes = { maxFolders: 10, maxBytes: 120 };
      expect(
        await rejectionCode(() =>
          updateGlobalSkill(OWNER_ID, { name: "cap-one", content: "# " + "x".repeat(200) }, tempRoot, tightBytes),
        ),
      ).toBe("quota_exceeded");
      // Shrinking or staying under budget succeeds.
      const okUpdate = await updateGlobalSkill(OWNER_ID, { name: "cap-one", content: "# ok\n" }, tempRoot, tightBytes);
      expect(okUpdate.writtenFiles).toEqual(["SKILL.md"]);

      // Clamping against host cap: even if caller passes maxFolders: 500, a host cap of 2 blocks the 3rd folder.
      process.env.GLOBAL_SKILLS_MAX_FOLDERS = "2";
      expect(
        await rejectionCode(() =>
          addGlobalSkill(
            OWNER_ID,
            { name: "clamped-three", content: "# clamped\n" },
            tempRoot,
            { maxFolders: 500, maxBytes: 64 * 1024 * 1024 },
          ),
        ),
      ).toBe("quota_exceeded");
    } finally {
      if (prevFolders === undefined) delete process.env.GLOBAL_SKILLS_MAX_FOLDERS;
      else process.env.GLOBAL_SKILLS_MAX_FOLDERS = prevFolders;
      if (prevBytes === undefined) delete process.env.GLOBAL_SKILLS_MAX_TOTAL_BYTES;
      else process.env.GLOBAL_SKILLS_MAX_TOTAL_BYTES = prevBytes;
      rmSync(tempRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    }
  });
});
