/**
 * The PC agent's local skill store. Every root here is a mkdtemp of this file's own, unlike the
 * relay's global store which shares one preload-allocated directory with the whole run.
 *
 * This surface is synchronous and throws plain Errors (PathScopeError for scope and link escapes),
 * never the relay's SkillStoreError: rejections are read through one try/catch helper instead of a
 * code union.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmdirSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { MAX_SKILL_FILE_BYTES, MAX_SKILL_FILES, PathScopeError, type AgentConfig } from "@ai-chat-workstation/shared";
import {
  addLocalSkill,
  listLocalSkills,
  readLocalSkill,
  removeLocalSkill,
  updateLocalSkill,
} from "../pc-agent/src/tools/skills.ts";
import { normalizeAgentConfig } from "../pc-agent/src/relay-client.ts";

let root: string;
let active: string;
let outside: string;
let skillsA: string;
let skillsB: string;
let fallback: string;

beforeAll(() => {
  root = mkdtempSync(path.join(tmpdir(), "acw-local-skills-"));
  active = path.join(root, "active");
  outside = path.join(root, "outside");
  skillsA = path.join(active, "skills-a");
  skillsB = path.join(active, "skills-b");
  fallback = path.join(active, ".skills");
  for (const dir of [active, outside, skillsA, skillsB, fallback]) mkdirSync(dir, { recursive: true });
  writeFileSync(path.join(outside, "secret.txt"), "outside-the-scope", "utf8");
});

afterAll(() => {
  rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

function config(overrides: Partial<AgentConfig> = {}): AgentConfig {
  return {
    id: "ws-skills",
    activeFolder: active,
    allowedDirectories: [active],
    localSkillsDirs: [],
    blockedCommands: [],
    blockedCommandsEnabled: true,
    shellPreference: { shell: process.platform === "win32" ? "cmd" : "bash" },
    permissionMode: "full_access",
    ...overrides,
  };
}

function skillMarkdown(title: string): string {
  return [
    "---",
    "description: " + title + " skill",
    "tags: [local, test]",
    "version: 2.0.0",
    "---",
    "# " + title,
    "",
    "Body.",
    "",
  ].join("\n");
}

/** Every local call is sync: run it and hand back the message the store threw. */
function rejectionMessage(work: () => unknown): string {
  try {
    work();
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
  throw new Error("expected the call to be rejected, but it resolved");
}

/** For the cases whose contract is the guard's code, not its text. */
function pathScopeCode(work: () => unknown): string {
  try {
    work();
  } catch (err) {
    if (err instanceof PathScopeError) return err.code;
    throw err;
  }
  throw new Error("expected the call to be rejected, but it resolved");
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
 * rmdir is the removal that cannot descend; unlink is what a POSIX symlink and a real Windows symlink
 * need. The self-referential link these tests build would make a blind recursive rm walk its own
 * ancestor, so this is the teardown that keeps afterAll safe.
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
      // The whole temp root is removed in afterAll; a failed unlink must not fail the test.
    }
  }
}

describe("local skills: scope and allowed directories", () => {
  test("rejects a root or an explicit directory outside every allowed directory", () => {
    const cfg = config({ allowedDirectories: [path.join(active, "only-here")] });
    expect(rejectionMessage(() => listLocalSkills(cfg, { config: cfg, directory: skillsA }))).toContain(
      "outside every allowed directory",
    );
    expect(pathScopeCode(() => listLocalSkills(cfg, { config: cfg, directory: skillsA }))).toBe("outside_scope");
    expect(
      rejectionMessage(() => addLocalSkill(cfg, { config: cfg, name: "scope-add", content: "# x\n", directory: skillsA })),
    ).toContain("outside every allowed directory");
    expect(existsSync(path.join(skillsA, "scope-add"))).toBe(false);
  });

  test("rejects an explicit directory outside every allowed directory, remove included (AUD-NEW-H02)", () => {
    // Containment is decided by allowedDirectories, so a directory that merely sits next to the active
    // folder is outside - and a read or a delete there must be refused before node:fs sees the path.
    const cfg = config();
    expect(rejectionMessage(() => listLocalSkills(cfg, { config: cfg, directory: outside }))).toContain(
      "outside every allowed directory",
    );
    expect(pathScopeCode(() => listLocalSkills(cfg, { config: cfg, directory: outside }))).toBe("outside_scope");
    expect(
      pathScopeCode(() => addLocalSkill(cfg, { config: cfg, name: "outside-add", content: "# x\n", directory: outside })),
    ).toBe("outside_scope");
    expect(pathScopeCode(() => readLocalSkill(cfg, { config: cfg, name: "secret", directory: outside }))).toBe(
      "outside_scope",
    );
    expect(pathScopeCode(() => removeLocalSkill(cfg, { config: cfg, name: "secret", directory: outside }))).toBe(
      "outside_scope",
    );
    expect(existsSync(path.join(outside, "outside-add"))).toBe(false);
    expect(existsSync(path.join(outside, "secret.txt"))).toBe(true);
  });

  test("skips a localSkillsDirs entry that is out of scope instead of failing list and read", () => {
    const skipRoot = path.join(active, "skip-me");
    const keepRoot = path.join(active, "keep-me");
    mkdirSync(skipRoot, { recursive: true });
    mkdirSync(keepRoot, { recursive: true });
    const open = config();
    addLocalSkill(open, { config: open, name: "skipped-root", content: skillMarkdown("Skipped"), directory: skipRoot });
    addLocalSkill(open, { config: open, name: "kept-root", content: skillMarkdown("Kept"), directory: keepRoot });

    // skipRoot is inside the active folder but no longer inside an allowed directory.
    const revoked = config({ allowedDirectories: [keepRoot], localSkillsDirs: [skipRoot, keepRoot] });
    expect(listLocalSkills(revoked, { config: revoked }).map((skill) => skill.name)).toEqual(["kept-root"]);
    expect(rejectionMessage(() => readLocalSkill(revoked, { config: revoked, name: "skipped-root" }))).toContain(
      "skill not found",
    );
    expect(readLocalSkill(revoked, { config: revoked, name: "kept-root" }).content).toBe(skillMarkdown("Kept"));
  });

  test("refuses add and list when no usable root exists", () => {
    // An empty allowedDirectories list with no active folder has no call-site fallback either, so every
    // configured root is outside the (empty) containment set and the call must fail closed.
    const cfg = config({ activeFolder: null, allowedDirectories: [], localSkillsDirs: [skillsA] });
    expect(rejectionMessage(() => addLocalSkill(cfg, { config: cfg, name: "no-root", content: "# x\n" }))).toContain(
      "no usable skills directory",
    );
    expect(rejectionMessage(() => listLocalSkills(cfg, { config: cfg }))).toContain("no usable skills directory");
    expect(existsSync(path.join(skillsA, "no-root"))).toBe(false);
  });

  test("uses a localSkillsDirs root inside allowedDirectories but outside the active folder (AUD-NEW-H02)", () => {
    const remote = path.join(root, "shared-skills");
    mkdirSync(remote, { recursive: true });
    const cfg = config({ allowedDirectories: [active, remote], localSkillsDirs: [remote] });

    // The headline of the finding: a root that is not under the active folder is a first-class root,
    // because allowedDirectories - not activeFolder - is what a local skills path is contained by.
    const added = addLocalSkill(cfg, { config: cfg, name: "shared-skill", content: "# shared v1\n" });
    expect(added.skill.path).toBe(path.join(remote, "shared-skill"));
    expect(existsSync(path.join(remote, "shared-skill", "SKILL.md"))).toBe(true);
    expect(listLocalSkills(cfg, { config: cfg }).map((skill) => skill.name)).toContain("shared-skill");
    expect(readLocalSkill(cfg, { config: cfg, name: "shared-skill" }).content).toBe("# shared v1\n");
    updateLocalSkill(cfg, { config: cfg, name: "shared-skill", content: "# shared v2\n" });
    expect(readFileSync(path.join(remote, "shared-skill", "SKILL.md"), "utf8")).toBe("# shared v2\n");

    // Revoking the directory in the console hides its skills; it must never fail the whole listing.
    const revoked = config({ allowedDirectories: [active], localSkillsDirs: [remote] });
    expect(() => listLocalSkills(revoked, { config: revoked })).not.toThrow();
    expect(listLocalSkills(revoked, { config: revoked }).map((skill) => skill.name)).not.toContain("shared-skill");

    expect(removeLocalSkill(cfg, { config: cfg, name: "shared-skill" }).removed).toBe(true);
    expect(existsSync(path.join(remote, "shared-skill"))).toBe(false);
  });

  test("lists nothing for a workstation whose skills root does not exist yet (AUD-NEW-H02)", () => {
    const solo = path.join(root, "missing-root-active");
    mkdirSync(solo, { recursive: true });
    const cfg = config({ activeFolder: solo, allowedDirectories: [solo], localSkillsDirs: [] });
    expect(existsSync(path.join(solo, ".skills"))).toBe(false);

    // A valid-but-missing root is kept by the scan, so this is an empty store, not a broken one.
    expect(listLocalSkills(cfg, { config: cfg })).toEqual([]);
    expect(rejectionMessage(() => readLocalSkill(cfg, { config: cfg, name: "anything" }))).toContain("skill not found");
  });

  test("reads an empty allowedDirectories as the active folder, and refuses anything else (AUD-NEW-H02)", () => {
    const solo = path.join(root, "empty-allowed-active");
    const insideRoot = path.join(solo, "skills-inside");
    mkdirSync(insideRoot, { recursive: true });
    const cfg = config({ activeFolder: solo, allowedDirectories: [], localSkillsDirs: [insideRoot] });
    const added = addLocalSkill(cfg, { config: cfg, name: "allowed-fallback", content: "# fb\n" });
    expect(added.skill.path).toBe(path.join(insideRoot, "allowed-fallback"));

    // The fallback must not turn into "anything goes": a root outside the active folder is still
    // refused, so its skill is not listed and a write lands in the fallback root instead.
    const outsideRoot = path.join(outside, "skills-not-allowed");
    mkdirSync(path.join(outsideRoot, "planted"), { recursive: true });
    writeFileSync(path.join(outsideRoot, "planted", "SKILL.md"), skillMarkdown("Planted"), "utf8");
    const outsideCfg = config({ activeFolder: solo, allowedDirectories: [], localSkillsDirs: [outsideRoot] });
    expect(listLocalSkills(outsideCfg, { config: outsideCfg }).map((skill) => skill.name)).not.toContain("planted");
    const fallbackWrite = addLocalSkill(outsideCfg, { config: outsideCfg, name: "planted-write", content: "# x\n" });
    expect(fallbackWrite.skill.path).toBe(path.join(solo, ".skills", "planted-write"));

    // Drop the active folder as well and no candidate is left at all: fail closed, never an empty list.
    const none = config({ activeFolder: null, allowedDirectories: [], localSkillsDirs: [outsideRoot] });
    expect(rejectionMessage(() => listLocalSkills(none, { config: none }))).toContain("no usable skills directory");
    expect(existsSync(path.join(outsideRoot, "planted-write"))).toBe(false);
  });
});

describe("local skills: roots, ordering and overrides", () => {
  test("scans every registered root and lets the earlier localSkillsDirs entry win a duplicate", () => {
    const cfg = config({ localSkillsDirs: [skillsA, skillsB] });
    addLocalSkill(cfg, { config: cfg, name: "dup-root", content: "# from a\n", directory: skillsA });
    addLocalSkill(cfg, { config: cfg, name: "dup-root", content: "# from b\n", directory: skillsB });

    const dupes = listLocalSkills(cfg, { config: cfg }).filter((skill) => skill.name === "dup-root");
    expect(dupes.length).toBe(1);
    expect(dupes[0].path).toBe(path.join(skillsA, "dup-root"));
    expect(readLocalSkill(cfg, { config: cfg, name: "dup-root" }).content).toBe("# from a\n");
  });

  test("falls back to <activeFolder>/.skills", () => {
    const cfg = config({ localSkillsDirs: [] });
    addLocalSkill(cfg, { config: cfg, name: "fallback-skill", content: "# fallback\n" });
    expect(existsSync(path.join(fallback, "fallback-skill", "SKILL.md"))).toBe(true);
    expect(listLocalSkills(cfg, { config: cfg }).map((skill) => skill.name)).toContain("fallback-skill");
    expect(readLocalSkill(cfg, { config: cfg, name: "fallback-skill" }).content).toBe("# fallback\n");
  });

  test("lets an explicit directory override the configured roots", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    addLocalSkill(cfg, { config: cfg, name: "override-dir", content: "# in b\n", directory: skillsB });

    expect(listLocalSkills(cfg, { config: cfg }).map((skill) => skill.name)).not.toContain("override-dir");
    expect(listLocalSkills(cfg, { config: cfg, directory: skillsB }).map((skill) => skill.name)).toContain("override-dir");
    expect(readLocalSkill(cfg, { config: cfg, name: "override-dir", directory: skillsB }).content).toBe("# in b\n");
    expect(rejectionMessage(() => readLocalSkill(cfg, { config: cfg, name: "override-dir" }))).toContain(
      "skill not found",
    );
  });

  test("add without a directory writes into the first usable root", () => {
    const cfg = config({ localSkillsDirs: [skillsA, skillsB] });
    const added = addLocalSkill(cfg, { config: cfg, name: "first-root", content: "# first\n" });
    expect(added.skill.path).toBe(path.join(skillsA, "first-root"));
    expect(existsSync(path.join(skillsA, "first-root", "SKILL.md"))).toBe(true);
    expect(existsSync(path.join(skillsB, "first-root"))).toBe(false);
  });

  test("updates and removes a skill in any root, not just the first (AUD-NEW-H02)", () => {
    const cfg = config({ localSkillsDirs: [skillsA, skillsB] });
    // localSkillsDirs[1] and the trailing <activeFolder>/.skills root: a locate that only looked at
    // roots[0] answered "skill not found" for both, though list and read showed them.
    addLocalSkill(cfg, { config: cfg, name: "roots-second", content: "# second v1\n", directory: skillsB });
    addLocalSkill(cfg, { config: cfg, name: "roots-fallback", content: "# fallback v1\n", directory: fallback });

    updateLocalSkill(cfg, { config: cfg, name: "roots-second", content: "# second v2\n" });
    updateLocalSkill(cfg, { config: cfg, name: "roots-fallback", content: "# fallback v2\n" });
    expect(readFileSync(path.join(skillsB, "roots-second", "SKILL.md"), "utf8")).toBe("# second v2\n");
    expect(readFileSync(path.join(fallback, "roots-fallback", "SKILL.md"), "utf8")).toBe("# fallback v2\n");

    expect(removeLocalSkill(cfg, { config: cfg, name: "roots-second" }).removed).toBe(true);
    expect(removeLocalSkill(cfg, { config: cfg, name: "roots-fallback" }).removed).toBe(true);
    expect(existsSync(path.join(skillsB, "roots-second"))).toBe(false);
    expect(existsSync(path.join(fallback, "roots-fallback"))).toBe(false);
  });

  test("refuses an ambiguous update and remove, and an explicit directory picks one copy (AUD-NEW-H02)", () => {
    const cfg = config({ localSkillsDirs: [skillsA, skillsB] });
    addLocalSkill(cfg, { config: cfg, name: "ambiguous-skill", content: "# a\n", directory: skillsA });
    addLocalSkill(cfg, { config: cfg, name: "ambiguous-skill", content: "# b\n", directory: skillsB });

    // Two matches are refused rather than guessed: rewriting one copy of a skill the operator sees
    // twice is a silent data loss, and a remove would leave the other copy behind as a surprise.
    const updateMessage = rejectionMessage(() =>
      updateLocalSkill(cfg, { config: cfg, name: "ambiguous-skill", content: "# rewritten\n" }),
    );
    expect(updateMessage).toContain("more than one skills directory");
    expect(updateMessage).toContain("pass an explicit directory");
    const removeMessage = rejectionMessage(() => removeLocalSkill(cfg, { config: cfg, name: "ambiguous-skill" }));
    expect(removeMessage).toContain("more than one skills directory");
    expect(removeMessage).toContain("pass an explicit directory");
    expect(readFileSync(path.join(skillsA, "ambiguous-skill", "SKILL.md"), "utf8")).toBe("# a\n");
    expect(readFileSync(path.join(skillsB, "ambiguous-skill", "SKILL.md"), "utf8")).toBe("# b\n");

    // The documented way out: name the directory, and only that copy changes.
    updateLocalSkill(cfg, { config: cfg, name: "ambiguous-skill", content: "# b v2\n", directory: skillsB });
    expect(readFileSync(path.join(skillsB, "ambiguous-skill", "SKILL.md"), "utf8")).toBe("# b v2\n");
    expect(readFileSync(path.join(skillsA, "ambiguous-skill", "SKILL.md"), "utf8")).toBe("# a\n");

    removeLocalSkill(cfg, { config: cfg, name: "ambiguous-skill", directory: skillsA });
    expect(existsSync(path.join(skillsA, "ambiguous-skill"))).toBe(false);
    expect(readFileSync(path.join(skillsB, "ambiguous-skill", "SKILL.md"), "utf8")).toBe("# b v2\n");
    removeLocalSkill(cfg, { config: cfg, name: "ambiguous-skill", directory: skillsB });
  });
});

describe("local skills: link escapes", () => {
  test("skips a skill folder linked outside the allowed directories and refuses to read it", () => {
    const outsideSkill = path.join(outside, "linked-out");
    mkdirSync(outsideSkill, { recursive: true });
    writeFileSync(path.join(outsideSkill, "SKILL.md"), skillMarkdown("Linked out"), "utf8");

    const cfg = config({ localSkillsDirs: [skillsA] });
    // A junction needs no elevation on Windows and a symlink needs none on POSIX, so a host that
    // refuses one is broken, not a reason to drop a security assertion silently.
    const linkedOut = linkDirectory(outsideSkill, path.join(skillsA, "linked-out"));
    expect(linkedOut).toBe(true);
    if (!linkedOut) return;

    expect(listLocalSkills(cfg, { config: cfg }).map((skill) => skill.name)).not.toContain("linked-out");
    expect(pathScopeCode(() => readLocalSkill(cfg, { config: cfg, name: "linked-out" }))).toBe("symlink_escape");
  });

  test("refuses a skill folder linked into a different allowed directory", () => {
    const otherAllowed = path.join(active, "other-allowed");
    const target = path.join(otherAllowed, "linked-other");
    mkdirSync(target, { recursive: true });
    writeFileSync(path.join(target, "SKILL.md"), "# linked other\n", "utf8");

    const linkPath = path.join(skillsA, "linked-other");
    if (existsSync(linkPath)) rmSync(linkPath, { recursive: true, force: true });
    // Both roots are allowed, so resolveScopedPath accepts the link; only the skills-root proof refuses it.
    const cfg = config({ allowedDirectories: [active, otherAllowed], localSkillsDirs: [skillsA] });
    const linkedOther = linkDirectory(target, linkPath);
    expect(linkedOther).toBe(true);
    if (!linkedOther) return;

    expect(listLocalSkills(cfg, { config: cfg }).map((skill) => skill.name)).not.toContain("linked-other");
    expect(pathScopeCode(() => readLocalSkill(cfg, { config: cfg, name: "linked-other" }))).toBe("symlink_escape");
    expect(pathScopeCode(() => removeLocalSkill(cfg, { config: cfg, name: "linked-other" }))).toBe("symlink_escape");
    expect(existsSync(path.join(target, "SKILL.md"))).toBe(true); // nothing outside the skills root was deleted
  });

  test("refuses a skill folder linked at its own skills root, and the refused delete takes nothing with it", () => {
    const sibling = path.join(skillsA, "keepme");
    mkdirSync(sibling, { recursive: true });
    writeFileSync(path.join(sibling, "SKILL.md"), skillMarkdown("Keep me"), "utf8");

    // S1 (release-blocking): a junction at <root>/evil-root pointing at <root> itself.
    // resolveScopedPath answers the root and isPathInside(root, root) is true, so before the
    // leaf-is-a-link assertion a remove wiped every skill in the root - or, with
    // localSkillsDirs: [activeFolder], the whole project directory.
    const rootLink = path.join(skillsA, "evil-root");
    if (existsSync(rootLink)) rmSync(rootLink, { recursive: true, force: true });
    const linked = linkDirectory(skillsA, rootLink);
    expect(linked).toBe(true);
    if (!linked) return;

    // The bug's precondition, pinned: the link really resolves to the skills root itself.
    expect(realpathSync(rootLink)).toBe(realpathSync(skillsA));

    const cfg = config({ localSkillsDirs: [skillsA] });
    try {
      expect(pathScopeCode(() => removeLocalSkill(cfg, { config: cfg, name: "evil-root" }))).toBe("symlink_escape");
      // A name the store refuses to read must not be offered by a listing either.
      expect(listLocalSkills(cfg, { config: cfg }).map((skill) => skill.name)).not.toContain("evil-root");
      expect(pathScopeCode(() => readLocalSkill(cfg, { config: cfg, name: "evil-root" }))).toBe("symlink_escape");
      expect(pathScopeCode(() => updateLocalSkill(cfg, { config: cfg, name: "evil-root", content: "# pwn\n" }))).toBe(
        "symlink_escape",
      );

      // The point of the S1 case: after the refused delete everything the link pointed at is still there.
      expect(existsSync(skillsA)).toBe(true);
      expect(existsSync(path.join(sibling, "SKILL.md"))).toBe(true);
      expect(readLocalSkill(cfg, { config: cfg, name: "keepme" }).content).toContain("# Keep me");
    } finally {
      unlinkDirectoryLink(rootLink);
    }
    // Teardown must not have walked the link either.
    expect(existsSync(skillsA)).toBe(true);
    expect(existsSync(path.join(sibling, "SKILL.md"))).toBe(true);
    rmSync(sibling, { recursive: true, force: true });
  });

  test("refuses a skill name linked to a real directory the slug pattern keeps out of reach", () => {
    // S2 sibling: <root>/evil-git -> <root>/.git. The target is a real directory inside the root, so
    // only the leaf-is-a-link assertion separates "a skill called evil-git" from the repo metadata,
    // and the recursive delete would take a directory no slug can ever name.
    const dotGit = path.join(skillsA, ".git");
    mkdirSync(dotGit, { recursive: true });
    writeFileSync(path.join(dotGit, "config"), "[core]\n", "utf8");
    const link = path.join(skillsA, "evil-git");
    if (existsSync(link)) rmSync(link, { recursive: true, force: true });
    const linked = linkDirectory(dotGit, link);
    expect(linked).toBe(true);
    if (!linked) return;

    const cfg = config({ localSkillsDirs: [skillsA] });
    try {
      expect(pathScopeCode(() => removeLocalSkill(cfg, { config: cfg, name: "evil-git" }))).toBe("symlink_escape");
      expect(existsSync(path.join(dotGit, "config"))).toBe(true);
    } finally {
      unlinkDirectoryLink(link);
    }
    expect(existsSync(path.join(dotGit, "config"))).toBe(true);
    rmSync(dotGit, { recursive: true, force: true });
  });
});

describe("local skills: CRUD", () => {
  test("adds SKILL.md plus a supporting file and reports a local summary", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    const content = skillMarkdown("Crud add");
    const result = addLocalSkill(cfg, { config: cfg, name: "crud-add", content, files: { "references/api.md": "api-reference" } });

    expect(result.created).toBe(true);
    const skill = result.skill;
    expect(skill.name).toBe("crud-add");
    expect(skill.scope).toBe("local");
    expect(skill.description).toBe("Crud add skill");
    expect(skill.tags).toEqual(["local", "test"]);
    expect(skill.version).toBe("2.0.0");
    expect(path.isAbsolute(skill.path)).toBe(true); // a local skill belongs to this machine
    expect(skill.path).toBe(path.join(skillsA, "crud-add"));
    expect(skill.workstationId).toBe(cfg.id);
    expect(skill.files).toEqual(["SKILL.md", "references/api.md"]);
    expect(skill.updatedAt).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);

    expect(readFileSync(path.join(skillsA, "crud-add", "SKILL.md"), "utf8")).toBe(content);
    expect(readFileSync(path.join(skillsA, "crud-add", "references", "api.md"), "utf8")).toBe("api-reference");
  });

  test("reads SKILL.md and one supporting file by relative path", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    const content = skillMarkdown("Crud read");
    addLocalSkill(cfg, { config: cfg, name: "crud-read", content, files: { "references/api.md": "read-api" } });

    const detail = readLocalSkill(cfg, { config: cfg, name: "crud-read" });
    expect(detail.content).toBe(content);
    expect(detail.filePath).toBeUndefined();
    expect(detail.fileContent).toBeUndefined();

    const withFile = readLocalSkill(cfg, { config: cfg, name: "crud-read", filePath: "references/api.md" });
    expect(withFile.content).toBe(content);
    expect(withFile.filePath).toBe("references/api.md");
    expect(withFile.fileContent).toBe("read-api");

    expect(
      rejectionMessage(() => readLocalSkill(cfg, { config: cfg, name: "crud-read", filePath: "references/missing.md" })),
    ).toContain("skill file not found");
    expect(rejectionMessage(() => readLocalSkill(cfg, { config: cfg, name: "no-such-skill" }))).toContain("skill not found");
  });

  test("updates content, adds and overwrites files, and deletes one", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    addLocalSkill(cfg, {
      config: cfg,
      name: "crud-update",
      content: "# v1\n",
      files: { "references/one.md": "one-v1", "references/old.md": "old" },
    });

    const result = updateLocalSkill(cfg, {
      config: cfg,
      name: "crud-update",
      content: "# v2\n",
      files: { "references/one.md": "one-v2", "scripts/run.sh": "echo hi" },
      deleteFiles: ["references/old.md", "references/gone.md"],
    });
    expect(result.updated).toBe(true);
    expect(result.writtenFiles).toEqual(["SKILL.md", "references/one.md", "scripts/run.sh"]);
    expect(result.deletedFiles).toEqual(["references/old.md"]); // the missing entry is skipped, not an error
    expect(result.skill.files).toEqual(["SKILL.md", "references/one.md", "scripts/run.sh"]);
    expect(readFileSync(path.join(skillsA, "crud-update", "SKILL.md"), "utf8")).toBe("# v2\n");
    expect(readFileSync(path.join(skillsA, "crud-update", "references", "one.md"), "utf8")).toBe("one-v2");
    expect(readFileSync(path.join(skillsA, "crud-update", "scripts", "run.sh"), "utf8")).toBe("echo hi");
    expect(existsSync(path.join(skillsA, "crud-update", "references", "old.md"))).toBe(false);
  });

  test("refuses to delete SKILL.md in any letter case", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    addLocalSkill(cfg, { config: cfg, name: "crud-skill-md", content: "# keep\n" });
    expect(
      rejectionMessage(() => updateLocalSkill(cfg, { config: cfg, name: "crud-skill-md", deleteFiles: ["skill.md"] })),
    ).toContain("SKILL.md cannot be deleted");
    expect(
      rejectionMessage(() => updateLocalSkill(cfg, { config: cfg, name: "crud-skill-md", deleteFiles: ["SKILL.MD"] })),
    ).toContain("SKILL.md cannot be deleted");
    expect(readFileSync(path.join(skillsA, "crud-skill-md", "SKILL.md"), "utf8")).toBe("# keep\n");
  });

  test("refuses an update with nothing to change and an empty body on add or update", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    addLocalSkill(cfg, { config: cfg, name: "crud-empty", content: "# empty\n" });

    expect(rejectionMessage(() => updateLocalSkill(cfg, { config: cfg, name: "crud-empty" }))).toContain(
      "nothing to update",
    );
    expect(rejectionMessage(() => updateLocalSkill(cfg, { config: cfg, name: "crud-empty", content: "   " }))).toContain(
      "skill content must not be empty",
    );
    expect(rejectionMessage(() => addLocalSkill(cfg, { config: cfg, name: "crud-blank", content: "  \n" }))).toContain(
      "skill content must not be empty",
    );
    expect(existsSync(path.join(skillsA, "crud-blank"))).toBe(false);
  });

  test("removes the folder and reports later read, update and remove as skill not found", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    addLocalSkill(cfg, { config: cfg, name: "crud-remove", content: "# remove\n", files: { "references/a.md": "a" } });

    const removed = removeLocalSkill(cfg, { config: cfg, name: "crud-remove" });
    expect(removed.removed).toBe(true);
    expect(removed.scope).toBe("local");
    expect(removed.name).toBe("crud-remove");
    expect(removed.workstationId).toBe(cfg.id);
    expect(existsSync(path.join(skillsA, "crud-remove"))).toBe(false);

    expect(rejectionMessage(() => removeLocalSkill(cfg, { config: cfg, name: "crud-remove" }))).toContain("skill not found");
    expect(rejectionMessage(() => readLocalSkill(cfg, { config: cfg, name: "crud-remove" }))).toContain("skill not found");
    expect(
      rejectionMessage(() => updateLocalSkill(cfg, { config: cfg, name: "crud-remove", content: "# x\n" })),
    ).toContain("skill not found");
  });

  test("reports a duplicate add as skill already exists", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    addLocalSkill(cfg, { config: cfg, name: "crud-dup", content: "# first\n" });
    expect(rejectionMessage(() => addLocalSkill(cfg, { config: cfg, name: "crud-dup", content: "# second\n" }))).toContain(
      "skill already exists",
    );
    expect(readFileSync(path.join(skillsA, "crud-dup", "SKILL.md"), "utf8")).toBe("# first\n");
  });
});

describe("local skills: rejections before any write", () => {
  test("rejects an invalid slug and a traversal or absolute file path", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    for (const name of ["Upper", "-lead", "a/b", "..", "a".repeat(65)]) {
      expect(rejectionMessage(() => addLocalSkill(cfg, { config: cfg, name, content: "# x\n" }))).toContain(
        "invalid skill name",
      );
    }
    expect(
      rejectionMessage(() =>
        addLocalSkill(cfg, { config: cfg, name: "crud-traversal", content: "# x\n", files: { "../escape.md": "x" } }),
      ),
    ).toContain("must not traverse upward");
    expect(
      rejectionMessage(() =>
        addLocalSkill(cfg, {
          config: cfg,
          name: "crud-absolute",
          content: "# x\n",
          files: { [path.join(outside, "x.md")]: "x" },
        }),
      ),
    ).toContain("must be relative");
    expect(existsSync(path.join(skillsA, "crud-traversal"))).toBe(false);
    expect(existsSync(path.join(skillsA, "crud-absolute"))).toBe(false);
    expect(existsSync(path.join(outside, "escape.md"))).toBe(false);
  });

  test("refuses a skill over the file count cap before writing anything", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    const files: Record<string, string> = {};
    for (let index = 0; index <= MAX_SKILL_FILES; index += 1) files["notes/" + index + ".md"] = "n";
    expect(rejectionMessage(() => addLocalSkill(cfg, { config: cfg, name: "crud-many", content: "# many\n", files }))).toContain(
      "at most 50 files",
    );
    expect(existsSync(path.join(skillsA, "crud-many"))).toBe(false);
  });

  test("refuses a file over the byte cap before writing anything", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    const oversized = "x".repeat(MAX_SKILL_FILE_BYTES + 1);
    expect(rejectionMessage(() => addLocalSkill(cfg, { config: cfg, name: "crud-big-md", content: oversized }))).toContain(
      "the limit is",
    );
    expect(
      rejectionMessage(() =>
        addLocalSkill(cfg, { config: cfg, name: "crud-big-file", content: "# ok\n", files: { "references/big.md": oversized } }),
      ),
    ).toContain("the limit is");
    expect(existsSync(path.join(skillsA, "crud-big-md"))).toBe(false);
    expect(existsSync(path.join(skillsA, "crud-big-file"))).toBe(false);
  });

  test("counts an update against the cap and writes nothing when it refuses", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    const files: Record<string, string> = {};
    for (let index = 0; index < MAX_SKILL_FILES - 1; index += 1) files["notes/" + index + ".md"] = "n";
    const created = addLocalSkill(cfg, { config: cfg, name: "crud-cap", content: "# cap\n", files });
    expect(created.skill.files.length).toBe(MAX_SKILL_FILES);

    expect(
      rejectionMessage(() => updateLocalSkill(cfg, { config: cfg, name: "crud-cap", files: { "notes/extra.md": "n" } })),
    ).toContain("at most 50 files");
    expect(readLocalSkill(cfg, { config: cfg, name: "crud-cap" }).files.length).toBe(MAX_SKILL_FILES);
    expect(existsSync(path.join(skillsA, "crud-cap", "notes", "extra.md"))).toBe(false);
  });

  test("refuses to read a supporting file over the byte cap while SKILL.md still reads (AUD-NEW-M05)", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    addLocalSkill(cfg, { config: cfg, name: "crud-big-support", content: "# manifest\n" });
    // Written straight to disk on purpose: the store's own add refuses this size, so the read must not
    // trust that every file under a skill folder was validated on the way in.
    const big = path.join(skillsA, "crud-big-support", "references", "big.md");
    mkdirSync(path.dirname(big), { recursive: true });
    writeFileSync(big, "x".repeat(MAX_SKILL_FILE_BYTES + 1), "utf8");

    expect(
      rejectionMessage(() => readLocalSkill(cfg, { config: cfg, name: "crud-big-support", filePath: "references/big.md" })),
    ).toContain("the limit is");
    const manifest = readLocalSkill(cfg, { config: cfg, name: "crud-big-support" });
    expect(manifest.content).toBe("# manifest\n");
    expect(manifest.filePath).toBeUndefined();
  });

  test("refuses a files key that would shadow SKILL.md, on add and on update (AUD-NEW-M05)", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    const message = "SKILL.md cannot be supplied through files; use content";
    // A caller-supplied manifest would replace the editor's own text behind its back, and on Windows
    // "skill.md" is the very same file, so every spelling is refused with the same message.
    for (const key of ["SKILL.md", "skill.md", "Skill.MD"]) {
      expect(
        rejectionMessage(() =>
          addLocalSkill(cfg, { config: cfg, name: "shadow-add", content: "# real\n", files: { [key]: "# shadow\n" } }),
        ),
      ).toBe(message);
    }
    expect(existsSync(path.join(skillsA, "shadow-add"))).toBe(false);

    addLocalSkill(cfg, { config: cfg, name: "shadow-update", content: "# real\n" });
    for (const key of ["SKILL.md", "skill.md", "Skill.MD"]) {
      expect(
        rejectionMessage(() =>
          updateLocalSkill(cfg, { config: cfg, name: "shadow-update", files: { [key]: "# shadow\n" } }),
        ),
      ).toBe(message);
    }
    expect(readFileSync(path.join(skillsA, "shadow-update", "SKILL.md"), "utf8")).toBe("# real\n");
  });
});

describe("local skills: atomic creation, symlink mutation guards and path collisions (AUD-V15-L11)", () => {
  test("addLocalSkill refuses duplicate skill cleanly (directory or file) without touching existing data", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    addLocalSkill(cfg, { config: cfg, name: "atomic-dup", content: "# original\n" });
    expect(rejectionMessage(() => addLocalSkill(cfg, { config: cfg, name: "atomic-dup", content: "# second\n" }))).toContain(
      "skill already exists",
    );
    expect(readFileSync(path.join(skillsA, "atomic-dup", "SKILL.md"), "utf8")).toBe("# original\n");

    // A regular file sitting at the slug path must also fail as "already exists" rather than crashing or overwriting.
    const occupyingFile = path.join(skillsA, "atomic-file-conflict");
    writeFileSync(occupyingFile, "do-not-overwrite", "utf8");
    try {
      expect(
        rejectionMessage(() => addLocalSkill(cfg, { config: cfg, name: "atomic-file-conflict", content: "# new\n" })),
      ).toContain("skill already exists");
      expect(readFileSync(occupyingFile, "utf8")).toBe("do-not-overwrite");
    } finally {
      unlinkSync(occupyingFile);
    }
  });

  test("addLocalSkill cleans up its newly created partial folder when writing a supporting file fails", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    // A 300-character filename segment passes string validation but fails OS writeFileSync (ENAMETOOLONG / EINVAL)
    // after the leaf skill folder and SKILL.md have already been created.
    const impossibleName = "x".repeat(300) + ".md";
    expect(() =>
      addLocalSkill(cfg, {
        config: cfg,
        name: "partial-cleanup",
        content: "# partial\n",
        files: { [impossibleName]: "boom" },
      }),
    ).toThrow();
    expect(existsSync(path.join(skillsA, "partial-cleanup"))).toBe(false);
  });

  test("addLocalSkill and updateLocalSkill reject file/directory prefix collisions and directory-like paths", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    for (const badFiles of [
      { notes: "as-file", "notes/sub.md": "as-dir" },
      { "Notes/sub.md": "as-dir", notes: "as-file" },
      { "ref/a.md": "one", "REF/a.md": "two" },
    ]) {
      expect(
        rejectionMessage(() =>
          addLocalSkill(cfg, { config: cfg, name: "collide-add", content: "# collide\n", files: badFiles }),
        ),
      ).toContain("conflicting skill file paths");
    }
    expect(existsSync(path.join(skillsA, "collide-add"))).toBe(false);

    for (const dirPath of [".", "notes/", "a/./b"]) {
      expect(
        rejectionMessage(() =>
          addLocalSkill(cfg, { config: cfg, name: "dir-path-add", content: "# x\n", files: { [dirPath]: "x" } }),
        ),
      ).toContain("skill file path must name a file");
    }
    expect(existsSync(path.join(skillsA, "dir-path-add"))).toBe(false);

    addLocalSkill(cfg, { config: cfg, name: "collide-update", content: "# before\n" });
    expect(
      rejectionMessage(() =>
        updateLocalSkill(cfg, {
          config: cfg,
          name: "collide-update",
          content: "# should-not-write\n",
          files: { ref: "a", "ref/child.md": "b" },
        }),
      ),
    ).toContain("conflicting skill file paths");
    expect(readFileSync(path.join(skillsA, "collide-update", "SKILL.md"), "utf8")).toBe("# before\n");
  });

  test("updateLocalSkill refuses writing or deleting through a symlinked supporting directory before mutating SKILL.md", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    addLocalSkill(cfg, { config: cfg, name: "symlink-support-dir", content: "# keep-manifest\n" });
    const skillDir = path.join(skillsA, "symlink-support-dir");
    const selfLink = path.join(skillDir, "self-dir");
    const outLink = path.join(skillDir, "out-dir");

    expect(linkDirectory(skillDir, selfLink)).toBe(true);
    expect(linkDirectory(outside, outLink)).toBe(true);
    try {
      // Traversing a symlinked subdir to write SKILL.md or outside files must fail before SKILL.md is touched.
      expect(
        pathScopeCode(() =>
          updateLocalSkill(cfg, {
            config: cfg,
            name: "symlink-support-dir",
            content: "# should-not-land\n",
            files: { "self-dir/SKILL.md": "# hijacked\n" },
          }),
        ),
      ).toBe("symlink_escape");
      expect(
        pathScopeCode(() =>
          updateLocalSkill(cfg, {
            config: cfg,
            name: "symlink-support-dir",
            files: { "out-dir/pwn.md": "escaped" },
          }),
        ),
      ).toBe("symlink_escape");
      expect(
        pathScopeCode(() =>
          updateLocalSkill(cfg, {
            config: cfg,
            name: "symlink-support-dir",
            deleteFiles: ["self-dir/SKILL.md"],
          }),
        ),
      ).toBe("symlink_escape");

      expect(readFileSync(path.join(skillDir, "SKILL.md"), "utf8")).toBe("# keep-manifest\n");
      expect(existsSync(path.join(outside, "pwn.md"))).toBe(false);
    } finally {
      unlinkDirectoryLink(selfLink);
      unlinkDirectoryLink(outLink);
    }
  });

  test("updateLocalSkill refuses writing or deleting a leaf supporting file symlink targeting SKILL.md or outside scope", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    addLocalSkill(cfg, { config: cfg, name: "symlink-support-file", content: "# keep-file-manifest\n" });
    const skillDir = path.join(skillsA, "symlink-support-file");
    const manifestAlias = path.join(skillDir, "alias.md");
    const externalAlias = path.join(skillDir, "external.md");

    try {
      symlinkSync(path.join(skillDir, "SKILL.md"), manifestAlias, "file");
      symlinkSync(path.join(outside, "secret.txt"), externalAlias, "file");
    } catch {
      return; // Windows without Developer Mode refuses file symlinks with EPERM; directory link test above always runs.
    }

    try {
      expect(
        pathScopeCode(() =>
          updateLocalSkill(cfg, {
            config: cfg,
            name: "symlink-support-file",
            files: { "alias.md": "# clobbered\n" },
          }),
        ),
      ).toBe("symlink_escape");
      expect(
        pathScopeCode(() =>
          updateLocalSkill(cfg, {
            config: cfg,
            name: "symlink-support-file",
            files: { "external.md": "clobbered-outside" },
          }),
        ),
      ).toBe("symlink_escape");
      expect(
        pathScopeCode(() =>
          updateLocalSkill(cfg, {
            config: cfg,
            name: "symlink-support-file",
            deleteFiles: ["alias.md"],
          }),
        ),
      ).toBe("symlink_escape");

      expect(readFileSync(path.join(skillDir, "SKILL.md"), "utf8")).toBe("# keep-file-manifest\n");
      expect(readFileSync(path.join(outside, "secret.txt"), "utf8")).toBe("outside-the-scope");
    } finally {
      for (const link of [manifestAlias, externalAlias]) {
        try {
          unlinkSync(link);
        } catch {
          // ignore
        }
      }
    }
  });
});
/**
 * v1.5.0 Item 7: config.apply and config.sync both run this normalizer before the config reaches any
 * store, so its output is the only shape the local skills store ever sees.
 */
describe("config normalizer (v1.5.0 Item 7)", () => {
  /** A relay push as it can arrive: typed on the wire, not trustworthy in its fields. */
  function rawConfig(overrides: Record<string, unknown>): AgentConfig {
    return { ...config(), ...overrides } as unknown as AgentConfig;
  }

  test("keeps only usable strings, drops blanks and duplicates, and preserves the first-occurrence order", () => {
    const unresolved = skillsA + path.sep + ".." + path.sep + "skills-a";
    const normalized = normalizeAgentConfig(
      rawConfig({
        localSkillsDirs: [skillsB, "   ", null, 7, skillsA, skillsB, { path: skillsB }, ["nested", skillsA], "", unresolved],
        allowedDirectories: [active, null, active, 12, true],
        blockedCommands: ["rm -rf /", 42, "  ", "rm -rf /", null, { regex: "x" }],
      }),
    );

    expect(normalized.localSkillsDirs).toEqual([skillsB, skillsA, unresolved]);
    expect(normalized.allowedDirectories).toEqual([active]);
    expect(normalized.blockedCommands).toEqual(["rm -rf /"]);
    // Verbatim, not resolved: a path that survived is the exact string the relay sent.
    expect(normalized.localSkillsDirs[0]).toBe(skillsB);
    expect(normalized.localSkillsDirs[2]).toBe(unresolved);
  });

  test("defaults a missing or non-array field to an empty array and never throws on junk", () => {
    const empty = normalizeAgentConfig({} as AgentConfig);
    expect(empty.allowedDirectories).toEqual([]);
    expect(empty.localSkillsDirs).toEqual([]);
    expect(empty.blockedCommands).toEqual([]);

    for (const value of [null, "not-an-array", 42, { path: "x" }, true]) {
      const normalized = normalizeAgentConfig(
        rawConfig({ allowedDirectories: value, localSkillsDirs: value, blockedCommands: value }),
      );
      expect(normalized.allowedDirectories).toEqual([]);
      expect(normalized.localSkillsDirs).toEqual([]);
      expect(normalized.blockedCommands).toEqual([]);
    }
    // The array itself is kept, its junk entries are not: a nested array is dropped, not copied.
    expect(normalizeAgentConfig(rawConfig({ localSkillsDirs: [["a"], "b"] })).localSkillsDirs).toEqual(["b"]);
  });

  test("returns a fresh object and fresh arrays, so mutating the result never touches the input", () => {
    const cfg = config({ localSkillsDirs: [skillsA] });
    const normalized = normalizeAgentConfig(cfg);
    expect(normalized).not.toBe(cfg);
    expect(normalized.localSkillsDirs).not.toBe(cfg.localSkillsDirs);
    expect(normalized.allowedDirectories).not.toBe(cfg.allowedDirectories);
    expect(normalized.blockedCommands).not.toBe(cfg.blockedCommands);

    normalized.localSkillsDirs.push(skillsB);
    normalized.allowedDirectories.length = 0;
    normalized.blockedCommands.push("shutdown");
    expect(cfg.localSkillsDirs).toEqual([skillsA]);
    expect(cfg.allowedDirectories).toEqual([active]);
    expect(cfg.blockedCommands).toEqual([]);
  });

  test("keeps every other field as sent, including a null active folder and the shell preference", () => {
    const cfg = config({ activeFolder: null });
    const normalized = normalizeAgentConfig(cfg);
    expect(normalized.id).toBe("ws-skills");
    expect(normalized.activeFolder).toBeNull();
    expect(normalized.blockedCommandsEnabled).toBe(true);
    expect(normalized.permissionMode).toBe("full_access");
    expect(normalized.shellPreference).toEqual(cfg.shellPreference);
  });
});

describe("the normalized config is what the local skills store accepts (v1.5.0 Item 7)", () => {
  test("a root list with a duplicate and a null entry normalizes to one usable root, and its skill is listed", () => {
    const strict = config({ localSkillsDirs: [skillsB] });
    addLocalSkill(strict, {
      config: strict,
      name: "normalized-root",
      content: skillMarkdown("Normalized root"),
      directory: skillsB,
    });

    // Exactly the payload a config.apply push can carry: the store must see one root, not three.
    const raw = { ...strict, localSkillsDirs: [skillsB, skillsB, null, 7] } as unknown as AgentConfig;
    const normalized = normalizeAgentConfig(raw);
    expect(normalized.localSkillsDirs).toEqual([skillsB]);

    expect(listLocalSkills(normalized, { config: normalized }).map((skill) => skill.name)).toContain("normalized-root");
    expect(readLocalSkill(normalized, { config: normalized, name: "normalized-root" }).path).toBe(
      path.join(skillsB, "normalized-root"),
    );
  });
});
