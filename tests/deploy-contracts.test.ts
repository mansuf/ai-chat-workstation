import { describe, expect, it } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { migrations } from "../packages/shared/src/db/migrations.ts";

const REPO_ROOT = path.resolve(import.meta.dir, "..");

function readRepoFile(relativePath: string): string {
  return readFileSync(path.join(REPO_ROOT, relativePath), "utf8");
}

function extractNginxLocationBlock(config: string, headerPattern: RegExp): string {
  const match = headerPattern.exec(config);
  if (!match) throw new Error(`nginx location block not found: ${headerPattern}`);
  const start = match.index;
  let depth = 0;
  let opened = false;
  for (let i = start; i < config.length; i++) {
    const ch = config[i];
    if (ch === "{") {
      depth++;
      opened = true;
    } else if (ch === "}") {
      depth--;
      if (opened && depth === 0) return config.slice(start, i + 1);
    }
  }
  throw new Error(`unterminated nginx location block: ${headerPattern}`);
}

describe("deploy/nginx/ai-chat-workstation-relay.conf contracts", () => {
  const vhost = readRepoFile("deploy/nginx/ai-chat-workstation-relay.conf");
  const uncommented = vhost
    .split("\n")
    .filter((line) => !/^\s*#/.test(line))
    .join("\n");

  it("blocks /internal with a ^~ prefix 404 barrier, uses modern http2 on;, and never proxies admin port 8121", () => {
    const internalBlock = extractNginxLocationBlock(vhost, /location\s+\^~\s+\/internal\s*\{/);
    expect(internalBlock).toMatch(/return\s+404;/);
    expect(uncommented).toContain("http2 on;");
    expect(uncommented).not.toMatch(/listen\s+443\s+ssl\s+http2\b/);
    expect(uncommented).toContain("ssl_session_tickets off;");
    expect(uncommented).not.toContain("8121");
  });

  it("rate-limits /oauth/ with limit_req_zone and client_max_body_size 64k", () => {
    expect(uncommented).toMatch(/limit_req_zone\s+\$binary_remote_addr\s+zone=acw_oauth:10m\s+rate=[^;]+;/);
    const oauthBlock = extractNginxLocationBlock(vhost, /location\s+\^~\s+\/oauth\/\s*\{/);
    expect(oauthBlock).toMatch(/limit_req\s+zone=acw_oauth\b[^;]*;/);
    expect(oauthBlock).toContain("client_max_body_size 64k;");
    expect(oauthBlock).toContain("proxy_set_header X-Forwarded-For $remote_addr;");
    expect(oauthBlock).toContain("add_header Strict-Transport-Security");
  });

  it("sets proxy_read_timeout 2460s and disables buffering on /mcp", () => {
    const mcpBlock = extractNginxLocationBlock(vhost, /location\s+=\s+\/mcp\s*\{/);
    expect(mcpBlock).toContain("proxy_read_timeout 2460s;");
    expect(mcpBlock).toContain("proxy_send_timeout 2460s;");
    expect(mcpBlock).toContain("proxy_buffering off;");
    expect(mcpBlock).toContain("add_header X-Accel-Buffering no always;");
  });

  it("rate-limits /ws/agent upgrades with HTTP 429 and forwards WebSocket headers", () => {
    expect(uncommented).toMatch(/limit_req_zone\s+\$binary_remote_addr\s+zone=acw_agent_ws:10m\s+rate=[^;]+;/);
    const wsBlock = extractNginxLocationBlock(vhost, /location\s+=\s+\/ws\/agent\s*\{/);
    expect(wsBlock).toMatch(/limit_req\s+zone=acw_agent_ws\b[^;]*nodelay;/);
    expect(wsBlock).toContain("limit_req_status 429;");
    expect(wsBlock).toContain("proxy_set_header Upgrade $http_upgrade;");
  });
});

describe("deploy/nginx/ai-chat-workstation-admin.conf contracts", () => {
  const vhost = readRepoFile("deploy/nginx/ai-chat-workstation-admin.conf");
  const uncommented = vhost
    .split("\n")
    .filter((line) => !/^\s*#/.test(line))
    .join("\n");

  it("blocks /internal with a ^~ 404 barrier, uses modern http2 on;, and proxies only port 8121", () => {
    const internalBlock = extractNginxLocationBlock(vhost, /location\s+\^~\s+\/internal\s*\{/);
    expect(internalBlock).toMatch(/return\s+404;/);
    expect(uncommented).toContain("http2 on;");
    expect(uncommented).not.toMatch(/listen\s+443\s+ssl\s+http2\b/);
    expect(uncommented).toContain("ssl_session_tickets off;");
    expect(uncommented).toContain("127.0.0.1:8121");
    expect(uncommented).not.toContain("8120");
  });

  it("disables buffering for SSE /api/events, rate-limits /api/auth/, and caps /api/ bodies at 16m", () => {
    const eventsBlock = extractNginxLocationBlock(vhost, /location\s+=\s+\/api\/events\s*\{/);
    expect(eventsBlock).toContain("proxy_buffering off;");
    expect(eventsBlock).toContain("add_header X-Accel-Buffering no always;");

    expect(uncommented).toMatch(/limit_req_zone\s+\$binary_remote_addr\s+zone=acw_admin_auth:10m\s+rate=[^;]+;/);
    const authBlock = extractNginxLocationBlock(vhost, /location\s+\^~\s+\/api\/auth\/\s*\{/);
    expect(authBlock).toMatch(/limit_req\s+zone=acw_admin_auth\b[^;]*;/);
    expect(authBlock).toContain("proxy_set_header X-Forwarded-For $remote_addr;");

    const apiBlock = extractNginxLocationBlock(vhost, /location\s+\^~\s+\/api\/\s*\{/);
    expect(apiBlock).toContain("client_max_body_size 16m;");
  });
});

describe("deploy/caddy/Caddyfile contracts", () => {
  const caddy = readRepoFile("deploy/caddy/Caddyfile");
  const uncommented = caddy
    .split("\n")
    .filter((line) => !/^\s*#/.test(line))
    .join("\n");

  it("blocks /internal and /internal/* and never proxies admin port 8121", () => {
    expect(uncommented).toContain("path /internal /internal/*");
    expect(uncommented).toContain("respond @internal 404");
    expect(uncommented).not.toContain("8121");
  });
});

describe("docker-compose.yml hardening contracts", () => {
  const compose = readRepoFile("docker-compose.yml");
  const uncommented = compose
    .split("\n")
    .filter((line) => !/^\s*#/.test(line))
    .join("\n");

  it("keeps relay and admin hardened with shared service:relay loopback netns and localhost-only admin port", () => {
    expect(uncommented).toContain('network_mode: "service:relay"');
    expect(uncommented).toContain('"127.0.0.1:${ADMIN_PORT:-8121}:8121"');
    expect(uncommented).toContain("cap_drop: [ALL]");
    expect(uncommented).toContain('security_opt: ["no-new-privileges:true"]');
    expect(uncommented).toContain("read_only: true");
    expect(uncommented).toContain("mem_limit: 512m");
    expect(uncommented).toContain("memswap_limit: 512m");
    expect(uncommented).toContain("pids_limit: 256");
    expect(uncommented).toMatch(/tmpfs:\s*\["\/tmp:rw,noexec,nosuid,nodev,size=64m"\]/);
  });

  it("runs data-init and schema migrations before starting relay and admin", () => {
    expect(uncommented).toContain("chown -R 10001:10001 /data/skills /data/mcps && chmod 700 /data/skills /data/mcps");
    expect(uncommented).toContain('command: ["bun", "packages/shared/src/db/migrate.ts"]');
    expect(uncommented).toContain("condition: service_completed_successfully");
  });

  it("mounts persistent skills and mcps volumes and uses published Docker Hub image names", () => {
    expect(uncommented).toContain("acw_skills:/data/skills");
    expect(uncommented).toContain("acw_mcps:/data/mcps");
    expect(uncommented).toContain("mansuf/ai-chat-workstation-relay:latest");
    expect(uncommented).toContain("mansuf/ai-chat-workstation-admin:latest");
  });
});

describe("Dockerfile contracts", () => {
  const relayDockerfile = readRepoFile("deploy/mcp-relay/Dockerfile");
  const adminDockerfile = readRepoFile("deploy/mcp-admin/Dockerfile");

  for (const [label, content, manifestPath, expectedName] of [
    ["deploy/mcp-relay/Dockerfile", relayDockerfile, "packages/mcp-relay/package.json", "@mansuf/ai-chat-workstation-relay"],
    ["deploy/mcp-admin/Dockerfile", adminDockerfile, "packages/admin-server/package.json", "@mansuf/ai-chat-workstation-admin"],
  ] as const) {
    it(`${label} pins oven/bun:1.4.5-alpine, runs as UID 10001, includes MIT OCI labels, and filters prod deps matching ${manifestPath}`, () => {
      const pkg = JSON.parse(readRepoFile(manifestPath)) as { name?: string };
      expect(pkg.name).toBe(expectedName);
      expect(content).toContain("FROM oven/bun:1.4.5-alpine");
      expect(content).not.toContain("oven/bun:1-alpine");
      expect(content).toContain("USER 10001:10001");
      expect(content).toContain('org.opencontainers.image.licenses="MIT"');
      expect(content).toContain('org.opencontainers.image.source="https://github.com/mansuf/ai-chat-workstation"');
      expect(content).toMatch(
        new RegExp(`bun install --frozen-lockfile --production --filter "${expectedName}" --filter "@ai-chat-workstation/shared"`),
      );
    });
  }

  it("deploy/mcp-relay/Dockerfile declares GLOBAL_SKILLS_DIR=/data/skills and GLOBAL_MCPS_DIR=/data/mcps", () => {
    expect(relayDockerfile).toContain("ENV GLOBAL_SKILLS_DIR=/data/skills");
    expect(relayDockerfile).toContain("ENV GLOBAL_MCPS_DIR=/data/mcps");
    expect(relayDockerfile).toContain("/data/skills /data/mcps");
  });
});

describe("Schema migration atomicity contracts (017-044)", () => {
  it("contains migrations 017 through 044, each with exactly 1 SQL statement", () => {
    const byId = new Map(migrations.map((m) => [m.id, m]));
    const v2Ids = [
      "017_admin_users_is_active",
      "018_workstations_owner_user_id",
      "019_backfill_workstations_owner",
      "020_idx_workstations_owner_default",
      "021_fk_workstations_owner",
      "022_workstations_local_mcps_dirs",
      "023_oauth_clients_owner_user_id",
      "024_backfill_oauth_clients_owner",
      "025_idx_oauth_clients_owner",
      "026_fk_oauth_clients_owner",
      "027_approval_requests_owner_user_id",
      "028_backfill_approval_requests_owner",
      "029_idx_approval_requests_owner_status",
      "030_command_history_owner_user_id",
      "031_backfill_command_history_owner",
      "032_idx_command_history_owner_created",
      "033_user_settings_table",
      "034_backfill_user_settings_policy",
      "035_idx_oauth_tokens_user",
      "036_idx_oauth_auth_codes_user",
      "037_oauth_tokens_family_id",
      "038_fk_approval_requests_owner",
      "039_fk_command_history_owner",
      "040_admin_users_email",
      "041_normalize_user_roles",
      "042_admin_users_role_default",
      "043_user_settings_ai_review",
      "044_user_settings_storage_limits",
    ];
    for (const id of v2Ids) {
      const m = byId.get(id);
      expect(m).toBeDefined();
      expect(m!.statements).toHaveLength(1);
    }
    for (const m of migrations.slice(1)) {
      expect(m.statements).toHaveLength(1);
    }
  });
});

describe(".env.example and repository hygiene contracts", () => {
  it("deploy/mcp-admin/.env.example documents DB_SSL*, ALLOW_REGISTRATION, TRUSTED_PROXIES, INTERNAL_ALLOWED_PEERS, and omits BOOTSTRAP_FORCE_PROMOTE", () => {
    const envExample = readRepoFile("deploy/mcp-admin/.env.example");
    for (const key of [
      "DB_SSL",
      "DB_SSL_CA",
      "DB_SSL_REJECT_UNAUTHORIZED",
      "AI_REVIEW_ALLOWED_HTTP_ORIGINS",
      "MAX_OAUTH_CLIENTS_PER_USER",
      "ALLOW_REGISTRATION",
      "TRUSTED_PROXIES",
      "INTERNAL_ALLOWED_PEERS",
    ]) {
      expect(envExample).toContain(key);
    }
    expect(envExample).not.toContain("BOOTSTRAP_FORCE_PROMOTE");
  });

  it("deploy/mcp-relay/.env.example documents GLOBAL_MCPS_DIR=/data/mcps, AI_REVIEW_ENDPOINT_PATH, storage limit ceilings, MCP_MAX_SESSIONS_PER_USER=16, and INTERNAL_ALLOWED_PEERS", () => {
    const envExample = readRepoFile("deploy/mcp-relay/.env.example");
    for (const key of [
      "GLOBAL_MCPS_DIR=/data/mcps",
      "MCP_MAX_SESSIONS_PER_USER=16",
      "INTERNAL_ALLOWED_PEERS",
      "AI_REVIEW_ENDPOINT_PATH",
      "GLOBAL_SKILLS_MAX_FOLDERS",
      "GLOBAL_SKILLS_MAX_TOTAL_BYTES",
      "GLOBAL_MCPS_MAX_FOLDERS",
      "GLOBAL_MCPS_MAX_TOTAL_BYTES",
    ]) {
      expect(envExample).toContain(key);
    }
  });

  it(".gitattributes enforces LF defaults, CRLF for PowerShell, and binary markers", () => {
    const gitattributes = readRepoFile(".gitattributes");
    for (const line of [
      "* text=auto eol=lf",
      "*.sh text eol=lf",
      "*.ps1 text eol=crlf",
      "*.png binary",
      "*.jpg binary",
      "*.woff binary",
      "*.woff2 binary",
      "*.wasm binary",
      "*.ico binary",
    ]) {
      expect(gitattributes).toContain(line);
    }
  });

  it(".gitignore covers scratch directories, npm staging, and host-only state", () => {
    const gitignore = readRepoFile(".gitignore");
    for (const entry of ["temp/", ".tmp/", "data/", ".env", ".npm-stage/"]) {
      expect(gitignore).toContain(entry);
    }
  });

  it("all workspace package.json manifests stay synchronized at 1.2.2 with MIT license", () => {
    const manifests = [
      "package.json",
      "packages/shared/package.json",
      "packages/mcp-relay/package.json",
      "packages/admin-server/package.json",
      "packages/admin-web/package.json",
      "pc-agent/package.json",
    ];
    for (const manifestPath of manifests) {
      const parsed = JSON.parse(readRepoFile(manifestPath)) as { version?: string; license?: string };
      expect(parsed.version).toBe("1.2.2");
      expect(parsed.license).toBe("MIT");
    }
    expect(existsSync(path.join(REPO_ROOT, "LICENSE"))).toBe(true);
  });

  it("release workflow and npm staging script enforce tag-to-package.json version alignment", () => {
    const releaseWorkflow = readRepoFile(".github/workflows/release.yml");
    expect(releaseWorkflow).toContain("Verify workspace package versions match release tag");
    expect(releaseWorkflow).toContain("RELEASE_VERSION: ${{ steps.meta.outputs.version }}");
    expect(releaseWorkflow).toContain("EXPECTED_VERSION: ${{ needs.verify.outputs.version }}");

    const stageScript = readRepoFile("scripts/stage-npm-packages.ts");
    expect(stageScript).toContain("EXPECTED_VERSION");
    expect(stageScript).toContain("Version mismatch:");
  });

  it("published npm packages use @mansuf/ai-chat-workstation-{admin,relay,agent} and keep private workspaces intact", () => {
    const adminPkg = JSON.parse(readRepoFile("packages/admin-server/package.json")) as { name?: string };
    const relayPkg = JSON.parse(readRepoFile("packages/mcp-relay/package.json")) as { name?: string };
    const agentPkg = JSON.parse(readRepoFile("pc-agent/package.json")) as { name?: string };
    const sharedPkg = JSON.parse(readRepoFile("packages/shared/package.json")) as { name?: string; private?: boolean };
    const webPkg = JSON.parse(readRepoFile("packages/admin-web/package.json")) as { name?: string; private?: boolean };

    expect(adminPkg.name).toBe("@mansuf/ai-chat-workstation-admin");
    expect(relayPkg.name).toBe("@mansuf/ai-chat-workstation-relay");
    expect(agentPkg.name).toBe("@mansuf/ai-chat-workstation-agent");
    expect(sharedPkg.name).toBe("@ai-chat-workstation/shared");
    expect(sharedPkg.private).toBe(true);
    expect(webPkg.name).toBe("@ai-chat-workstation/admin-web");
    expect(webPkg.private).toBe(true);

    const stalePattern = /@ai-chat-workstation\/(admin|relay|agent)\b|@ai-chat-workstation\/\{/;
    for (const relPath of [
      "deploy/mcp-relay/Dockerfile",
      "deploy/mcp-admin/Dockerfile",
      "scripts/stage-npm-packages.ts",
      ".github/workflows/release.yml",
      ".github/ISSUE_TEMPLATE/bug_report.yml",
      "packages/admin-server/src/cli.ts",
      "packages/admin-server/src/routes/workstations.ts",
      "packages/mcp-relay/src/cli.ts",
      "pc-agent/src/cli.ts",
      "packages/admin-web/src/Landing.tsx",
    ]) {
      expect(readRepoFile(relPath)).not.toMatch(stalePattern);
    }

    const stageScript = readRepoFile("scripts/stage-npm-packages.ts");
    expect(stageScript).toContain("@mansuf/ai-chat-workstation-agent");
    expect(stageScript).toContain("@mansuf/ai-chat-workstation-relay");
    expect(stageScript).toContain("@mansuf/ai-chat-workstation-admin");
    expect(stageScript).not.toContain("\u2014");
    expect(stageScript).not.toContain("\u2013");

    expect(readRepoFile("packages/admin-server/src/routes/workstations.ts")).toContain("bunx @mansuf/ai-chat-workstation-agent");
    expect(readRepoFile("packages/admin-web/src/Landing.tsx")).toContain("bunx @mansuf/ai-chat-workstation-agent");
  });
});
