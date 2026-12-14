# AGENTS.md: operating manual for developers and coding agents

AI Chat Workstation is a Bun-only monorepo with three deployables: a public MCP relay (server 1), an admin server that serves the Control Console and public Landing Page (server 2), and a standalone manual-only PC Agent. MySQL 8 is the only stateful dependency. Environment variables are listed in [README.md](README.md#environment-variables), and the UI specification lives in [DESIGN.md](DESIGN.md).

## Repository map

| Path | What it is |
| --- | --- |
| `package.json` | Bun workspaces (`packages/*`, `pc-agent`) and root scripts (`typecheck`, `check:web`, `test`, `build:all`, `stage:npm`, `dev:*`, `start:*`, `db:migrate`, `agent`) |
| `bunfig.toml` | `linker = "hoisted"` and `[test] root = "."` |
| `tsconfig.base.json` | Strict ESM config, `allowImportingTsExtensions`, `noEmit`, `lib: ESNext + DOM` |
| `DESIGN.md` | Authoritative Control Bench UI design spec (`ENERGY 2 / RHYTHM 2 / MOTION 1`, Light and Dark WCAG 2.1 AA token matrix, public landing and console routing) |
| `docs/auto-mode-policy-guide.md` | Standalone operator guide for Auto Mode (AI Review) Decision Policy, four-stage Jev pipeline, and presets |
| `docker-compose.yml` | All-in-one self-hosting stack (MySQL 8, data-init, migrate, relay, and admin via `network_mode: "service:relay"`) |
| `scripts/stage-npm-packages.ts` | Stages publish-ready npm packages under `.npm-stage/{agent,relay,admin}` with internal workspace dependencies bundled |
| `packages/shared/src/*` | `@ai-chat-workstation/shared` (private internal workspace library): DTOs (`types.ts`, including `PublicBootstrapResponse`, `UserStorageLimits`, `StorageLimitsHostCaps`, and per-workstation security built-in flags), WebSocket RPC protocol (`protocol.ts`, `RELAY_PROTOCOL_VERSION = 11`), internal HMAC and `INTERNAL_ALLOWED_PEERS` guard (`internal-api.ts`, including `storageLimits`), shared trusted-proxy IP helper (`client-ip.ts`), 19 sandbox tool descriptors (`sandbox-tools.ts`), skills and MCP contracts (`skills.ts`, `mcps.ts`), `resolveScopedPath` and `resolveAllowedPath` with toggleable directory-scope and symlink guards (`path-guard.ts`), 67 default blocked-command regexes (`blocked-commands.ts`), config, endpoint path, and storage limit validators (`config.ts`), MySQL pool and append-only migrations `001` to `048` (`db/*`) |
| `packages/mcp-relay/src/*` | `@mansuf/ai-chat-workstation-relay` (public server, `:8120`): OAuth 2.1 + PKCE (`oauth/*`), 15 MCP tools (`mcp/*`), per-user global skills and MCP bundle stores with configurable limits (`skills/store.ts`, `mcps/store.ts`), permission, approval, and Jev AI-review pipeline with customizable `endpointPath` (`pipeline/*`), outbound agent WebSocket hub (`agent/*`), internal HMAC API (`internal/*`, including `/internal/settings/storage-limits` and `/internal/settings/ai-review-status`), CLI (`cli.ts`, `acw-relay` and `acw-relay migrate`) |
| `packages/admin-server/src/*` | `@mansuf/ai-chat-workstation-admin` (console server, `:8121`): auth, sessions, password rotation, permanent full-wipe account deletion (`POST /api/auth/account/delete`), Argon2id semaphore, CSRF, `ALLOW_REGISTRATION`, and `GET /api/public/bootstrap` (`auth/*`, `routes/auth.ts`), `TRUSTED_PROXIES` client-IP resolution for `/api/*` rate limiters (`index.ts`), tenant-scoped REST routes (`routes/*`, including `endpointPath` and `storageLimits` in `routes/settings.ts`), HMAC event intake on raw socket peer and per-user SSE hub (`internal/*`, `realtime/*`), static SPA serving with JSON 404 on missing `/assets/*` (`static.ts`), CLI (`cli.ts`, `acw-admin` and `acw-admin migrate`) |
| `packages/admin-web/src/*` | `@ai-chat-workstation/admin-web` (internal workspace library): Control Bench React UI (Light and Dark themes, self-hosted IBM Plex fonts, zero-dependency History API router `router.ts` splitting `/` Landing Page, `/login`, `/register`, and `/app/*` Control Console, `Landing.tsx`, `React.lazy`, `tailwind-merge`, zero em/en dashes, categorized Workstation Details with sticky unsaved-changes Save/Discard bar and navigation guards, Settings `endpointPath` and Global storage limits, dedicated Account management screen (`/app/account`), OAuth client presets for Gemini Web, Claude Web, ChatGPT, and Localhost MCP) |
| `packages/admin-web/scripts/check-defaults.ts` | Fails if `packages/admin-web/src/defaults.ts` drifts from `packages/shared/src/blocked-commands.ts` |
| `pc-agent/src/*` | `@mansuf/ai-chat-workstation-agent`: foreground CLI (`cli.ts`, `index.ts`), outbound WSS client (`relay-client.ts`), QuickJS WASM sandbox (`sandbox/*`), scoped tools (`tools/*`), local skills and MCP stores (`tools/{skills,mcps}.ts`), PC-Agent-only MCP execution engine (`tools/mcp-runtime.ts`), shell and blocked-command guard (`security/shell.ts`), native review dialogs (`popup/*`) |
| `pc-agent/scripts/*` | Manual launchers (`start-agent.{ps1,sh}`), npm bundle builder (`build-standalone.ts`), and native compiled binary packager (`build-binary.ts`) |
| `deploy/**` | Two multi-stage Bun Alpine Dockerfiles (`deploy/mcp-relay/Dockerfile`, `deploy/mcp-admin/Dockerfile`), `.env.example` templates, Nginx (`ai-chat-workstation-relay.conf` and `ai-chat-workstation-admin.conf`) and Caddy reverse-proxy templates, and self-hosting guide (`deploy/README.md`) |
| `tests/*.test.ts` | 29 test files covering unit behavior, routing, security regressions, toggleable security built-ins, tenant isolation, UI contracts, deployment contracts, and OSS hygiene |

## Invariants

1. Keep the relay (`8120`) and admin server (`8121`) as separate processes, containers, and ports with no shared listener. Never import admin code into the relay or relay code into the admin server; they talk exclusively through `packages/shared/src/internal-api.ts`.
2. Keep the PC Agent manual-only. Never add an installer, OS service, scheduled task, registry Run key, login item, systemd unit, launchd plist, or cron entry. Terminal signals (`SIGINT`, `SIGTERM`, `SIGHUP`, `SIGBREAK`) and WebSocket close must tear down every background child and spawned MCP child process.
3. Route every caller-supplied filesystem path through `resolveScopedPath` or `resolveAllowedPath`. Never pass raw caller paths to `node:fs`.
4. Keep blocked-command filtering toggleable (enabled by default) and fail-closed when enabled. All 67 built-in defaults, additive custom patterns, and the structural shell guard must run before every foreground, background, and `stdio` MCP spawn.
5. Keep AI review fail-closed. Every error, timeout, invalid endpoint path, SSRF violation, or malformed verdict resolves to `reject` or human `escalate`, never `approve`. Server-default key inheritance (`AUD-V15-H02`) requires both matching `baseUrl` origin and matching resolved `endpointPath`.
6. Keep approval decisions atomic. `decideApprovalRow` must check `WHERE id = ? AND status = 'pending'` plus `owner_user_id`; treat `affectedRows !== 1` as a conflict.
7. Keep the internal channel signed with HMAC-SHA256, timestamp, and nonce, and loopback-only by default. Non-loopback peers stay refused unless explicitly allowlisted via `INTERNAL_ALLOWED_PEERS` (strict IP or CIDR, rejecting wildcards `/0` to `/7`). Always refuse proxy forwarding headers (`x-forwarded-for`, `forwarded`, `x-real-ip`) on `/internal/*` even when `TRUSTED_PROXIES` is configured for public `/api/*` routes. Public reverse proxies must block `/internal` (`location ^~ /internal { return 404; }`).
8. Keep raw admin port `8121` private (`127.0.0.1` or firewall-blocked). When exposing the Landing Page and Control Console over HTTPS, place it on its own reverse-proxy origin (`deploy/nginx/ai-chat-workstation-admin.conf`) with `/internal` returning `404`, `COOKIE_SECURE=true`, and `TRUSTED_PROXIES` set. Never proxy `:8121` from the relay vhost.
9. Never commit secrets, vendor lock-in strings, or private infrastructure details. `.env` files, API keys, passwords, SSH keys, and real private hostnames or IPs must stay out of the repository; `tests/oss-hygiene.test.ts` checks this on every test run.
10. Use Bun APIs only (`Bun.serve`, `Bun.spawn`, `Bun.password`, `Bun.Glob`, `Bun.Transpiler`, `bun:test`) with no Node.js runtime dependency. Keep Docker base images pinned to `oven/bun:1.4.5-alpine`.
11. Land contract changes in `packages/shared` first, and keep `packages/admin-web/src/defaults.ts` synchronized with `packages/shared/src/blocked-commands.ts` (`bun run check:web`).
12. Enforce per-user tenant isolation everywhere. Every database query, mutation, live process view, SSE event (`InternalEvent.ownerUserId`), global skill directory, global MCP bundle directory, and per-user storage limit must bind `owner_user_id` to the authenticated user.
13. Run MCP servers strictly on `pc-agent`, never on `mcp-relay`. The relay only validates, stores, redacts, and SHA-256 hashes global MCP bundles.
14. Follow `DESIGN.md` across `packages/admin-web/`: maintain WCAG 2.1 AA contrast, merge Tailwind classes through `cx()` backed by `tailwind-merge`, keep zero em/en dashes and zero third-party vendor strings, and never inline a live `AGENT_TOKEN` into copy-paste start commands.

## Verification before merging

```bash
bun run typecheck
bun run check:web
bun test tests
bun run build:all
```
