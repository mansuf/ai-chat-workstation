# Changelog

Changes follow [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.2] - 2026-12-30

Fixes `execute_code` ignoring `pc-agent`'s `SANDBOX_TIMEOUT_MS` when MCP callers omit `timeoutMs`, fixes foreground `tools.bash()` defaulting to 60 s inside longer sandbox runs, and extends the maximum sandbox and foreground bash execution timeout from 5 minutes (`300_000` ms) to 30 minutes (`1_800_000` ms). Zero new schema migrations are required (reuses `001` through `048`) and `RELAY_PROTOCOL_VERSION` bumps to `12` (additive optional `sandboxTimeoutMs` on `hello`, warning-only compatibility for older agents).

### Fixed

- Fixed `execute_code` ignoring `pc-agent`'s `SANDBOX_TIMEOUT_MS` and timing out after 60 seconds when an MCP caller omitted `timeoutMs`. Previously `packages/mcp-relay/src/pipeline/execute.ts` unconditionally defaulted `params.timeoutMs` to `60_000` (and armed `hub.rpc` for `65_000` ms), preventing `pc-agent` from ever falling back to `this.env.sandboxTimeoutMs`.
- Fixed foreground `tools.bash()` calls inside `pc-agent` defaulting to `60_000` ms even when the sandbox run was given a longer timeout; `buildSandboxTools` now inherits the run's effective timeout as the default foreground bash timeout while still honoring explicit per-call `timeoutMs` and the sandbox abort signal.

### Changed

- Extended the maximum sandbox and foreground `tools.bash()` execution timeout from `300_000` ms (5 minutes) to `1_800_000` ms (30 minutes) via shared constants `MIN_SANDBOX_TIMEOUT_MS`, `DEFAULT_SANDBOX_TIMEOUT_MS`, and `MAX_SANDBOX_TIMEOUT_MS` in `packages/shared/src/protocol.ts`.
- Bumped `RELAY_PROTOCOL_VERSION` from `11` to `12` with additive optional `sandboxTimeoutMs` on the agent `hello` frame (validated and clamped in `parseSandboxTimeoutMs`; older agents continue connecting and fall back to `60_000` ms).
- Raised Nginx `proxy_read_timeout` and `proxy_send_timeout` on `/mcp` from `960s` to `2460s` in `deploy/nginx/ai-chat-workstation-relay.conf` and `deploy/README.md` to cover the 600 s max approval window plus 1800 s max sandbox execution timeout with margin.
- Bumped all 6 workspace `package.json` manifests and `bun.lock` workspace versions to `1.2.2`.

## [1.2.1] - 2026-12-14

Added a sticky unsaved-changes reminder bar with inline Save and Discard actions to Workstation Details, synchronized all workspace `package.json` manifests to `1.2.1` (fixing the `v1.2.0` npm publish conflict where manifests remained at `1.1.1`), and added tag-to-manifest version verification to the release workflow and npm staging script. Zero new schema migrations are required (reuses `001` through `048`) and `RELAY_PROTOCOL_VERSION` stays `11`.

### Added

- Added a sticky bottom unsaved-changes reminder bar (`packages/admin-web/src/WorkstationConfig.tsx`) that stays visible whenever Workstation Details has unsaved edits, displaying a clear status reminder (online sync, offline queued sync, or inline validation blocker), a **Discard** button, and a **Save changes** button, alongside an `Unsaved` badge in the page header, `Ctrl+S` / `Cmd+S` save shortcut, browser `beforeunload` warning, and a leave confirmation dialog when navigating back with unsaved edits.
- Added tag-to-manifest version alignment enforcement to `.github/workflows/release.yml` (`Verify workspace package versions match release tag` in the `verify` job plus `EXPECTED_VERSION` passed to `bun run stage:npm`) and `scripts/stage-npm-packages.ts` so mismatched workspace `package.json` versions fail fast before creating releases or publishing packages.
- Added UI and deployment contract tests in `tests/admin-web-ui-contracts.test.ts` and `tests/deploy-contracts.test.ts` (1,318 passing tests across 29 files, 1 opt-in MySQL skip, 0 fail).

### Fixed

- Synchronized all 6 workspace `package.json` manifests (`package.json`, `packages/shared`, `packages/mcp-relay`, `packages/admin-server`, `packages/admin-web`, `pc-agent`) and `bun.lock` from `1.1.1` to `1.2.1` so `@mansuf/ai-chat-workstation-{agent,relay,admin}` publish cleanly to npm.

## [1.2.0] - 2026-12-10

Categorized Workstation Details UI and per-workstation toggleable security built-ins across `shared`, `mcp-relay`, `admin-server`, `admin-web`, and `pc-agent`. Adds append-only schema migrations `045` through `048` (48 migrations total) and bumps `RELAY_PROTOCOL_VERSION` to `11` (additive, warning-only compatibility; omitted flags default to `true` fail-closed).

### Added

- Added 4 new per-workstation toggleable security built-ins (default `true` / fail-closed) alongside existing `blockedCommandsEnabled`:
  - `directoryScopeEnabled` (`directory_scope_enabled`): allows disabling Active Folder / Allowed Directories containment across `resolveScopedPath`, `resolveAllowedPath`, `browseDir`, local skills/MCP root resolution, relay `scopeProblem`, and admin PATCH scope checks while still enforcing NUL-byte and NTFS ADS guards.
  - `symlinkGuardEnabled` (`symlink_guard_enabled`): allows following symlinks and directory junctions resolving outside scope and descending into symlinked directories in `listDir` with cycle detection (lexical `../` traversal still fails closed when directory scope is enabled).
  - `secretFileFilterEnabled` (`secret_file_filter_enabled`): allows `glob` and `grep` to discover and search inside `.env`, `.env.*`, `.ssh`, `.aws`, `credentials.md`, and private key files.
  - `childEnvSanitizationEnabled` (`child_env_sanitization_enabled`): allows caller-supplied loader and toolchain environment overrides (`NODE_OPTIONS`, `GIT_*`, `PATH`, etc.) in `bash`, background processes, and `stdio` MCP servers while **always** protecting agent/server credentials (`AGENT_TOKEN`, `RELAY_URL`, `DATABASE_URL`, `INTERNAL_API_SECRET`, `AI_REVIEW_API_KEY`, etc.).
- Added `staleSnapshotProblem` guards for all 4 new security flags in `packages/mcp-relay/src/pipeline/execute.ts`, trusted AI reviewer context tags in `packages/mcp-relay/src/pipeline/ai-review.ts`, and `get_workspace_info` reporting in `packages/mcp-relay/src/mcp/tools.ts`.
- Added dedicated regression and UI contract test suite `tests/security-builtins.test.ts` (1,316 passing tests across 29 files, 1 opt-in MySQL skip, 0 fail).

### Changed

- Reorganized the Workstation Details page (`packages/admin-web/src/WorkstationConfig.tsx`) into 4 clear categorized sections with sub-category panels: **General & Connection**, **Workspace & Directories**, **Runtime & Shell**, and **Security & Permissions**.

## [1.1.1] - 2026-12-10

Security and UX hardening patch for the Account management screen and permanent account deletion endpoint. Zero new schema migrations are required (reuses `001` through `044`).

### Security

- Added an atomic account freeze gate (`UPDATE admin_users SET is_active = 0 WHERE id = ? AND is_active = 1`) in `deleteAccount` (`packages/admin-server/src/routes/auth.ts`) before calling relay revocation and storage purge so concurrent deletion requests return `409 account_deletion_in_progress` and active sessions, MCP tokens, OAuth flows, or reconnecting PC agents cannot write new state during cleanup. Automatically restores `is_active = 1` if the relay cannot confirm complete storage purge.
- Added `Sec-Fetch-Site: cross-site` rejection (`403 forbidden`) and per-user cross-IP password-verification failure limits (`MAX_USER_PASSWORD_FAILURES = 10` per 5 minutes) to both `changePassword` and `deleteAccount`.
- Updated `deleteAccount` to explicitly delete `client_credentials` rows in `oauth_tokens` and `oauth_auth_codes` (`user_id IS NULL`) via `LEFT JOIN oauth_clients` on `owner_user_id` before removing `oauth_clients`.
- Sanitized `502 relay_purge_failed` responses so internal loopback error strings are never exposed to clients while logging structured error summaries server-side, and bounded `deleteAccountSchema.confirmPhrase` to `<= 64` characters before `.trim()`.

### Fixed

- Refined `packages/admin-web/src/Account.tsx`: matched `caught.code === "invalid_password"` instead of broad `status === 403`, added `maxLength={64}` on `#delete-account-phrase`, cleared inline error banners on input edits, enlarged mobile password visibility toggles to `min-h-11 min-w-11`, and removed an unused optional privacy-link prop from the public build.
- Expanded regression and UI contract tests in `tests/admin-server-routes.test.ts` and `tests/admin-web-ui-contracts.test.ts` (1,309 passing tests, 1 opt-in MySQL skip, 0 fail).

## [1.1.0] - 2026-12-10

Added a dedicated **Account** management console screen (`/app/account`) with inline password rotation and permanent full-wipe account deletion (`POST /api/auth/account/delete`). Zero new schema migrations are required (reuses `001` through `044`).

### Added

- Added `POST /api/auth/account/delete` in `packages/admin-server/src/routes/auth.ts` and `packages/admin-server/src/api.ts` plus `relayClient.revokeUser()` in `packages/admin-server/src/relay-client.ts`. The endpoint requires an authenticated session, valid CSRF token, rate-limited Argon2id current-password verification, and exact confirmation phrase (`"DELETE MY ACCOUNT"`), calls `POST /internal/users/:userId/revoke` with `{ purgeStorage: true }` (failing closed with `502 relay_purge_failed` if the relay cannot confirm storage purge), atomically deletes every user-owned row across `oauth_tokens`, `oauth_auth_codes`, `approval_requests`, `command_history`, `user_settings`, `oauth_clients`, `workstations`, `admin_sessions`, and `admin_users` in a transaction, closes all active SSE streams for the user, and clears the `acw_session` cookie immediately.
- Added dedicated Account management view (`packages/admin-web/src/Account.tsx`, route `/app/account`, and `Account` navigation entry in `packages/admin-web/src/App.tsx`) with profile summary, inline password change (`changePassword` -> `POST /api/auth/password`), and Danger Zone permanent account deletion with a final confirmation modal (current password, typed `DELETE MY ACCOUNT` phrase, and permanent-erasure acknowledgement) that immediately signs the user out upon completion.
- Expanded unit, router, CSRF, and UI contract tests in `tests/admin-server-helpers.test.ts`, `tests/admin-server-routes.test.ts`, `tests/admin-web-router.test.ts`, and `tests/admin-web-ui-contracts.test.ts`.

### Changed

- Replaced the header key-icon password modal (`PasswordModal`) in `packages/admin-web/src/App.tsx` with direct navigation to the dedicated `/app/account` screen from the sidebar rail, header account controls, and mobile navigation drawer.

## [1.0.0] - 2026-12-09

Initial public open-source release of AI Chat Workstation under the MIT License.

### Added

- Public MCP Relay (`@mansuf/ai-chat-workstation-relay` / `packages/mcp-relay`): OAuth 2.1 + PKCE S256 authorization server, Streamable HTTP `/mcp` transport with 15 tools, outbound agent WebSocket hub (`/ws/agent`), per-user global skills and passive global MCP bundle storage (never executed on the relay), configurable per-user storage quotas clamped to host ceilings (`GLOBAL_SKILLS_MAX_FOLDERS`, `GLOBAL_SKILLS_MAX_TOTAL_BYTES`, `GLOBAL_MCPS_MAX_FOLDERS`, `GLOBAL_MCPS_MAX_TOTAL_BYTES`, plus legacy `MAX_GLOBAL_*` aliases), and HMAC-authenticated internal control endpoints (`/internal/*`, including `/internal/settings/storage-limits` and `/internal/settings/ai-review-status`).
- Admin Server and Control Console (`@mansuf/ai-chat-workstation-admin` / `packages/admin-server` and `packages/admin-web`): zero-dependency History API router separating the public Landing Page (`/`), sign-in and registration routes (`/login`, `/register`), and the authenticated Control Console (`/app/*`) with open-redirect checks on `?next=`; `GET /api/public/bootstrap` returning live non-secret relay URLs, registration state, default storage limits, and session state; Control Bench React UI (light and dark WCAG 2.1 AA with self-hosted IBM Plex fonts); flat equal self-registered accounts with strict per-user tenant isolation and optional `ALLOW_REGISTRATION=false`; real-time SSE approval modals, workstation and background process supervision, OAuth client presets (Gemini Web, Claude Web, ChatGPT, Localhost MCP), global skills and MCP managers, and personal Settings with custom AI reviewer endpoint path and global storage limit controls.
- Proxy-safe Admin Server networking and static serving: `TRUSTED_PROXIES` client-IP resolution for `/api/*` rate limiters while keeping `POST /internal/events` strictly on the raw socket peer with proxy headers refused, plus JSON `404` (`Cache-Control: no-store`) for missing `/assets/*` while keeping SPA fallback for deep routes.
- Manual-only PC Agent (`@mansuf/ai-chat-workstation-agent` / `pc-agent`): foreground-only workstation agent with QuickJS WASM sandbox (19 async `tools.*` APIs), `resolveScopedPath` and `resolveAllowedPath` path-containment guards, 67 default blocked-command patterns and structural shell guard, ReDoS-isolated grep worker, native approval dialogs (Windows, macOS, Linux, terminal fallback), local and global MCP runtime (`stdio` and `http`) with SHA-256 TOCTOU pinning, CLI flags (`--env-file`, `--relay-url`, `--workstation-id`, `--sandbox-memory-mb`, `--sandbox-timeout-ms`), and standalone Linux and Windows binary packaging.
- Fail-closed Auto Mode AI review: optional per-user Jev decision model review implementing the System One protocol, defaulting to `/v1/systemone` and accepting custom paths via `AI_REVIEW_ENDPOINT_PATH` or Settings (`/` sends requests to `baseUrl` verbatim), with personal policy rules, risk ceilings, calibrated confidence thresholds, SSRF protection, and `AUD-V15-H02` key isolation requiring both matching `baseUrl` origin and resolved `endpointPath` for server-default key inheritance.
- Self-hosting, distribution, and documentation: all-in-one `docker-compose.yml` (MySQL 8, data-init, idempotent schema migrations `001` through `044`, and hardened relay and admin containers sharing loopback via `network_mode: "service:relay"`), optional `INTERNAL_ALLOWED_PEERS` CIDR support, Nginx (`ai-chat-workstation-relay.conf` with `http2 on;` and `ai-chat-workstation-admin.conf`) and Caddy reverse-proxy templates, multi-arch Docker Hub images (`mansuf/ai-chat-workstation-relay`, `mansuf/ai-chat-workstation-admin`), scoped npm CLI packages (`@mansuf/ai-chat-workstation-relay`, `@mansuf/ai-chat-workstation-admin`, `@mansuf/ai-chat-workstation-agent`), GitHub Actions CI/CD with Gitleaks secret scanning, and a prominent `> [!WARNING]` AI-vibecoded notice at the top of `README.md`.
