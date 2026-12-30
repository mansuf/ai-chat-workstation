# AI Chat Workstation

> [!WARNING]
> **Vibecoded with AI:** This project and its website were vibecoded with AI, so please expect some bugs, rough edges, and occasional unexpected behavior. Review your workstation permission mode, directory bounds, and blocked-command settings carefully before running commands against important workspaces, and report issues if anything breaks.

AI Chat Workstation is a self-hosted, multi-user Model Context Protocol (MCP) connector and workstation runtime for AI chat clients. It connects Gemini Web, Claude Web, ChatGPT, and any OAuth 2.1 Streamable HTTP MCP client to manually started agents on your own machines.

Connected clients get 15 MCP tools: `execute_code` (which runs TypeScript inside a QuickJS WASM sandbox with 19 async workstation APIs), read-only `get_workspace_info` and `list_workstations`, five skill tools (`list_skills`, `read_skill`, `add_skill`, `update_skill`, `remove_skill`), and seven local and global MCP tools (`list_mcps`, `read_mcp`, `add_mcp`, `update_mcp`, `remove_mcp`, `list_mcp_tools`, `call_mcp_tool`). Configured MCP servers always execute on your PC Agent, never on the relay.

All accounts are flat, equal, and isolated at the data layer. Self-registration is enabled by default and can be locked down with `ALLOW_REGISTRATION=false`. Each user owns their own workstations, OAuth clients, global skills and MCP libraries, approval popups, command history, optional Auto Mode AI review policy, and a dedicated **Account** screen (`/app/account`) for changing their password or permanently deleting their account and all associated database records and relay storage.

Each workstation runs in one of three permission modes:

- Request Review (`request_review`) opens a native desktop dialog on your PC and a live modal in the web console, racing both against one atomic database row.
- Auto (`auto`) sends calls to a fail-closed Jev decision model endpoint under your personal policy.
- Full Access (`full_access`) runs directly inside configured workspace directory bounds and active blocked-command rules.

The entire stack runs on Bun (no Node.js) with MySQL 8 as the only stateful dependency.

## Architecture

```mermaid
flowchart LR
    CLIENT["AI Chat / MCP Client<br/>Gemini · Claude · ChatGPT · Local"] -->|"HTTPS + OAuth 2.1 Bearer<br/>/mcp Streamable HTTP"| PROXY["Reverse Proxy (TLS)<br/>Caddy / Nginx"]
    PROXY -->|"HTTP :8120<br/>(/internal blocked)"| RELAY["MCP Relay<br/>packages/mcp-relay"]

    OP["Operator / Browser<br/>localhost, VPN, or HTTPS proxy"] -->|"Raw :8121 private<br/>(/internal blocked)"| ADM["Admin Server + Control Console<br/>packages/admin-server + admin-web"]

    RELAY <-->|"Outbound WSS /ws/agent<br/>Bearer agent token"| PC["PC Agent (manual foreground)<br/>@mansuf/ai-chat-workstation-agent"]
    RELAY -.->|"Optional HTTPS<br/>auto mode only"| REV["Jev Decision Reviewer<br/>/v1/systemone or custom path"]
    RELAY <-->|"MySQL 3306"| DB[("MySQL 8")]
    ADM <-->|"MySQL 3306"| DB
    ADM <-->|"HMAC-SHA256 + Nonce<br/>loopback only by default"| RELAY
```

### Three strict boundaries

| Component | Package / Image | Exposure | Purpose |
| --- | --- | --- | --- |
| MCP Relay | `@mansuf/ai-chat-workstation-relay`<br/>`mansuf/ai-chat-workstation-relay` | Public HTTPS (`:8120`) | OAuth 2.1 + PKCE, Streamable HTTP `/mcp`, outbound agent `/ws/agent`, per-user global libraries, internal HMAC control API |
| Admin Server and Control Console | `@mansuf/ai-chat-workstation-admin`<br/>`mansuf/ai-chat-workstation-admin` | Raw `:8121` private (`127.0.0.1`, VPN, or SSH), or separate HTTPS origin | Separate container and process serving the public Landing Page (`/`), auth pages (`/login`, `/register`), authenticated Control Console (`/app/*`), and `GET /api/public/bootstrap` |
| PC Agent | `@mansuf/ai-chat-workstation-agent`<br/>GitHub Release binaries | Outbound WSS only | Manual-only foreground process with no daemon, OS service, login item, or inbound port; runs the QuickJS WASM sandbox and local/global MCP runtime |

## Quick start

### 1. Deploy the relay and Control Console with Docker Compose

Docker Compose runs on Linux, macOS, and Windows (Docker Desktop).

```bash
git clone https://github.com/mansuf/ai-chat-workstation.git
cd ai-chat-workstation
cp .env.example .env
chmod 600 .env
```

Edit `.env` and set `MYSQL_ROOT_PASSWORD`, `MYSQL_PASSWORD`, `INTERNAL_API_SECRET` (generate 64 hex characters with `openssl rand -hex 32`), and `PUBLIC_BASE_URL` (your public HTTPS relay origin, for example `https://relay.example.com`).

Start the stack:

```bash
docker compose up -d
```

Open the Landing Page at `http://127.0.0.1:8121` (or tunnel it over SSH with `ssh -L 8121:127.0.0.1:8121 user@server`), create your account at `/register`, and open the Control Console at `/app`. Place `:8120` behind a TLS reverse proxy using [`deploy/caddy/Caddyfile`](deploy/caddy/Caddyfile) or [`deploy/nginx/ai-chat-workstation-relay.conf`](deploy/nginx/ai-chat-workstation-relay.conf). If you also expose the Landing Page and Control Console over HTTPS on a separate domain, use [`deploy/nginx/ai-chat-workstation-admin.conf`](deploy/nginx/ai-chat-workstation-admin.conf) and set `COOKIE_SECURE=true`, `ADMIN_BASE_URL=https://app.example.com`, and `TRUSTED_PROXIES=127.0.0.1,::1` on `admin-server`.

See [`deploy/README.md`](deploy/README.md) for Caddy, Nginx, external MySQL with TLS, Kubernetes or Docker Swarm (`INTERNAL_ALLOWED_PEERS`), and non-Docker setups.

### 2. Run the PC Agent on your workstation

Open Workstations in the Control Console and select New workstation to get its `RELAY_URL`, `WORKSTATION_ID`, and one-time `AGENT_TOKEN`, then start the agent via `bunx` or a release binary.

#### Option A: Run with Bun (`bunx`)

```bash
export RELAY_URL="wss://relay.example.com/ws/agent"
export WORKSTATION_ID="<workstation-uuid>"
export AGENT_TOKEN="<agent-token>"
bunx @mansuf/ai-chat-workstation-agent
```

You can also pass a local `.env` file (`chmod 600`):

```bash
bunx @mansuf/ai-chat-workstation-agent --env-file ./agent.env
```

If you omit `AGENT_TOKEN` in an interactive terminal, the agent prompts for it with hidden input. The CLI refuses `--token` and `--agent-token` flags so secrets never appear in process listings.

#### Option B: Standalone binary from GitHub Releases

Download the archive for Linux (x64) or Windows (x64) from [GitHub Releases](https://github.com/mansuf/ai-chat-workstation/releases) (no Bun installation required). Extract all files into the same folder (`acw-agent` or `acw-agent.exe`, `grep-worker.js`, and `emscripten-module.wasm`), configure `.env`, and run:

```bash
# Linux
./acw-agent

# Windows (PowerShell)
.\acw-agent.exe
```

#### Option C: Run servers without Docker

```bash
export DATABASE_URL="mysql://acw:STRONG_PASSWORD@127.0.0.1:3306/ai_chat_workstation"
export INTERNAL_API_SECRET="$(openssl rand -hex 32)"
export PUBLIC_BASE_URL="https://relay.example.com"

bunx @mansuf/ai-chat-workstation-relay migrate
bunx @mansuf/ai-chat-workstation-relay   # Terminal 1 (public behind TLS reverse proxy)
bunx @mansuf/ai-chat-workstation-admin   # Terminal 2 (private 127.0.0.1:8121)
```

### 3. Connect your AI chat client

1. Open OAuth Clients in the Control Console and select New OAuth client.
2. Pick one of the built-in redirect presets (Gemini Web, Claude Web, ChatGPT, or Localhost MCP) or enter your MCP client's exact redirect URI.
3. Copy the generated `client_id` and one-time `client_secret` into your AI chat client's custom MCP connector settings, and set the MCP server URL to:
   ```
   https://relay.example.com/mcp
   ```
4. Complete the OAuth 2.1 + PKCE authorization flow in your browser with your AI Chat Workstation account.

## MCP tool surface (15 tools and 19 sandbox tools)

| Category | MCP tools |
| --- | --- |
| Execution and discovery | `execute_code`, `get_workspace_info`, `list_workstations` |
| Skills (local and global) | `list_skills`, `read_skill`, `add_skill`, `update_skill`, `remove_skill` |
| MCP servers (local and global, executed strictly on PC Agent) | `list_mcps`, `read_mcp`, `add_mcp`, `update_mcp`, `remove_mcp`, `list_mcp_tools`, `call_mcp_tool` |

Inside `execute_code`, submitted TypeScript runs in a QuickJS WASM sandbox with memory and timeout limits and 19 async `tools.*` APIs:
`readFile`, `writeFile`, `editFile`, `multiEdit`, `deleteFile`, `moveFile`, `mkdir`, `listDir`, `stat`, `glob`, `grep`, `bash`, `procStart`, `procList`, `procStatus`, `procOutput`, `procInput`, `procStop`, `procKill`.

## Auto Mode AI review (optional)

Workstations in `request_review` (human popup) and `full_access` modes do not need an AI review API key.

To run workstations in `auto` mode, configure a Jev-compatible decision model endpoint implementing the System One choice protocol. The relay posts to `/v1/systemone` by default, or to any custom path set via `AI_REVIEW_ENDPOINT_PATH` or Settings > AI Reviewer Connection > Endpoint path (use `/` to send requests to `baseUrl` verbatim). Each user manages their own endpoint, API key, model, and decision policy rules inside Settings. Network errors, timeouts, and malformed responses fail closed (`reject` or human `escalate`). See [`docs/auto-mode-policy-guide.md`](docs/auto-mode-policy-guide.md) for the full four-stage pipeline reference.

## Environment variables

### MCP Relay (`packages/mcp-relay` / `@mansuf/ai-chat-workstation-relay`)

| Variable | Default | Required | Description |
| --- | --- | --- | --- |
| `PORT` | `8120` | no | HTTP listen port |
| `HOST` | `127.0.0.1` (`0.0.0.0` in Docker) | no | Bind address |
| `PUBLIC_BASE_URL` | `http://127.0.0.1:<PORT>` | yes in prod | Public HTTPS origin used for OAuth metadata and RFC 8707 resource binding |
| `DATABASE_URL` | empty | yes | MySQL 8 DSN (`mysql://user:pass@host:3306/ai_chat_workstation`) |
| `DB_POOL_SIZE` | `10` | no | MySQL connection pool size |
| `DB_SSL` | `false` | no | Enable MySQL TLS (`true` or `1`) |
| `DB_SSL_CA` | empty | no | PEM file path or inline PEM CA bundle for MySQL TLS |
| `DB_SSL_REJECT_UNAUTHORIZED` | `true` | no | Strict TLS certificate verification for MySQL TLS |
| `INTERNAL_API_SECRET` | empty | yes | Shared HMAC-SHA256 secret (`>= 32` chars, identical on relay and admin) |
| `ADMIN_SERVER_INTERNAL_URL` | `http://127.0.0.1:8121` | no | Admin server internal event push URL |
| `INTERNAL_ALLOWED_PEERS` | empty | no | Optional comma-separated IPs or CIDRs permitted to call `/internal/*` (empty keeps loopback only) |
| `TRUSTED_PROXIES` | empty | no | Comma-separated reverse-proxy peer IPs whose `X-Forwarded-For` header is trusted for rate limiting |
| `OAUTH_ERROR_REDIRECT_ORIGINS` | Gemini, Claude, ChatGPT, loopback | no | Replaces built-in trusted origins for unregistered OAuth error return redirects; empty fails closed |
| `MCP_MAX_SESSIONS` | `128` | no | Global live `/mcp` session cap |
| `MCP_MAX_SESSIONS_PER_CLIENT` | `16` | no | Per-OAuth-client live session cap |
| `MCP_MAX_SESSIONS_PER_USER` | `16` | no | Per-user live session cap |
| `GLOBAL_SKILLS_DIR` | `./data/skills` | no | Root directory for per-user relay-hosted global skills |
| `GLOBAL_MCPS_DIR` | `./data/mcps` | no | Root directory for per-user global MCP bundles (never executed on relay) |
| `GLOBAL_SKILLS_MAX_FOLDERS` | `200` | no | Host ceiling for global skill folders per user (`1` to `10000`; legacy alias `MAX_GLOBAL_SKILLS`). Users can configure up to this cap in Settings |
| `GLOBAL_SKILLS_MAX_TOTAL_BYTES` | `67108864` (64 MiB) | no | Host ceiling for total global skill bytes per user (`1 MiB` to `4 GiB`; legacy alias `MAX_GLOBAL_SKILLS_TOTAL_BYTES`) |
| `GLOBAL_MCPS_MAX_FOLDERS` | `100` | no | Host ceiling for global MCP bundles per user (`1` to `10000`; legacy alias `MAX_GLOBAL_MCPS`) |
| `GLOBAL_MCPS_MAX_TOTAL_BYTES` | `67108864` (64 MiB) | no | Host ceiling for total global MCP bytes per user (`1 MiB` to `4 GiB`; legacy alias `MAX_GLOBAL_MCPS_TOTAL_BYTES`) |
| `APPROVAL_TIMEOUT_MS` | `120000` | no | Default approval timeout in ms (`5000` to `600000`) |
| `ACCESS_TOKEN_TTL_SECONDS` | `3600` | no | OAuth access token lifetime |
| `REFRESH_TOKEN_TTL_SECONDS` | `2592000` | no | OAuth refresh token lifetime (30 days) |
| `MAX_OUTPUT_BYTES` | `262144` | no | Default command output truncation limit |
| `AI_REVIEW_BASE_URL` | empty | optional | Optional server-default base URL for a Jev-compatible decision reviewer (users can also set personal endpoints in Settings) |
| `AI_REVIEW_ENDPOINT_PATH` | `/v1/systemone` | no | Endpoint path appended to `AI_REVIEW_BASE_URL` (set `/` to send requests to `baseUrl` verbatim; customizable per user in Settings) |
| `AI_REVIEW_API_KEY` | empty | optional | Optional server-default reviewer API key (inherited only when both origin and resolved endpoint path match the server default) |
| `AI_REVIEW_MODEL` | `jev-1.14.0` | no | Decision model ID or comma-separated fallback list |
| `AI_REVIEW_TIMEOUT_MS` | `30000` | no | Reviewer timeout in ms (timeout rejects) |
| `AI_REVIEW_ALLOWED_HTTP_ORIGINS` | empty | no | Explicit HTTP or local origins allowed for `AI_REVIEW_BASE_URL` in dev or testing (SSRF protection blocks private and loopback addresses by default) |

### Admin Server (`packages/admin-server` / `@mansuf/ai-chat-workstation-admin`)

| Variable | Default | Required | Description |
| --- | --- | --- | --- |
| `ADMIN_PORT` | `8121` | no | HTTP listen port |
| `HOST` | `127.0.0.1` (`0.0.0.0` in Docker) | no | Bind address |
| `ADMIN_BASE_URL` | `http://127.0.0.1:8121` | no | Public or private base URL of the Landing Page and Control Console |
| `RELAY_INTERNAL_URL` | `http://127.0.0.1:8120` | no | Relay internal HMAC API URL |
| `INTERNAL_API_SECRET` | empty | yes | Shared HMAC-SHA256 secret (`>= 32` chars, identical to relay) |
| `INTERNAL_ALLOWED_PEERS` | empty | no | Optional comma-separated IPs or CIDRs permitted to call `/internal/events` (empty keeps loopback only) |
| `TRUSTED_PROXIES` | empty | no | Comma-separated reverse-proxy peer IPs whose `X-Forwarded-For` header is trusted for `/api/*` rate limiting (required behind an HTTPS reverse proxy; never applied to `POST /internal/events`) |
| `DATABASE_URL` | empty | yes | Shared MySQL 8 DSN |
| `PUBLIC_BASE_URL` / `RELAY_URL` | empty | recommended | Feeds live `relayMcpUrl` and `relayWsUrl` into `GET /api/public/bootstrap`, the Landing Page (`/`), and workstation enrollment snippets (falls back to `relay.example.com` when unset) |
| `COOKIE_SECURE` | `false` | no | Set `true` when serving the Control Console over HTTPS |
| `ALLOW_REGISTRATION` | `true` | no | Set `false` to disable new self-registration on single-owner deployments |
| `SESSION_TTL_HOURS` | `8` | no | Admin console session cookie lifetime |
| `MAX_OAUTH_CLIENTS_PER_USER` | `20` | no | Maximum OAuth clients per user |
| `BOOTSTRAP_ADMIN_USER` / `BOOTSTRAP_ADMIN_PASSWORD` | empty | optional | Seeds one initial account only when `admin_users` is empty (password must be `>= 12` chars) |

### PC Agent (`pc-agent` / `@mansuf/ai-chat-workstation-agent`)

| Variable | Default | Required | Description |
| --- | --- | --- | --- |
| `RELAY_URL` | empty | yes | Relay WebSocket endpoint (`wss://relay.example.com/ws/agent`) |
| `WORKSTATION_ID` | empty | yes | Workstation UUID from the Control Console |
| `AGENT_TOKEN` | empty | yes | One-time secret token for this workstation |
| `SANDBOX_MEMORY_MB` | `64` | no | QuickJS memory cap (`8` to `1024`) |
| `SANDBOX_TIMEOUT_MS` | `60000` | no | Default QuickJS sandbox and foreground `tools.bash()` deadline in ms (`1000`..`1800000`, 30 min max); advertised to the relay on `hello` so `execute_code` honors it when callers omit `timeoutMs` |

## Local development

Local development requires Bun >= 1.4.0 and MySQL 8.

```bash
bun install
bun run typecheck          # Type-check all 5 workspaces
bun run check:web          # Verify blocked-command preset sync
bun test tests             # Run full test suite (set TEST_DATABASE_URL for live MySQL suite)
bun run build:all          # Build web console, relay CLI, admin CLI, and standalone PC agent
```

Run the processes in separate terminals:

```bash
export DATABASE_URL="mysql://acw:change-me@127.0.0.1:3306/ai_chat_workstation"
export INTERNAL_API_SECRET="$(openssl rand -hex 32)"
bun run db:migrate

bun run dev:relay          # :8120
bun run dev:admin          # :8121
bun run dev:web            # Vite dev server (:5173 proxies /api to :8121)
bun run agent              # Manual foreground PC agent
```

## Security model

Every database query, live process view, SSE event stream, global skill folder, and global MCP bundle folder binds `owner_user_id` to the authenticated account.

The PC Agent runs strictly in the foreground. It never installs OS services, scheduled tasks, registry Run keys, systemd units, launchd plists, or cron jobs. Closing the terminal tears down every background child process and spawned MCP server.

Global MCP bundles stay passive on the relay. The relay stores and SHA-256 hashes each bundle, and the user's PC Agent materializes files into `0700` temporary directories with TOCTOU hash pinning before execution.

All file and search tools pass through `resolveScopedPath` or `resolveAllowedPath` to block `..` traversal, symlink escapes, NUL bytes, and Windows namespace paths. When blocked-command filtering is enabled, 67 built-in patterns and a structural shell guard run before every spawn.

Approval updates use atomic `WHERE id = ? AND status = 'pending'` writes to prevent race conditions between desktop popups and console modals. Every AI review timeout, network error, SSRF violation, or malformed response resolves to `reject` or human `escalate`.

To report a security vulnerability, see [`SECURITY.md`](SECURITY.md).

## Contributing and license

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`AGENTS.md`](AGENTS.md) before opening a pull request.

Licensed under the [MIT License](LICENSE). Copyright (c) 2026 Rahman Yusuf.
