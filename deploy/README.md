# Self-hosting and deployment guide for AI Chat Workstation

AI Chat Workstation runs its server footprint across two separate processes and Docker images alongside MySQL 8.

| Surface | Image | Default port | Exposure |
| --- | --- | --- | --- |
| MCP Relay (public) | `mansuf/ai-chat-workstation-relay` | `8120` | Public HTTPS behind a reverse proxy (Caddy, Nginx, or Cloudflare Tunnel) |
| Admin Server and Control Console | `mansuf/ai-chat-workstation-admin` | `8121` | Keep raw port `8121` private (`127.0.0.1:8121`, VPN, or SSH tunnel); optionally expose HTTPS on a separate domain behind a reverse proxy with `/internal` blocked |
| Database | `mysql:8.4` (or any MySQL 8.0+) | `3306` | Internal network only |

Never publish raw port `8121` directly to the internet, and never proxy port `8121` from the relay vhost. Block `/internal` and `/internal/*` on every public reverse proxy.

## Option 1: All-in-one Docker Compose

The root Compose stack runs on Linux, macOS, and Windows (Docker Desktop) without manual network tweaks.

1. Copy the root environment template and restrict its permissions:
   ```bash
   cp .env.example .env
   chmod 600 .env
   ```
   Generate a 64-character hex HMAC secret and set `INTERNAL_API_SECRET`, `MYSQL_ROOT_PASSWORD`, `MYSQL_PASSWORD`, and `PUBLIC_BASE_URL`:
   ```bash
   openssl rand -hex 32
   ```

2. Start the stack, which prepares `/data/{skills,mcps}` ownership, starts MySQL 8, applies schema migrations, and launches `relay` and `admin`:
   ```bash
   docker compose up -d
   ```

3. Verify both health endpoints on the host:
   ```bash
   curl -fsS http://127.0.0.1:8120/health
   curl -fsS http://127.0.0.1:8121/health
   ```

4. Open the Landing Page (`/`) and Control Console (`/app`). Locally, visit `http://127.0.0.1:8121`. From a remote workstation, forward port `8121` over SSH first:
   ```bash
   ssh -L 8121:127.0.0.1:8121 user@your-server
   ```
   Then open `http://127.0.0.1:8121` in your browser.

### Why `admin` uses `network_mode: "service:relay"`

`relay` and `admin` remain separate containers, images, filesystems, and non-root processes (`uid 10001`), while sharing a single loopback interface (`127.0.0.1`). Their HMAC-signed `/internal/*` channel stays loopback-only without requiring Linux `network_mode: host`, and host port `8121` stays bound to `127.0.0.1`.

## Option 2: Reverse proxy with HTTPS

### Caddy (automatic Let's Encrypt TLS)

Use [`deploy/caddy/Caddyfile`](caddy/Caddyfile) for the public MCP relay and replace `relay.example.com` with your domain. Set `TRUSTED_PROXIES=127.0.0.1,::1` in `.env` so OAuth rate limiting keys on the real client IP.

### Nginx

For the public MCP relay (`relay.example.com` proxying to `127.0.0.1:8120`), start from [`deploy/nginx/ai-chat-workstation-relay.conf`](nginx/ai-chat-workstation-relay.conf). Keep `location ^~ /internal { return 404; }`, WebSocket `Upgrade` and `Connection` headers on `/ws/agent`, and `proxy_buffering off;` with `proxy_read_timeout 2460s;` on `/mcp`.

If you also want to serve the Landing Page and Control Console over HTTPS (`app.example.com` proxying to `127.0.0.1:8121`), put it on a separate domain using [`deploy/nginx/ai-chat-workstation-admin.conf`](nginx/ai-chat-workstation-admin.conf). That config returns `404` for `/internal`, disables buffering on SSE `/api/events`, rate-limits `/api/auth/`, and raises `client_max_body_size 16m;` on `/api/` for multi-file global library uploads. Set these variables on `admin-server`:

```env
ADMIN_BASE_URL=https://app.example.com
COOKIE_SECURE=true
TRUSTED_PROXIES=127.0.0.1,::1
```

With `TRUSTED_PROXIES` configured, `/api/*` rate limiters key on the forwarded client IP so clients do not collide on `127.0.0.1`. `POST /internal/events` ignores `TRUSTED_PROXIES`, inspects the raw socket peer directly, and refuses all forwarded headers.

## Option 3: Separate container networks, Kubernetes, or Docker Swarm

When `relay` and `admin` run in separate pods or bridged containers without a shared loopback interface:

1. Set `INTERNAL_ALLOWED_PEERS` on both servers to the exact container IP or private CIDR subnet (for example `INTERNAL_ALLOWED_PEERS=172.18.0.0/16` or `10.244.0.0/16`). Leaving `INTERNAL_ALLOWED_PEERS` unset keeps loopback-only enforcement (`127.0.0.1`, `::1`). Wildcards and broad prefixes (`/0` to `/7`) are rejected automatically, proxy forwarding headers (`x-forwarded-for`, `forwarded`, `x-real-ip`) are always refused on `/internal/*`, and HMAC-SHA256 signatures, timestamp windows, and per-request nonces remain mandatory.
2. Point `ADMIN_SERVER_INTERNAL_URL` (on `relay`) and `RELAY_INTERNAL_URL` (on `admin`) at the internal service hostnames, such as `http://acw-admin:8121` and `http://acw-relay:8120`.

## Option 4: Run without Docker using npm and Bun

Running directly on a host requires Bun >= 1.4.0 and MySQL 8.

```bash
export DATABASE_URL="mysql://acw:STRONG_PASSWORD@127.0.0.1:3306/ai_chat_workstation"
export INTERNAL_API_SECRET="$(openssl rand -hex 32)"
export PUBLIC_BASE_URL="https://relay.example.com"

# 1. Apply schema migrations once
bunx @mansuf/ai-chat-workstation-relay migrate

# 2. Start relay (terminal 1, public behind TLS reverse proxy)
bunx @mansuf/ai-chat-workstation-relay

# 3. Start admin console (terminal 2, 127.0.0.1:8121)
bunx @mansuf/ai-chat-workstation-admin
```

## Locking down single-owner instances

After registering your account in the Control Console, disable new sign-ups by setting:

```env
ALLOW_REGISTRATION=false
```

on `admin-server` and recreating the admin container. The "Create account" tab and landing page registration links disappear, and `POST /api/auth/register` returns `403 registration_disabled`.
