# syntax=docker/dockerfile:1
# Build context is the REPO ROOT:
#   docker build -f deploy/mcp-admin/Dockerfile -t mansuf/ai-chat-workstation-admin:local .
# Runtime is Bun only. This image also builds and serves packages/admin-web/dist.
FROM oven/bun:1.4.5-alpine AS web
WORKDIR /app
COPY package.json bun.lock bunfig.toml tsconfig.base.json ./
COPY packages/shared/package.json ./packages/shared/package.json
COPY packages/mcp-relay/package.json ./packages/mcp-relay/package.json
COPY packages/admin-server/package.json ./packages/admin-server/package.json
COPY packages/admin-web/package.json ./packages/admin-web/package.json
COPY pc-agent/package.json ./pc-agent/package.json
RUN bun install --frozen-lockfile
COPY packages/shared ./packages/shared
COPY packages/admin-web ./packages/admin-web
RUN bun run --cwd packages/admin-web build

FROM oven/bun:1.4.5-alpine AS deps
WORKDIR /app
COPY package.json bun.lock bunfig.toml tsconfig.base.json ./
COPY packages/shared/package.json ./packages/shared/package.json
COPY packages/mcp-relay/package.json ./packages/mcp-relay/package.json
COPY packages/admin-server/package.json ./packages/admin-server/package.json
COPY packages/admin-web/package.json ./packages/admin-web/package.json
COPY pc-agent/package.json ./pc-agent/package.json
# Install only admin-server + shared production dependencies so React/QuickJS never enter runtime.
RUN bun install --frozen-lockfile --production --filter "@mansuf/ai-chat-workstation-admin" --filter "@ai-chat-workstation/shared"

FROM oven/bun:1.4.5-alpine AS runtime
LABEL org.opencontainers.image.title="AI Chat Workstation — Private Admin Server" \
      org.opencontainers.image.description="Private Admin API and Control Console for AI Chat Workstation" \
      org.opencontainers.image.source="https://github.com/mansuf/ai-chat-workstation" \
      org.opencontainers.image.licenses="MIT"
WORKDIR /app
ENV NODE_ENV=production
ENV ADMIN_PORT=8121
ENV HOST=0.0.0.0
COPY --from=deps /app/node_modules ./node_modules
COPY package.json bunfig.toml ./
COPY packages/shared ./packages/shared
COPY packages/admin-server ./packages/admin-server
COPY --from=web /app/packages/admin-web/dist ./packages/admin-web/dist
RUN adduser -D -u 10001 -h /home/acw -s /sbin/nologin acw
USER 10001:10001
EXPOSE 8121
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${ADMIN_PORT:-8121}/health" || exit 1
CMD ["bun", "packages/admin-server/src/index.ts"]
