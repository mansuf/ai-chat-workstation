# syntax=docker/dockerfile:1
# Build context is the REPO ROOT:
#   docker build -f deploy/mcp-relay/Dockerfile -t mansuf/ai-chat-workstation-relay:local .
# Runtime is Bun only. The relay image never builds admin-web or installs UI/pc-agent deps.
FROM oven/bun:1.4.5-alpine AS deps
WORKDIR /app
COPY package.json bun.lock bunfig.toml tsconfig.base.json ./
COPY packages/shared/package.json ./packages/shared/package.json
COPY packages/mcp-relay/package.json ./packages/mcp-relay/package.json
COPY packages/admin-server/package.json ./packages/admin-server/package.json
COPY packages/admin-web/package.json ./packages/admin-web/package.json
COPY pc-agent/package.json ./pc-agent/package.json
RUN bun install --frozen-lockfile --production --filter "@mansuf/ai-chat-workstation-relay" --filter "@ai-chat-workstation/shared"

FROM oven/bun:1.4.5-alpine AS runtime
LABEL org.opencontainers.image.title="AI Chat Workstation — MCP Relay" \
      org.opencontainers.image.description="Public OAuth 2.1 + MCP Streamable HTTP + agent WebSocket relay for AI Chat Workstation" \
      org.opencontainers.image.source="https://github.com/mansuf/ai-chat-workstation" \
      org.opencontainers.image.licenses="MIT"
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=8120
ENV HOST=0.0.0.0
ENV GLOBAL_SKILLS_DIR=/data/skills
ENV GLOBAL_MCPS_DIR=/data/mcps
COPY --from=deps /app/node_modules ./node_modules
COPY package.json bunfig.toml ./
COPY packages/shared ./packages/shared
COPY packages/mcp-relay ./packages/mcp-relay
# GLOBAL_SKILLS_DIR (/data/skills) and GLOBAL_MCPS_DIR (/data/mcps) are writable mount points owned
# by uid 10001 so the non-root container user can write per-user skills and MCP bundles.
RUN adduser -D -u 10001 -h /home/acw -s /sbin/nologin acw \
 && mkdir -p /data/skills /data/mcps \
 && chown -R 10001:10001 /data/skills /data/mcps
USER 10001:10001
EXPOSE 8120
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${PORT:-8120}/health" || exit 1
CMD ["bun", "packages/mcp-relay/src/index.ts"]
