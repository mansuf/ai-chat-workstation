# Contributing to AI Chat Workstation

## Prerequisites

- Bun >= 1.4.0 (this monorepo uses Bun only, with no Node.js)
- MySQL 8 (needed only when running servers locally or running the opt-in `TEST_DATABASE_URL` integration suite)

## Local setup

```bash
git clone https://github.com/mansuf/ai-chat-workstation.git
cd ai-chat-workstation
bun install
```

## Verification checks

Run all four checks locally before opening a pull request:

```bash
bun run typecheck      # Strict TypeScript check across all 5 workspaces
bun run check:web      # Verify admin-web blocked-command preset mirror stays in sync
bun test tests         # Run the full unit and security contract test suite
bun run build:all      # Verify web console, relay, admin, and PC agent bundles build cleanly
```

To run the live MySQL integration suite:

```bash
export TEST_DATABASE_URL="mysql://acw:password@127.0.0.1:3306/ai_chat_workstation_test"
bun test tests/db-integration.test.ts
```

## Architecture and security invariants

Read [`AGENTS.md`](AGENTS.md) and [`DESIGN.md`](DESIGN.md) before changing architecture or UI components. Six rules govern every change:

1. Keep `packages/mcp-relay` and `packages/admin-server` separate with no shared listener or direct cross-imports; communicate strictly through `packages/shared/src/internal-api.ts`.
2. Keep the PC Agent manual-only. Do not add OS service installers, scheduled tasks, launchd plists, systemd units, or auto-start hooks.
3. Run all `stdio` and `http` MCP servers strictly in `pc-agent/src/tools/mcp-runtime.ts`, never on the relay.
4. Route every filesystem access through `resolveScopedPath` or `resolveAllowedPath`.
5. Bind every query, mutation, SSE event, and storage path to `owner_user_id`.
6. Never commit secrets, `.env` files, or private infrastructure details.

## Pull request process

1. Fork the repository and create a focused branch for your fix or change.
2. Add or update tests covering the behavior you touched.
3. Confirm that `bun run typecheck`, `bun run check:web`, `bun test tests`, and `bun run build:all` pass.
4. Open a pull request explaining the motivation, changes, and verification steps.

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
