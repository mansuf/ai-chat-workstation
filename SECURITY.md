# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Reporting a vulnerability

Do not open a public GitHub issue for security vulnerabilities. Report them privately through one of two channels:

1. Open a private report on GitHub Security Advisories (preferred): <https://github.com/mansuf/ai-chat-workstation/security/advisories/new>
2. Email Rahman Yusuf at <me@mansuf.link> with the subject `[Security] AI Chat Workstation: <brief summary>`

### What to include

- Affected component (`@mansuf/ai-chat-workstation-relay`, `@mansuf/ai-chat-workstation-admin`, `@mansuf/ai-chat-workstation-agent`, or deployment templates)
- Reproduction steps or a proof of concept
- Expected versus actual security impact (for example path escape, tenant isolation bypass, SSRF, sandbox breakout, or OAuth/HMAC bypass)
- Any suggested fix or mitigation

### Response timeline

We aim to acknowledge reports within 72 hours, share an initial triage assessment within 7 days, and coordinate disclosure after shipping a fix.

## Security architecture

AI Chat Workstation treats every connected AI client and submitted code payload as untrusted input.

The public MCP relay (`:8120`) and the private admin console (`:8121`) run as separate processes and containers. They communicate over an HMAC-SHA256 channel with timestamps and per-request nonces, restricted to loopback by default and expandable only through an explicit `INTERNAL_ALLOWED_PEERS` CIDR allowlist.

The PC Agent connects outbound over WSS with zero inbound ports and no OS persistence hooks. Closing the terminal tears down all background child processes and pooled MCP servers.

Global MCP bundles stored on the relay are hashed with SHA-256 and executed solely on the user's PC Agent inside `0700` temporary directories with TOCTOU hash verification.

Submitted code runs inside a QuickJS WASM sandbox with memory and execution timeouts. File and search tools enforce `resolveScopedPath` or `resolveAllowedPath`, shell spawns pass through blocked-command and structural checks when enabled, and grep runs in an isolated worker. In Auto Mode, every AI review error, timeout, SSRF block, and low-confidence verdict resolves fail-closed to `reject` or human `escalate`.
