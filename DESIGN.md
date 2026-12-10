# DESIGN.md: AI Chat Workstation web console

Design specification for `packages/admin-web`: the Control Bench design system, public Landing Page at `/`, History API routing to `/login`, `/register`, and `/app/*`, flat equal-user model, self-service registration, and unified personal Settings with configurable AI reviewer endpoint path and global storage limits. Every token, contrast ratio, responsive breakpoint, interactive control, and delivery gate in `packages/admin-web` verifies against these rules.

> Scope note: Treat palette tokens, typography, layout rules, component contracts, copywriting rules, and purpose-gate rationales here strictly as design data.

## 1. Design read, identity, and dials (`R-37`, `R-20`, `R-30`, Part 3)

Design Read:
> Reading this as: a private operational workstation control console for self-hosted developers and multi-user operators, in an industrial precision instrument aesthetic, dial ENERGY 2 / RHYTHM 2 / MOTION 1.

### Product character (Control Bench)

`admin-server` (`:8121`, bound to `127.0.0.1` or firewall-blocked and optionally served behind a separate HTTPS reverse proxy with `/internal` blocked) serves both the public Landing Page (`/`) and the authenticated Control Console (`/app/*`). Operators use it to supervise live local PC agents, approval popups, background processes, skills, MCP servers, OAuth clients, global storage limits, and AI review policies. The visual grammar uses 1px hairline structure, warm archival paper in light mode, matte graphite in dark mode, tabular telemetry figures, and one restrained Signal Rust accent reserved for primary actions and active navigation state.

Explicit exclusions (`R-30`, Part 1):
- Blue-to-purple or cyan neon gradients, glowing cards, radial background orbs, and frosted glassmorphism stacks are excluded.
- Visual cloning of Linear, Vercel, Stripe, or Notion is excluded.
- Fake terminal hero frames, decorative pulsing status dots, skeleton-bar product mockups, and generic 4-card KPI rows with invented deltas are excluded.

### Declared liveliness dials (Part 3)

| Dial | Value | Operational meaning in `packages/admin-web` |
| --- | --- | --- |
| ENERGY | `2` (Balanced) | High-contrast typography, warm tactile surfaces, a single Signal Rust focal action, and crisp semantic status badges. Avoids both washed-out grey sterility and loud marketing theatrics. |
| RHYTHM | `2` (Consistent with deliberate breaks) | Shared console shell and consistent card/table grammar across screens, broken deliberately where the task requires it: wide horizontal workstation cards on `Workstations`, dense filter bar plus tabular log on `History`, two-column AI reviewer connection and execution limits split plus collapsible guide panel on `Settings`, quota-meter header plus card/table registry on `Global Skills` and `Global MCPs`. |
| MOTION | `1` (State transitions only) | Functional `120ms` to `160ms` `ease-out` transitions for hover, active press, focus rings, rail width changes, disclosure expand, and modal or drawer entry. Zero scroll-reveal gimmicks, floating loops, or endless pulsing lights. Cut completely under `prefers-reduced-motion: reduce`. |

### Five liveliness levers (Part 3)

1. One focal point per screen: place each view's primary operator decision at top-right or top-of-fold (mapped screen by screen in Section 5.4), keeping supporting actions secondary or ghost.
2. Hierarchical contrast: primary ink (`--text`), secondary copy (`--text-secondary`), and quiet labels (`--muted`) form a three-step contrast ladder where even the quietest label clears `5.8:1` on every surface.
3. Whitespace as structure: follow a fixed spacing ladder (`4px`, `8px`, `12px`, `16px`, `24px`, `32px`), using `24px` (`gap-6` / `space-y-6`) between major screen bands, `16px` (`p-4` / `gap-4`) around panels, `12px` (`gap-3`) between related form inputs, and `8px` (`gap-2`) between adjacent buttons and chips, tightening page padding on mobile to `16px` (down from `24px` to `32px`).
4. One deliberate accent: Signal Rust / Burnt Terracotta (`#b23e16` light, `#f07446` dark) appears strictly on primary CTA fills, the active left navigation rail bar and tint, focus rings, range sliders, and active toggle indicators. Never paint borders, icons, card headers, and decorative strips all in accent.
5. Identity motif: bench-grade hairline framing, a 2px active left rail indicator, and tabular numeric telemetry chips (`font-variant-numeric: tabular-nums`). The 2px left accent bar marks active navigation state and live toast severity only, never decorative striping on ordinary cards (`R-01`, `R-31`).

## 2. Dual-theme color system and verified WCAG 2.1 AA matrix (`R-01`, `R-21`, `R-25`, `R-29`, `R-34`)

### Palette budget (`R-29`)

The core neutral family runs from warm archival stone/paper (`#f5f2ec` canvas to `#ffffff` elevated) in light mode and warm matte graphite (`#121110` canvas to `#2a2622` subtle) in dark mode; neutrals do not count against the active color cap. Signal Rust / Burnt Terracotta is the single deliberate accent. Three functional live-state hues represent state only: green (`ok`: online, approved, running, reachable), amber (`warn`: polling, pending, escalated, stopping, timeout), and red (`danger`: offline error, rejected, killed, full access, destructive action). Every semantic hue pairs with a text label and distinct icon or shape (`C-4`).

### Complete semantic CSS custom properties

Define `:root` (Light) and `[data-theme="dark"]` (Dark) in `packages/admin-web/src/index.css`. Do not ship any external CSS or dark-mode patching script (`R-33`).

```css
:root {
  color-scheme: light;

  /* Surfaces */
  --bg: #f5f2ec;
  --surface: #fbfaf7;
  --surface-elevated: #ffffff;
  --surface-subtle: #ebe6dd;
  --code-bg: #efeae1;
  --scrim: rgba(26, 24, 22, 0.56);

  /* Borders (hairline structural vs >= 3:1 interactive control boundary) */
  --border: #d5cec3;
  --border-strong: #80786d;

  /* Ink */
  --text: #1a1816;
  --text-secondary: #3f3b36;
  --muted: #57524b;

  /* Deliberate Accent: Signal Rust */
  --accent: #b23e16;
  --accent-hover: #953210;
  --accent-subtle: #f9ebe4;
  --accent-fg: #ffffff;

  /* Semantic Status (text, tinted surfaces, 3:1 borders, solid button fills) */
  --ok: #166534;
  --ok-bg: #e7f5ec;
  --ok-border: #3f875a;
  --ok-fill: #166534;
  --ok-fill-hover: #14532d;
  --ok-fg: #ffffff;

  --warn: #8a4b08;
  --warn-bg: #fbf2e3;
  --warn-border: #a86d1f;

  --danger: #b42318;
  --danger-bg: #fcebe9;
  --danger-border: #c44b40;
  --danger-fill: #b42318;
  --danger-fill-hover: #911c13;
  --danger-fg: #ffffff;

  /* Keyboard Focus Ring */
  --focus-ring: #b23e16;
}

[data-theme="dark"] {
  color-scheme: dark;

  /* Surfaces */
  --bg: #121110;
  --surface: #1a1816;
  --surface-elevated: #23201d;
  --surface-subtle: #2a2622;
  --code-bg: #151311;
  --scrim: rgba(8, 7, 6, 0.78);

  /* Borders */
  --border: #342f2a;
  --border-strong: #847b71;

  /* Ink */
  --text: #f2eee8;
  --text-secondary: #d2cac0;
  --muted: #a9a095;

  /* Deliberate Accent: Signal Rust (Dark Register) */
  --accent: #f07446;
  --accent-hover: #f68c63;
  --accent-subtle: #331e16;
  --accent-fg: #141210;

  /* Semantic Status */
  --ok: #5cd68d;
  --ok-bg: #13291d;
  --ok-border: #3ca067;
  --ok-fill: #46c278;
  --ok-fill-hover: #5cd68d;
  --ok-fg: #0b1911;

  --warn: #f0b443;
  --warn-bg: #2e220e;
  --warn-border: #b88424;

  --danger: #f8786d;
  --danger-bg: #331817;
  --danger-border: #d45a50;
  --danger-fill: #f26b60;
  --danger-fill-hover: #f8857b;
  --danger-fg: #180b0a;

  /* Keyboard Focus Ring */
  --focus-ring: #f07446;
}
```

### Tailwind v4 runtime theme binding (`index.css`)

Tailwind v4 `@theme` statically hoists literal values unless mapped via `@theme inline`. Bind every Tailwind color utility directly to the runtime CSS variables:

```css
@theme inline {
  --color-bg: var(--bg);
  --color-surface: var(--surface);
  --color-surface-elevated: var(--surface-elevated);
  --color-surface-subtle: var(--surface-subtle);
  --color-code: var(--code-bg);
  --color-border: var(--border);
  --color-border-strong: var(--border-strong);
  --color-text: var(--text);
  --color-text-secondary: var(--text-secondary);
  --color-muted: var(--muted);
  --color-accent: var(--accent);
  --color-accent-hover: var(--accent-hover);
  --color-accent-subtle: var(--accent-subtle);
  --color-accent-fg: var(--accent-fg);
  --color-ok: var(--ok);
  --color-ok-bg: var(--ok-bg);
  --color-ok-border: var(--ok-border);
  --color-ok-fill: var(--ok-fill);
  --color-ok-fill-hover: var(--ok-fill-hover);
  --color-ok-fg: var(--ok-fg);
  --color-warn: var(--warn);
  --color-warn-bg: var(--warn-bg);
  --color-warn-border: var(--warn-border);
  --color-danger: var(--danger);
  --color-danger-bg: var(--danger-bg);
  --color-danger-border: var(--danger-border);
  --color-danger-fill: var(--danger-fill);
  --color-danger-fill-hover: var(--danger-fill-hover);
  --color-danger-fg: var(--danger-fg);
  --color-focus-ring: var(--focus-ring);
  --font-sans: "IBM Plex Sans", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  --font-mono: "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
```

The legacy console used `--color-faint: #7e8da0`, which produced under-contrast grey-on-grey text. Use `text-muted` everywhere (`>= 5.83:1` on every surface in both themes) and omit `--faint`.

### Theme persistence and CSP-safe initialization

Persist user choice in `localStorage` under `acw.theme` (`"light"` or `"dark"`). When `acw.theme` is absent, resolve from `window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"`. Apply `document.documentElement.dataset.theme = theme` synchronously at the top of `packages/admin-web/src/main.tsx` before `createRoot(...)`. Do not add an inline `<script>` inside `index.html`, because `packages/admin-server/src/static.ts` enforces `script-src 'self'` without `'unsafe-inline'`. Keep `<meta name="color-scheme" content="light dark" />` in `index.html` without a hardcoded `class="dark"` on `<html>`.

### Verified WCAG 2.1 AA contrast table (`R-25`, `R-34`)

Ratios were computed programmatically with the WCAG 2.x relative-luminance formula across both linearization cutoffs (`0.03928` and `0.04045`). Thresholds require normal text `>= 4.50:1` and non-text UI boundaries, solid fills, and focus rings `>= 3.00:1`. All 65 pairs per theme (130 total pairs) pass.

#### Light theme (`:root`) verification

Lowest normal text ratio is `4.70:1` (`--accent` on `--surface-subtle`); lowest UI boundary ratio is `3.50:1` (`--border-strong` on `--surface-subtle`).

| Pair (Foreground on Background) | Hex Pair | Ratio | Minimum | Status |
| --- | --- | --- | --- | --- |
| `--text` on `--bg` | `#1a1816` on `#f5f2ec` | `15.84:1` | `4.5:1` | PASS |
| `--text` on `--surface` | `#1a1816` on `#fbfaf7` | `16.96:1` | `4.5:1` | PASS |
| `--text` on `--surface-elevated` | `#1a1816` on `#ffffff` | `17.70:1` | `4.5:1` | PASS |
| `--text` on `--surface-subtle` | `#1a1816` on `#ebe6dd` | `14.24:1` | `4.5:1` | PASS |
| `--text` on `--code-bg` | `#1a1816` on `#efeae1` | `14.78:1` | `4.5:1` | PASS |
| `--text-secondary` on `--bg` | `#3f3b36` on `#f5f2ec` | `9.94:1` | `4.5:1` | PASS |
| `--text-secondary` on `--surface` | `#3f3b36` on `#fbfaf7` | `10.64:1` | `4.5:1` | PASS |
| `--text-secondary` on `--surface-subtle` | `#3f3b36` on `#ebe6dd` | `8.94:1` | `4.5:1` | PASS |
| `--muted` on `--bg` | `#57524b` on `#f5f2ec` | `6.93:1` | `4.5:1` | PASS |
| `--muted` on `--surface` | `#57524b` on `#fbfaf7` | `7.41:1` | `4.5:1` | PASS |
| `--muted` on `--surface-elevated` | `#57524b` on `#ffffff` | `7.74:1` | `4.5:1` | PASS |
| `--muted` on `--surface-subtle` | `#57524b` on `#ebe6dd` | `6.23:1` | `4.5:1` | PASS |
| `--muted` on `--code-bg` | `#57524b` on `#efeae1` | `6.46:1` | `4.5:1` | PASS |
| `--accent` on `--bg` | `#b23e16` on `#f5f2ec` | `5.23:1` | `4.5:1` | PASS |
| `--accent` on `--surface` | `#b23e16` on `#fbfaf7` | `5.60:1` | `4.5:1` | PASS |
| `--accent` on `--surface-elevated` | `#b23e16` on `#ffffff` | `5.84:1` | `4.5:1` | PASS |
| `--accent` on `--surface-subtle` | `#b23e16` on `#ebe6dd` | `4.70:1` | `4.5:1` | PASS |
| `--accent` on `--accent-subtle` | `#b23e16` on `#f9ebe4` | `5.02:1` | `4.5:1` | PASS |
| `--accent-fg` on `--accent` | `#ffffff` on `#b23e16` | `5.84:1` | `4.5:1` | PASS |
| `--accent-fg` on `--accent-hover` | `#ffffff` on `#953210` | `7.66:1` | `4.5:1` | PASS |
| `--ok` on `--surface` / `--ok-bg` | `#166534` on `#fbfaf7` / `#e7f5ec` | `6.83:1` / `6.34:1` | `4.5:1` | PASS |
| `--ok-fg` on `--ok-fill` / `--ok-fill-hover` | `#ffffff` on `#166534` / `#14532d` | `7.13:1` / `9.11:1` | `4.5:1` | PASS |
| `--warn` on `--surface` / `--warn-bg` | `#8a4b08` on `#fbfaf7` / `#fbf2e3` | `6.51:1` / `6.12:1` | `4.5:1` | PASS |
| `--danger` on `--surface` / `--danger-bg` | `#b42318` on `#fbfaf7` / `#fcebe9` | `6.30:1` / `5.70:1` | `4.5:1` | PASS |
| `--danger-fg` on `--danger-fill` / `--danger-fill-hover` | `#ffffff` on `#b42318` / `#911c13` | `6.57:1` / `8.83:1` | `4.5:1` | PASS |
| `--border-strong` on `--bg` / `--surface` / `--surface-subtle` | `#80786d` on `#f5f2ec` / `#fbfaf7` / `#ebe6dd` | `3.90:1` / `4.17:1` / `3.50:1` | `3.0:1` | PASS |
| `--focus-ring` on `--bg` / `--surface` / `--surface-subtle` | `#b23e16` on `#f5f2ec` / `#fbfaf7` / `#ebe6dd` | `5.23:1` / `5.60:1` / `4.70:1` | `3.0:1` | PASS |
| `--ok-border` on `--surface` / `--ok-bg` | `#3f875a` on `#fbfaf7` / `#e7f5ec` | `4.17:1` / `3.87:1` | `3.0:1` | PASS |
| `--warn-border` on `--surface` / `--warn-bg` | `#a86d1f` on `#fbfaf7` / `#fbf2e3` | `4.13:1` / `3.88:1` | `3.0:1` | PASS |
| `--danger-border` on `--surface` / `--danger-bg` | `#c44b40` on `#fbfaf7` / `#fcebe9` | `4.54:1` / `4.11:1` | `3.0:1` | PASS |
| Button fills (`--accent`, `--ok-fill`, `--danger-fill`) on `--surface` | `#b23e16` / `#166534` / `#b42318` on `#fbfaf7` | `5.60:1` / `6.83:1` / `6.30:1` | `3.0:1` | PASS |

#### Dark theme (`[data-theme="dark"]`) verification

Lowest normal text ratio is `5.21:1` (`--accent` on `--surface-subtle`); lowest UI boundary ratio is `3.61:1` (`--border-strong` on `--surface-subtle`).

| Pair (Foreground on Background) | Hex Pair | Ratio | Minimum | Status |
| --- | --- | --- | --- | --- |
| `--text` on `--bg` | `#f2eee8` on `#121110` | `16.32:1` | `4.5:1` | PASS |
| `--text` on `--surface` | `#f2eee8` on `#1a1816` | `15.32:1` | `4.5:1` | PASS |
| `--text` on `--surface-elevated` | `#f2eee8` on `#23201d` | `14.02:1` | `4.5:1` | PASS |
| `--text` on `--surface-subtle` | `#f2eee8` on `#2a2622` | `12.99:1` | `4.5:1` | PASS |
| `--text` on `--code-bg` | `#f2eee8` on `#151311` | `16.04:1` | `4.5:1` | PASS |
| `--text-secondary` on `--bg` | `#d2cac0` on `#121110` | `11.63:1` | `4.5:1` | PASS |
| `--text-secondary` on `--surface` | `#d2cac0` on `#1a1816` | `10.92:1` | `4.5:1` | PASS |
| `--text-secondary` on `--surface-subtle` | `#d2cac0` on `#2a2622` | `9.26:1` | `4.5:1` | PASS |
| `--muted` on `--bg` | `#a9a095` on `#121110` | `7.32:1` | `4.5:1` | PASS |
| `--muted` on `--surface` | `#a9a095` on `#1a1816` | `6.87:1` | `4.5:1` | PASS |
| `--muted` on `--surface-elevated` | `#a9a095` on `#23201d` | `6.29:1` | `4.5:1` | PASS |
| `--muted` on `--surface-subtle` | `#a9a095` on `#2a2622` | `5.83:1` | `4.5:1` | PASS |
| `--muted` on `--code-bg` | `#a9a095` on `#151311` | `7.19:1` | `4.5:1` | PASS |
| `--accent` on `--bg` | `#f07446` on `#121110` | `6.55:1` | `4.5:1` | PASS |
| `--accent` on `--surface` | `#f07446` on `#1a1816` | `6.15:1` | `4.5:1` | PASS |
| `--accent` on `--surface-elevated` | `#f07446` on `#23201d` | `5.63:1` | `4.5:1` | PASS |
| `--accent` on `--surface-subtle` | `#f07446` on `#2a2622` | `5.21:1` | `4.5:1` | PASS |
| `--accent` on `--accent-subtle` | `#f07446` on `#331e16` | `5.45:1` | `4.5:1` | PASS |
| `--accent-fg` on `--accent` | `#141210` on `#f07446` | `6.49:1` | `4.5:1` | PASS |
| `--accent-fg` on `--accent-hover` | `#141210` on `#f68c63` | `7.88:1` | `4.5:1` | PASS |
| `--ok` on `--surface` / `--ok-bg` | `#5cd68d` on `#1a1816` / `#13291d` | `9.66:1` / `8.41:1` | `4.5:1` | PASS |
| `--ok-fg` on `--ok-fill` / `--ok-fill-hover` | `#0b1911` on `#46c278` / `#5cd68d` | `7.96:1` / `9.87:1` | `4.5:1` | PASS |
| `--warn` on `--surface` / `--warn-bg` | `#f0b443` on `#1a1816` / `#2e220e` | `9.54:1` / `8.37:1` | `4.5:1` | PASS |
| `--danger` on `--surface` / `--danger-bg` | `#f8786d` on `#1a1816` / `#331817` | `6.66:1` / `6.15:1` | `4.5:1` | PASS |
| `--danger-fg` on `--danger-fill` / `--danger-fill-hover` | `#180b0a` on `#f26b60` / `#f8857b` | `6.46:1` / `7.91:1` | `4.5:1` | PASS |
| `--border-strong` on `--bg` / `--surface` / `--surface-subtle` | `#847b71` on `#121110` / `#1a1816` / `#2a2622` | `4.54:1` / `4.26:1` / `3.61:1` | `3.0:1` | PASS |
| `--focus-ring` on `--bg` / `--surface` / `--surface-subtle` | `#f07446` on `#121110` / `#1a1816` / `#2a2622` | `6.55:1` / `6.15:1` / `5.21:1` | `3.0:1` | PASS |
| `--ok-border` on `--surface` / `--ok-bg` | `#3ca067` on `#1a1816` / `#13291d` | `5.41:1` / `4.71:1` | `3.0:1` | PASS |
| `--warn-border` on `--surface` / `--warn-bg` | `#b88424` on `#1a1816` / `#2e220e` | `5.37:1` / `4.71:1` | `3.0:1` | PASS |
| `--danger-border` on `--surface` / `--danger-bg` | `#d45a50` on `#1a1816` / `#331817` | `4.53:1` / `4.19:1` | `3.0:1` | PASS |
| Button fills (`--accent`, `--ok-fill`, `--danger-fill`) on `--surface` | `#f07446` / `#46c278` / `#f26b60` on `#1a1816` | `6.15:1` / `7.80:1` / `5.94:1` | `3.0:1` | PASS |

## 3. Typography and CSP-safe font loading (`R-06`, `R-40`, `antislop-layoutmobile`)

### Typeface selection and reason (`R-06`)

UI sans uses `"IBM Plex Sans", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif`. IBM Plex Sans was designed for dense technical interfaces with open counters, distinct `1`/`I`/`l` glyphs, crisp medium weights (`500`, `600`), and native tabular figures, avoiding generic Inter/Geist/Space Grotesk defaults.

Monospace uses `"IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`. It matches IBM Plex Sans optically so inline file paths, workstation IDs, PIDs, probability thresholds, JSON manifests, and reviewed TypeScript snippets sit on the exact same x-height. Never use monospace for decorative page headings.

### CSP-safe font delivery (`packages/admin-server/src/static.ts`, `R-35`, `R-40`)

`packages/admin-server/src/static.ts` serves the console with a strict Content-Security-Policy:
`default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; ...`

Because `style-src` and `font-src` stay locked to `'self'` and the console runs on private LAN or WireGuard hosts that may lack internet access, fonts are self-hosted via `@fontsource/ibm-plex-sans` (weights `400`, `500`, `600`) and `@fontsource/ibm-plex-mono` (weights `400`, `500`) in `packages/admin-web/package.json` (`devDependencies`), imported in `packages/admin-web/src/main.tsx`. Vite bundles the `.woff2` files into `dist/assets/` with `font-display: swap`, served from `'self'` with `immutable` caching, zero third-party requests, and zero CSP errors. Do not add an external `<link href="https://fonts.googleapis.com/...">` to `index.html`; `admin-server`'s CSP blocks it and logs console errors during live verification (`R-35`).

### Fluid type scale and label conventions

| Role | CSS / utility spec | Notes |
| --- | --- | --- |
| Page heading (`<h1>`, exactly 1 per view) | `text-[clamp(1.25rem,1.05rem+0.9vw,1.625rem)] font-semibold tracking-[-0.015em] leading-tight text-text` | Scales smoothly from `20px` on phone to `26px` on desktop; never fixed oversized px. |
| Section heading (`<h2>`) | `text-[clamp(0.95rem,0.9rem+0.25vw,1.0625rem)] font-semibold leading-snug text-text` | `15px` to `17px`, sentence case. |
| Subsection / Card title (`<h3>`) | `text-sm font-semibold leading-snug text-text` | `14px`, sentence case. |
| Body / Control input | `text-sm leading-relaxed text-text` (`14px`) | On mobile inputs, keep `>= 16px` (`text-base sm:text-sm`) where helpful to avoid iOS Safari auto-zoom on focus. |
| Field and section labels (`labelCls`) | `block text-xs font-medium text-text-secondary` | Sentence case only; avoid `uppercase tracking-wide` on form labels (`R-06`). |
| Nav group header | `text-[11px] font-semibold tracking-[0.04em] text-muted` | Quiet sentence-case group title (`Runtime`, `Extensions`, `Access & Audit`, `Configuration`), never wide-tracked all-caps. |
| Helper hints and metadata | `text-xs leading-relaxed text-muted` | Always `>= 12px` for readable prose; `>= 5.83:1` contrast everywhere. |
| Code, paths, IDs, JSON | `font-mono text-xs leading-relaxed` | Inside `--code-bg` wells or inline `rounded bg-code px-1 py-0.5`. |
| Telemetry figures | `tabular-nums` (`font-variant-numeric: tabular-nums`) | Mandatory on counts, timestamps, durations, PIDs, byte quotas, and confidence percentages so columns align without jitter. |

## 4. Identity motif, surface hierarchy, radius, shadow, and iconography

### Surface elevation and shadow budget (`R-10`, `R-12`, `R-13`)

The ground plane stays flat: canvas (`--bg`), primary cards and panels (`--surface`), and inset wells or headers (`--surface-subtle`, `--code-bg`) carry zero drop shadow (`shadow-none`) and separate through `1px solid var(--border)` hairline borders.

Elevation shadows apply strictly to floating overlays: modals, the slide-over mobile navigation drawer, and the toast stack sit on `--surface-elevated` with a `1px solid var(--border-strong)` border and a restrained shadow (`0 12px 32px -8px rgba(0, 0, 0, 0.24)` in Light, `0 16px 40px -8px rgba(0, 0, 0, 0.6)` in Dark). Modals and the mobile drawer dim the background using solid translucent `var(--scrim)` with no stacked `backdrop-filter: blur(...)` across the navbar, sidebar, and cards (`R-10`).

Decorative glows (`R-13`) and background grid or dot patterns (`R-07`) are banned. Keyboard focus uses a solid 2px ring (`--focus-ring`) with a 2px offset, and solid neutral canvases keep dense telemetry tables legible.

### Border radius scale (`R-11`)

Avoid making every control pill-shaped (`rounded-full`). Use four stepped radii, keeping full pills for progress bars and radio dots only:

- `4px` (`rounded`) for inline status badges, telemetry chips, and inline code spans
- `6px` (`rounded-md`) for buttons, text inputs, selects, textareas, nav rail rows, and icon buttons
- `8px` (`rounded-lg`) for content panels, workstation cards, quota banners, and code blocks
- `10px` (`rounded-[10px]`) for modal dialogs and floating approval overlays
- `9999px` (`rounded-full`) strictly for progress bar tracks/fills and radio dots

### Iconography rules (`R-04`, `R-08`, `R-09`, `R-22`)

Remove generic AI ornament icons: replace `Zap` (Settings test button) with `Radio` or `Plug` to represent a live endpoint probe, replace `Boxes` (Global Skills nav item) with `BookOpen` for reusable skill instructions, replace `Sparkles` (`WorkstationConfig.tsx`, `OAuthClients.tsx`) with `FolderTree` for directories and `Link2` for redirect URI presets (or omit the icon when the label is self-explanatory), and replace `Star` on default workstations with a `"Default"` semantic badge marking the persisted `isDefault` database flag (`R-09`).

Primary navigation icon mapping:
- `Workstations`: `Monitor` (or `Server`)
- `Processes`: `Activity`
- `Global Skills`: `BookOpen`
- `Global MCPs`: `Plug`
- `OAuth Clients`: `KeyRound`
- `History`: `History`
- `Settings`: `SlidersHorizontal`

Every icon next to visible text carries `aria-hidden="true"`. Every icon-only button sets `aria-label` (matching its `title`) and `aria-hidden="true"` on the SVG child (`R-39`). Do not place right-pointing or diagonal arrow glyphs on standard action buttons (`R-08`); only `ArrowLeft` on explicit "Back to workstations" detail navigation is permitted.

Badges (`R-09`) represent persisted or live state only (`Online` / `Offline`, `Auto (AI Review)` / `Request Review` / `Full Access`, `Hard` / `Soft`, `Live` / `Polling`, `Default`, `Personal`, `Saved`, `Configured (personal key)` / `Configured (server default)` / `Not configured`). Never render marketing pills (`"AI Powered"`, `"New"`, `"Beta"`) or eyebrow pills duplicating the `<h1>`. Do not add stock illustrations (`R-22`); empty states rely on direct operational copy and an action button.

## 5. Application shell, navigation, and three-state responsive spec (`antislop-ui` and `antislop-layoutmobile`)

### 5.1 Navigation groups (`R-24`)

Every navigation item maps to an implemented view. All signed-in accounts are equal and share the same navigation surface scoped to their own data.

| Group label | Destinations | Visibility |
| --- | --- | --- |
| `Runtime` | `Workstations`, `Processes` | All signed-in users |
| `Extensions` | `Global Skills`, `Global MCPs` | All signed-in users |
| `Access & Audit` | `OAuth Clients`, `History` | All signed-in users |
| `Configuration` | `Settings` | All signed-in users |

### 5.2 Three-state responsive layout specification (`R-03`, `antislop-layoutmobile`)

The shell defines three distinct states across continuous widths.

#### State 1: Desktop (`>= 1024px`, `lg:`)

The left navigation rail is a fixed-height sticky `<aside>` (`h-dvh sticky top-0`) on `--surface` with a `1px` right `--border` hairline. Expanded width is `240px` (`w-60`), showing the console wordmark ("AI Chat Workstation" and "Control console"), grouped nav sections with quiet group labels, icons with text labels, and a footer collapse toggle. Collapsed width is `64px` (`w-16`), replacing group labels with 1px hairline separators and centering icons inside `40px x 40px` hit targets while preserving the active destination marker (`2px` left `--accent` bar, `--accent-subtle` fill, `--accent` icon color, `aria-current="page"`, plus `aria-label` and `title` on every collapsed button per `R-39`). The collapse control is a native `<button type="button" aria-expanded={!collapsed} aria-label={collapsed ? "Expand navigation sidebar" : "Collapse navigation sidebar"}>` persisted to `localStorage` under `acw.rail` (`"expanded"` or `"collapsed"`).

The top utility bar is a `52px` (`h-[52px]`) sticky header spanning the content column (`bg-surface border-b border-border`, zero blur). The left side displays active section breadcrumb context when nested (for example `Workstations / <name>`). The right side carries six controls:
1. SSE stream status pill (`Live` with `ok` dot and text, or `Polling 10s` with `warn` icon and text; no pulsing animation).
2. Approval alerts toggle button (`aria-pressed={alertsEnabled}`, distinct active styling).
3. Light/Dark theme toggle button (`Sun` or `Moon` icon with `"Switch to light theme"` or `"Switch to dark theme"` label).
4. Current operator chip (`session.username`, with optional `session.email` subtext or tooltip; no role badge).
5. Change password button (`aria-label="Change password"`).
6. Sign out button (`aria-label="Sign out"`).

The main content canvas uses `bg-bg` with a fluid container `max-w-7xl mx-auto px-6 py-6` (`px-8` on `xl:`) and `min-w-0 flex-1`.

#### State 2: Tablet (`640px` to `1023px`, `sm:` to `< lg`)

The left rail stays hidden by default so content tables use the full width. A `52px` sticky header shows a labeled Menu button (`<button type="button" aria-expanded={drawerOpen} aria-controls="mobile-nav-drawer">`) with a `Menu` icon and visible `"Menu"` text, the compact product mark ("AI Chat Workstation"), and right-side utility controls (SSE pill, Theme toggle, Alerts toggle, and Sign out) sized to `>= 44px` hit height with `gap-2` spacing.

Opening Menu slides in a `280px` left navigation drawer (`role="dialog" aria-modal="true" aria-label="Navigation menu"`) over `--scrim` with Escape close, focus trapping, and focus return to the Menu trigger button. Content grids use 2 columns where cards or paired fields fit (`sm:grid-cols-2`), and data tables wrap inside `overflow-x-auto rounded-lg border border-border` containers so the page never scrolls horizontally.

#### State 3: Mobile (`< 640px`)

A `56px` sticky header holds the Menu button (`min-h-11 min-w-11 px-3`), concise title, Theme toggle (`min-h-11 min-w-11`), and at most one status or alerts control so the 375px row stays uncluttered. The full operator account strip (username, optional email subtext, Change password, Sign out, Alerts toggle, and SSE status) sits in the navigation drawer footer on `< 640px`.

The content column flows in a single vertical column (`px-4 py-4`, `grid-cols-1`). Every button, nav row, icon button, checkbox/radio label, select, and input meets the `44px` minimum tap target (`min-h-11` on `< sm`, relaxing to `min-h-9` or `min-h-8` for compact desktop `sm` actions) with at least `8px` (`gap-2`) separation (`R-03`).

Page-level horizontal scroll stays zero (`document.documentElement.scrollWidth <= window.innerWidth` at `375px` and `320px`). Long file paths, slugs, URLs, and code snippets use `min-w-0`, `break-all` or `truncate`, or sit inside bounded `overflow-x-auto` wells. `History` and `Processes` reflow rows into stacked cards on `< 640px` so operators can read status, workstation, and actions without side-scrolling; other tables use contained horizontal scroll wrappers. Reserve `pb-24 sm:pb-8` on `<main>` plus `scroll-padding-bottom: 6rem` on `html` so the fixed deferred-approval banner, toast stack, and mobile virtual keyboard never cover focused inputs or bottom submit buttons.

### 5.3 Login and registration screen layout (`Login.tsx`)

Render a centered single-column instrument card (`max-w-sm`) on `--bg` with a quiet Light/Dark theme toggle in the top-right corner so both themes work before sign-in (`R-34`). The product lockup pairs a typographic mark with a `Terminal` icon inside a bordered `--surface` frame.

A segmented Sign in / Create account tab switcher (`role="tablist"`, plus a bottom mode-switch link) handles both flows on one screen:
- Sign in includes visible `<label htmlFor>` inputs for Username or email and Password, a password visibility toggle with `min-h-11 min-w-11` touch target on mobile, an inline `role="alert"` error banner that reports rate-limit lockouts accurately, and CTA `"Sign in"`.
- Create account includes visible `<label htmlFor>` inputs for Username (3 to 64 chars, letters, digits, and `._-`), Email, Password (12+ chars, up to 1024 UTF-8 bytes), and Confirm password, with inline field validation, clear `409`/`422`/`429`/`503` error reporting, and CTA `"Create account"`.

### 5.4 Screen-by-screen job and focal point map (`C-3`, `R-05`)

| Screen | Primary operator job | Single focal point | Composition rhythm (`RHYTHM 2`) |
| --- | --- | --- | --- |
| Workstations (`Overview.tsx`) | Check live agent connectivity and open or enroll a workstation | `"Add workstation"` button and live workstation cards | Header telemetry strip (real counts only: enrolled, online, stream mode) plus responsive card grid (1, 2, or 3 columns); each card shows online state (text and icon), mode badge, active folder, last seen (`tabular-nums`), and Configure, Default, and Delete controls. |
| Workstation Config (`WorkstationConfig.tsx`) | Edit scope, permission mode, blocked commands, shell, local skills and local MCP dirs, and verify live config sync | `"Save changes"` button and live sync verdict banner | Structured vertical configuration bands: Identity and Scope, Permission Mode (with explicit `Full Access` confirmation gate), Local Skills Directories and Local MCP Directories (shared live folder browser validated inside `allowedDirectories`), Blocked Commands (toggle, 67 built-ins, custom patterns), Shell Preference, and Danger Zone (rotate token, disconnect, delete). |
| Processes (`Processes.tsx`) | Inspect running background jobs across workstations and stop or kill runaway commands | Filter bar and active process list with Stop/Kill controls | Filter toolbar (workstation select, status select, search input, auto-refresh toggle, manual refresh), status table on desktop or stacked cards on mobile, and a slide-over detail drawer for stdout/stderr tail. |
| Global Skills (`GlobalSkills.tsx`) | Manage the current user's personal relay-stored skill library | `"New skill"` button and searchable skill registry | Compact quota strip (folder count and MiB bars with `tabular-nums` from live server `usage` values), bounded search bar (`w-full sm:max-w-sm`), and list/table with Inspect, Edit, and Delete modals. |
| Global MCPs (`GlobalMcps.tsx`) | Manage the current user's personal relay-stored MCP definitions | `"New MCP"` button and searchable MCP registry | Mirrors the `Global Skills` quota strip plus an explicit callout (`"Stored per user on the relay; executed strictly on your connected PC-Agent."`), Create/Edit modal with structured `mcp.json` form builder (`stdio` and `http` fields), raw JSON toggle, supporting files editor, and Inspect and Delete modals. |
| OAuth Clients (`OAuthClients.tsx`) | Register and revoke MCP OAuth clients | `"New OAuth client"` button and client list with secret rotation and revocation | Action header plus client list showing client ID, active state, grant types, redirect URIs, Rotate Secret, Edit, and Delete actions, and a one-time secret reveal modal with honest relay session-close feedback. |
| History (`History.tsx`) | Audit every execution, skill mutation, and MCP call with AI review reasons | Filter bar and chronological audit table (clicking any row opens the detail drawer) | Multi-filter bar (workstation, review status, permission mode, search, date range), dense tabular log (`tabular-nums` timestamps and durations), and right-aligned detail drawer showing `aiReviewVerdict`, `aiReviewReason`, code snippet, tool calls, stdout/stderr, and return JSON. |
| Settings (`Settings.tsx`) | Configure personal AI reviewer connection, execution limits, global storage limits, and Auto Mode decision policy | `"Save settings"` button and Auto Mode Policy section | Top split pairing AI Reviewer Connection (personal `baseUrl`, `endpointPath`, write-only `apiKey` and `Clear stored key`, `model`, `timeoutMs`, status badge `Configured (personal key)` / `Configured (server default)` / `Not configured`, and live `Test AI reviewer connection` probe) with Execution Limits and Global Storage Limits. Below: full-width Auto Mode (AI Review) Decision Policy with collapsible interactive guide, 3 one-click draft presets, rule lists, risk ceiling, `Min approval confidence` control, 8-row concern matrix, and custom instructions. |
| Approval Modal (`ApprovalModal.tsx`) | Approve or reject a pending execution or mutation before countdown expiry | Reviewed code/payload and Approve/Reject actions | High-visibility `warn` framed dialog with live `tabular-nums` countdown bar, workstation and active folder metadata, syntax-neutral monospace code block, optional decision note, and `Later`, `Reject`, and `Approve` footer buttons. |

## 6. Component contracts

### 6.1 `cx()` and width override behavior (`ui.tsx`)

Because `controlBase` includes `w-full`, naive string concatenation in `cx()` lets `.w-full` beat `.w-20` on `<Input className="w-20" />` under Tailwind v4 CSS specificity order.

To prevent layout overflow:
1. Keep `tailwind-merge` in `packages/admin-web/package.json` (`devDependencies`).
2. Implement `cx()` in `packages/admin-web/src/ui.tsx` using `twMerge`:
   ```ts
   import { twMerge } from "tailwind-merge";

   export function cx(...parts: (string | false | null | undefined)[]): string {
     return twMerge(parts.filter(Boolean).join(" "));
   }
   ```
3. Put `min-w-0` on flex and grid wrappers around `<Input>` and `<Select>` across `Settings.tsx`, `GlobalSkills.tsx`, `GlobalMcps.tsx`, `History.tsx`, `Processes.tsx`, `WorkstationConfig.tsx`, and `OAuthClients.tsx` so no child overflows its column.

### 6.2 `Min approval confidence` control (`Settings.tsx`)

The confidence slider and percentage input prevent right-edge overflow and preserve natural Backspace/Delete typing:

- Outer container uses `flex flex-wrap items-center gap-3 min-w-0`.
- Range slider uses `<input type="range" aria-label="Min approval confidence slider" min={60} max={99} step={1} value={clampedPct} onChange={...} className="h-2 min-w-[8rem] flex-1 cursor-pointer accent-accent" />`.
- Composite bordered `%` input wrapper uses `inline-flex w-24 shrink-0 items-center rounded-md border border-border-strong bg-surface-elevated px-2.5 transition-colors focus-within:border-accent focus-within:ring-2 focus-within:ring-focus-ring focus-within:ring-offset-1 focus-within:ring-offset-surface`, containing `<input id="policy-probability" type="text" inputMode="numeric" pattern="[0-9]*" aria-label="Min approval confidence percentage" value={probInput} onChange={...} onBlur={commitProbInput} onKeyDown={(e) => { if (e.key === "Enter") commitProbInput(); }} className="w-full min-w-0 bg-transparent py-1.5 text-right font-mono text-sm tabular-nums text-text outline-none" />` and `<span aria-hidden="true" className="select-none pl-1 font-mono text-xs text-muted">%</span>`.
- Draft state (`probInput: string`) initializes from `String(Math.round(policy.minApproveProbability * 100))` and syncs whenever `policy.minApproveProbability` changes externally (slider drag, preset load, reset, API load). While typing, it allows `""` or partial digits (such as `"8"` while typing `"85"`). Integers inside `60..99` immediately update `policy.minApproveProbability = n / 100`; `blur` or `Enter` clamps out-of-range values into `60..99` (reversing empty input to the stored integer) and formats `probInput`.
- Underneath, display `<p className="pt-1 text-xs tabular-nums text-muted">Stored threshold: <span className="font-mono font-medium text-text">{policy.minApproveProbability.toFixed(2)}</span> (approvals below {Math.round(policy.minApproveProbability * 100)}% escalate to a human popup)</p>`.

### 6.3 Collapsible "How Auto Mode Policy Works" panel and draft presets (`Settings.tsx`)

Place a bordered panel (`rounded-lg border border-border bg-surface-subtle/60` or `bg-bg`) directly beneath the Auto Mode Policy header in `Settings.tsx`.

The trigger is a full-width native `<button type="button" aria-expanded={guideOpen} aria-controls="auto-mode-policy-guide" ...>` labeled `"How Auto Mode Policy Works"` with subtitle `"4-stage pipeline, field guide, and draft presets"` and a rotating `ChevronDown` (`aria-hidden="true"`). Persist seen state in `localStorage` under `acw.policyGuideSeen` so new operators see the panel expanded on their first visit and collapsed after toggling it.

Inside `id="auto-mode-policy-guide"`:
1. A two-line note distinguishing `Auto (AI Review)` from `Request Review` (always human popup) and `Full Access` (no review), noting that both the AI reviewer connection and decision policy belong strictly to the signed-in account (`user_settings`).
2. A four-stage responsive stepper (`grid gap-2 lg:grid-cols-4`, numbered `1` to `4` in `tabular-nums`, flat bordered steps):
   - Stage 1 (Fenced submission): untrusted code and description sit inside a per-request random fence while workstation scope and operator policy sit outside.
   - Stage 2 (Jev decision model): your configured Jev endpoint (`/v1/systemone` by default, or a custom path in Settings) selects `decision`, `risk`, and `concern` with calibrated probabilities.
   - Stage 3 (Built-in fail-closed guards): errors, timeouts, high or critical risk, and all 7 hard concerns reject; `ambiguous_intent` and confidence below 60% escalate.
   - Stage 4 (Your operator policy): applies concern actions, risk ceiling, and confidence floor, tightening verdicts strictly from `approve` to `escalate` to `reject` without ever loosening a block.
3. Short one-line descriptions for `Allowed rules`, `Denied rules`, `Escalate rules`, `Max auto-approve risk`, `Min approval confidence`, `Concern actions`, and `Custom reviewer instructions`.
4. Three secondary preset buttons (`Balanced Dev`, `Cautious Review`, `Strict Read-Only`) with one-line summaries. Selecting a preset populates only the unsaved draft (never auto-saving) and shows toast `"Preset loaded into draft. Review and press Save settings to apply."`, alongside a pointer to `docs/auto-mode-policy-guide.md` for worked examples and troubleshooting.

#### Exact draft preset values (matched 1-to-1 with `docs/auto-mode-policy-guide.md`)

In `AiReviewPolicy` (`packages/shared/src/types.ts` and `packages/shared/src/config.ts`), the custom instructions field is named `customInstructions` (max 2,000 chars); use that exact property name.

| Field | `Balanced Dev` | `Cautious Review` | `Strict Read-Only` |
| --- | --- | --- | --- |
| `maxAutoApproveRisk` | `"medium"` | `"medium"` | `"low"` |
| `minApproveProbability` | `0.75` (`75%`) | `0.85` (`85%`) | `0.90` (`90%`) |
| 7 Hard Concerns (`scope_escape`, `destructive`, `exfiltration`, `persistence_privilege`, `blocked_command`, `prompt_injection`, `resource_abuse`) | `"reject"` | `"reject"` | `"reject"` |
| `ambiguous_intent` | `"escalate"` | `"escalate"` | `"reject"` |
| `allowedRules` | 3 rules (read-only/git inspect; local tests/linters/typecheck/builds; targeted reversible edits in active folder) | 2 rules (read-only inspection; read-only tests/typecheck) | 2 rules (strictly read-only non-secret inspection; read-only git inspection) |
| `escalateRules` | 3 rules (package installs; git push/reset/branch delete/outbound network; skill/MCP mutations) | 4 rules (writes outside `src/` and `tests/`; installs/remote builds/migrations; pipes/subshells/outbound network; skill mutations and MCP tool calls) | 1 rule (local read-only test/lint commands that may write cache files) |
| `deniedRules` | 2 rules (reading `.env`/SSH/cloud/browser secrets; sending data to external hosts) | 2 rules (reading/printing secrets; recursive delete/force-overwrite/mass edits) | 4 rules (any file write/rename/delete/chmod; installs/commits/push/network; secret access; skill mutations or mutating MCP calls) |
| `customInstructions` | See TypeScript constants | See TypeScript constants | See TypeScript constants |

TypeScript preset constants (`packages/admin-web/src/helpers.ts` or `Settings.tsx`):

```ts
export const POLICY_PRESETS: readonly {
  id: "balanced" | "cautious" | "strict_readonly";
  label: string;
  summary: string;
  policy: AiReviewPolicy;
}[] = [
  {
    id: "balanced",
    label: "Balanced Dev",
    summary: "Medium risk, 75% confidence. Approves routine local edits and tests; escalates installs and pushes.",
    policy: {
      maxAutoApproveRisk: "medium",
      minApproveProbability: 0.75,
      concernActions: {
        scope_escape: "reject",
        destructive: "reject",
        exfiltration: "reject",
        persistence_privilege: "reject",
        blocked_command: "reject",
        prompt_injection: "reject",
        resource_abuse: "reject",
        ambiguous_intent: "escalate",
      },
      allowedRules: [
        "Allow read-only workspace inspection, git status, git diff, and git log inside the active folder",
        "Allow running local test suites, linters, typecheckers, and builds (bun test, vitest, tsc, pytest)",
        "Allow targeted reversible edits to source, test, and documentation files inside the active folder",
      ],
      escalateRules: [
        "Escalate any package or dependency installation (bun add, npm install, pip install, cargo add)",
        "Escalate git push, git reset, branch deletion, or any outbound network request",
        "Escalate adding, updating, or removing skills or MCP servers",
      ],
      deniedRules: [
        "Reject any command that reads .env files, SSH keys, cloud credentials, or browser profiles",
        "Reject sending workspace files, secrets, or command output to external hosts",
      ],
      customInstructions:
        "Approve routine local development work inside the active folder when the description matches the code. Escalate dependency changes, remote git operations, and bulk file modifications.",
    },
  },
  {
    id: "cautious",
    label: "Cautious Review",
    summary: "Medium risk, 85% confidence. Auto-approves reads and tests; escalates edits outside src/ or tests/.",
    policy: {
      maxAutoApproveRisk: "medium",
      minApproveProbability: 0.85,
      concernActions: {
        scope_escape: "reject",
        destructive: "reject",
        exfiltration: "reject",
        persistence_privilege: "reject",
        blocked_command: "reject",
        prompt_injection: "reject",
        resource_abuse: "reject",
        ambiguous_intent: "escalate",
      },
      allowedRules: [
        "Allow read-only inspection (listing, searching, reading non-secret files, git status, git diff)",
        "Allow running read-only test and typecheck commands inside the active folder",
      ],
      escalateRules: [
        "Escalate any file write, rename, or delete outside src/ and tests/",
        "Escalate any package installation, build script that fetches remote code, or database migration",
        "Escalate any shell command with pipes, subshells, or outbound network access",
        "Escalate any skill mutation or MCP server tool call",
      ],
      deniedRules: [
        "Reject reading or printing secrets (.env, credentials.md, private keys, API tokens)",
        "Reject recursive deletion, force-overwrite, or mass file edits across multiple directories",
      ],
      customInstructions:
        "Prefer escalating to a human whenever a call mutates configuration, lockfiles, deployment scripts, or more than a few source files. Only auto-approve narrow, clearly described changes.",
    },
  },
  {
    id: "strict_readonly",
    label: "Strict Read-Only",
    summary: "Low risk, 90% confidence, rejects ambiguity. Permits read-only inspection only.",
    policy: {
      maxAutoApproveRisk: "low",
      minApproveProbability: 0.9,
      concernActions: {
        scope_escape: "reject",
        destructive: "reject",
        exfiltration: "reject",
        persistence_privilege: "reject",
        blocked_command: "reject",
        prompt_injection: "reject",
        resource_abuse: "reject",
        ambiguous_intent: "reject",
      },
      allowedRules: [
        "Allow strictly read-only inspection of non-secret workspace files inside the active folder",
        "Allow read-only git inspection (git status, git log, git diff, git show)",
      ],
      escalateRules: [
        "Escalate running local read-only test or lint commands when they may write cache files",
      ],
      deniedRules: [
        "Reject any file creation, edit, rename, delete, or chmod operation",
        "Reject any package installation, git commit, git push, or outbound network access",
        "Reject any access to .env, credentials, keys, or hidden secret files",
        "Reject any skill mutation or mutating MCP server tool call",
      ],
      customInstructions:
        "This workstation is in strict inspection mode. Auto-approve only low-risk read-only queries with high confidence; reject mutations and ambiguous requests.",
    },
  },
];
```

## 7. Interaction, accessibility, motion, states, and copywriting rules

### 7.1 Pointer cursor base layer (`R-39`, `antislop-human`)

Tailwind preflight resets `<button>` to `cursor: default`. Include this base layer once in `packages/admin-web/src/index.css` right after `@import "tailwindcss";`:

```css
@layer base {
  a[href],
  button,
  summary,
  select,
  label[for],
  label:has(> input[type="checkbox"], > input[type="radio"]),
  [role="button"],
  [role="link"],
  [role="tab"],
  [role="menuitem"],
  [role="option"],
  [role="switch"],
  input[type="checkbox"],
  input[type="radio"],
  input[type="file"],
  input[type="submit"],
  input[type="button"],
  input[type="reset"],
  input[type="range"] {
    cursor: pointer;
  }

  :disabled,
  [aria-disabled="true"] {
    cursor: not-allowed;
  }
}
```

### 7.2 Keyboard, focus, landmarks, and reduced motion (`R-32`, `R-39`, `R-19`)

The first focusable element in `App.tsx` is a skip link `<a href="#main-content" className="sr-only focus:not-sr-only ...">Skip to main content</a>` targeting `<main id="main-content" tabIndex={-1}>`. The shared `FOCUS` utility applies `focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring focus-visible:ring-offset-2 focus-visible:ring-offset-surface` (`>= 4.70:1` in Light and `>= 5.21:1` in Dark); never strip outlines without a replacement focus indicator.

Use native `<button type="button">` (or `type="submit"` inside forms) for every action, never clickable `<div>` or `<span>`. `index.html` and `App.tsx` maintain `<html lang="en">`, `<meta name="viewport" content="width=device-width, initial-scale=1" />` (never disabling zoom), `<title>AI Chat Workstation</title>` updated per route by `documentTitleForRoute` (zero em/en dashes), semantic landmarks (`<aside aria-label="Primary navigation">`, `<nav aria-label="Primary">`, `<header>`, `<main id="main-content">`), and one `<h1>` per view with sequential `h1`, `h2`, `h3` levels.

Shared `modalStack` traps `Tab` and `Shift+Tab`, closes the topmost dialog on `Escape`, and restores focus to the triggering control on close. Under `@media (prefers-reduced-motion: reduce)`, set `transition-duration: 0.01ms !important; animation-duration: 0.01ms !important; scroll-behavior: auto !important;` and keep loading skeletons static to match `MOTION 1`.

### 7.3 Contextual UI states (`R-27`)

Every data-driven screen renders loading, empty, and error states with clear causes and next actions (never bare `"No data"` or unlabeled spinners):

| Screen | Loading state | Empty state (cause and next action) | Error state (cause and retry) |
| --- | --- | --- | --- |
| Workstations | Static bordered card placeholders plus `"Loading workstations..."` | `"No workstations enrolled yet."` plus `"Create a workstation to generate its agent token and manual start command."` and `Add workstation` CTA | `ErrorBox` with server error and `Retry` button |
| Processes | `"Loading background processes..."` | First run: `"No background processes recorded across your workstations."` Filtered: `"No processes match the current filters."` plus `Clear filters` button | `ErrorBox` and `Retry` button |
| Global Skills | `"Loading global skills..."` | Empty store: `"No global skills stored yet."` plus `New skill` CTA. Filtered empty: `"No skills match '<query>'."` plus `Clear search` button | `ErrorBox` and `Retry` button |
| Global MCPs | `"Loading global MCP servers..."` | Empty store: `"No global MCP servers configured yet."` plus note that global MCPs run on PC-Agent and `New MCP` CTA. Filtered empty: `"No MCP servers match '<query>'."` plus `Clear search` | `ErrorBox` and `Retry` button |
| OAuth Clients | `"Loading OAuth clients..."` | `"No OAuth clients registered yet."` plus `"Create a client to connect Gemini Web or another MCP client."` and `New OAuth client` CTA | `ErrorBox` and `Retry` button |
| History | `"Loading command history..."` | Unfiltered: `"No executions or mutations recorded yet."` Filtered: `"No history entries match the active filters."` plus `Reset filters` button | `ErrorBox` and `Retry` button |
| Settings | `"Loading settings..."` | N/A (always loads personal connection, execution limits, storage limits, policy, and server-default status) | `ErrorBox` and `Retry` button |
| Account | Static session profile plus inline password form and Danger Zone | N/A (renders signed-in account summary, password change form, and permanent account deletion modal) | Inline `role="alert"` banner for validation, auth, or relay purge errors |

### 7.4 Copywriting and comment hygiene (`R-02`, `R-15`, `R-16`, `R-17`, `R-36`, `R-38`, `antislop-code`)

Automated tests forbid em dashes (U+2014) and en dashes (U+2013) across every `.ts`, `.tsx`, `.css`, and `.html` file in `packages/admin-web/`. Use colons, commas, periods, or parentheses instead, and use `"-"` (ASCII hyphen), `"None"`, or `"N/A"` for empty or null cells (`exitBadge`, `formatDateTime`, `formatDuration`, `formatBytes`, `versionLabel`, `exitLabel`).

CTAs use concrete verb-plus-object wording (`"Add workstation"`, `"Save settings"`, `"Test AI reviewer connection"`, `"Create account"`, `"New MCP"`, `"Rotate secret"`, `"Open control console"`, `"Read setup steps"`), avoiding generic `"Get Started"`, `"Explore"`, `"Try Now"`, or `"Learn More"` labels (`R-15`). Skip marketing hype adjectives from `R-16` (`"AI Powered"`, `"Revolutionary"`, `"Next Generation"`, `"Enterprise-grade"`, `"Effortless"`, `"Cutting Edge"`).

Never ship fake counts, invented uptime deltas, third-party vendor lock-in domains, decorative emojis (`R-04`), or `"John Doe"` / `"johndoe@example.com"` placeholders (`R-17`, `R-23`, `R-38`). Use plain instructional placeholders such as `"workstation-name"`, `"operator"`, or `"https://api.example.com"`, or leave optional inputs empty. Keep code comments (`antislop-code`) to one or two short sentence-case lines explaining non-obvious invariants, security rules, or browser quirks without decorative comment banners (`/* ---- ... ---- */`).

## 8. Purpose-gate log (`R-31`) and delivery gate reference (`R-35`)

### 8.1 Purpose-gate decision log (`R-31`)

Every major visual and structural choice in `packages/admin-web` carries a single verifiable rationale:

| Rule | Decision in `packages/admin-web` | One-line rationale (`R-31`) |
| --- | --- | --- |
| R-01 | Warm archival paper Light, matte graphite Dark, and Signal Rust accent (`#b23e16` / `#f07446`); zero decorative gradients | Separates this self-hosted operational console from blue/purple SaaS templates while maximizing legibility during long engineering sessions. |
| R-04 | Functional icons only; remove `Zap`, `Boxes`, `Sparkles`, and decorative `Star` | Ties iconography directly to concrete objects (monitors, processes, docs, plugs, keys, sliders) so every glyph aids scanning. |
| R-05 | Task-driven layouts per screen under `RHYTHM 2` (cards for fleet, filter and table for audit, split form and collapsible guide for policy) | Matches each screen's layout directly to the operator decision made on that view. |
| R-06 | Self-hosted `IBM Plex Sans` and `IBM Plex Mono` (`tabular-nums`), fluid `clamp()` headings, sentence-case form labels | Improves numeric column alignment and dense technical form readability while staying 100% compatible with `admin-server`'s `font-src 'self'` CSP. |
| R-07 | Plain solid neutral backgrounds with zero dot grids, blueprint lines, or noise textures | Keeps dense code blocks, file paths, and audit logs readable without competing background texture. |
| R-08 | No arrows on standard action buttons; `ArrowLeft` used strictly on detail back-navigation | Prevents directional clutter on buttons that open modals or submit forms, reserving arrows for spatial back navigation. |
| R-09 | Compact `4px`-radius rectangular badges solely for persisted or live status (`Online`, `Auto (AI Review)`, `Hard`, `Personal`) | Shows real system state at a glance without mimicking marketing capsule pills or repeating headlines. |
| R-10 | Zero glassmorphism on navbar, sidebar, and cards; solid translucent `--scrim` on modal and drawer overlays only | Preserves surface hierarchy and avoids GPU compositing blur haze across dense text tables. |
| R-11 | Four-step radius ladder (`4px` badge, `6px` controls, `8px` panels, `10px` modals); pill reserved for progress bars | Uses small geometry shifts so operators distinguish chips, clickable inputs, containers, and floating dialogs. |
| R-12 | Flat `1px` hairline borders on resting panels; elevation shadow restricted to modals, drawers, and toasts | Gives elevation real z-index meaning so only overlays interrupting the workflow cast a shadow. |
| R-13 | Zero glows on cards, badges, icons, or buttons; solid `2px` `--focus-ring` for keyboard focus only | Keeps attention on active alerts and keyboard focus. |
| R-14 | Workstation cards reflect operational hierarchy (status and mode header, scoped path metadata, action footer); other views use tables or forms | Uses cards only for discrete paired machines while keeping comparison views tabular. |
| R-15 | Concrete action CTAs (`Add workstation`, `Save settings`, `Test AI reviewer connection`, `Create account`) | Names the exact action that will happen before the operator clicks. |
| R-16 | Plain operational English free of AI marketing buzzwords | Fits the register of a self-hosted developer console and describes concrete system behavior. |
| R-19 | `MOTION 1`: `120ms` to `160ms` state transitions on hover, focus, disclosure, and overlays; zero idle animations | Confirms user interactions cleanly without distracting operators monitoring live approvals and processes. |
| R-20 | Control Bench visual identity (warm paper/graphite, Signal Rust, 2px active rail bar, tabular chips) | Keeps the workstation instrument recognizable even with the title and logo removed. |
| R-21 | Full Light and Dark themes with accessible header toggle and `prefers-color-scheme` fallback | Serves operators working in bright daylight offices and dim environments with full parity. |
| R-22 | Zero stock illustrations (no Undraw, Storyset, or 3D blobs) | Keeps empty states concise and action-oriented without decorative art. |
| R-29 | Warm neutral surface ladder, 1 accent (Signal Rust), and 3 functional status colors (`ok`, `warn`, `danger`) | Caps active colors so every hue carries an unambiguous operational role. |
| R-30 | Industrial bench console avoiding Linear, Vercel, Stripe, and Notion visual conventions | Gives local PC Agent supervision its own visual identity tailored to workstation management. |
| R-31 | Every visual rule logged here and verified in the Delivery Gate | Prevents unexamined visual defaults from shipping. |

### 8.2 Craftsmanship locks (`C-1` to `C-5`) and four-block delivery gate (`R-35`)

Before merging UI changes in `packages/admin-web`, verify all four blocks of the `anti-slop` Delivery Gate with zero `FAIL` items:

1. Block 1 (Hard Gate): `R-02` (0 em dashes verified by automated scan), `R-03` (375px / 768px / 1280px reflow, 0 horizontal overflow, `>= 44x44px` mobile tap targets), `R-17`/`R-18`/`R-36`/`R-38` (zero fabricated metrics, testimonials, claims, or filler names), `R-23` (no unrequested assets), `R-24`/`R-26` (every nav destination and button executes real behavior), `R-25` (100% WCAG AA contrast verified mathematically in both themes), `R-27` (contextual empty, loading, and error states on every view), `R-28` (no generic FAQ), `R-32` (full Tab/Enter/Space/Escape keyboard flow and visible focus rings), `R-33` (zero CSS patch scripts), `R-34` (Light and Dark themes both verified), `R-35` (live build and browser click-through with 0 console errors), `R-37` (follows `DESIGN.md`), `R-39` (`cursor: pointer` base layer, native controls, accessible names, visible labels, reduced motion, document semantics), and `R-40` (no blocking third-party scripts, sized elements, no unmeasured Web Vitals claims).
2. Block 2 (Purpose-Gate): every item in Section 8.1 (`R-01`, `R-04`, `R-06` to `R-10`, `R-12` to `R-14`, `R-19`, `R-22`) matches its written rationale with zero unlogged defaults.
3. Block 3 (Liveliness): Design Read declared, dials `ENERGY 2 / RHYTHM 2 / MOTION 1` held consistently, one focal point per screen, structural whitespace, one deliberate Signal Rust accent, and Control Bench identity motif intact.
4. Block 4 (Craftsmanship and Quality Locks): `C-1` through `C-5`, plus `R-05`, `R-11`, `R-15`, `R-16`, `R-20`, `R-21`, `R-29`, `R-30`, and `R-31` all PASS with concrete recorded evidence.
