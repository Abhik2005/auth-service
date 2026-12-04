# Design Brief — Auth Service Verification Workbench

## 0. Project scan

- **Existing code / design system**: Backend Express REST API (`auth-service@2.0.0`, Node `>=20`) with no existing frontend HTML/CSS/UI files (`src/` contains only API controllers, models, routes, middleware, and services). OpenAPI 3.1 spec exists in `openapi.yaml`.
- **Fixed constraints**:
  - Must be a **basic HTML page** (plain semantic HTML5, modular vanilla CSS, vanilla ES6 JS — no React, Vue, Vite, webpack, or frontend build pipeline).
  - Must test and verify live `auth-service` flows (`POST /api/auth/register`, `login`, `login/mfa`, `refresh`, `logout`, `GET /api/auth/me`, `sessions`, `audit-logs`, `mfa/*`, `webauthn/*`, `verify-email`, `resend-verification`, `forgot-password`, `reset-password`, `change-password`, `change-email`, `confirm-email-change`, `GET /api/health`, `GET /api/health/ready`, `GET /.well-known/jwks.json`).
  - **Hosting constraint (user choice)**: Served directly from `auth-service` at `/` (same-origin Express static assets with route-scoped CSP so cookies, CSRF double-submit, and WebAuthn `RP_ID` / `origin` checks work seamlessly out of the box).
  - **Security & header constraints discovered in `src/app.js` & `src/middleware/csrf.js`**:
    - `helmet` sets `default-src 'none'; frame-ancestors 'none'` globally on API responses, so serving the HTML page uses a route-scoped static middleware/CSP (`default-src 'self'`, self-hosted fonts, zero inline `<script>` or `<style>`).
    - Cookie refresh/logout enforces double-submit CSRF (`csrf_token` cookie echoed in `X-CSRF-Token` header alongside `credentials: 'include'`).
  - Target devices: Desktop-first developer/tester browser view (`1440px`) collapsing cleanly at tablet (`960px`) and mobile (`390px`).
- **Detected in prior work to avoid repeating**: Generic dark purple-gradient AI SaaS cards, Inter-only typography, decorative glassmorphism.
- **Capability check**:
  - `ImageGen`: Available (`image-generator` subagent) for Phase 6 high-fidelity desktop & mobile mockups.
  - `present_visualization`: Not available in tool environment — fallback active: saving HTML visual boards under `design/00-discovery/` for direct browser preview.
  - Contrast checker: `scripts/contrast-checker.cjs` verified under Node 22.

## 1. Product

- **What**: An interactive HTML verification console ("Vault Ledger") served at `/` by `auth-service` to exercise and inspect every authentication, MFA, WebAuthn passkey, session, and account security flow in real time.
- **Audience**: Developers, QA engineers, and the service owner validating live `auth-service` behavior without juggling raw `curl` scripts.
- **Screens in scope**: Single-page Split Workbench (Header Telemetry Bar + Left Flow Workspace with tabbed stages + Right Live Inspector showing active session/JWT claims, cookie/CSRF status, JWKS/health snapshot, and HTTP request/response trace). Admin routes excluded per scope selection.
- **Primary screen + key action**: Split Workbench — authenticate (`login` / `login/mfa` / `webauthn` / `register`), trigger `refresh` with `X-CSRF-Token`, and inspect decoded JWT claims + live HTTP response immediately on the right rail.
- **Success criteria**: A user can test registration, login (including TOTP challenge), WebAuthn passkey registration & sign-in, token refresh/logout, email verification/reset flows, MFA setup/disable, active session revocation, and audit log filtering from one cohesive, modern page with zero external CDN dependencies under strict CSP.
- **Content status**: Real API schemas, real endpoint paths, and real validation rules derived from `openapi.yaml` and `src/utils/validation.js`.
- **Forbidden / must-keep**:
  - Must remain a basic HTML/CSS/JS frontend (zero JS framework/bundler).
  - Admin endpoints excluded per user scope.
  - Avoid purple/violet dark-mode SaaS tropes, glassmorphism, floating orbs, or raw unstyled `<pre>` dumps.

## 2. Confirmed direction

- **Name**: "Vault Ledger"
- **Archetype**: Swiss Clarity × Fintech / Security Trust (HashiCorp Vault UI / Stripe Dashboard clarity without cloning)
- **Personality**: calm ↔ analytical (calm · serious · structured · modern clarity · developer-accessible)
- **Theme**: Light (`#F6F8FA` canvas / `#FFFFFF` elevated surfaces) · **Density**: Structured comfy (`36px` form inputs, `16px–20px` card padding, crisp hairline dividers)
- **Imagery**: Geometric brand SVG shield-key mark only (`design/00-brand/logo-mark.svg`, `favicon.svg`) + clean QR/URI matrix or monospace code blocks; zero decorative stock photos.
- **Motion**: Crisp micro-transitions (`120–160ms cubic-bezier(0.2, 0, 0, 1)`) for tab switches, status badge updates, and inspector highlights; full `prefers-reduced-motion` support.
- **References the user liked**: Direction A ("Vault Ledger") — Light Swiss & Deep Cobalt, Split Workbench layout.

## 3. Tokens (draft → refined after research)

### Color

| Role                                    | Hex                   | Usage                                                    |
| --------------------------------------- | --------------------- | -------------------------------------------------------- |
| `background` (`--color-bg`)             | `#F6F8FA`             | Page canvas                                              |
| `surface` (`--color-surface`)           | `#FFFFFF`             | Form cards, inspector panels, topbar                     |
| `surface-2` (`--color-surface-2`)       | `#EEF2F6`             | Sub-panels, code headers, inactive tabs, badges          |
| `ink` (`--color-ink`)                   | `#0F172A`             | Primary headings, labels, body text                      |
| `ink-muted` (`--color-ink-muted`)       | `#475569`             | Descriptions, metadata, timestamps                       |
| `line` (`--color-line`)                 | `#D8E0EA`             | Structural card borders & hairline dividers              |
| `line-control` (`--color-line-control`) | `#8291A6`             | Form input & secondary button borders (≥3:1 UI contrast) |
| `accent` (`--color-accent`)             | `#1D4ED8`             | Primary buttons, active tab/nav indicator, focus rings   |
| `accent-hover` (`--color-accent-hover`) | `#1E40AF`             | Hover state for primary actions                          |
| `accent-ink` (`--color-accent-ink`)     | `#FFFFFF`             | Text & icons on primary accent fill                      |
| `success` / `success-bg`                | `#15803D` / `#DCFCE7` | `2xx` HTTP status, healthy Mongo/Redis, active session   |
| `warning` / `warning-bg`                | `#92400E` / `#FEF3C7` | Pending MFA challenge, unverified email, expiring token  |
| `danger` / `danger-bg`                  | `#B91C1C` / `#FEE2E2` | `4xx/5xx` errors, CSRF failure, revoke/delete actions    |
| `info` / `info-bg`                      | `#1E40AF` / `#DBEAFE` | Method pills, CSRF/cookie status callouts                |

**Contrast checks** (`scripts/contrast-checker.cjs`):

- `#0F172A` on `#FFFFFF` → `17.85:1` (AA/AAA PASS)
- `#0F172A` on `#F6F8FA` → `16.77:1` (AA/AAA PASS)
- `#475569` on `#FFFFFF` → `7.58:1` (AA/AAA PASS)
- `#475569` on `#EEF2F6` → `6.74:1` (AA PASS)
- `#FFFFFF` on `#1D4ED8` → `6.70:1` (AA PASS)
- `#15803D` on `#DCFCE7` → `4.57:1` (AA PASS)
- `#92400E` on `#FEF3C7` → `6.37:1` (AA PASS)
- `#B91C1C` on `#FEE2E2` → `5.30:1` (AA PASS)
- `#8291A6` on `#FFFFFF` → `3.21:1` (AA non-text UI 3:1 PASS)

### Typography

| Role           | Family                            | Weight  | Size / Line-height                   |
| -------------- | --------------------------------- | ------- | ------------------------------------ |
| `display`      | IBM Plex Sans (self-hosted woff2) | 600–700 | `20px–24px` / `1.2` (`-0.02em`)      |
| `h2` / `h3`    | IBM Plex Sans                     | 600     | `16px–18px` / `1.3`                  |
| `body`         | IBM Plex Sans                     | 400–500 | `14px–16px` / `1.5`                  |
| `ui` / `label` | IBM Plex Sans                     | 500–600 | `12px–13px` / `1.35`                 |
| `mono`         | IBM Plex Mono (self-hosted woff2) | 400–500 | `12px–13px` / `1.5` (`tabular-nums`) |

### Space & shape

- **Spacing rhythm**: `4px` base grid (`4, 8, 12, 16, 20, 24, 32px`).
- **Radii**: `4px` inputs/badges/buttons, `6px` cards/panels, `999px` status pills only.
- **Borders / shadows**: Flat surface layering with `1px solid var(--color-line)`; no drop-shadow soup (`0 1px 2px rgba(15, 23, 42, 0.04)` subtle lift on sticky header/toast only).
- **Icon style**: Clean inline SVG outline icons (`1.75px` stroke, `16px`–`18px`).

## 4. Page map

1. **Top Telemetry Bar**: Service brand mark ("Auth Service · Vault Ledger"), live `/api/health` + Redis/Mongo status indicators, JWKS key badge (`GET /.well-known/jwks.json`), Quick Refresh Token / Logout controls.
2. **Left Pane — Interactive Flow Workbench** (grouped navigation tabs):
   - **Sign In & Sign Up**: Register (`POST /register`), Login (`POST /login` + automatic step-up into `POST /login/mfa` when `mfaRequired: true`), WebAuthn Passwordless Sign-In.
   - **Verify & Recovery**: Email Verification (`POST /verify-email`, `resend-verification`), Password Recovery (`forgot-password`, `reset-password`), Authenticated Email Change (`change-email`, `confirm-email-change`).
   - **MFA & Passkeys**: TOTP Setup (`mfa/setup` showing secret + `otpauth://` URI + code verification `mfa/confirm` + `mfa/disable`), WebAuthn Passkey Registration & Registered Credentials manager (`webauthn/register/*`, `webauthn/credentials`).
   - **Account & Sessions**: Current profile (`GET /me`), Change Password, Active Sessions table with per-session revoke (`GET /sessions`, `DELETE /sessions/:id`), Personal Audit Logs (`GET /audit-logs`), Delete Account danger zone (`DELETE /me`).
3. **Right Pane — Live Auth Inspector (sticky on desktop)**:
   - **Session & Token State**: Active Access Token status + countdown timer, decoded JWT Header & Claims table (`sub`, `role`, `sid`, `iss`, `aud`, `exp`), `csrf_token` cookie presence check, in-memory token copy/clear controls.
   - **HTTP Wire Trace**: Method + Path badge, HTTP Status pill (`200`, `401`, `429`), latency in `ms`, `X-Request-Id` header, formatted JSON Request/Response viewer + Copy Response / Clear Log controls.

## 5. Decision traceability

| Decision                                                                    | Source                                                         |
| --------------------------------------------------------------------------- | -------------------------------------------------------------- |
| Direction A ("Vault Ledger") — Light Swiss + Cobalt + IBM Plex              | User Discovery A1 choice                                       |
| Split Workbench layout (flows left, live JWT/HTTP inspector right)          | User Discovery A2 choice                                       |
| Core Auth, MFA/WebAuthn, Sessions/Audit/Recovery included; Admin excluded   | User Discovery A3 choice                                       |
| Serve static HTML directly from `auth-service` at `/` with route-scoped CSP | User Discovery A4 choice                                       |
| Interactive control border `#8291A6` instead of `#94A3B8`                   | Contrast checker (`2.56:1` fail vs `3.21:1` pass on `#FFFFFF`) |
| Self-hosted WOFF2 fonts & external CSS/JS files (no inline script/style)    | `src/app.js` Helmet CSP + technical planning security rules    |

## 6. Avoid list

- React / Vite / Tailwind / npm frontend bundler (`basic html page` requirement).
- Admin user management UI (excluded in Discovery A3).
- Generic purple/dark-mode SaaS gradients, glassmorphism, floating decorative blobs.
- Inline `<script>` / `<style>` tags that would require `'unsafe-inline'` in CSP.

## 7. Design principles

1. **Real protocol honesty**: Surface actual JWT headers/claims, CSRF cookie presence, `X-Request-Id`, and exact server error codes—never hide auth mechanics behind fake progress spinners.
2. **Guided security steps**: Multi-step flows (Login → MFA challenge, Setup MFA → Confirm TOTP, Email change → Confirm token) reveal smoothly in place instead of scattering across disconnected boxes.
3. **Zero-mystery state**: Distinguish clearly between _Signed out_, _MFA Challenge Pending_, and _Authenticated_ states across both the left form stage and the right inspector.
4. **Strict CSP by construction**: Pure semantic HTML5, separate CSS tokens/layout stylesheets, vanilla ES modules, self-hosted fonts.

## 8. History

- 2026-12-04 — Initial discovery lock drafted from Phase 1 answers (Vault Ledger · Light Swiss & Cobalt · Split Workbench).
