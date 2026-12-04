# Build Plan — Auth Service Verification Workbench

## Stack

| Area                   | Choice                                                                                                           | Why                                                                                                                                                                                       | Rejected alternative                                                                                               |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| **Frontend Structure** | Vanilla HTML5 + ES Modules (`public/index.html`, `public/assets/js/*.js`)                                        | Matches user's explicit "basic HTML page" requirement; zero build toolchain, instant load, easy to audit.                                                                                 | React / Vite SPA (adds unnecessary bundler & build step).                                                          |
| **Styling**            | Vanilla CSS with CSS Custom Properties (`tokens.css` + `styles.css`)                                             | Direct 1:1 token enforcement, zero external CSS framework runtime, works under strict `style-src 'self'`.                                                                                 | Tailwind CDN / build step (adds external CDN or Node build dependency).                                            |
| **Components**         | Custom semantic HTML + WAI-ARIA controllers (`tabs.js`, `inspector.js`, `forms.js`)                              | Full keyboard APG compliance, zero raw hex in markup, explicit loading/empty/error states.                                                                                                | Third-party UI kit (excess JS weight and generic look).                                                            |
| **Motion**             | CSS transitions (`120ms–160ms cubic-bezier(0.2, 0, 0, 1)`) + `@media (prefers-reduced-motion: reduce)`           | Crisp functional feedback on tab switch and status pills without motion overload.                                                                                                         | JS animation library (overkill for workbench state changes).                                                       |
| **Icons**              | Inline/static SVG icons (`1.75px` stroke, `16px`) + `public/assets/logo-mark.svg`                                | Crisp rendering at any DPI, zero extra icon-font HTTP requests, strict CSP safe (`img-src 'self' data:` / inline `<svg>` without inline `<style>`).                                       | Icon fonts or unvetted CDN SVG sprites.                                                                            |
| **Hosting & CSP**      | Express `express.static(path.join(__dirname, '../public'))` at `/` with route-scoped CSP (`src/app.js`)          | Enables same-origin HttpOnly cookies (`refresh_token`), `csrf_token` cookie reading, and WebAuthn `RP_ID` / `origin` verification cleanly while keeping `/api/*` at `default-src 'none'`. | Opening `file://` directly (breaks `HttpOnly` cookies, `csrf_token` cookie, and WebAuthn `navigator.credentials`). |
| **State & Transport**  | Lightweight `state.js` store (`accessToken` in JS memory, `mfaToken`, `requestLog[]`) + `api.js` `fetch` wrapper | Keeps access tokens out of `localStorage`; automatically attaches `Authorization: Bearer` and reads `document.cookie` for `X-CSRF-Token` on `/refresh` & `/logout`.                       | Persisting JWTs in `localStorage` (unnecessary XSS surface).                                                       |
| **Fonts**              | Self-hosted latin `.woff2` (`IBM Plex Sans` + `IBM Plex Mono`, SIL OFL 1.1)                                      | Zero external font origins, passes strict `font-src 'self'` CSP, zero third-party network latency.                                                                                        | Google Fonts external `<link>` (requires third-party `style-src` / `font-src` CSP allowance).                      |

## Folder structure

```text
auth-service/
├── design/
│   ├── 00-brand/                # SVG brand mark & favicon
│   ├── 00-discovery/            # Direction boards & lock summary
│   ├── 01-design-brief.md
│   ├── 02-research.md
│   ├── 03-build-plan.md
│   ├── 04-roadmap.md
│   └── 05-mockups/              # Phase 6 desktop & mobile mockups + deltas
├── public/                      # Built in Phase 7 ONLY after mockup approval
│   ├── index.html               # Semantic Split Workbench page
│   └── assets/
│       ├── favicon.svg
│       ├── logo-mark.svg
│       ├── fonts/               # Self-hosted IBM Plex Sans & Mono .woff2 + LICENSE.txt
│       ├── css/
│       │   ├── tokens.css       # Primitive & semantic design tokens
│       │   └── styles.css       # Layout, components, inspector, responsive rules
│       └── js/
│           ├── app.js           # Entrypoint, WAI-ARIA tab wiring, health & JWKS bootstrap
│           ├── api.js           # Fetch client (Bearer, credentials: include, X-CSRF-Token, timing)
│           ├── webauthn.js      # Base64URL helpers + navigator.credentials.create/get flows
│           ├── inspector.js     # JWT decoder, expiry timer, cookie/CSRF badge, HTTP trace viewer
│           └── state.js         # Reactive in-memory workbench state
└── src/
    └── app.js                   # Serve public/ at / with route-scoped UI CSP (keeps API CSP default-src 'none')
```

## Tokens

- Source file: `public/assets/css/tokens.css`
- Primitive tokens: `--slate-50..900`, `--cobalt-600..700`, `--emerald-700`, `--amber-800`, `--red-700`, `--space-1..8`, `--radius-sm`, `--radius-md`.
- Semantic tokens: `--color-bg`, `--color-surface`, `--color-surface-2`, `--color-ink`, `--color-ink-muted`, `--color-line`, `--color-line-control`, `--color-accent`, `--color-accent-hover`, `--color-accent-ink`, `--color-success`, `--color-success-bg`, `--color-warning`, `--color-warning-bg`, `--color-danger`, `--color-danger-bg`, `--color-info`, `--color-info-bg`, `--font-sans`, `--font-mono`.
- Raw hex prohibited outside `tokens.css`.

## Conventions

- Semantic HTML `<header>`, `<main>`, `<section>`, `<aside>`, `<form>`, `<button type="button|submit">`.
- Explicit UI states: `idle`, `loading` (disabled button + spinner/label change), `success`, `empty` ("No active sessions" / "No requests logged yet"), and `error` (banner + field guidance).
- Zero inline `onclick=""` or `<script>` / `<style>` tags so strict `script-src 'self'` and `style-src 'self'` CSP passes cleanly.

## Security checklist

- [ ] No `innerHTML` with API/user strings — use `textContent` / `createElement` for all JSON payloads, user emails, audit details, and error messages.
- [ ] Route-scoped CSP on UI HTML/assets (`default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`) while preserving `default-src 'none'` on `/api/*`.
- [ ] Access token kept in JS memory (`state.accessToken`), never written to `localStorage`/`sessionStorage`.
- [ ] Refresh & Logout automatically send `credentials: 'same-origin'` and read `csrf_token` cookie into `X-CSRF-Token`.
- [ ] Validate required fields client-side for UX; treat server error responses as source of truth.
- [ ] Verify `npm run lint`, `npm run format:check`, and full Jest suite remain green after mounting static serving in `src/app.js`.

## Performance budget

- LCP ≤ 1.2s, CLS = 0 (fixed-height panels & reserved font metrics), INP ≤ 100ms.
- Total uncompressed frontend JS < 45KB, CSS < 20KB, self-hosted latin `.woff2` fonts preloaded for UI sans + mono.

## Accessibility checklist

- [ ] `<main>` skip link ("Skip to workbench") visible on focus.
- [ ] WAI-ARIA `tablist`/`tab`/`tabpanel` keyboard navigation (`ArrowLeft`, `ArrowRight`, `Home`, `End`).
- [ ] Every `<input>` and `<select>` paired with `<label for="...">`; password fields have show/hide toggle with `aria-pressed`.
- [ ] Contrast ratios verified via `scripts/contrast-checker.cjs` (all body ≥ 4.5:1, control borders ≥ 3.0:1).
- [ ] Visible `2px solid var(--color-accent)` `:focus-visible` outline (`outline-offset: 2px`).
- [ ] `@media (prefers-reduced-motion: reduce)` disables non-essential transitions.

## Responsive map

| Breakpoint                | What changes                                                                                                            |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `> 1080px` (Desktop)      | 2-column Split Workbench (`minmax(0, 1.25fr) minmax(380px, 0.95fr)`), sticky Right Inspector, full top telemetry bar.   |
| `768px – 1080px` (Tablet) | Split adjusts to `1fr / 1fr` or stacks cleanly below `960px`; tab strip wraps cleanly; inspector moves below flow card. |
| `< 768px` (Mobile 390px)  | Single-column stack; scrollable tab strip; compact header health pills; stacked form rows; full-width action buttons.   |
