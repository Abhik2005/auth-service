# Research — Auth Service Verification Workbench

## Sources

### 1. HashiCorp Vault Web UI — developer.hashicorp.com / hashicorp.design

- **Why it fits the direction**: Enterprise credential/auth console built around crisp hairline borders, restrained cobalt/neutral elevation, and `IBM Plex Sans`/`Mono`-adjacent high-legibility operational type.
- **Layout / type / palette / spacing notes**: Top utility header with seal/health telemetry; structured horizontal tabs separating auth configuration, methods, and leases; `4px–8px` spacing increments; `14px` form inputs (`4px` radius) and tabular monospace lease IDs.
- **Borrow**: Multi-method auth tab selector (`Password`, `MFA TOTP`, `Passkey`) on a crisp card canvas, plus explicit lease/session expiry status indicators.
- **Avoid**: Exposing obscure internal cluster mount paths or deep nested admin trees for standard end-user verification flows.

### 2. JWT.io Debugger — jwt.io

- **Why it fits the direction**: Classic side-by-side split inspector proving real-time token decoding without clutter.
- **Layout / type / palette / spacing notes**: Dual-column flexbox/grid (`~58% / 42%` split on desktop, stacked below `960px`); monospace JSON blocks paired with distinct color-coded token header/payload sections and copy buttons.
- **Borrow**: Instant decoded JWT Header + Claims panel paired with live expiry countdown (`exp - now`) on the right rail.
- **Avoid**: Unstyled raw `<textarea>` noise or mixing unrelated marketing banners into the active verification area.

### 3. Stripe Developer Workbench / Docs API Console — stripe.com/docs

- **Why it fits the direction**: Light-first enterprise developer clarity with `#F6F8FA` / `#FFFFFF` tonal separation, `#D8E0EA` hairline borders, and monospace HTTP status/latency pills.
- **Layout / type / palette / spacing notes**: Two-column workbench (interactive controls on left, sticky live HTTP request/response trace on right); HTTP method badges (`GET`, `POST`, `DELETE`) paired with colored status pills (`200 OK`, `401 Unauthorized`, `429 Rate Limited`) and `X-Request-Id` display.
- **Borrow**: Sticky HTTP wire trace panel showing method, path, HTTP status, elapsed latency (`ms`), `X-Request-Id`, and formatted JSON response with one-click copy.
- **Avoid**: Heavy left sidebar navigation with dozens of tiny groups (unnecessary for 4 focused workflow tabs).

## Usability patterns

- **WAI-ARIA Tabs Pattern (`role="tablist"`, `role="tab"`, `role="tabpanel"`)** — _WAI-ARIA APG_ — Applies to the 4 primary workbench stages (`Sign In & Up`, `Verify & Recovery`, `MFA & Passkeys`, `Sessions & Audit`) and Inspector view switcher (`Session & JWT` / `HTTP Trace`): left/right arrow keys + `Home`/`End` navigate tabs while keeping `Tab` cleanly moving into active form fields.
- **Inline Validation & Live Status Announcements (`aria-describedby`, `aria-invalid`, `aria-live="polite"`)** — _WAI-ARIA APG / NN/g_ — Applies to every auth form: show specific backend validation errors cleanly above/beside the control, preserve typed email on `401`/`429` error, and announce async response status cleanly.
- **Progressive Disclosure for MFA & WebAuthn Ceremonies** — _NN/g / Apple HIG_ — When `POST /api/auth/login` returns `{ mfaRequired: true, mfaToken }`, automatically reveal the 6-digit TOTP input step right inside the Login card (carrying the `mfaToken` automatically) instead of requiring manual copy-paste between disconnected forms.
- **Destructive Action Confirmation** — _Carbon / NN/g_ — Account deletion (`DELETE /api/auth/me`) and MFA disable (`POST /api/auth/mfa/disable`) require explicit current password / TOTP input (matching the backend Joi validation schemas) plus visual danger confirmation styling.
- **Self-Hosted Font Delivery (`IBM Plex Sans` + `IBM Plex Mono`, SIL OFL v1.1)** — _Type & Color Spec_ — Weights `400`, `500`, `600`, `700` (Sans) and `400`, `500`, `600` (Mono), committed under `public/assets/fonts/` as latin `.woff2` subsets with `font-display: swap`, avoiding third-party font origins under strict CSP.

## Token deltas

| Token                  | Was               | Now                                | Why                                                                                                                                                                |
| ---------------------- | ----------------- | ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `--color-line-control` | `#CBD5E1` (draft) | `#8291A6`                          | `contrast-checker.cjs`: `#CBD5E1` failed 3:1 non-text UI border on `#FFFFFF`; `#8291A6` achieves `3.21:1` (PASS). Structural decorative dividers retain `#D8E0EA`. |
| `--shadow-sticky`      | none              | `0 1px 2px rgba(15, 23, 42, 0.04)` | Subtle separation only for sticky header & toast notifications; flat hairline cards everywhere else.                                                               |

## Open decisions

- None remaining for Phase 4 Technical Plan; ready to write `design/03-build-plan.md` and `design/04-roadmap.md` and generate Phase 6 mockups.
