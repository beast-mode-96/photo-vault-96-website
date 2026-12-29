# Photo Vault 96 — Shared 96 Auth Checklist

Order (Sultan, 2026-12-23): no separate login/signup. One shared 96
login, one device credential, fresh approval for delete/share/download,
one shared audit record with Meeting Notes 96.

- [x] 1. Shared client `public/shared-96-auth.js` — same session/audit
  keys and event shape as Meeting Notes 96 (`shared96:session`,
  `shared96:audit`); shared login URL.
- [x] 2. Own gate code removed: `gate()` delegates to
  `Shared96.requestApproval` (server fresh approval when enabled,
  local confirm only when approval is off; every decision audited).
- [x] 3. Account-creation wording removed: "Open My Vault", device PIN
  wording states it is not a separate account; one-login line shown.
- [x] 4. Settings: own 96 username field removed; shared session state
  + "Sign in with 96" button; approval toggle needs shared session.
- [x] 5. Mobile interface `mobile/src/shared96.ts` + wording (local;
  push held because mobile/** triggers an APK build — no new APK
  without Sultan approval).
- [x] 6. Tests: web 238/238 + recovery 7/7 + msr96 8/8 + shared 9/9 +
  Drive mock 5/5; mobile typecheck PASS.
- [x] 7. Push web files (commit dbe4dfa). CI run for this commit not yet verified (actions page crawl stale); local tests pass.
- [x] 8. MSR approval server deployed 2026-12-24 (Sultan order
  03:04 Dubai): Worker `msr-4096-approval`, routes
  `/api/fingerprint/*` + `/api/approval/*` on msr4096.com,
  `APP96_ORIGINS=https://sultanramzanrana.github.io`. Live check:
  health 200 ok, `app-approve` without proof refused (400), CORS
  preflight from Photo Vault origin 200. Tests 26/26.
  Honest remainder: real fingerprint approval from the github.io
  origin still needs hosted approval page / related-origin (WebAuthn
  RP is msr4096.com) + Sultan device-bound phone test; until then
  server approval fails closed, offline PIN unlock unchanged.
