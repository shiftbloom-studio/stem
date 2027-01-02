# Changelog

All notable changes to this project are listed here.

## Unreleased

### Security
- With `OPERATORS` set, every account that has a passkey changes its passkeys only from a passkey sign-in. Until now this applied to operator accounts only. A code by email still signs in, and the first passkey is still added after one.
- **Breaking:** stem signs and accepts ML-DSA (FIPS 204) instead of classical signatures.
  - Tokens: `SIGNING_ALG` takes `ML-DSA-65` (the default) and `ML-DSA-87`. `EdDSA` is refused, and old Ed25519 keys leave the JWKS.
  - Mandates: the person's passkey, the keys of agents and helpers, and stem's signature on the root are ML-DSA. `POST /api/auth/mandates/request` takes ML-DSA keys.
  - Passkeys: registration offers ML-DSA first and P-256 after it. Ed25519 and RSA passkeys are no longer taken.
  - Apps: `private_key_jwt` client assertions are refused, DPoP proofs need an ML-DSA key, and discovery lists neither the method nor classical algorithms.
- `PQ_PASSKEYS_ONLY=true` turns P-256 passkeys off.
- Passes (blind RSA) are off unless `PASSES_PER_DAY` is set.

### Added
- Passkey resets at `/recover-me` for people who lost every passkey: they sign in with an email code and ask, an operator approves under `/operator` after a fresh passkey sign-in and gives them a reset code, and with it they get ten minutes, once and in one browser, to change their passkeys. Operators can take an approval back. Requests are part of the data export and are deleted 30 days after they ended.
- Apps can look up a person who is only in a stem-wide team: `GET /api/v1/users/:id?stem_wide=true`, or `getUser(id, { stemWide: true })` through the gateway. Without it the lookup works as before.
- Passkeys can be renamed on the Security page of the account.

### Fixed
- A new passkey is named after where it lives, not after the computer that added it: a security key used on Windows is a "Security key", no longer "Windows". Password managers and Windows Hello go by their own name.

### Changed

- Every page is dark, in calm blues, with Source Serif 4 for headings and Outfit for text. The account and the operator dashboard stand on a deep blue ground with the page on a charcoal sheet, and the counts are one band. Fonts now come from jsDelivr only, still through stem's own origin.
- People ask by email for their account to be deleted, at the address in `LEGAL`, and an operator deletes it under `/operator`. The button on the account page is gone and `POST /api/auth/delete-user` answers 404. The privacy policy (English and German) says so.
- New look for the account, the operator dashboard and every other page: a side bar with the areas, an open request on top, counts that link to their area, and lists in place of boxes. On phones the areas are a bar on top. Links and forms work as before.

### Upgrade notes
- Apply the D1 migration `0011_passkey_reset` before deploying.
- List at least two people in `OPERATORS`: nobody can approve a reset of their own account, and deleting an operator's account takes another operator. With `OPERATORS` empty, nobody can delete accounts.
- Follow `docs/signing.md`, "Upgrading from a version that signed with EdDSA", before you deploy: apps that verify stem's tokens must accept `ML-DSA-65` first, and the build refuses a `SIGNING_ALG` with `EdDSA` in it.
- Mandates with a classical key or passkey in them end. Write new ones.
- Apps that take mandates need room for about 20 KB of request headers, and more with helpers (`docs/mandates.md`). Apps that copied `src/mandates/verify.ts` copy it again.
- To keep issuing passes, set `PASSES_PER_DAY` (it was 50 by default).

## 1.2.0 - 2026-12-17

### Security
- Exact per-address limits on email sign-in codes.
- Stricter input checks for profile fields, mandate requests and stored agent keys.
- Session management never shows session tokens; sessions are named by id and ended through a new endpoint.
- Operator accounts with a passkey change their passkeys only from a passkey session.
- The operator dashboard is rate limited and protected by form tokens and a `__Host-` cookie.
- Email addresses are masked in audit logs and in error tracking.
- Signing fails closed with a 503 when the signing key is unavailable.
- Secrets that nobody can reveal any more are shredded, including after account deletion.
- One-time mandate roots are issued exactly once.
- Email and padding checks run in linear time.

### Added
- Operator dashboard at `/operator` (overview, apps, organisations, people) for operator accounts with a fresh passkey, with an audit log, daily totals and an admin gateway for one bound Worker.
- Per-app feature flags, managed on `/operator/flags` and read through the app gateway.
- Agent mandates: written mandates can be handed to agents over the device flow, and apps can ask whether a mandate still stands. Mandates are part of the account data export.
- ML-DSA-65 (post-quantum) token signatures, selected with `SIGNING_ALG`. The next signing key is published a week before it is used.
- The account page is a dashboard with seven areas, including Agents and a new-mandate form.
- Teams that span all apps, and a primary team per person.
- Team admins can share API tokens that people reveal with a passkey.
- Sealed apps: pairwise ids, no email, coarse sessions.
- Optional email notice when a passkey is added to an account.
- A step-up page to confirm it's you before adding a passkey from an older session.
- A resend control with countdown, busy states and clearer sign-in error messages.
- Anonymous usage counts and error tracking.

### Changed
- Relicensed under the MIT License.
- Misconfiguration answers with a 503. Only `STEM_URL`, the auth secret and the mail pair are fatal; other problems log a warning.
- Fonts load with a timeout and a system-font fallback; stuck mail sends time out after 10 seconds.
- Better Auth, its OAuth provider and passkey plugins are pinned to 1.8.0-beta.13.
- Higher contrast for form controls and primary buttons; dashboard and account layouts fit small screens.
- `robots.txt` allows all crawlers.
- Dependencies updated to their latest versions.

### Fixed
- A failed session lookup shows the error page instead of the sign-in page.
- Cloudflare bot checks no longer block passkey sign-in or account actions.
- Passkeys with ML-DSA keys are accepted; unusable keys get a clear 400.
- The mandate agent script runs as a command on Windows.
- Failed account deletions are recorded, with a note that retrying is safe.
- An operator can no longer remove their own last passkey.
- Many smaller layout and focus fixes in sign-in, account and dashboard pages.

### Upgrade notes
- Apply D1 migrations `0005_primary_teams` to `0010_app_flags` before deploying (`0008_better_auth_1_8` must run before the new code).
- No new required variable or secret. The new settings (`OPERATORS`, `ADMIN_APP`, `SIGNING_ALG`, `SEALED_APPS`, `NOTIFY_NEW_PASSKEY`, `SECRETS_KEK`, and `PAIRWISE_SECRET` for sealed apps) are optional. A wrong `SIGNING_ALG` is refused at startup.
- Pick up the new `wrangler.jsonc`: it adds the `webcrypto_modern_algorithms` compatibility flag.
