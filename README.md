# stem.

Multi-tenant auth for small apps. OIDC, passkeys and email codes, running on Cloudflare Workers.

**Live:** [stem.shiftbloom.studio](https://stem.shiftbloom.studio) · **License:** MIT

stem is the sign-in behind shiftbloom studio's apps. You make one account, and every app that uses stem lets you in with it. There are no passwords: you sign in with a passkey, or with a six-digit code we email you.

For apps, stem is an ordinary OpenID Connect provider with teams built in. An app sends people to stem, gets back a signed token that says who they are and which of its teams they're in, and manages those teams through a small API.

It runs on a single Cloudflare Worker.

## Features

- **Passwordless sign-in.** Passkeys first, codes by email as the fallback. The first confirmed code creates the account. After that, stem offers to add a passkey once.
- **Accounts people can manage.** Change your name, add, rename and remove passkeys, see every signed-in device and end any of them, see which apps have access and remove them, download your data as JSON, ask by email for your account to be deleted. Optionally, an email whenever a passkey is added, so a passkey someone else slipped in doesn't go unnoticed.
- **A way back after losing every passkey.** At `/recover-me`, someone who lost all their passkeys signs in with an email code and asks for a reset. An operator gets an email, confirms with them another way that the request is theirs, approves it after a fresh passkey sign-in and gives them a reset code. With that code the person has ten minutes, once and in one browser, to add new passkeys and remove the old ones. Off unless `OPERATORS` is set.
- **Teams per app.** Organizations belong to one app. Members have a role (`owner`, `admin`, `member`, plus any roles the operator adds, like `dispatcher` or `pilot`). Invitations go out by email and are accepted on stem.
- **OpenID Connect for apps.** Authorization code flow with PKCE, rotating refresh tokens, RP-initiated logout, discovery and JWKS. Access tokens are JWTs signed with ML-DSA-65 (FIPS 204, post-quantum) for the app's API (RFC 8707 resource indicators) and carry an `orgs` claim with the person's teams in that app, plus how they signed in (`auth_method`), so an app can ask for a fresh passkey before admin actions.
- **Mandates for agents.** Your passkey signs the exact rights an agent gets. The agent hands narrower copies to sub-agents without calling stem, apps check the whole chain back to your signature, and one stop button on your account page ends every branch. See [docs/mandates.md](docs/mandates.md).
- **Passes: quotas without accounts.** stem is a [Privacy Pass](https://www.rfc-editor.org/rfc/rfc9578) issuer. A signed-in browser collects blinded passes and spends one per request at an app. The app checks stem's signature and learns nothing about who it is; stem learns how many passes an account took and nothing about where they went. Off unless `PASSES_PER_DAY` is set, because blind RSA isn't post-quantum. See [docs/passes.md](docs/passes.md).
- **Sealed apps.** An app can be registered as sealed: it gets an id for each person that only it uses, so two apps can't join their users, and it never gets the email address or reads people through the directory. While sealed apps are on, sessions keep only the network and the browser. See [docs/sealed-apps.md](docs/sealed-apps.md).
- **Shared secrets.** Owners and admins of a stem-wide team hand API tokens to people instead of pasting them into chats. Values are envelope-encrypted at rest, each reveal needs the recipient's passkey, and the sharer sets an expiry or one-time reveal, takes a secret back and sees who revealed it when. See [docs/shared-secrets.md](docs/shared-secrets.md).
- **A directory API for app servers.** Invitations, members, roles and team details, authorized with the app's own client credentials. An app only ever sees its own teams.
- **An operator dashboard.** At `/operator`, for the addresses in `OPERATORS` after a fresh passkey sign-in: overview and health, apps and clients (register, rotate a secret, switch off, change redirect addresses), teams and members, people (find, end sessions, remove a passkey, decide about passkey resets, export, delete), and feature flags per app that apps read through the gateway. Server-rendered, works without JavaScript, every change is in an audit log. Off unless `OPERATORS` is set.

How an app plugs in is described in [docs/integration.md](docs/integration.md).

## Security model

- No passwords to phish, reuse or reset. Codes are six digits, valid for ten minutes, stored only as a hash and limited to five tries.
- Codes are also limited per address, whatever the IP: one per minute and ten per day, and fifteen sign-in attempts per day across all codes. After that the address is locked until the next day. Rotating IP addresses doesn't buy more guesses.
- Sending codes is protected by Cloudflare Turnstile, a per-endpoint limit and a per-IP limit through the Workers rate limiting binding.
- Passkeys must verify the person (PIN or biometric), not just the device.
- With `OPERATORS` set, an account that has a passkey changes its passkeys only from a passkey sign-in, or in the ten minutes of a reset an operator approved. A code by email still signs in, but someone who reads the mailbox can't add a passkey of their own or remove the others. Starting a reset takes the reset code the operator passes on outside of email, so reading the mailbox isn't enough; five wrong tries end the approval. Nobody can approve a reset of their own account, operators can take an approval back, and a passkey sign-in ends a reset at any point.
- With `NOTIFY_NEW_PASSKEY`, every passkey added to an account triggers an email to its address, so someone who got hold of a session or a code can't quietly add a way back in.
- Session cookies are `__Secure-`, `HttpOnly`, `SameSite=Lax` and host-only on stem's origin. Apps never see them; they get tokens.
- Clients are registered by the operator only. Users can't register clients, and dynamic client registration is off. Redirect URIs must match exactly. PKCE is required.
- Pages ship without inline scripts under a strict Content Security Policy, with `frame-ancestors 'none'`, HSTS and no third-party requests (fonts are proxied).
- `workers.dev` and preview URLs are off, so stem only answers on its issuer origin.
- Organizations are changed only by their app through the directory API. Members can list their teams and answer invitations, nothing more.
- Tokens come only from the OpenID Connect endpoints; Better Auth's session-to-JWT endpoint is off, and so are its password, email-change and social endpoints.
- Cookie requests must carry stem's own `Origin`, always (Better Auth would skip this check when `NODE_ENV` says `test`).
- Sign-in codes never reach the logs outside `localhost`. Without the email binding, sending fails.
- Tokens, mandates and agent keys use ML-DSA signatures (FIPS 204), and new passkeys are ML-DSA where the device can make one. `PQ_PASSKEYS_ONLY` turns the others off. See [docs/signing.md](docs/signing.md).
- The signing key rotates every 90 days; old keys stay published for 30 more days. Private keys are encrypted at rest with `BETTER_AUTH_SECRET`.

### If a signing key leaks

Delete the keys and let stem make a new one on the next request. Every token signed so far stops verifying, so people sign in to apps again:

```sh
node scripts/render-config.mjs   # with your .env.deploy
npx wrangler d1 execute stem-db --remote -c wrangler.deploy.jsonc --command "DELETE FROM jwks"
```

If `BETTER_AUTH_SECRET` leaks, replace it too (`npx wrangler secret put BETTER_AUTH_SECRET`). That also ends every stem session.

## Architecture

| Piece | What it does |
| --- | --- |
| `src/auth.ts` | The [Better Auth](https://www.better-auth.com) instance (pinned): email codes, passkeys, organizations, JWT/JWKS and the OAuth provider. |
| `src/api.ts` | Operator API (`/api/v1/operator/*`) and the per-app directory API (`/api/v1/*`). |
| `src/operator/` | Operator actions, read models, the audit log, the rule for who is an operator, and the `AdminGateway` entrypoint ([docs/admin-gateway.md](docs/admin-gateway.md)). |
| `src/recovery/` | Passkey resets: the requests, the ten-minute window and the page `/recover-me`. The rule it is an exception to is in `src/operator/passkeys.ts`. |
| `src/suite/` | The suite on top of the sign-in service: the operator dashboard's pages, shared secrets, feature flags per app, and the Teams and Secrets areas of the account page. stem's own code reaches it only through `src/extensions.ts`; `test/boundary.test.ts` fails on any other import from it. |
| `src/index.ts` | Hono app: pages, discovery, security headers, rate limits. |
| `src/config.ts` | `validateEnv`: checks the variables and secrets once. A fatal mistake (`STEM_URL`, `BETTER_AUTH_SECRET`, the email pair) makes `src/index.ts` answer 503; other wrong variables only log a warning and switch their feature off. |
| `src/passes/` | Privacy Pass issuer: daily blind-RSA keys, the issuer directory, the per-account daily allowance. |
| `src/ui/` | Server-rendered pages and the privacy policy and imprint in English and German. |
| `src/mandates/` | Mandates: the `mandates()` plugin, the verifier apps run, the `Mandate` Durable Object and the `MandateGateway` entrypoint. |
| `src/client/app.ts` | Browser code for the pages, bundled to `public/assets/app.js`. |
| `migrations/` | D1 schema. `npm run db:schema` prints what the Better Auth config needs; a test fails when they drift apart. |

Storage is one D1 database, plus one SQLite-backed Durable Object per mandate. Email goes out through Cloudflare Email Service.

## Privacy and GDPR

stem stores what signing in needs and deletes the rest. A daily cron (`src/cleanup.ts`) removes expired sessions, code hashes a day after they expire, per-IP and per-address counters, expired app tokens, invitations 90 days after they expire, unconfirmed accounts that belong to no team after 30 days, and passkey resets 30 days after they ended. Actions an operator takes on an account from the dashboard (ending a session, removing a passkey, exporting or deleting the account) and the steps of a passkey reset are recorded with the account's id for 180 days, then deleted (`AUDIT_DAYS`); the record holds no email or IP address and is part of the person's download. People can download everything stem holds about them from their account page and remove an app's access. Whoever wants their account deleted writes to the address in `LEGAL`, and an operator deletes it under `/operator` (that needs `OPERATORS`, and a second operator for an operator's own account). The privacy policy in `src/ui/legal.ts` (English and German) describes exactly this; if you change a period, change both.

Together this covers the GDPR rights that matter for a sign-in service: access and portability (the JSON export), erasure (account deletion by an operator, which also removes the person's sessions, passkeys and team memberships) and storage limitation (the cleanup cron).

## Tech stack

- TypeScript on [Hono](https://hono.dev), with [Better Auth](https://www.better-auth.com) (pinned) for email codes, passkeys, organizations and the OAuth provider, and `jose` for tokens
- Cloudflare Workers with D1, static assets, Email Service, rate limiting, Turnstile and a daily Cron Trigger
- esbuild for the browser bundle, Node.js 26 for builds and tests, Vitest for tests

## Self-hosting

You need a Cloudflare account with Workers Paid, a zone for the hostname, and a domain onboarded to Email Sending.

`wrangler.jsonc` is a template. Your hostname, database id, sender and keys never go into it: `scripts/render-config.mjs` fills its `<PLACEHOLDERS>` from environment variables (or a local `.env.deploy`) and writes `wrangler.deploy.jsonc`, which isn't committed.

```sh
npm install
npx wrangler d1 create stem-db              # note the database id
cp .env.deploy.example .env.deploy          # fill in hostname, database id, sender
npm run db:migrate                          # applies migrations/ to the remote database
npx wrangler secret put BETTER_AUTH_SECRET  # 32+ random bytes
npx wrangler secret put OPERATOR_TOKEN      # 32+ random bytes
npx wrangler secret put TURNSTILE_SECRET    # optional, with TURNSTILE_SITE_KEY
npx wrangler secret put PAIRWISE_SECRET     # optional, with SEALED_APPS; never change it once in use
npx wrangler secret put SECRETS_KEK         # optional, 32 random bytes base64: turns on shared secrets
npm run deploy
```

**Upgrading Better Auth to 1.8 (beta).** Migration `0008_better_auth_1_8.sql` adds columns the new OAuth provider reads on every token request. Run `npm run db:migrate` *before* you deploy this version. Older code keeps working with the new columns, so the order is safe to repeat or roll back.

Deploy settings (`.env.deploy`, or build variables in Workers Builds):

| Setting | Meaning |
| --- | --- |
| `STEM_HOSTNAME` | Hostname stem answers on. `https://` plus this is the OpenID Connect issuer. |
| `STEM_D1_DATABASE_ID` | Id of the `stem-db` D1 database. |
| `EMAIL_FROM` | Sender for codes and invitations, on a domain onboarded to Email Sending, e.g. `stem <login@example.com>`. |
| `ORG_ROLES` | Optional. Extra team roles, comma separated. |
| `RESOURCES` | Optional. APIs that get JWT access tokens, comma separated absolute URIs. |
| `TURNSTILE_SITE_KEY` | Optional. Turnstile widget for "email me a code". Needs the `TURNSTILE_SECRET` secret. |
| `MANDATE_APPS` | Optional. Apps that take mandates and their actions, as JSON. Empty turns mandates off. See [docs/mandates.md](docs/mandates.md). |
| `SEALED_APPS` | Optional. Sealed apps, comma separated app ids. Needs the `PAIRWISE_SECRET` secret. Empty turns them off. See [docs/sealed-apps.md](docs/sealed-apps.md). |
| `NOTIFY_NEW_PASSKEY` | Optional. `true` emails people whenever a passkey is added to their account, except for the first passkey right after sign-up. |
| `PQ_PASSKEYS_ONLY` | Optional. `true` takes ML-DSA passkeys only: P-256 ones can't be added and no longer sign in. Every operator needs an ML-DSA passkey first, see [docs/signing.md](docs/signing.md#passkeys). Empty takes both. |
| `SIGNING_ALG` | Optional. Signature algorithm of the tokens: `ML-DSA-65` (also when empty) or `ML-DSA-87`. A comma list signs with the first and publishes the others too. See [docs/signing.md](docs/signing.md). |
| `OPERATORS` | Optional. Email addresses, comma separated, of the people who may open the operator dashboard at `/operator`. They need a verified account and a passkey sign-in from the last 15 minutes. They also decide about passkey resets, so list at least two people: nobody can approve their own. Once an account has a passkey, its passkeys are added and removed only from a passkey sign-in or after an approved reset, and an operator's account is deleted only from a passkey sign-in. If the only operator lost every passkey, delete the account's rows in the `passkey` table and add a new one after an email code. Empty turns the dashboard and `/recover-me` off (404), and passkeys are then changed from any sign-in. |
| `ADMIN_APP` | Optional. App id of the one Worker that may act for signed-in operators through the `AdminGateway` entrypoint, see [docs/admin-gateway.md](docs/admin-gateway.md). Needs `OPERATORS`. Empty turns it off. |

Set `LEGAL` (operator details as JSON, see the comment in `wrangler.jsonc`) as a variable in the Cloudflare dashboard. It fills `/privacy`, `/datenschutz`, `/imprint` and `/impressum`; without it those pages are hidden. `keep_vars` keeps it across deploys.

Three mistakes stop stem from starting: a missing or invalid `STEM_URL` (it must be an https URL, http only for localhost), a `BETTER_AUTH_SECRET` under 32 characters, and `EMAIL_FROM` without the `EMAIL` binding or the reverse. Then the API and discovery answer `503 {"error":"misconfigured"}`, pages show a plain "temporarily unavailable" page and `/health` answers `503`. Every other wrong optional variable logs a warning and leaves its feature off or at its default. The first request in each Worker instance writes one `[stem] misconfigured` (or `[stem] config warnings`) line to the Worker logs with variable names and rules, never values. Fix the variable and deploy again.

If you fork, point `SOURCE_URL` in `src/ui/layout.ts` at your repository (footer source link).

Register an app and create its first team with the operator API, as shown in [docs/integration.md](docs/integration.md).

### Usage statistics (optional)

With the `POSTHOG_KEY` secret (a PostHog project token, `phc_...`), the Worker sends anonymous counts to [PostHog](https://posthog.com): codes sent, sign-ins by method, passkeys added or removed, consent answers, finished app sign-ins by OAuth client id, mandate answers, cleanup counts and Worker errors. Events have no user id, email, name, IP address, code or token, and each gets a random `distinct_id`. stem's pages load no analytics script. `POSTHOG_HOST` overrides the default `https://us.i.posthog.com`. With the secret set, the privacy policy gets a "Usage statistics" section. See `src/analytics.ts`.

### Deploy with Workers Builds

stem.shiftbloom.studio deploys with [Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/) on every push to `main`, and no API token is stored on GitHub. Connect the repository to the Worker in the Cloudflare dashboard (Settings > Build), use `npm ci` as the build command and `npm run deploy` as the deploy command, and add the settings above as build variables. The build picks up Node 26 from `.node-version`.

If you host stem yourself, `npm ci` is the minimal build command. To stop a push that fails the checks from deploying, use `npm ci && npm run check` instead. The cost: every build runs the typecheck, the Node and workerd tests and the dry-run build. Measured on a laptop, both test lanes take about 7 s warm and about 17 s on a cold first run, plus the typecheck and the dry-run build. The workerd lane runs inside the build too, so the build needs the Linux workerd binary from the optional platform packages.

GitHub Actions runs the same check, plus a bundle-size budget and `npm audit`, on every pull request and every push to `main`. It never deploys.

## Development

```sh
cp .dev.vars.example .dev.vars
npm run db:migrate:local
npm run dev          # codes are printed to the console
npm run check        # typecheck, tests (Node and workerd), bundle
npm run check:size   # size budgets, after a build
```

Node 26 or newer.

### Tests

`npm test` runs two vitest projects (see `vitest.config.ts`):

- **node** (`test/*.test.ts`): the default lane. The Worker runs in Node on `node:sqlite`, with stand-ins for D1, the Durable Object and the other bindings (`test/support.ts`). Fast, and it covers almost everything. New tests go here.
- **workerd** (`test/workerd/*.test.ts`): a few tests inside the real Workers runtime, through [`@cloudflare/vitest-plugin`](https://developers.cloudflare.com/workers/testing/vitest-integration/) and Miniflare. They use the bindings from the example config that `npm run dev` renders (`wrangler.local.jsonc`): D1 with the repo's migrations applied, the `Mandate` Durable Object, `ASSETS`, the rate limiters and service bindings to the gateway. Everything is local. Nothing talks to a Cloudflare account.

Put a test in the workerd lane only when Node cannot prove it: a runtime API that differs or is missing in Node (`RSA-RAW`, `caches`, `ctx.props`, Durable Object storage and alarms), or behaviour of a real binding (concurrent writes on D1, service bindings). Everything else stays in the Node lane. Each workerd test file gets its own storage, with the migrations applied in `test/workerd/setup.ts`.

Run one lane with `npx vitest run --project node` or `--project workerd`.

## Design

The account and operator pages stand on a deep blue ground: the side bar with the areas on it (a top bar on phones), and the page on a charcoal sheet, with lists and forms in two columns. A fine line runs along the areas, with a mark of light blue where you are. Two colors carry meaning: light blue marks the one thing that needs somebody, such as an agent that asks or a passkey reset, and red marks errors and what can't be undone. The counts sit in one band of deep blue, where a zero steps back; under something that waits for the person the band is grey. The Bloom mark is drawn as SVG, with Source Serif 4 for headings, Outfit for text and the interface, and JetBrains Mono for codes. Text and controls meet WCAG AA, which `test/contrast.test.ts` checks. When you fork, restyle the colors at the top of `src/ui/layout.ts` and the parts in `src/ui/kit.ts`.

## Costs

D1 reads and writes per sign-in are in the single digits, and the Worker runs for a few milliseconds per request. Email Sending includes 3,000 messages a month on Workers Paid. For a few hundred people, expect well under a dollar a month.

## Contributing

Issues and pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Please don't report vulnerabilities in public issues. Use GitHub's private vulnerability reporting on this repository or email [safety@shiftbloom.studio](mailto:safety@shiftbloom.studio). [SECURITY.md](SECURITY.md) has the details.

## License

Copyright © 2026 shiftbloom studio and contributors.

stem is free software: you can redistribute it and/or modify it under the terms of the [MIT License](LICENSE). If you run a modified version for others over a network, offer them its source and point `SOURCE_URL` at your fork.

---

stem is part of [shiftbloom studio](https://shiftbloom.studio), an open studio from Hamburg. All of our apps are open source at [github.com/shiftbloom-studio](https://github.com/shiftbloom-studio).
