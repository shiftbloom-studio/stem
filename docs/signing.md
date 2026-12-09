# Token signatures: EdDSA or ML-DSA-65

stem signs access tokens, ID tokens and mandate roots with Better Auth's own `jwt` plugin. `SIGNING_ALG` picks the algorithm.

| `SIGNING_ALG` | Signs with | Published in the JWKS |
| --- | --- | --- |
| empty or `EdDSA` | EdDSA (Ed25519) | EdDSA |
| `ML-DSA-65` | ML-DSA-65 (FIPS 204, RFC 9964 `AKP` key) | ML-DSA-65, plus any EdDSA key that has not expired |
| `EdDSA,ML-DSA-65` | EdDSA | both |
| `ML-DSA-65,EdDSA` | ML-DSA-65 | both |

The first entry signs. The others get a key in the JWKS and show up in `id_token_signing_alg_values_supported`. A typo fails loudly.

## The compatibility flag is required

ML-DSA runs in the Workers WebCrypto implementation, which has it only behind the `webcrypto_modern_algorithms` compatibility flag. `wrangler.jsonc` sets it. Cloudflare describes it as a subset of an evolving draft whose API may change, and it has no default date.

Without the flag, stem cannot create or use an ML-DSA key. With `SIGNING_ALG=ML-DSA-65` (or a list containing it) and no flag:

- every `/api/auth/*` request answers 503, sign-in included (see Failing closed);
- the log says `SIGNING_ALG=ML-DSA-65 needs the webcrypto_modern_algorithms compatibility flag`;
- discovery still answers 200 and still lists `ML-DSA-65`.

The flag changes nothing for EdDSA, ES256, RSA, HMAC, HKDF or AES-GCM (checked on a local workerd). An app on Workers that verifies ML-DSA-65 tokens with jose needs the same flag, or a verifier that bundles its own ML-DSA code.

## The flag changes passkeys too

With the flag on, SimpleWebAuthn finds ML-DSA in WebCrypto and Better Auth's passkey plugin offers it first when a passkey is registered (`pubKeyCredParams` -48, -8, -7, -257). This happens whatever `SIGNING_ALG` says.

- New passkeys on authenticators that support it are ML-DSA-44 (Chrome makes one when offered). Others still choose ES256, EdDSA or RS256.
- Existing passkeys stay as they are.
- stem verifies both kinds, for sign-in and for mandates. An ML-DSA passkey makes a mandate root about 6.4 KB larger (`docs/mandates.md`, "The passkey's type").
- Turning the flag off again leaves ML-DSA passkeys that this runtime can't verify: they stop working for sign-in and are not offered for mandates until the flag is back.

## Rolling out

Merge order: apply the migration, merge the Better Auth 1.8 upgrade, then merge this change.

Do the steps in order and wait for each one.

1. **Apply the migration:** `npm run db:migrate` (`0008_better_auth_1_8.sql`). It must be in place before the Better Auth 1.8 code runs.
2. **Deploy the Better Auth 1.8 version** (`chore/better-auth-1.8-beta`). Signing stays EdDSA, no flag.
3. **Deploy this version with `SIGNING_ALG` empty.** The flag goes live, nothing changes for apps. One visible effect: stem now publishes each next EdDSA key 7 days before the current one expires, so a second EdDSA key appears in the JWKS in that window (see Keys and rotation).
4. **Update the apps.** Each app that verifies stem's tokens accepts `algorithms: ["EdDSA", "ML-DSA-65"]`. An app on Workers adds the `webcrypto_modern_algorithms` flag to its own config, or bundles a verifier. An app that passes no `algorithms` and uses `createRemoteJWKSet` accepts both algorithms already (and still needs the flag on Workers).
5. **Publish both: `SIGNING_ALG=EdDSA,ML-DSA-65`.** The ML-DSA-65 key appears in the JWKS and in discovery; EdDSA still signs. Run checks 1 and 2 below, and look at the apps.
6. **Switch: `SIGNING_ALG=ML-DSA-65,EdDSA`.** New tokens are ML-DSA-65 (about 5 KB each; EdDSA about 0.6 KB). Tokens signed before keep verifying until they expire (access tokens live 10 minutes). Mandate roots are ML-DSA-65 too; `docs/mandates.md` has the header sizes. Run checks 3 to 5.
7. **Back out, if needed:** `SIGNING_ALG=EdDSA,ML-DSA-65`. The same EdDSA key signs again while it has not expired. Keep the old algorithm in the list while its key can be live (up to 90 days plus the 30 day grace period).
8. **Later:** drop `EdDSA` from the list once its last key has left the JWKS.

One client can move first: set `idTokenSignedResponseAlg` to `ML-DSA-65` on its `oauthClient` row (the algorithm must be in `SIGNING_ALG`). Its ID tokens become ML-DSA-65; access tokens follow `SIGNING_ALG`. There is no operator-API field for it yet.

### Check once on Cloudflare

The flag was tested on a local workerd and under Node, not yet on Cloudflare itself. Checks, by step:

1. (step 5) `GET /.well-known/openid-configuration` returns 200 and lists both algorithms.
2. (step 5) `GET /api/auth/jwks` returns 200 with an `AKP` key (`alg: ML-DSA-65`) next to the EdDSA key. A 503 here means the flag is not in effect: set `SIGNING_ALG` back to empty.
3. (step 6) A client-credentials token has header `alg: ML-DSA-65` and the directory API accepts it.
4. (step 6) `userinfo` with an access token from a sign-in returns 200.
5. (step 6) Logout with `id_token_hint` (`/api/auth/oauth2/end-session`) works.

`tools/oidc-smoke.mjs` runs the same calls, and more, against a local `wrangler dev` (usage at the top of the file).

## Keys and rotation

- A key lives 90 days (`rotationInterval`) and stays in the JWKS 30 days after that (`gracePeriod`). Private keys are encrypted with `BETTER_AUTH_SECRET`, ML-DSA-65 keys too.
- **The next key is published 7 days before it signs.** Better Auth signs with the newest live key of the algorithm by creation time, and a plain new key would sign at once. `src/signing.ts` writes the successor through `createJwk`'s `adapter.createJwk` option with a creation time just before the current key's: it is in the JWKS now and takes over when the current key expires. This runs in front of every `/api/auth/*` request and in the daily cron, so it needs traffic or the cron in the last 7 days. It is tested with injected time (`test/signing.test.ts`).
- Verifiers should still refetch the JWKS when they see an unknown `kid` (a restored database, a changed `SIGNING_ALG`).
- Every algorithm in `SIGNING_ALG` gets a live key on the first request after it is added; Better Auth creates only the signer's key by itself.
- **Two requests at the same moment.** Better Auth signs with the newest key of the algorithm by creation time. Keys created at different milliseconds (first creation) give everyone the same answer. A pre-published successor gets a creation time derived from the current key's, so two requests that publish at once, in one isolate or in two, write two successors with the same creation time. Both are published; either may sign, and verifiers accept both because both are in the JWKS. The window is small: an isolate checks once a minute, a request that arrives during a check runs its own, and the second one usually sees the first one's key. Requests never wait on each other's check, because on Workers a cancelled request would leave the others waiting for good.

## Failing closed, and a wrong value

- Every `/api/auth/*` request first makes sure the signer's key exists (remembered per isolate for 60 seconds, or until the signer expires if sooner). If that fails, the request answers **503** and never reaches Better Auth. Reason: Better Auth would otherwise sign with the newest live key of another algorithm (EdDSA) while discovery advertises ML-DSA-65. The log line is `SIGNING_ALG=ML-DSA-65 needs the webcrypto_modern_algorithms compatibility flag` when key generation is rejected as unsupported, and the real error otherwise. Discovery (`/.well-known/*`) stays up and still lists the configured algorithm.
- The same check imports the signer's public key once per isolate. An ML-DSA-65 key made while the flag was on stays in the table after the flag goes off; the import then fails, and the request answers the same 503 with the same flag hint instead of a bare 500 from the token endpoint.
- Mandate roots are checked after signing: a root whose header `alg` is not the configured signer is refused.
- **A wrong `SIGNING_ALG` that reaches runtime stops stem.** The value is read when the auth instance is built, so every route that builds one answers 500: `/api/auth` with sign-in, discovery, the pages, the directory API, and the cron fails. The deploy render step (`scripts/render-config.mjs`) prevents that: it accepts only empty, `EdDSA`, `ML-DSA-65` or a comma list of those without duplicates, and fails the build otherwise. Setting the variable in the Cloudflare dashboard skips that check, so set it in the build variables.
