# Signatures: ML-DSA

stem makes and accepts ML-DSA signatures (FIPS 204) for its tokens, for mandates and for the keys of agents. This page covers the tokens, the passkeys and how to upgrade. Mandates are in `docs/mandates.md`.

stem signs access tokens, ID tokens and mandate roots with Better Auth's own `jwt` plugin. `SIGNING_ALG` picks the parameter set.

| `SIGNING_ALG` | Signs with | Published in the JWKS |
| --- | --- | --- |
| empty or `ML-DSA-65` | ML-DSA-65 (RFC 9964 `AKP` key) | ML-DSA-65, plus any ML-DSA-87 key that has not expired |
| `ML-DSA-87` | ML-DSA-87 | ML-DSA-87, plus any ML-DSA-65 key that has not expired |
| `ML-DSA-65,ML-DSA-87` | ML-DSA-65 | both |
| `ML-DSA-87,ML-DSA-65` | ML-DSA-87 | both |

The first entry signs. The others get a key in the JWKS and show up in `id_token_signing_alg_values_supported`. A typo fails loudly. Classical algorithms (EdDSA, ES256, RS256) are not accepted as a value, and keys of theirs that an older version left in the `jwks` table are deleted by the first request and by the daily cron.

Tokens are about 5 KB with ML-DSA-65.

## The compatibility flag is required

ML-DSA runs in the Workers WebCrypto implementation, which has it only behind the `webcrypto_modern_algorithms` compatibility flag. `wrangler.jsonc` sets it. Cloudflare describes it as a subset of an evolving draft whose API may change, and it has no default date.

Without the flag, stem cannot create or use a signing key:

- every `/api/auth/*` request answers 503, sign-in included (see Failing closed);
- the log says `SIGNING_ALG=ML-DSA-65 needs the webcrypto_modern_algorithms compatibility flag`;
- discovery still answers 200 and still lists `ML-DSA-65`.

An app on Workers that verifies stem's tokens with jose needs the same flag, or a verifier that bundles its own ML-DSA code. Node has ML-DSA in WebCrypto from version 24.7.

## Passkeys

A passkey is a key too. stem offers ML-DSA-44, ML-DSA-65 and ML-DSA-87 first when a passkey is registered and, as long as `PQ_PASSKEYS_ONLY` is off, P-256 (ES256) after them, for devices that can't make ML-DSA passkeys yet. Ed25519 and RSA are not offered. Which password managers and devices make ML-DSA passkeys is listed on [passkeys.dev](https://passkeys.dev/docs/reference/credential-managers/alg-support/).

Mandates are signed with ML-DSA passkeys only, whatever the switch says.

`PQ_PASSKEYS_ONLY=true` turns P-256 off:

- a new passkey has to be ML-DSA; a device that can't make one gets an error from the browser;
- a P-256 passkey no longer signs in (403 `PASSKEY_NOT_ACCEPTED`) and no longer reveals a shared secret. Nothing is deleted: with the switch off again it works as before;
- the email code still signs people in, and people who aren't operators can add an ML-DSA passkey from there;
- the dashboard doesn't let operators remove their own last ML-DSA passkey, however many P-256 ones are left.

**Before you turn it on, every operator needs an ML-DSA passkey that has signed in.** The operator dashboard opens for a passkey sign-in only, and an operator who has a passkey, of any kind, adds another only from a passkey sign-in. Otherwise the switch locks them out of both, and the way back is to turn it off again. To see what is stored:

```sh
node scripts/render-config.mjs   # with your .env.deploy
npx wrangler d1 execute stem-db --remote -c wrangler.deploy.jsonc --command "SELECT \"name\", \"createdAt\", CASE WHEN \"publicKey\" LIKE 'owEHAzgv%' THEN 'ML-DSA-44' WHEN \"publicKey\" LIKE 'owEHAzgw%' THEN 'ML-DSA-65' WHEN \"publicKey\" LIKE 'owEHAzgx%' THEN 'ML-DSA-87' ELSE 'classical' END AS \"kind\" FROM \"passkey\""
```

## Upgrading from a version that signed with EdDSA

Do the steps in order and wait for each one. Steps 1 to 3 run on the old version.

1. **Publish both: `SIGNING_ALG=EdDSA,ML-DSA-65`.** The ML-DSA-65 key appears in the JWKS and in discovery; EdDSA still signs.
2. **Update the apps.** Each app that verifies stem's tokens accepts `algorithms: ["EdDSA", "ML-DSA-65"]`. An app on Workers adds the `webcrypto_modern_algorithms` flag to its own config, or bundles a verifier. Apps that copied `src/mandates/verify.ts` copy it again.
3. **Switch: `SIGNING_ALG=ML-DSA-65,EdDSA`.** New tokens are ML-DSA-65. Wait until the last EdDSA token has expired (access tokens live 10 minutes).
4. **Set `SIGNING_ALG=ML-DSA-65` (or empty), then deploy this version.** The build refuses a value with `EdDSA` in it. The Ed25519 keys leave the JWKS with the first request.
5. **Remove `EdDSA` from the apps' lists.**

What ends with step 4:

- Mandates whose root, agent key, helper key or passkey is classical: apps refuse them with `invalid_chain`, `invalid_pop` or `invalid_human_proof`. Write a new mandate, confirmed with an ML-DSA passkey, for an agent with a new key (`tools/mandate-agent.mjs` makes ML-DSA-65 keys). They stay on the account's Agents page until they expire.
- Passes, unless `PASSES_PER_DAY` is set (`docs/passes.md`).
- Passkeys with an RSA or Ed25519 key. They no longer sign in; the email code does.

Going back to the old version works: it makes a new EdDSA key if `SIGNING_ALG` asks for one.

### Changing the parameter set

The same way, with the two ML-DSA sets: publish both (`ML-DSA-65,ML-DSA-87`), update the apps' lists, switch (`ML-DSA-87,ML-DSA-65`), and drop the old one once its last key has left the JWKS. The key of the old set stays published until it expires and signs again when you switch back before that.

One client can move first: set `idTokenSignedResponseAlg` on its `oauthClient` row (the algorithm must be in `SIGNING_ALG`). Its ID tokens change; access tokens follow `SIGNING_ALG`.

### Check once on Cloudflare

1. `GET /.well-known/openid-configuration` returns 200 and lists the algorithms of `SIGNING_ALG`, and nothing else.
2. `GET /api/auth/jwks` returns 200 with `AKP` keys only. A 503 here means the flag is not in effect.
3. A client-credentials token has header `alg: ML-DSA-65` and the directory API accepts it.
4. `userinfo` with an access token from a sign-in returns 200.
5. Logout with `id_token_hint` (`/api/auth/oauth2/end-session`) works.

`tools/oidc-smoke.mjs` runs the same calls, and more, against a local `wrangler dev` (usage at the top of the file).

## Keys and rotation

- A key lives 90 days (`rotationInterval`) and stays in the JWKS 30 days after that (`gracePeriod`). Private keys are encrypted with `BETTER_AUTH_SECRET`.
- **The next key is published 7 days before it signs.** Better Auth signs with the newest live key of the algorithm by creation time, and a plain new key would sign at once. `src/signing.ts` writes the successor through `createJwk`'s `adapter.createJwk` option with a creation time just before the current key's: it is in the JWKS now and takes over when the current key expires. This runs in front of every `/api/auth/*` request and in the daily cron, so it needs traffic or the cron in the last 7 days. It is tested with injected time (`test/signing.test.ts`).
- Verifiers should still refetch the JWKS when they see an unknown `kid` (a restored database, a changed `SIGNING_ALG`).
- Every algorithm in `SIGNING_ALG` gets a live key on the first request after it is added; Better Auth creates only the signer's key by itself.
- **Two requests at the same moment.** Better Auth signs with the newest key of the algorithm by creation time. Keys created at different milliseconds (first creation) give everyone the same answer. A pre-published successor gets a creation time derived from the current key's, so two requests that publish at once, in one isolate or in two, write two successors with the same creation time. Both are published; either may sign, and verifiers accept both because both are in the JWKS. The window is small: an isolate checks once a minute, a request that arrives during a check runs its own, and the second one usually sees the first one's key. Requests never wait on each other's check, because on Workers a cancelled request would leave the others waiting for good.

## Failing closed, and a wrong value

- Every `/api/auth/*` request first makes sure the signer's key exists (remembered per isolate for 60 seconds, or until the signer expires if sooner). If that fails, the request answers **503** and never reaches Better Auth. Reason: Better Auth would otherwise sign with the newest live key of another algorithm while discovery advertises the configured one. The log line is `SIGNING_ALG=ML-DSA-65 needs the webcrypto_modern_algorithms compatibility flag` when key generation is rejected as unsupported, and the real error otherwise. Discovery (`/.well-known/*`) stays up and still lists the configured algorithm.
- The same check imports the signer's public key once per isolate. A key made while the flag was on stays in the table after the flag goes off; the import then fails, and the request answers the same 503 with the same flag hint instead of a bare 500 from the token endpoint.
- Mandate roots are checked after signing: a root whose header `alg` is not the configured signer is refused.
- **A wrong `SIGNING_ALG` that reaches runtime stops stem.** The value is read when the auth instance is built, so every route that builds one answers 500: `/api/auth` with sign-in, discovery, the pages, the directory API, and the cron fails. The deploy render step (`scripts/render-config.mjs`) prevents that: it accepts only empty, `ML-DSA-65`, `ML-DSA-87` or a comma list of those without duplicates, and fails the build otherwise. Setting the variable in the Cloudflare dashboard skips that check, so set it in the build variables.

## What apps send to stem

- Apps authenticate with their client secret. `private_key_jwt` client assertions are refused and not listed in discovery: Better Auth verifies classical signatures only for them.
- DPoP proofs (RFC 9449) are taken with ML-DSA keys only.
