# Mandates

A mandate is a power of attorney that your passkey signs. You write down what an agent may do and get a mandate ID; your agent asks stem for that ID with a key of its own; you see which agent asks and confirm with your passkey, which signs your terms together with the agent's key, and stem countersigns. The agent can hand a narrower copy to a sub-agent without asking stem, and that one can do the same, as deep as the mandate allows. An app checks the whole chain with stem's public keys and can follow it back to your signature. Press stop on your account page and every branch fails on its next request.

Three properties set this apart from a stored API key or an OAuth grant:

- **The approval is evidence, not a database row.** The WebAuthn challenge your passkey signs is the SHA-256 hash of the mandate itself, with user verification (PIN or biometric) required. The assertion travels inside the token. Not even stem's own signing key can widen a mandate afterwards: the app would see that your passkey signed a different hash.
- **A sub-agent gets less, by arithmetic.** Each child token is signed by the key its parent names, binds to its parent by hash, and may only carry fewer apps, fewer actions, a longer path prefix, a smaller size limit, a shorter life and less depth. Verifiers refuse anything else. No round trip to stem.
- **Every mandate is a live object.** One Durable Object per root mandate holds the stop button, the expiry, a budget that all branches share (ten sub-agents can't each spend the full allowance), a replay check for proofs of possession and a hash-chained trail of every request.

## Standards

Mandates follow two IETF individual drafts from October 2026, so stem can converge with whatever the working groups settle on instead of inventing a dialect:

- [Attenuating Agent Tokens](https://datatracker.ietf.org/doc/html/draft-niyikiza-oauth-attenuating-agent-tokens-02) (draft 02): the claim names `cnf`, `par_hash`, `del_depth`, `del_max_depth` and `authorization_details`, and the rule that a holder derives narrower tokens offline.
- [WIMSE Agent Delegation Chain](https://datatracker.ietf.org/doc/html/draft-asor-wimse-agent-delegation-chain-03) (draft 03): a chain of tokens, each bound to the key of its holder.

Rights are [RFC 9396](https://www.rfc-editor.org/rfc/rfc9396) `authorization_details` entries. Canonical JSON for the signed hash is [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785). The proof of possession borrows `htm`, `htu`, `ath`, `iat` and `jti` from [DPoP (RFC 9449)](https://www.rfc-editor.org/rfc/rfc9449).

What stem adds on top, and the drafts don't cover: the root is signed by the person's passkey (`hp`), a shared `budget`, and the live check. Both drafts are individual submissions, not standards. Expect the format to move with them; the token `typ` (`mandate+jwt`) will change if it has to break.

## Handing a mandate to an agent

You write the terms; the agent only names the mandate and proves its key. The token that comes out is the same root as in the older flow below, so apps and their copies of `verify.ts` change nothing.

1. **You write it.** `POST /api/auth/mandates/create` (signed in) with `{ "name", "terms" }`, where `terms` are the `authorization_details`, `purpose`, `ttl`, `del_max_depth` and `budget` shown in the older flow, checked against `MANDATE_APPS` the same way. stem keeps them as a mandate nobody has yet and answers `{ "mandate_id", "assign_by" }`. Nothing is allowed and nothing is signed. The ID is a UUID; it waits 24 hours for an agent, then it is dead ("never handed over"). At most 10 such mandates wait per person, 20 are made per day, 50 are active.

2. **You give the agent the ID.** It is not a secret, but give it only to your agent: whoever has it can ask, only you can say yes.

3. **The agent asks** with an OAuth 2 device authorization request ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628) section 3.1) that names the mandate and proves the agent's key with a [DPoP](https://www.rfc-editor.org/rfc/rfc9449) proof:

   ```
   POST /api/auth/mandates/device                Content-Type: application/x-www-form-urlencoded
   DPoP: <proof: typ dpop+jwt, the agent's public key in the jwk header, htm POST, htu this URL, iat, jti>
   client_id=stem-agent&authorization_details=[{"type":"stem_mandate","identifier":"<mandate id>"}]
   ```

   stem answers `device_code`, `user_code`, `verification_uri`, `verification_uri_complete` (`/mandates/confirm?user_code=…`), `expires_in` (600), `interval` (5) and `key_words`: four words derived from the SHA-256 thumbprint of the agent's key, which the agent shows you. `authorization_details` must hold exactly one entry with `type` and `identifier` only; the terms never come from the agent. Refusals are 400 `{ error, error_description, stem_code }`: `MANDATE_UNKNOWN` (`invalid_authorization_details`), `MANDATE_ASSIGNED`, `MANDATE_ENDED`, `MANDATE_BUSY`, `MANDATE_LOCKED` (all `access_denied`), and `invalid_dpop_proof` or `invalid_client`.

   RFC 9449 defines DPoP for the token request, not for the device authorization request: a proof there is stem's own profile, so that stem knows the agent's whole key before you confirm. `stem-agent` is a built-in public client; no client has to be registered for it. Agent keys may be ML-DSA-65, ML-DSA-44, ML-DSA-87, Ed25519 or P-256. A proof works once (Better Auth's replay store) and for 300 seconds.

4. **You confirm.** The ID page of your account (or the agent's link) leads to `/mandates/confirm`. It shows the four words, the code, the time and the country of the request (from Cloudflare's `cf-ipcountry`; stem keeps no IP address), the first characters of the key's thumbprint and whether it is a post-quantum key, next to your own terms. "My agent shows these four words" unlocks "Confirm with your passkey"; "Not my agent" refuses the request and frees the mandate for your real agent. Only you can open, confirm or refuse it: anyone else gets the same 404 as for a code that doesn't exist. Confirming is the same passkey step as before (`prepare`, `approve`): your passkey signs the canonical core with your terms, the agent's key in `cnf.jwk` and the mandate ID as `jti`, and the lifetime counts from this moment.

5. **The agent's poll returns the root.** The token request of RFC 8628 section 3.4 on stem's real token endpoint, again with a DPoP proof, by the same key:

   ```
   POST /api/auth/oauth2/token                   DPoP: <proof by the same key, htu this URL>
   grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=<…>&client_id=stem-agent
   ```

   While you haven't answered: `authorization_pending`; polled faster than every 5 seconds: `slow_down`; you said no or threw the mandate away: `access_denied`; after 10 minutes: `expired_token`; another key: `invalid_dpop_proof`. On success: `{ "access_token": <the root>, "token_type": "Mandate", "expires_in", "authorization_details", "mandate_id" }`. The root is handed out once: the same key may fetch it again for 60 seconds (a lost answer, a retry), after that the code answers `expired_token`. No refresh token, no ID token, nothing in the OAuth token tables.

   The grant is registered on `/oauth2/token` through the extension interface of `@better-auth/oauth-provider` (`src/mandates/device-grant.ts`), and discovery lists `device_authorization_endpoint`, `authorization_details_types_supported: ["stem_mandate"]` and the grant type. Because stem owns the device code grant type, the library's own `oauthDeviceAuthorization()` can't be added later for ordinary sign-in without merging the two.

**One mandate, one agent, once.** A mandate has at most one waiting request: the same key asking again replaces its own (the first device code stops working), another key gets `MANDATE_BUSY` until you answer or 10 minutes pass. After 10 requests without a confirmation the mandate closes (`MANDATE_LOCKED`). `approve` hands it over behind three guards: the mandate moves from open to assigned in one conditional statement, the mandate ID is the primary key of the issued mandate, and its Durable Object opens only once. Two confirmations at the same moment give one root and one 409 `ALREADY_ASSIGNED`. To give the same terms to another agent, write a new mandate.

**What you can see and do:** `GET /api/auth/mandates/draft?id=` (state, and who asks), `GET /api/auth/mandates/detail?id=`, `GET /api/auth/mandates/list` (assigned and waiting ones), `POST /api/auth/mandates/discard` `{ id }` (throws a waiting one away; a waiting request dies with it), `POST /api/auth/mandates/revoke` (stop, as before). Audit rows: `mandate.create`, `mandate.ask`, `mandate.refuse`, `mandate.assign`, `mandate.discard`, `mandate.lock`, `mandate.lapse`; never a device code, a proof or a token. The daily cleanup deletes expired device requests, marks mandates nobody got in time as lapsed and deletes waiting mandates 7 days after they ended. Deleting your account stops every active mandate in its object before the rows go.

### Risks that remain

- **A confirmation you didn't start.** Whoever learns the ID can make "an agent is asking" appear at the very moment you expect it. If you don't compare the four words, you can hand the mandate to a stranger's key. What limits it: the terms are yours and bounded, the ID lives 24 hours, only one request waits at a time, and your real agent fails loudly with `MANDATE_BUSY`. Four words are 40 bits: enough against mix-ups and casual attackers, not against someone who can grind keys until the words match ones they already saw.
- **Blocking by someone who has the ID:** they can hold the waiting slot (until you press "Not my agent") and use up the 10 requests. It costs you a new mandate.
- **As before:** you sign what stem's page shows (the passkey prompt shows neither terms nor key); a stem that enrolled a passkey of its own could sign as you; the agent's runtime holds the key, and a stolen wallet works until the mandate ends or you stop it; your passkey's public key is the same in every mandate, so apps can link them.
- **Classical links:** a mandate is only as post-quantum as its weakest signature, and stem can't see or enforce the algorithms of helpers' keys.
- **Size:** ML-DSA agent keys fit 8 KB header limits only for a root alone with an EdDSA root and an ES256 passkey, and Node's 16 KB only without helpers (see "Agent keys" below).
- **Library beta:** the token step leans on the extension interface of a beta of `@better-auth/oauth-provider`; an upgrade may move it. It has its own tests.

## The older way: the agent proposes the terms

This flow still works, next to the one above. In it the agent, not you, writes the terms, and only Ed25519 and P-256 agent keys are taken.

1. **The agent asks.** It creates an Ed25519 key and sends `POST /api/auth/mandates/request` with `{ "request": <JWT> }`. The JWT has `typ: mandate-request+jwt`, the agent's public key in the `jwk` header, is signed with that key and carries the terms:

   ```json
   {
     "authorization_details": [
       { "type": "stem_mandate", "locations": ["https://drop.example.com"], "actions": ["upload", "list", "delete"], "path_prefix": "screens/", "max_bytes": 50000000 }
     ],
     "purpose": "Publish tonight's screenshots",
     "ttl": 86400,
     "del_max_depth": 2,
     "budget": { "bytes": 200000000 }
   }
   ```

   stem answers with `request_id`, `user_code`, `approve_url` and `expires_in` (10 minutes). Only apps and actions listed in `MANDATE_APPS` are accepted.

2. **You approve.** The agent shows you the link and the code. The page at `/mandates/approve` shows the terms in plain words and the same code. "Approve with your passkey" fetches the exact mandate from `/api/auth/mandates/prepare` (the page checks that its hash is the challenge), your passkey signs it, and `/api/auth/mandates/approve` checks the signature against your stored passkey, runs the same check every app runs, countersigns with stem's signing key and opens the mandate's Durable Object. An account without a passkey is asked to add one first. Passkeys whose key stem can't put into a mandate (an unknown key type, or ML-DSA on a runtime without it) are not offered; signing with one answers 400 `UNSUPPORTED_PASSKEY` with a sentence the page shows.

3. **The agent collects** the root with `POST /api/auth/mandates/collect` `{ "request_id" }`: `pending`, `denied`, `expired`, or `approved` with `mandate`. The root is bound to the agent's key, so the request id alone is worth nothing to anyone else. This is the agent-first way only: a mandate you wrote yourself is never collected here (it answers `expired`), only through the device grant, where the agent's key proves itself on every poll.

4. **The agent narrows** for sub-agents, offline: a JWT with `typ: mandate+jwt`, signed by the parent's key, with `par_hash` (SHA-256 of the parent token), the child's key in `cnf.jwk`, `del_depth` (the parent's plus one), narrower `authorization_details` and an `exp` no later than the parent's.

5. **Every request** carries the chain and a fresh proof of possession signed by the last key in the chain:

   ```
   Authorization: Mandate <root>~<child>~<grandchild>
   Mandate-PoP: <JWT, typ mandate-pop+jwt: htm, htu (URL without query), ath (SHA-256 of the last token), iat, jti>
   ```

   A proof is good for 60 seconds and once.

## Narrowing rules

A child entry fits inside a parent entry when its `locations` and `actions` are subsets, its `path_prefix` starts with the parent's (a parent prefix can't be dropped), and its `max_bytes` is at most the parent's (a parent limit can't be dropped). Every child entry has to fit inside some parent entry. Unknown fields are refused, so a verifier never ignores a restriction it doesn't understand. End prefixes with `/` if they mean folders: `screens` also matches `screenshots`.

## Checking a request in an app

An app maps the request to one of its actions, the name or path it touches and its size, then asks stem.

**Same Cloudflare account** (recommended): bind the `MandateGateway` entrypoint and call it over RPC.

```jsonc
"services": [{ "binding": "MANDATES", "service": "stem", "entrypoint": "MandateGateway" }]
```

```ts
const chain = parseAuthorization(req.headers.get("authorization")); // "Mandate a~b~c" → ["a", "b", "c"]
const r = await env.MANDATES.authorize({
  chain, pop: req.headers.get("mandate-pop"),
  method: req.method, url: req.url,
  action: "upload", path: "screens/2026-11/a.png", bytes: Number(req.headers.get("content-length")),
});
if (!r.allowed) return new Response(r.message, { status: 403 });
// r.mandate, r.sub, r.purpose, r.holder, r.depth, r.rights, r.remaining
```

`authorize` verifies the chain and the proof (`src/mandates/verify.ts`), checks the call against the rights at the end of the chain, then asks the mandate's object, which checks stop, expiry, budget and replay, debits the budget and writes the trail entry, all in one step. `jwks()` returns stem's public keys.

**Elsewhere:** `POST {issuer}/api/mandates/authorize` with the same fields as JSON. The answer is the same. The route reads at most 128 KB (a full chain with its proof stays far below, see "Signature algorithm and size") and answers `413` beyond that. Input of the wrong shape, such as a `url` that is not a full URL or a `path` that is not text, is answered with `reason: "invalid_request"` on both ways in.

**Showing a mandate later:** an app that kept `r.mandate` can ask whether it still stands, for example to print "signed on the 3rd, stopped on the 9th" next to something the mandate once let through.

```ts
const s = await env.MANDATES.status(mandateId);
// s.status: "active" | "revoked" | "expired" | "unknown", s.created_at, s.expires_at, s.revoked_at
```

`status` takes no chain and no proof, writes nothing to the trail and says nothing about the person. It is for display only: a request is let through by `authorize`, never by `status`. It is available over the service binding, not over HTTP. Any app with the binding can ask about any id, not only one it got from `authorize`: the ids are random, and the answer holds the state and three dates, nothing else.

**Offline:** `src/mandates/verify.ts` depends on `jose` and WebCrypto only, and an app can copy it to check chains without stem. It can't know about a stop, the budget or a replayed proof, so use it as a first filter, not instead of the live check.

Refusal reasons: `invalid_chain`, `invalid_human_proof`, `unsupported_passkey` (an ML-DSA passkey and a runtime without ML-DSA), `wider_than_parent`, `too_deep`, `invalid_pop`, `outside_mandate`, `revoked`, `expired`, `unknown`, `over_budget`, `replayed`.

## For agents: tools/mandate-agent.mjs

A small helper with no dependency beyond `jose`. As a command:

```sh
node tools/mandate-agent.mjs assign --stem https://stem.example.com --mandate <the ID you were given> --out agent.json
node tools/mandate-agent.mjs derive --from agent.json --out sub.json --actions upload --prefix screens/2026-11/ --ttl 600
node tools/mandate-agent.mjs call --from sub.json --method PUT --url "https://drop.example.com/api/upload?filename=screens/2026-11/a.png" --file a.png
```

`assign` makes an ML-DSA-65 key (`--alg EdDSA`, `ML-DSA-44` or `ML-DSA-87` for another) and writes it to `--out` before it sends anything, so a second run after a crash asks with the same key. It prints the four words, the code and the link for you, polls, and writes the wallet. `derive` gives a sub-agent a key of the same type as its parent's. The older `request` command:

```sh
node tools/mandate-agent.mjs request --stem https://stem.example.com --app https://drop.example.com \
  --actions upload,list,delete --prefix screens/ --max-bytes 50000000 --ttl 86400 --depth 2 \
  --budget-bytes 200000000 --purpose "Publish tonight's screenshots" --out agent.json
```

As a module: `assignMandate`, `requestMandate`, `derive`, `proof`, `headers`, `newKey`, `dpop`. A wallet file holds a chain and its holder's private key: keep it like a password.

## Your agents

The Agents area of your account (`/account/agents`) lists every mandate with what it may do, until when and how many requests it made. "Stop" ends it and everything derived from it on the next request. "Trail" shows the last requests that reached the live check, including those of sub-agents: allowed, or refused because the mandate was stopped, expired, over budget or the proof was replayed. Requests outside the rights of their chain are refused before that and don't show up. Each trail entry carries `hash = SHA-256(previous hash + canonical entry)`, so a downloaded trail can be checked for gaps or edits.

"Download my data" (Your data) includes your mandates, written and handed over: what each may do, its budget, its state and times, and the thumbprint and algorithm of its agent's key. It holds no trails (they live in each mandate's Durable Object), no tokens and no keys.

## Configuration

- `MANDATE` Durable Object binding (class `Mandate`, SQLite-backed, in `wrangler.jsonc`).
- `MANDATE_APPS`: the apps that take mandates, with a plain-words label per action for the approval page:

  ```json
  { "https://drop.example.com": { "name": "drop", "actions": { "upload": "Upload files", "list": "See the files it uploaded", "delete": "Delete the files it uploaded" } } }
  ```

Without either, mandates are off: the endpoints answer 404 and the account has no "Agents" area.

## Limits and what to know

- You sign what stem's page shows you. The operating system's passkey prompt doesn't display the terms. The page runs under stem's strict content security policy and checks the hash before it asks your passkey.
- The chain proves that a passkey registered at stem for your account signed, not who held it. A stem that enrolled a passkey of its own could sign as you. A public log of enrolments would close that and isn't built yet.
- The proof carries your passkey's public key, which is the same in every mandate. Two apps could tell that two mandates come from the same person.
- A stolen agent key works until the mandate expires or you stop it. Keep children short-lived; every request needs a fresh proof from the holder's key.
- Mandates live at most 30 days and allow at most 4 levels of delegation. A pending request expires after 10 minutes.

## Signature algorithm and size

stem signs the root with the algorithm in `SIGNING_ALG` (`docs/signing.md`): EdDSA by default, ML-DSA-65 when set. Verifiers accept `EdDSA` and `ML-DSA-65` on the root; hops and proofs are signed by the agents' own keys (`EdDSA`, `ES256`, or ML-DSA-44/65/87 since agents get mandates through the device flow; see "Agent keys" below).

The whole chain travels in one `Authorization: Mandate a~b~c` header, the proof in `Mandate-PoP`. Measured by `test/mandates.test.ts` ("size of a full chain"): a root plus 4 hops (the deepest stem issues, `del_max_depth` is capped at 4; the parser itself allows 8 tokens), every hop carrying the root's full rights, one proof. Bytes:

| Rights | Root signed with | Root | One hop | `Authorization` | `Mandate-PoP` | Both headers |
| --- | --- | --- | --- | --- | --- | --- |
| 1 entry (the test's) | EdDSA | 1610 | 625 | 4122 | 360 | 4482 |
| 1 entry | ML-DSA-65 | 5941 | 625 | 8453 | 360 | 8813 |
| 16 entries (the maximum) | EdDSA | 4653 | 3666 | 19329 | 360 | 19689 |
| 16 entries | ML-DSA-65 | 8984 | 3666 | 23660 | 360 | 24020 |

ML-DSA-65 adds about 4.3 KB to a chain, once, because only the root is signed by stem. Hops stay small as long as the agents sign with Ed25519.

Limits that matter:

- Node's default for all request headers together is 16 KB (`--max-http-header-size`, 16384 bytes). A chain with one rights entry fits with ML-DSA-65 (8.8 KB). A chain whose hops each carry 16 entries is over it with EdDSA already (19.7 KB), so size is driven by the rights, not the algorithm. Keep rights short, and narrow them in each hop (a hop with fewer rights is smaller).
- Cloudflare accepts 128 KB of request headers in total (Workers limits page, 2026-12), so a Worker app is not close.
- Other servers and proxies have their own limits, often 8 KB per header line. Not measured here: an `Authorization` header of 8.4 KB (one entry, ML-DSA-65) is over that. Check your app's server before turning ML-DSA-65 on for mandates.
- Roots follow the one `SIGNING_ALG` for all of stem; there is no per-app setting. An app whose server can't take the size has to raise its header limit, or stem stays on `EdDSA` until it can.

### The passkey's type

The root carries the passkey's public key and its signature (`hp`). With the `webcrypto_modern_algorithms` flag on, new passkeys can be ML-DSA-44 (`docs/signing.md`), and those are much larger: a 1312-byte public key and a 2420-byte signature, against 64 bytes each for ES256. Supported passkey keys: ES256, EdDSA (Ed25519), RS256, ML-DSA-44, ML-DSA-65 and ML-DSA-87. An app verifies an ML-DSA passkey with WebCrypto; where its runtime has no ML-DSA the check fails with `unsupported_passkey`, it never passes.

Measured by the same test, one rights entry, hops as above. Sizes with an ES256 passkey vary by a byte or two between runs, because the DER-encoded ES256 signature varies in length. Bytes:

| Root signed with | Passkey | Root | `Authorization`, root alone | Both headers, root alone | `Authorization`, root + 4 hops | Both headers, root + 4 hops |
| --- | --- | --- | --- | --- | --- | --- |
| ML-DSA-65 | ES256 | 5942 | 5950 | 6310 | 8454 | 8814 |
| ML-DSA-65 | ML-DSA-44 | 12336 | 12344 | 12704 | 14848 | 15208 |
| EdDSA | ML-DSA-44 | 8005 | 8013 | 8373 | 10517 | 10877 |

On a Cloudflare Preview with a real ES256 passkey the root was 6044 bytes and root plus one hop 6659 (a longer origin and ids than the test's).

With an ML-DSA-65 root and an ML-DSA-44 passkey:

- 8 KB per header line (nginx's default `large_client_header_buffers`, Apache's `LimitRequestFieldSize` of 8190 bytes): **breaks**, already with the root alone (12.3 KB). The ES256 passkey passes with the root alone (5.9 KB) and breaks at 4 hops (8.4 KB).
- Node's 16 KB for all request headers together: **passes**, narrowly. Root plus 4 hops and the proof take 15.2 KB, which leaves about 1.1 KB for `Host`, `User-Agent`, cookies and everything else. Short chains, or hops with fewer rights, leave more room.
- Cloudflare Workers: 128 KB of request headers in total, a single header may use all of it (Workers limits page and the changelog of 2025-10-16, checked 2026-12). Not close.

An app behind an 8 KB per-header limit can't take mandates signed with an ML-DSA passkey. Use another passkey for those, or raise the limit.

### Agent keys

`tools/mandate-agent.mjs assign` makes an ML-DSA-65 agent key unless told `--alg EdDSA`, and sub-agents get keys of the same type. Then the agent's public key in the root (1,952 bytes), every hop (its signature and the next holder's key) and every proof of possession (a 3,309-byte signature) are ML-DSA-65. The verifier takes `EdDSA`, `ES256`, `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` for hops and proofs, as explicit lists; an app's runtime without ML-DSA in WebCrypto refuses such a chain (`invalid_chain` or `invalid_pop`), it never lets it through. Apps that copied `verify.ts` before this change refuse ML-DSA hops and proofs until they copy it again.

Measured by `test/mandates.test.ts` ("measures ML-DSA-65 agent keys", printed as `[mandate chain sizes, ML-DSA-65 agent keys]`), one rights entry, every hop carrying it, hops and proofs signed with ML-DSA-65. Bytes:

| Root signed with | Passkey | Root | One hop | `Mandate-PoP` | Both headers, root alone | Both headers, root + 1 hop | `Authorization` / both headers, root + 4 hops |
| --- | --- | --- | --- | --- | --- | --- | --- |
| EdDSA | ES256 | 5029 | 8374 | 4692 | 9729 | 18104 | 38537 / 43229 |
| EdDSA | ML-DSA-44 | 11423 | 8374 | 4692 | 16123 | 24498 | 44931 / 49623 |
| ML-DSA-65 | ES256 | 9361 | 8374 | 4692 | 14061 | 22436 | 42869 / 47561 |
| ML-DSA-65 | ML-DSA-44 | 15754 | 8374 | 4692 | 20454 | 28829 | 49262 / 53954 |

- 8 KB per header line: the root alone fits only with an EdDSA root and an ES256 passkey (`Authorization` 5.0 KB, `Mandate-PoP` 4.7 KB). Every other root, and every chain with a hop (`Authorization` 13.4 KB and up), **breaks** it.
- Node's 16 KB for all request headers: the root alone passes with an ES256 passkey (14.1 KB with an ML-DSA-65 root, 9.7 KB with an EdDSA root), and narrowly with an EdDSA root and an ML-DSA-44 passkey (16.1 KB, too close for real requests). One hop breaks it everywhere.
- Cloudflare Workers' 128 KB: passes in every row; the worst case is 54 KB.

So ML-DSA agent keys work today for apps on Workers and apps that raised their limits; elsewhere only without helpers, or not at all. Agents for such apps use `--alg EdDSA`.
