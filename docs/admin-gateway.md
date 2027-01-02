# Admin gateway

The operator dashboard at `/operator` runs inside stem. The admin gateway lets one other Worker on the same
Cloudflare account show those pages instead, without giving that Worker any right of its own: every call carries
the access token of the operator who is signed in there, and stem decides on every call whether that person may
act as an operator right now.

It is off unless `ADMIN_APP` is set. Nothing about `/operator` changes when it is on.

## What stem checks on every call

1. The service binding names the app in `ADMIN_APP` in its `props`. Cloudflare sets the props from the caller's
   binding, so another Worker can't claim them.
2. The token is an access token stem signed, for the audience `<STEM_URL>/admin`, not expired.
3. The token was issued to an enabled client of that app.
4. The session the token was issued on still exists and belongs to the same person. Signing out ends the token's
   use at once, whatever its expiry says.
5. The person is an operator by stem's own rule: a verified account listed in `OPERATORS`, signed in with a
   passkey in the last 15 minutes. The method and the time are read from the session, not from the token.

Then the call runs, checks its own input, and writes its own audit row with the operator as the actor. The first
call of a sign-in also writes the `operator.enter` row. Changes count toward the same limit per session and
minute as on `/operator`.

## Set it up

1. Set `ADMIN_APP` to the app id of the other Worker, and keep `OPERATORS` set.
2. Register that Worker's client with the operator API and `"admin": true`. Only a client of the app in
   `ADMIN_APP` can be registered this way, only here (not on `/operator`), and only such a client can get a token
   for the admin audience:

   ```sh
   curl -X POST "$STEM_URL/api/v1/operator/clients" -H "authorization: Bearer $OPERATOR_TOKEN" -H "content-type: application/json" \
     -d '{ "app": "my-suite", "name": "my suite", "redirect_uris": ["https://suite.example.com/auth/callback"], "skip_consent": true, "admin": true }'
   ```

3. Bind the entrypoint in the other Worker's `wrangler.jsonc`:

   ```jsonc
   "services": [{ "binding": "ADMIN", "service": "stem", "entrypoint": "AdminGateway", "props": { "app": "my-suite" } }]
   ```

4. Sign the operator in with the code flow and `resource=<STEM_URL>/admin`. Before the operator area, ask for a
   fresh passkey sign-in: `prompt=login`. Keep the access token with the operator's session in the other Worker.

## Calls

One method, `run(token, method, args, meta?)`:

```ts
const answer = await env.ADMIN.run(accessToken, "orgDetail", [orgId], { ray: request.headers.get("cf-ray") ?? undefined });
if (!answer.granted) {
  // answer.reason: "sign_in_required" | "not_operator" | "off" | "wrong_app" | "unknown_method" | "rate_limited"
} else {
  answer.value; // what the method returned
}
```

- `method` and `args` are the methods of the operator's `Admin` in `src/operator/admin.ts` (people, passkey
  resets, teams, clients, settings, overview). The types `AdminMethod` and `AdminAnswer` are in `src/operator/gateway.ts`.
- `sign_in_required` covers a missing, invalid or expired token, an ended session, and a sign-in that is not a
  passkey sign-in from the last 15 minutes. Send the person through sign-in again with `prompt=login` and retry
  with the new token.
- `not_operator`: the person is signed in but not listed in `OPERATORS`.
- `rate_limited` comes with `retryAfter` in seconds.
- A method's own refusals (a team that doesn't exist, a role that isn't allowed) are part of `value`, as
  `{ ok: false, error }`.
- `meta.ray` is stored with audit rows, so a change can be found in the caller's request logs.

Revealing a shared secret is not part of the gateway.
