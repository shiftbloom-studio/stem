# Shared secrets

Owners and admins of a stem-wide team can hand API tokens and other short secrets to people. The people
see them on the **Secrets** page of their account (`/account/secrets`), under **Shared with you**, and reveal each one with their passkey. It's
meant for the moment you'd otherwise paste a token into a chat or set up a password manager share for one
person.

Off unless the `SECRETS_KEK` secret is set.

## Turning it on

```sh
openssl rand -base64 32 | npx wrangler secret put SECRETS_KEK
npm run db:migrate   # migration 0006_shared_secrets.sql
```

The migration only adds stem's own tables, so it can go before or after the deploy. Until it is applied
the new endpoints fail and everything else keeps working.

Keep a copy of `SECRETS_KEK` somewhere safe. Without it no stored secret can be opened again.

## Sharing

Who may share: anyone with the role `owner` or `admin` in at least one stem-wide team. They get a
**Share a secret** form on the same page:

- **Name** and optional **note**, which recipients see before revealing.
- **Secret**: up to 8192 characters. It's encrypted as soon as it arrives. Nobody can read it on stem
  again, including the person who shared it.
- **Share with**: email addresses (an unconfirmed account is created for new ones), and/or everyone in
  a team the sharer owns or admins, as the team is right now. At most 50 people per secret.
- **Expires**: 1, 7, 30 (default), 90 or 365 days, or never.
- **Each person can reveal it only once**: one-time reveal.

Every recipient gets an email with the name of the secret and who shared it, never the secret.

The sharer's list shows each recipient's state (not revealed yet, revealed n times, taken back,
expired) and a **Trail** of every share, reveal and withdrawal with time and network (/24 or /48).
**Take back** withdraws a secret from everyone at once and deletes its ciphertext. Taking a secret back
doesn't undo a reveal that already happened: rotate the token too.

The same calls are available as JSON endpoints for a signed-in session (cookie, same origin):

| Endpoint | What |
| --- | --- |
| `GET /api/auth/stem/secrets` | Secrets shared with me (never values) |
| `POST /api/auth/stem/secrets/prepare` `{id}` | Challenge for a reveal, with my passkeys |
| `POST /api/auth/stem/secrets/reveal` `{id, response}` | The passkey assertion in, the value out |
| `GET /api/auth/stem/secrets/shared` | Whether I may share, my teams, what I shared |
| `POST /api/auth/stem/secrets/share` `{name, value, note?, emails?, team_id?, expires_in_days?, max_reveals?}` | Share |
| `POST /api/auth/stem/secrets/revoke` `{id, user_id?}` | Take back from one person, or from everyone |
| `GET /api/auth/stem/secrets/trail?id=` | The trail of a secret I shared |

## Revealing

The recipient needs a passkey on their account. **Reveal** asks stem for a random challenge that is
valid for two minutes and only for that one secret, signs it with the passkey (user verification
required), and sends the assertion back. stem consumes the challenge (a second attempt with it fails,
even when two requests race), checks the signature against a passkey on the recipient's own account,
counts the reveal in one SQL statement (so a one-time secret can't be revealed twice in parallel), then
decrypts. The value is shown in a field with a copy button and hides again after a minute or when the
tab goes to the background.

## Encryption

Envelope encryption with AES-256-GCM (`src/suite/secrets/crypto.ts`):

- Each secret gets a random 256-bit data key. It encrypts the value.
- `SECRETS_KEK` (the key encryption key) encrypts the data key.
- Both encryptions use the secret's id as additional data, so a ciphertext copied into another row
  doesn't decrypt.
- D1 holds `v1.<key id>.<iv>.<wrapped data key>.<iv>.<ciphertext>`. The key id is a hash of the key
  encryption key, not the key.

A copy of the database alone opens nothing. Values never go to logs, analytics, the data export or the
trail.

### Rotating the key

```sh
npx wrangler secret put SECRETS_KEK_PREVIOUS   # the current key
openssl rand -base64 32 | npx wrangler secret put SECRETS_KEK
```

Secrets still wrapped with the previous key open with it and are wrapped again with the new key on
their next reveal. Remove `SECRETS_KEK_PREVIOUS` once the secrets you care about were revealed or
re-shared; any left with the old key can't be opened after that.

## What is kept, and for how long

The ciphertext is deleted as soon as a secret expires, is taken back from everyone, or nobody can
reveal it anymore (everyone used their reveals, was taken off or had their account deleted). The daily cleanup also deletes
expired ciphertexts and, 90 days after that, the secret's remaining rows: name, note, recipients and
trail. An unconfirmed account created for a recipient is kept while a secret waits for it. Deleting an
account deletes its grants; secrets its owner shared stay with their recipients.
