// SPDX-License-Identifier: MIT
// Shared secrets: an owner or admin of a stem-wide team hands an API token (or any short secret) to people,
// who see it on their account page and reveal it with their passkey. See docs/shared-secrets.md.
//
// - Values are envelope-encrypted at rest (./crypto.ts) and never logged, exported or shown to the sharer again.
// - Every reveal needs a fresh passkey assertion over a one-time challenge for exactly that secret.
// - Sharers can limit reveals (one-time), set an expiry, and revoke one person or the whole secret.
//   Once nobody can reveal a secret anymore, its ciphertext is deleted.
// - Every share, reveal and revocation is in the secret's trail, which its sharer can read.
import type { BetterAuthPlugin } from "better-auth";
import { createAuthEndpoint, sessionMiddleware, APIError } from "better-auth/api";
import { verifyAuthenticationResponse } from "@simplewebauthn/server";
import type { Env } from "../../env";
import type { Mail } from "../../email";
import { secretSharedMail } from "./mail";
import { query } from "../../db";
import { b64u } from "../../passes/rsa";
import { passkeyAccepted, PASSKEY_NOT_ACCEPTED, PASSKEY_NOT_ACCEPTED_MESSAGE } from "../../passkey-algs";
import { coarseIp } from "../../sealed";
import { keyring, open, seal, secretsEnabled } from "./crypto";

const DAY_MS = 24 * 3600 * 1000;
/** How long a reveal challenge stays valid. */
export const CHALLENGE_TTL_MS = 2 * 60 * 1000;
export const MAX_VALUE = 8192;
export const MAX_RECIPIENTS = 50;
export const MAX_EXPIRY_DAYS = 365;
export const DEFAULT_EXPIRY_DAYS = 30;
/** Rows of revoked, expired or used-up secrets (with their trail) are deleted this long afterwards. */
export const KEEP_TRAIL_DAYS = 90;
const SHARER_ROLES = ["owner", "admin"];
const EMAIL = /^[^\s@<>]{1,64}@[^\s@<>]{1,190}\.[^\s@<>]{2,}$/;

type SecretRow = { id: string; name: string; note: string | null; sealed: string | null; sharedBy: string | null; sharedByName: string; maxReveals: number | null; createdAt: number; expiresAt: number | null; revokedAt: number | null; shreddedAt: number | null };
type GrantRow = { id: string; secretId: string; userId: string; reveals: number; lastRevealedAt: number | null; revokedAt: number | null; createdAt: number };
type PasskeyRow = { id: string; userId: string; credentialID: string; publicKey: string; counter: number; transports?: string | null };
type Adapter = {
  findOne<T>(q: { model: string; where: { field: string; value: unknown }[] }): Promise<T | null>;
  findMany<T>(q: { model: string; where?: { field: string; value: unknown }[]; limit?: number }): Promise<T[]>;
  update<T>(q: { model: string; where: { field: string; value: unknown }[]; update: Record<string, unknown> }): Promise<T | null>;
};

const bad = (message: string, code = "INVALID_REQUEST") => new APIError("BAD_REQUEST", { code, message });
const notFound = () => new APIError("NOT_FOUND", { code: "NOT_FOUND", message: "No such secret." });
const str = (v: unknown, max: number) => (typeof v === "string" && v.length > 0 && v.length <= max ? v : null);
const iso = (ms: number | null | undefined) => (ms ? new Date(ms).toISOString() : null);
const sql = <T>(env: Env, q: string, ...p: (string | number | null)[]) => query<T>(env.DB as never, q, ...p);

/** What a grant allows right now. Order matters: revoked beats expired beats used. */
export type GrantStatus = "active" | "used" | "expired" | "revoked";
export function grantStatus(s: Pick<SecretRow, "sealed" | "maxReveals" | "expiresAt" | "revokedAt">, g: Pick<GrantRow, "reveals" | "revokedAt">, now = Date.now()): GrantStatus {
  if (s.revokedAt || g.revokedAt) return "revoked";
  if (s.expiresAt !== null && s.expiresAt <= now) return "expired";
  if (s.maxReveals !== null && g.reveals >= s.maxReveals) return "used";
  return s.sealed ? "active" : "expired";
}

/** Teams the person may share with: those they own or admin. Sharing at all needs one stem-wide team among them. */
export async function sharerTeams(env: Env, userId: string) {
  const rows = await sql<{ id: string; name: string; app: string | null }>(
    env,
    `select o."id", o."name", o."app" from "member" m join "organization" o on o."id" = m."organizationId"
     where m."userId" = ?1 and m."role" in (?2, ?3) order by o."name"`,
    userId, SHARER_ROLES[0], SHARER_ROLES[1],
  );
  return { canShare: rows.some((r) => !r.app), teams: rows.map((r) => ({ id: r.id, name: r.name, stem_wide: !r.app })) };
}

const event = (env: Env, secretId: string, action: string, actorId: string | null, subjectId: string | null, ip: string | null) =>
  sql(env, `insert into "secretEvent" ("secretId", "action", "actorId", "subjectId", "network", "at") values (?1, ?2, ?3, ?4, ?5, ?6)`, secretId, action, actorId, subjectId, coarseIp(ip), Date.now());

/** Deletes the ciphertext once nobody can reveal the secret anymore. */
async function shredIfDone(env: Env, secretId: string, now = Date.now()) {
  const [open] = await sql<{ n: number }>(
    env,
    `select count(*) as "n" from "secretGrant" g join "sharedSecret" s on s."id" = g."secretId"
     where g."secretId" = ?1 and g."revokedAt" is null and s."revokedAt" is null and (s."expiresAt" is null or s."expiresAt" > ?2)
       and (s."maxReveals" is null or g."reveals" < s."maxReveals")`,
    secretId, now,
  );
  if (!open?.n) await sql(env, `update "sharedSecret" set "sealed" = null, "shreddedAt" = ?2 where "id" = ?1 and "sealed" is not null`, secretId, now);
}

/** The person's grant, only while it can be revealed. */
async function activeGrant(env: Env, grantId: unknown, userId: string, now = Date.now()) {
  const id = str(grantId, 64);
  if (!id) throw bad("id is required");
  const [row] = await sql<GrantRow & { s_sealed: string | null; maxReveals: number | null; expiresAt: number | null; s_revokedAt: number | null; name: string }>(
    env,
    `select g.*, s."sealed" as "s_sealed", s."maxReveals", s."expiresAt", s."revokedAt" as "s_revokedAt", s."name" from "secretGrant" g
     join "sharedSecret" s on s."id" = g."secretId" where g."id" = ?1 and g."userId" = ?2`,
    id, userId,
  );
  if (!row) throw notFound();
  const status = grantStatus({ sealed: row.s_sealed, maxReveals: row.maxReveals, expiresAt: row.expiresAt, revokedAt: row.s_revokedAt }, row, now);
  if (status !== "active") throw new APIError("GONE", { code: `SECRET_${status.toUpperCase()}`, message: status === "used" ? "You've already revealed this secret as often as allowed." : status === "revoked" ? "This secret was taken back." : "This secret has expired." });
  return row;
}

async function ownSecret(env: Env, rawId: unknown, userId: string) {
  const id = str(rawId, 64);
  if (!id) throw bad("id is required");
  const [s] = await sql<SecretRow>(env, `select * from "sharedSecret" where "id" = ?1 and "sharedBy" = ?2`, id, userId);
  if (!s) throw notFound();
  return s;
}

const challengeId = (grantId: string) => `stem-secret-reveal:${grantId}`;

function parseRecipients(raw: unknown): string[] {
  const list = Array.isArray(raw) ? raw : typeof raw === "string" ? raw.split(/[\s,;]+/) : [];
  const out = new Set<string>();
  for (const e of list) {
    if (typeof e !== "string" || !e.trim()) continue;
    const v = e.trim().toLowerCase();
    if (!EMAIL.test(v)) throw bad(`${v.slice(0, 80)} isn't an email address`, "INVALID_EMAIL");
    out.add(v);
  }
  return [...out];
}

export const sharedSecrets = (env: Env, notify: (mail: Mail) => void) =>
  ({
    id: "stem-shared-secrets",
    endpoints: {
      /** Secrets shared with the signed-in person. Never the values. */
      listSharedWithMe: createAuthEndpoint("/stem/secrets", { method: "GET", use: [sessionMiddleware] }, async (ctx) => {
        if (!secretsEnabled(env)) throw new APIError("NOT_FOUND");
        ctx.setHeader("cache-control", "no-store");
        const now = Date.now();
        type Row = { grantId: string; reveals: number; lastRevealedAt: number | null; grantRevokedAt: number | null; createdAt: number; name: string; note: string | null; sharedByName: string; maxReveals: number | null; expiresAt: number | null; revokedAt: number | null; stored: number };
        const rows = await sql<Row>(
          env,
          `select g."id" as "grantId", g."reveals", g."lastRevealedAt", g."revokedAt" as "grantRevokedAt", g."createdAt",
                  s."name", s."note", s."sharedByName", s."maxReveals", s."expiresAt", s."revokedAt", (s."sealed" is not null) as "stored"
           from "secretGrant" g join "sharedSecret" s on s."id" = g."secretId" where g."userId" = ?1 order by g."createdAt" desc limit 200`,
          ctx.context.session.user.id,
        );
        return ctx.json(
          rows.map((r) => ({
            id: r.grantId,
            name: r.name,
            note: r.note || null,
            shared_by: r.sharedByName,
            shared_at: iso(r.createdAt),
            expires_at: iso(r.expiresAt),
            reveals: r.reveals,
            reveals_left: r.maxReveals === null ? null : Math.max(0, r.maxReveals - r.reveals),
            last_revealed_at: iso(r.lastRevealedAt),
            status: grantStatus({ sealed: r.stored ? "stored" : null, maxReveals: r.maxReveals, expiresAt: r.expiresAt, revokedAt: r.revokedAt }, { reveals: r.reveals, revokedAt: r.grantRevokedAt }, now),
          })),
        );
      }),

      /** Step one of a reveal: a one-time challenge for this secret, signed with one of the person's passkeys. */
      prepareReveal: createAuthEndpoint("/stem/secrets/prepare", { method: "POST", use: [sessionMiddleware] }, async (ctx) => {
        if (!secretsEnabled(env)) throw new APIError("NOT_FOUND");
        const user = ctx.context.session.user;
        const grant = await activeGrant(env, (ctx.body as { id?: unknown })?.id, user.id);
        const db = ctx.context.adapter as unknown as Adapter;
        const passkeys = (await db.findMany<PasskeyRow>({ model: "passkey", where: [{ field: "userId", value: user.id }], limit: 50 })).filter((p) => passkeyAccepted(env, p.publicKey));
        if (!passkeys.length) throw bad("Add a passkey to your account first. Secrets are revealed with one.", "NO_PASSKEY");
        const challenge = b64u(crypto.getRandomValues(new Uint8Array(32)));
        // One open challenge per grant: a new one replaces the old.
        await ctx.context.internalAdapter.deleteVerificationByIdentifier(challengeId(grant.id));
        await ctx.context.internalAdapter.createVerificationValue({ identifier: challengeId(grant.id), value: challenge, expiresAt: new Date(Date.now() + CHALLENGE_TTL_MS) });
        return ctx.json({
          publicKey: {
            challenge,
            rpId: new URL(env.STEM_URL).hostname,
            allowCredentials: passkeys.map((p) => ({ id: p.credentialID, type: "public-key", transports: p.transports ? p.transports.split(",") : undefined })),
            userVerification: "required",
            timeout: CHALLENGE_TTL_MS,
          },
        });
      }),

      /** Step two: check the passkey signed this secret's challenge, count the reveal, then decrypt. */
      reveal: createAuthEndpoint("/stem/secrets/reveal", { method: "POST", use: [sessionMiddleware] }, async (ctx) => {
        const ring = await keyring(env);
        if (!ring) throw new APIError("NOT_FOUND");
        ctx.setHeader("cache-control", "no-store");
        const user = ctx.context.session.user;
        const body = ctx.body as { id?: unknown; response?: { id?: unknown; response?: Record<string, unknown> } };
        const grant = await activeGrant(env, body?.id, user.id);
        // Single use, even when two requests race: only the first one gets the challenge.
        const challenge = await ctx.context.internalAdapter.consumeVerificationValue(challengeId(grant.id));
        if (!challenge) throw bad("Confirm with your passkey again.", "CHALLENGE_EXPIRED");
        const resp = body.response;
        const credentialId = str(resp?.id, 1024);
        if (!credentialId || !resp?.response) throw bad("response is the passkey assertion");
        const db = ctx.context.adapter as unknown as Adapter;
        const pk = await db.findOne<PasskeyRow>({ model: "passkey", where: [{ field: "credentialID", value: credentialId }] });
        if (!pk || pk.userId !== user.id) throw bad("That passkey isn't on your account.", "PASSKEY_NOT_FOUND");
        if (!passkeyAccepted(env, pk.publicKey)) throw bad(PASSKEY_NOT_ACCEPTED_MESSAGE, PASSKEY_NOT_ACCEPTED);
        const url = new URL(env.STEM_URL);
        const v = await verifyAuthenticationResponse({
          response: resp as never,
          expectedChallenge: challenge.value,
          expectedOrigin: url.origin,
          expectedRPID: url.hostname,
          credential: { id: pk.credentialID, publicKey: Uint8Array.from(atob(pk.publicKey), (c) => c.charCodeAt(0)), counter: pk.counter, transports: pk.transports ? (pk.transports.split(",") as never) : undefined },
          requireUserVerification: true,
        }).catch(() => ({ verified: false as const, authenticationInfo: undefined }));
        if (!v.verified || !v.authenticationInfo) throw bad("Your passkey didn't confirm this.", "SIGNATURE_INVALID");
        await db.update({ model: "passkey", where: [{ field: "id", value: pk.id }], update: { counter: v.authenticationInfo.newCounter } });

        // Claim the reveal in one statement, so parallel requests can't reveal a one-time secret twice.
        const now = Date.now();
        const [claimed] = await sql<{ secretId: string }>(
          env,
          `update "secretGrant" set "reveals" = "reveals" + 1, "lastRevealedAt" = ?3
           where "id" = ?1 and "userId" = ?2 and "revokedAt" is null and exists (
             select 1 from "sharedSecret" s where s."id" = "secretGrant"."secretId" and s."sealed" is not null and s."revokedAt" is null
               and (s."expiresAt" is null or s."expiresAt" > ?3) and (s."maxReveals" is null or "secretGrant"."reveals" < s."maxReveals"))
           returning "secretId"`,
          grant.id, user.id, now,
        );
        if (!claimed) throw new APIError("GONE", { code: "SECRET_USED", message: "You've already revealed this secret as often as allowed." });
        const [s] = await sql<SecretRow>(env, `select * from "sharedSecret" where "id" = ?1`, claimed.secretId);
        let value: string;
        try {
          if (!s?.sealed) throw new Error("gone");
          const opened = await open(ring, s.id, s.sealed);
          value = opened.value;
          if (opened.resealed) await sql(env, `update "sharedSecret" set "sealed" = ?2 where "id" = ?1 and "sealed" = ?3`, s.id, opened.resealed, s.sealed);
        } catch {
          await sql(env, `update "secretGrant" set "reveals" = max(0, "reveals" - 1) where "id" = ?1`, grant.id);
          console.error("[stem] a shared secret could not be decrypted", { secret: claimed.secretId });
          throw new APIError("INTERNAL_SERVER_ERROR", { code: "SECRET_UNREADABLE", message: "This secret can't be opened. Ask the person who shared it to share it again." });
        }
        await event(env, s.id, "revealed", user.id, user.id, ctx.headers?.get("cf-connecting-ip") || null);
        await shredIfDone(env, s.id, now);
        return ctx.json({ name: s.name, value });
      }),

      /** For sharers: whether they may share, the teams they can share with, and what they shared. */
      listShared: createAuthEndpoint("/stem/secrets/shared", { method: "GET", use: [sessionMiddleware] }, async (ctx) => {
        if (!secretsEnabled(env)) throw new APIError("NOT_FOUND");
        ctx.setHeader("cache-control", "no-store");
        const user = ctx.context.session.user;
        const { canShare, teams } = await sharerTeams(env, user.id);
        const secrets = await sql<SecretRow>(env, `select * from "sharedSecret" where "sharedBy" = ?1 order by "createdAt" desc limit 200`, user.id);
        const grants = secrets.length
          ? await sql<GrantRow & { email: string; userName: string | null }>(
              env,
              `select g.*, u."email", u."name" as "userName" from "secretGrant" g join "user" u on u."id" = g."userId"
               where g."secretId" in (select "id" from "sharedSecret" where "sharedBy" = ?1) order by u."email"`,
              user.id,
            )
          : [];
        const now = Date.now();
        return ctx.json({
          can_share: canShare,
          teams: canShare ? teams : [],
          secrets: secrets.map((s) => ({
            id: s.id,
            name: s.name,
            note: s.note || null,
            created_at: iso(s.createdAt),
            expires_at: iso(s.expiresAt),
            max_reveals: s.maxReveals,
            revoked_at: iso(s.revokedAt),
            stored: !!s.sealed,
            recipients: grants
              .filter((g) => g.secretId === s.id)
              .map((g) => ({ user_id: g.userId, email: g.email, name: g.userName || null, reveals: g.reveals, last_revealed_at: iso(g.lastRevealedAt), status: grantStatus(s, g, now) })),
          })),
        });
      }),

      /** Shares a secret with people (by email; accounts are created for new addresses) and with a team's members. */
      share: createAuthEndpoint("/stem/secrets/share", { method: "POST", use: [sessionMiddleware] }, async (ctx) => {
        const ring = await keyring(env);
        if (!ring) throw new APIError("NOT_FOUND");
        const user = ctx.context.session.user;
        const { canShare, teams } = await sharerTeams(env, user.id);
        if (!canShare) throw new APIError("FORBIDDEN", { code: "NOT_A_SHARER", message: "Only owners and admins of a stem-wide team can share secrets." });
        const b = (ctx.body || {}) as { name?: unknown; value?: unknown; note?: unknown; emails?: unknown; team_id?: unknown; expires_in_days?: unknown; max_reveals?: unknown };
        const name = str(typeof b.name === "string" ? b.name.trim() : b.name, 80);
        if (!name) throw bad("name is required (up to 80 characters)");
        const value = str(b.value, MAX_VALUE);
        if (!value || !value.trim()) throw bad(`value is required (up to ${MAX_VALUE} characters)`);
        const note = b.note === undefined || b.note === null || b.note === "" ? null : str(b.note, 500);
        if (note === null && b.note) throw bad("note is up to 500 characters");
        const days = b.expires_in_days === undefined ? DEFAULT_EXPIRY_DAYS : b.expires_in_days;
        if (days !== null && !(Number.isInteger(days) && (days as number) >= 1 && (days as number) <= MAX_EXPIRY_DAYS)) throw bad(`expires_in_days: whole days from 1 to ${MAX_EXPIRY_DAYS}, or null for no expiry`);
        const maxReveals = b.max_reveals === undefined || b.max_reveals === null ? null : b.max_reveals;
        if (maxReveals !== null && !(Number.isInteger(maxReveals) && (maxReveals as number) >= 1 && (maxReveals as number) <= 100)) throw bad("max_reveals: 1 to 100, or null for no limit");

        // Recipients: the email addresses, plus the members of a team the sharer owns or admins.
        const ia = ctx.context.internalAdapter;
        const userIds = new Set<string>();
        const emails = parseRecipients(b.emails);
        for (const email of emails) {
          const found = await ia.findUserByEmail(email);
          userIds.add(found ? found.user.id : (await ia.createUser({ email, name: "", emailVerified: false }, { method: "admin" })).id);
        }
        if (b.team_id !== undefined && b.team_id !== null && b.team_id !== "") {
          const team = teams.find((t) => t.id === b.team_id);
          if (!team) throw bad("You can share only with teams you own or admin.", "INVALID_TEAM");
          for (const m of await sql<{ userId: string }>(env, `select "userId" from "member" where "organizationId" = ?1 limit 500`, team.id)) userIds.add(m.userId);
        }
        if (!userIds.size) throw bad("Name at least one person or team to share with.", "NO_RECIPIENTS");
        if (userIds.size > MAX_RECIPIENTS) throw bad(`At most ${MAX_RECIPIENTS} people per secret.`, "TOO_MANY_RECIPIENTS");

        const id = crypto.randomUUID();
        const now = Date.now();
        const sealed = await seal(ring, id, value);
        const sharerName = user.name || user.email;
        await sql(
          env,
          `insert into "sharedSecret" ("id", "name", "note", "sealed", "sharedBy", "sharedByName", "maxReveals", "createdAt", "expiresAt") values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`,
          id, name, note, sealed, user.id, sharerName, maxReveals as number | null, now, days === null ? null : now + (days as number) * DAY_MS,
        );
        const ip = ctx.headers?.get("cf-connecting-ip") || null;
        const recipients = await sql<{ id: string; email: string }>(env, `select "id", "email" from "user" where "id" in (${[...userIds].map((_, i) => `?${i + 1}`).join(",")})`, ...userIds);
        const account = `${new URL(env.STEM_URL).origin}/account#secrets`;
        for (const r of recipients) {
          await sql(env, `insert into "secretGrant" ("id", "secretId", "userId", "createdAt") values (?1, ?2, ?3, ?4)`, crypto.randomUUID(), id, r.id, now);
          await event(env, id, "shared", user.id, r.id, ip);
          notify(secretSharedMail(r.email, sharerName, name, account));
        }
        return ctx.json({ id, recipients: recipients.length });
      }),

      /** Takes a secret back from one person (user_id), or from everyone: then its ciphertext is deleted at once. */
      revoke: createAuthEndpoint("/stem/secrets/revoke", { method: "POST", use: [sessionMiddleware] }, async (ctx) => {
        if (!secretsEnabled(env)) throw new APIError("NOT_FOUND");
        const user = ctx.context.session.user;
        const b = (ctx.body || {}) as { id?: unknown; user_id?: unknown };
        const s = await ownSecret(env, b.id, user.id);
        const now = Date.now();
        const ip = ctx.headers?.get("cf-connecting-ip") || null;
        if (b.user_id !== undefined && b.user_id !== null) {
          const target = str(b.user_id, 64);
          const [g] = target ? await sql<GrantRow>(env, `update "secretGrant" set "revokedAt" = ?3 where "secretId" = ?1 and "userId" = ?2 and "revokedAt" is null returning *`, s.id, target, now) : [];
          if (!g) throw notFound();
          await event(env, s.id, "revoked", user.id, target, ip);
          await shredIfDone(env, s.id, now);
        } else {
          await sql(env, `update "sharedSecret" set "revokedAt" = coalesce("revokedAt", ?2), "sealed" = null, "shreddedAt" = coalesce("shreddedAt", ?2) where "id" = ?1`, s.id, now);
          await event(env, s.id, "revoked", user.id, null, ip);
        }
        return ctx.json({ success: true });
      }),

      /** A secret's trail for its sharer: who got it, who revealed it when, and from which network. */
      trail: createAuthEndpoint("/stem/secrets/trail", { method: "GET", use: [sessionMiddleware] }, async (ctx) => {
        if (!secretsEnabled(env)) throw new APIError("NOT_FOUND");
        ctx.setHeader("cache-control", "no-store");
        const s = await ownSecret(env, (ctx.query as { id?: unknown } | undefined)?.id, ctx.context.session.user.id);
        const rows = await sql<{ action: string; at: number; network: string | null; actor: string | null; subject: string | null }>(
          env,
          `select e."action", e."at", e."network", a."email" as "actor", b."email" as "subject" from "secretEvent" e
           left join "user" a on a."id" = e."actorId" left join "user" b on b."id" = e."subjectId"
           where e."secretId" = ?1 order by e."id" desc limit 200`,
          s.id,
        );
        return ctx.json(rows.map((r) => ({ action: r.action, at: iso(r.at), actor: r.actor, subject: r.subject, network: r.network })));
      }),
    },
    rateLimit: [
      { pathMatcher: (p: string) => p === "/stem/secrets/prepare" || p === "/stem/secrets/reveal", window: 60, max: 10 },
      { pathMatcher: (p: string) => p === "/stem/secrets/share", window: 60, max: 10 },
    ],
  }) satisfies BetterAuthPlugin;

/** Daily: delete the ciphertext of expired secrets, and the rows of secrets that ended long ago. */
export async function cleanupSecrets(env: Env, now = Date.now()) {
  if (!env.DB) return {};
  try {
    // Expired, or nobody left who may reveal it (for example, every recipient deleted their account).
    // The minute of grace skips a secret whose grants are being written right now.
    const shredded = await sql<{ id: string }>(
      env,
      `update "sharedSecret" set "sealed" = null, "shreddedAt" = ?1 where "sealed" is not null and (("expiresAt" is not null and "expiresAt" <= ?1) or ("createdAt" < ?1 - 60000 and not exists (
         select 1 from "secretGrant" g where g."secretId" = "sharedSecret"."id" and g."revokedAt" is null
           and ("sharedSecret"."maxReveals" is null or g."reveals" < "sharedSecret"."maxReveals")))) returning "id"`,
      now,
    );
    const cutoff = now - KEEP_TRAIL_DAYS * DAY_MS;
    const deleted = await sql<{ id: string }>(env, `delete from "sharedSecret" where "sealed" is null and "shreddedAt" is not null and "shreddedAt" < ?1 returning "id"`, cutoff);
    return { secretsShredded: shredded.length, secretsDeleted: deleted.length };
  } catch (e) {
    // Before migration 0006 the tables don't exist yet.
    console.error("[stem] shared secrets cleanup failed", e);
    return {};
  }
}

/** Whether an unconfirmed account still has secrets waiting for it (the account cleanup keeps those). */
export async function hasOpenSecrets(env: Env, userId: string, now = Date.now()) {
  try {
    const [r] = await sql<{ n: number }>(
      env,
      `select count(*) as "n" from "secretGrant" g join "sharedSecret" s on s."id" = g."secretId"
       where g."userId" = ?1 and g."revokedAt" is null and s."sealed" is not null and (s."expiresAt" is null or s."expiresAt" > ?2)`,
      userId, now,
    );
    return !!r?.n;
  } catch {
    return false;
  }
}

/** For "Download my data": secrets shared with the person and by them, and their own trail entries. Never values. */
export async function exportSecrets(env: Env, userId: string): Promise<Record<string, unknown>> {
  try {
    const received = await sql<{ name: string; note: string | null; sharedByName: string; createdAt: number; expiresAt: number | null; reveals: number; lastRevealedAt: number | null; revokedAt: number | null }>(
      env,
      `select s."name", s."note", s."sharedByName", g."createdAt", s."expiresAt", g."reveals", g."lastRevealedAt", coalesce(g."revokedAt", s."revokedAt") as "revokedAt"
       from "secretGrant" g join "sharedSecret" s on s."id" = g."secretId" where g."userId" = ?1`,
      userId,
    );
    const shared = await sql<{ name: string; note: string | null; createdAt: number; expiresAt: number | null; revokedAt: number | null; recipients: number }>(
      env,
      `select s."name", s."note", s."createdAt", s."expiresAt", s."revokedAt", (select count(*) from "secretGrant" g where g."secretId" = s."id") as "recipients" from "sharedSecret" s where s."sharedBy" = ?1`,
      userId,
    );
    const events = await sql<{ action: string; at: number; network: string | null; name: string }>(
      env,
      `select e."action", e."at", e."network", s."name" from "secretEvent" e join "sharedSecret" s on s."id" = e."secretId" where e."actorId" = ?1 or e."subjectId" = ?1 order by e."at"`,
      userId,
    );
    return {
      secrets_shared_with_you: received.map((r) => ({ name: r.name, note: r.note, shared_by: r.sharedByName, shared_at: iso(r.createdAt), expires_at: iso(r.expiresAt), reveals: r.reveals, last_revealed_at: iso(r.lastRevealedAt), taken_back_at: iso(r.revokedAt) })),
      secrets_you_shared: shared.map((r) => ({ name: r.name, note: r.note, shared_at: iso(r.createdAt), expires_at: iso(r.expiresAt), taken_back_at: iso(r.revokedAt), recipients: r.recipients })),
      secret_trail: events.map((e) => ({ secret: e.name, action: e.action, at: iso(e.at), network: e.network })),
    };
  } catch {
    // Before migration 0006 the tables don't exist yet.
    return {};
  }
}
