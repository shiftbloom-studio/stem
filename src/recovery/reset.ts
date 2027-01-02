// SPDX-License-Identifier: MIT
// Passkey resets: for people who lost every passkey, not for accounts someone else got into.
//
//   pending   the person asked (/recover-me), after a sign-in with an email code. Lapses after a week.
//   approved  an operator said yes (/operator/resets/<id>). Runs out after a day.
//   used      the person started the window: ten minutes, once, in the one session that started it.
//   denied, cancelled, expired: over. A passkey sign-in before the start cancels a request (src/operator/passkeys.ts).
//
// Every change of a status is one conditional UPDATE, so two requests at once can't both win, and writes an audit row.
// Without OPERATORS there is nobody to approve: everything here is off and accounts work as they did before.
import type { Env } from "../env";
import { query } from "../db";
import { audit } from "../operator/audit";
import { operatorEmails } from "../operator/operators";
import type { AuthMethodClaim } from "../strength";

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
export const REQUEST_MS = 7 * 24 * HOUR;
export const APPROVAL_MS = 24 * HOUR;
export const WINDOW_MS = 10 * MINUTE;
/** The window starts within this long of the sign-in, so all of it fits into Better Auth's session.freshAge (15 minutes, src/auth.ts). */
export const START_WITHIN_MS = 5 * MINUTE;
/** Requests one account may send in a day. Each one emails every operator. */
export const REQUESTS_PER_DAY = 3;
export const REASON_MIN = 10;
export const REASON_MAX = 500;

export type ResetStatus = "pending" | "approved" | "used" | "denied" | "cancelled" | "expired";
export type Reset = { id: string; userId: string; reason: string; status: ResetStatus; createdAt: number; expiresAt: number; decidedBy: string | null; decidedAt: number | null; sessionId: string | null };

const COLUMNS = `"id", "userId", "reason", "status", "createdAt", "expiresAt", "decidedBy", "decidedAt", "sessionId"`;

export const recoveryOn = (env: Env) => operatorEmails(env).size > 0;

/** An open request past its time has lapsed, whether or not the row says so yet. */
const current = (r: Reset, now: number): Reset => ((r.status === "pending" || r.status === "approved") && r.expiresAt <= now ? { ...r, status: "expired" } : r);

const log = (env: Env, ray: string | undefined, actor: string, userId: string, action: string, summary: string, id: string, now: number) =>
  audit({ env, req: { header: (n) => (n.toLowerCase() === "cf-ray" ? ray : undefined) } }, { actor, action: `person.reset.${action}`, targetType: "person", targetId: userId, summary, detail: { request: id.slice(0, 8) } }, now);

/** The person's newest request, or null. */
export async function latestReset(env: Env, userId: string, now = Date.now()): Promise<Reset | null> {
  const r = (await query<Reset>(env.DB, `select ${COLUMNS} from "passkeyReset" where "userId" = ?1 order by "createdAt" desc limit 1`, userId))[0];
  return r ? current(r, now) : null;
}

export async function resetById(env: Env, id: string, now = Date.now()): Promise<Reset | null> {
  const r = (await query<Reset>(env.DB, `select ${COLUMNS} from "passkeyReset" where "id" = ?1`, id))[0];
  return r ? current(r, now) : null;
}

/** Operators who can decide about this person: everyone listed but themselves. */
export const decidersFor = (env: Env, email: string): string[] => [...operatorEmails(env)].filter((e) => e !== email.trim().toLowerCase());

/** Files a request. The caller checked that the person can't change their passkeys as they are signed in (passkeyAccess). */
export async function requestReset(env: Env, user: { id: string; email: string }, reason: string, ray?: string, now = Date.now()): Promise<{ ok: true; reset: Reset } | { ok: false; error: "nobody" | "open" | "too_many" }> {
  if (!decidersFor(env, user.email).length) return { ok: false, error: "nobody" };
  const today = (await query<{ n: number }>(env.DB, `select count(*) as n from "passkeyReset" where "userId" = ?1 and "createdAt" > ?2`, user.id, now - 24 * HOUR))[0].n;
  if (today >= REQUESTS_PER_DAY) return { ok: false, error: "too_many" };
  await query(env.DB, `update "passkeyReset" set "status" = 'expired' where "userId" = ?1 and "status" in ('pending', 'approved') and "expiresAt" <= ?2`, user.id, now);
  // The unique index on open requests decides, so two forms sent at once make one request.
  const made = await query<Reset>(
    env.DB,
    `insert into "passkeyReset" ("id", "userId", "reason", "status", "createdAt", "expiresAt") values (?1, ?2, ?3, 'pending', ?4, ?5) on conflict do nothing returning ${COLUMNS}`,
    crypto.randomUUID(), user.id, reason, now, now + REQUEST_MS,
  );
  if (!made.length) return { ok: false, error: "open" };
  await log(env, ray, user.id, user.id, "request", "Asked for a passkey reset", made[0].id, now);
  return { ok: true, reset: made[0] };
}

/** An operator's decision on a pending request. Null when it isn't pending anymore. The caller checked who decides (src/operator/admin.ts). */
export async function decideReset(env: Env, id: string, decision: "approved" | "denied", operatorId: string, ray?: string, now = Date.now()): Promise<Reset | null> {
  const r = (await query<Reset>(
    env.DB,
    `update "passkeyReset" set "status" = ?2, "decidedBy" = ?3, "decidedAt" = ?4, "expiresAt" = ?5 where "id" = ?1 and "status" = 'pending' and "expiresAt" > ?4 and "userId" <> ?3 returning ${COLUMNS}`,
    id, decision, operatorId, now, decision === "approved" ? now + APPROVAL_MS : now,
  ))[0];
  if (!r) return null;
  await log(env, ray, operatorId, r.userId, decision === "approved" ? "approve" : "deny", decision === "approved" ? "Approved a passkey reset" : "Declined a passkey reset", r.id, now);
  return r;
}

type SignedIn = { userId: string; sessionId: string; createdAt: number; method: AuthMethodClaim };

/** Whether this session may start an approved reset: signed in with an email code after the approval, minutes ago. */
export const canStart = (r: Reset, s: SignedIn, now = Date.now()) => r.status === "approved" && r.expiresAt > now && s.method === "email_code" && s.createdAt >= (r.decidedAt ?? Infinity) && now - s.createdAt <= START_WITHIN_MS;

/** Starts the window in this session, once. Returns when it closes, or null when there is nothing this session may start. */
export async function startReset(env: Env, s: SignedIn, ray?: string, now = Date.now()): Promise<number | null> {
  if (s.method !== "email_code" || now - s.createdAt > START_WITHIN_MS) return null;
  const until = now + WINDOW_MS;
  const r = (await query<{ id: string }>(
    env.DB,
    `update "passkeyReset" set "status" = 'used', "sessionId" = ?2, "expiresAt" = ?3 where "userId" = ?1 and "status" = 'approved' and "expiresAt" > ?4 and "decidedAt" <= ?5 returning "id"`,
    s.userId, s.sessionId, until, now, s.createdAt,
  ))[0];
  if (!r) return null;
  await log(env, ray, s.userId, s.userId, "start", "Started an approved passkey reset", r.id, now);
  return until;
}

/** When the window this session started closes, or null without an open one. */
export async function openWindow(env: Env, s: { userId: string; sessionId: string }, now = Date.now()): Promise<number | null> {
  const r = (await query<{ expiresAt: number }>(env.DB, `select "expiresAt" from "passkeyReset" where "userId" = ?1 and "sessionId" = ?2 and "status" = 'used' and "expiresAt" > ?3 limit 1`, s.userId, s.sessionId, now))[0];
  return r ? r.expiresAt : null;
}

/** A passkey sign-in shows that a passkey isn't lost: whatever is open for the account ends. */
export async function cancelResets(env: Env, userId: string, ray?: string, now = Date.now()): Promise<void> {
  const ended = await query<{ id: string }>(env.DB, `update "passkeyReset" set "status" = 'cancelled', "expiresAt" = ?2 where "userId" = ?1 and "status" in ('pending', 'approved') and "expiresAt" > ?2 returning "id"`, userId, now);
  for (const r of ended) await log(env, ray, "system", userId, "cancel", "A passkey sign-in cancelled the passkey reset", r.id, now);
}

/** Requests waiting for an operator, oldest first, with who asked. */
export const waitingResets = (env: Env, now = Date.now()) =>
  query<{ id: string; userId: string; email: string; name: string; createdAt: number; expiresAt: number }>(
    env.DB,
    `select r."id", r."userId", u."email", u."name", r."createdAt", r."expiresAt" from "passkeyReset" r join "user" u on u."id" = r."userId" where r."status" = 'pending' and r."expiresAt" > ?1 order by r."createdAt" limit 50`,
    now,
  );

/** For the person's own data export. */
export async function exportResets(env: Env, userId: string, now = Date.now()) {
  const rows = await query<Reset>(env.DB, `select ${COLUMNS} from "passkeyReset" where "userId" = ?1 order by "createdAt" desc limit 500`, userId);
  const iso = (ms: number | null) => (ms === null ? null : new Date(ms).toISOString());
  return { passkey_resets: rows.map((r) => current(r, now)).map((r) => ({ requested_at: iso(r.createdAt), reason: r.reason, status: r.status, decided_at: iso(r.decidedAt), expires_at: iso(r.expiresAt) })) };
}
