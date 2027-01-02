// SPDX-License-Identifier: MIT
// Passkey resets: for people who lost every passkey, not for accounts someone else got into.
//
//   pending   the person asked (/recover-me), after a sign-in with an email code. Lapses after a week.
//   approved  an operator said yes (/operator/resets/<id>) and gives the person the reset code. Runs out after a day.
//   used      the person started the window with that code: ten minutes, once, in the one session that started it.
//   denied, cancelled, blocked, expired: over. An operator can also take an approval back, a passkey sign-in ends
//             whatever is open (src/operator/passkeys.ts), and too many wrong codes block the approval.
//
// The reset code is what ties the approval to the person the operator talked to. It is never mailed: whoever reads the
// mailbox gets the codes by email and the mail about the approval, and could otherwise start before the person does.
//
// Every change of a status is one conditional UPDATE, so two requests at once can't both win, and writes an audit row.
// Without OPERATORS there is nobody to approve: everything here is off and accounts work as they did before.
import type { Env } from "../env";
import { query } from "../db";
import { hmac } from "../forms";
import { timingSafeEqual } from "../util";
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
/** Wrong reset codes one approval takes. */
export const CODE_TRIES = 5;
export const CODE_DIGITS = 8;
export const REASON_MIN = 10;
export const REASON_MAX = 500;

export type ResetStatus = "pending" | "approved" | "used" | "denied" | "cancelled" | "blocked" | "expired";
export type Reset = { id: string; userId: string; reason: string; status: ResetStatus; createdAt: number; expiresAt: number; decidedBy: string | null; decidedAt: number | null; sessionId: string | null; tries: number };

const COLUMNS = `"id", "userId", "reason", "status", "createdAt", "expiresAt", "decidedBy", "decidedAt", "sessionId", "tries"`;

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

/** An operator takes an approval back, also while the window is open. Null when there is nothing left to take back. */
export async function takeBackReset(env: Env, id: string, operatorId: string, ray?: string, now = Date.now()): Promise<Reset | null> {
  const r = (await query<Reset>(
    env.DB,
    `update "passkeyReset" set "status" = 'denied', "decidedBy" = ?2, "decidedAt" = ?3, "expiresAt" = ?3 where "id" = ?1 and "status" in ('approved', 'used') and "expiresAt" > ?3 and "userId" <> ?2 returning ${COLUMNS}`,
    id, operatorId, now,
  ))[0];
  if (!r) return null;
  await log(env, ray, operatorId, r.userId, "take_back", "Took back an approved passkey reset", r.id, now);
  return r;
}

/** The code of one request, for operators to pass on. Derived from the auth secret, so the database doesn't hold it and the page can show it again. */
export async function resetCode(env: Env, id: string): Promise<string> {
  const key = await hmac(new TextEncoder().encode(env.BETTER_AUTH_SECRET), "stem-reset-code-v1");
  const n = new DataView(await hmac(key, id)).getBigUint64(0) % 10n ** BigInt(CODE_DIGITS);
  return n.toString().padStart(CODE_DIGITS, "0");
}

type SignedIn = { userId: string; sessionId: string; createdAt: number; method: AuthMethodClaim };

/** Whether this session may start an approved reset: signed in with an email code after the approval, minutes ago. */
export const canStart = (r: Reset, s: SignedIn, now = Date.now()) => r.status === "approved" && r.expiresAt > now && s.method === "email_code" && s.createdAt >= (r.decidedAt ?? Infinity) && now - s.createdAt <= START_WITHIN_MS;

/**
 * Starts the window in this session, once. "none": there is nothing this session may start. Each try counts before the
 * code is compared, so guesses sent at once can't get past the limit.
 */
export async function startReset(env: Env, s: SignedIn, code: string, ray?: string, now = Date.now()): Promise<{ ok: true; until: number } | { ok: false; error: "none" | "blocked" } | { ok: false; error: "wrong"; left: number }> {
  if (s.method !== "email_code" || now - s.createdAt > START_WITHIN_MS) return { ok: false, error: "none" };
  const r = (await query<{ id: string; tries: number }>(
    env.DB,
    `update "passkeyReset" set "tries" = "tries" + 1 where "userId" = ?1 and "status" = 'approved' and "expiresAt" > ?2 and "decidedAt" <= ?3 and "tries" < ?4 returning "id", "tries"`,
    s.userId, now, s.createdAt, CODE_TRIES,
  ))[0];
  if (!r) return { ok: false, error: "none" };
  if (!timingSafeEqual(code, await resetCode(env, r.id))) {
    if (r.tries < CODE_TRIES) return { ok: false, error: "wrong", left: CODE_TRIES - r.tries };
    const ended = await query(env.DB, `update "passkeyReset" set "status" = 'blocked', "expiresAt" = ?2 where "id" = ?1 and "status" = 'approved' returning "id"`, r.id, now);
    if (ended.length) await log(env, ray, s.userId, s.userId, "block", `Ended an approved passkey reset after ${CODE_TRIES} wrong codes`, r.id, now);
    return { ok: false, error: "blocked" };
  }
  const until = now + WINDOW_MS;
  const started = await query(env.DB, `update "passkeyReset" set "status" = 'used', "sessionId" = ?2, "expiresAt" = ?3 where "id" = ?1 and "status" = 'approved' returning "id"`, r.id, s.sessionId, until);
  if (!started.length) return { ok: false, error: "none" };
  await log(env, ray, s.userId, s.userId, "start", "Started an approved passkey reset", r.id, now);
  return { ok: true, until };
}

/** When the window this session started closes, or null without an open one. */
export async function openWindow(env: Env, s: { userId: string; sessionId: string }, now = Date.now()): Promise<number | null> {
  const r = (await query<{ expiresAt: number }>(env.DB, `select "expiresAt" from "passkeyReset" where "userId" = ?1 and "sessionId" = ?2 and "status" = 'used' and "expiresAt" > ?3 limit 1`, s.userId, s.sessionId, now))[0];
  return r ? r.expiresAt : null;
}

/** Whether this session started a reset, however that went on. */
export const startedReset = async (env: Env, sessionId: string): Promise<boolean> => (await query(env.DB, `select 1 from "passkeyReset" where "sessionId" = ?1 limit 1`, sessionId)).length > 0;

/**
 * A passkey sign-in shows that a passkey isn't lost: whatever is open for the account ends. So does a window that has
 * started. Whoever signed in with a passkey can change passkeys anyway, and a stranger's window must not outlast it.
 */
export async function cancelResets(env: Env, userId: string, ray?: string, now = Date.now()): Promise<void> {
  const ended = await query<{ id: string; status: ResetStatus }>(
    env.DB,
    `update "passkeyReset" set "status" = case "status" when 'used' then 'used' else 'cancelled' end, "expiresAt" = ?2 where "userId" = ?1 and "status" in ('pending', 'approved', 'used') and "expiresAt" > ?2 returning "id", "status"`,
    userId, now,
  );
  for (const r of ended) {
    if (r.status === "used") await log(env, ray, "system", userId, "close", "A passkey sign-in closed the window of a passkey reset", r.id, now);
    else await log(env, ray, "system", userId, "cancel", "A passkey sign-in cancelled the passkey reset", r.id, now);
  }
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
  return { passkey_resets: rows.map((r) => current(r, now)).map((r) => ({ requested_at: iso(r.createdAt), reason: r.reason, status: r.status, decided_at: iso(r.decidedAt), expires_at: iso(r.expiresAt), code_tries: r.tries })) };
}
