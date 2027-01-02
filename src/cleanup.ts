// SPDX-License-Identifier: MIT
// Daily cleanup (cron trigger): personal data that has done its job is deleted instead of piling up in D1.
// The periods here are the ones the privacy policy promises; change both together.

import type { Env } from "./env";
import { query } from "./db";
import { epochOf } from "./passes/issuer";
import { audit } from "./operator/audit";

const DAY_MS = 24 * 3600 * 1000;
/** Unconfirmed accounts (made for an invitation or by an app) that belong to no team anymore. */
export const UNCONFIRMED_ACCOUNT_DAYS = 30;
/** Invitations, counted from when they expire. */
export const INVITATION_DAYS = 90;
/** Operator audit rows (src/operator/audit.ts). The privacy policy and the README say the same number. */
export const AUDIT_DAYS = 180;
/** Passkey resets (src/recovery/reset.ts), counted from when they ended. */
export const RESET_DAYS = 30;
/** Daily totals for the operator overview: counts only, no personal data. */
export const DAILY_STAT_DAYS = 400;

type Where = { field: string; value: unknown; operator?: "lt" | "eq" | "in" };
type Db = {
  findMany<T>(q: { model: string; where?: Where[]; limit?: number }): Promise<T[]>;
  count(q: { model: string; where?: Where[] }): Promise<number>;
  deleteMany(q: { model: string; where: Where[] }): Promise<number | unknown>;
};

/** Deletes what's no longer needed and returns how many rows went, per kind. */
/** `keep` spares an unconfirmed account that is still waiting for something, such as a shared secret. */
export async function cleanup(db: Db, now = Date.now(), keep: (userId: string) => Promise<boolean> = async () => false): Promise<Record<string, number>> {
  const before = (days: number) => new Date(now - days * DAY_MS);
  const n = (v: unknown) => (typeof v === "number" ? v : 0);
  const out: Record<string, number> = {};
  // Expired sessions, with their IP address and user agent.
  out.sessions = n(await db.deleteMany({ model: "session", where: [{ field: "expiresAt", operator: "lt", value: new Date(now) }] }));
  // Code hashes and other one-time values, a day after they expire (their identifier holds the address).
  out.verifications = n(await db.deleteMany({ model: "verification", where: [{ field: "expiresAt", operator: "lt", value: before(1) }] }));
  // Per-IP request counters (Better Auth stores milliseconds here).
  out.rateLimits = n(await db.deleteMany({ model: "rateLimit", where: [{ field: "lastRequest", operator: "lt", value: now - DAY_MS }] }));
  // Per-address code counters.
  out.emailLimits = n(await db.deleteMany({ model: "emailLimit", where: [{ field: "windowStart", operator: "lt", value: before(2) }] }));
  // App tokens a day after they expire. Revoked refresh tokens stay until then: they let stem spot a replayed token.
  out.accessTokens = n(await db.deleteMany({ model: "oauthAccessToken", where: [{ field: "expiresAt", operator: "lt", value: before(1) }] }));
  out.refreshTokens = n(await db.deleteMany({ model: "oauthRefreshToken", where: [{ field: "expiresAt", operator: "lt", value: before(1) }] }));
  out.clientAssertions = n(await db.deleteMany({ model: "oauthClientAssertion", where: [{ field: "expiresAt", operator: "lt", value: new Date(now) }] }));
  out.invitations = n(await db.deleteMany({ model: "invitation", where: [{ field: "expiresAt", operator: "lt", value: before(INVITATION_DAYS) }] }));
  out.unconfirmedAccounts = 0;
  const stale = await db.findMany<{ id: string }>({ model: "user", where: [{ field: "emailVerified", value: false }, { field: "createdAt", operator: "lt", value: before(UNCONFIRMED_ACCOUNT_DAYS) }], limit: 200 });
  for (const u of stale) {
    const counts = await Promise.all([
      db.count({ model: "member", where: [{ field: "userId", value: u.id }] }),
      db.count({ model: "invitation", where: [{ field: "inviterId", value: u.id }] }),
      db.count({ model: "passkey", where: [{ field: "userId", value: u.id }] }),
      db.count({ model: "session", where: [{ field: "userId", value: u.id }] }),
    ]);
    if (counts.some((c) => c > 0) || (await keep(u.id))) continue;
    await db.deleteMany({ model: "user", where: [{ field: "id", value: u.id }, { field: "emailVerified", value: false }] });
    out.unconfirmedAccounts++;
  }
  return out;
}

/** Mandates no agent got, kept this long after their waiting time ended, then deleted. */
export const ENDED_DRAFT_DAYS = 7;

/**
 * Mandates (src/mandates/plugin.ts): device requests and their codes once they expired, mandates no agent asked for in
 * time marked `lapsed` (the clock refuses them anyway), and unassigned ones deleted a week after they ended.
 */
export async function cleanupMandates(env: Env, db: Db & { updateMany(q: { model: string; where: Where[]; update: Record<string, unknown> }): Promise<unknown> }, now = Date.now()) {
  const n = (v: unknown) => (typeof v === "number" ? v : 0);
  const mandateRequests = n(await db.deleteMany({ model: "mandateRequest", where: [{ field: "expiresAt", operator: "lt", value: new Date(now) }] }));
  const lapsing = await db.findMany<{ id: string }>({ model: "mandateDraft", where: [{ field: "status", value: "open" }, { field: "assignBy", operator: "lt", value: new Date(now) }], limit: 500 });
  for (const d of lapsing) {
    await db.updateMany({ model: "mandateDraft", where: [{ field: "id", value: d.id }, { field: "status", value: "open" }], update: { status: "lapsed" } });
    await audit({ env, req: { header: () => undefined } }, { actor: "system", action: "mandate.lapse", targetType: "mandate", targetId: d.id, summary: "No agent was confirmed in time" }, now);
  }
  const mandateDrafts = n(
    await db.deleteMany({ model: "mandateDraft", where: [{ field: "status", operator: "in", value: ["lapsed", "locked", "discarded"] }, { field: "assignBy", operator: "lt", value: before(now, ENDED_DRAFT_DAYS) }] }),
  );
  return { mandateRequests, mandatesLapsed: lapsing.length, mandateDrafts };
}
const before = (now: number, days: number) => new Date(now - days * DAY_MS);

/** Operator audit rows and daily totals past their period. Plain SQL, like cleanupPasses: they aren't Better Auth models. */
export async function cleanupOperator(env: Env, now = Date.now()) {
  const audit = await query<{ id: string }>(env.DB, `delete from "auditLog" where "at" < ?1 returning "id"`, now - AUDIT_DAYS * DAY_MS);
  const stats = await query<{ day: string }>(env.DB, `delete from "dailyStat" where "day" < ?1 returning "day"`, epochOf(now - DAILY_STAT_DAYS * DAY_MS));
  return { auditLog: audit.length, dailyStat: stats.length };
}

/** Passkey resets that ended long enough ago. "expiresAt" is when the last state of a request ends, or ended. */
export async function cleanupResets(env: Env, now = Date.now()) {
  const rows = await query<{ id: string }>(env.DB, `delete from "passkeyReset" where "expiresAt" < ?1 returning "id"`, now - RESET_DAYS * DAY_MS);
  return { passkeyResets: rows.length };
}
