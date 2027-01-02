// SPDX-License-Identifier: MIT
// What the operator dashboard shows: read models for its pages. Counts and lists come from plain SQL (one query each);
// rows that Better Auth owns, like clients, go through its adapter so JSON columns arrive parsed.
import type { Env } from "../env";
import type { Auth } from "../auth";
import { query } from "../db";
import { epochOf, passesEnabled } from "../passes/issuer";
import { connectedApps } from "../account";
import { mandatesEnabled } from "../mandates/plugin";
import { waitingResets } from "../recovery/reset";
import { passkeyAccepted } from "../passkey-algs";
import { listAudit, type AuditRow } from "./audit";
import { handles, asJson, type Org, type User, type Session } from "./service";

const DAY_MS = 24 * 3600 * 1000;
const iso = (ms: number) => new Date(ms).toISOString();
const one = async (env: Env, sql: string, ...p: (string | number)[]) => Number((await query<{ n: number }>(env.DB, sql, ...p))[0]?.n || 0);

// ---------- audit rows with readable actors ----------

/** Actor ids to something a person can read: the operator's name or address (shown to operators only), "token", "cron", or a short id. */
export async function actorNames(env: Env, rows: Pick<AuditRow, "actor">[]): Promise<Map<string, string>> {
  const ids = [...new Set(rows.map((r) => r.actor))].filter((a) => !["token", "cron", "system"].includes(a));
  const out = new Map<string, string>([["token", "API token"], ["cron", "Daily job"], ["system", "stem"]]);
  if (ids.length) {
    const users = await query<{ id: string; name: string; email: string }>(env.DB, `select "id", "name", "email" from "user" where "id" in (${ids.map((_, i) => `?${i + 1}`).join(",")})`, ...ids);
    for (const u of users) out.set(u.id, u.name || u.email);
  }
  for (const id of ids) if (!out.has(id)) out.set(id, `person ${id.slice(0, 8)}…`);
  return out;
}

// ---------- overview ----------

export type Signal = { label: string; kind: "ok" | "off" | "warn"; text: string; note?: string };

export async function overview(env: Env, now = Date.now()) {
  const week = iso(now - 7 * DAY_MS);
  const nowIso = iso(now);
  const today = epochOf(now);
  const weekDays = Array.from({ length: 7 }, (_, i) => epochOf(now - (i + 1) * DAY_MS));
  const [people, peopleWeek, orgs, orgsWeek, clients, clientsWeek, apps, live, liveWeek, passesToday, passesWeek, mandatesOn, mandatesWeek, key, passKey, lastCleanup] = await Promise.all([
    one(env, `select count(*) as n from "user"`),
    one(env, `select count(*) as n from "user" where "createdAt" > ?1`, week),
    one(env, `select count(*) as n from "organization"`),
    one(env, `select count(*) as n from "organization" where "createdAt" > ?1`, week),
    one(env, `select count(*) as n from "oauthClient"`),
    one(env, `select count(*) as n from "oauthClient" where "createdAt" > ?1`, week),
    query<{ metadata: string | null }>(env.DB, `select "metadata" from "oauthClient"`).then((r) => new Set(r.map((c) => String(asJson(c.metadata).app || "")).filter(Boolean)).size),
    one(env, `select count(*) as n from "session" where "expiresAt" > ?1`, nowIso),
    one(env, `select count(*) as n from "session" where "expiresAt" > ?1 and "createdAt" > ?2`, nowIso, week),
    one(env, `select coalesce(sum("used"), 0) as n from "passQuota" where "day" = ?1`, today),
    one(env, `select coalesce(sum("value"), 0) as n from "dailyStat" where "metric" = 'passes_issued' and "day" in (${weekDays.map((_, i) => `?${i + 1}`).join(",")})`, ...weekDays),
    mandatesEnabled(env) ? one(env, `select count(*) as n from "mandate" where "status" = 'active' and "expiresAt" > ?1`, nowIso) : Promise.resolve(-1),
    mandatesEnabled(env) ? one(env, `select count(*) as n from "mandate" where "createdAt" > ?1`, week) : Promise.resolve(0),
    // The newest key that can still sign. Better Auth 1.7 leaves expiresAt empty on it; 1.8 writes the rotation date.
    query<{ createdAt: string; expiresAt: string | null; alg: string | null }>(env.DB, `select "createdAt", "expiresAt", "alg" from "jwks" where "expiresAt" is null or "expiresAt" > ?1 order by "createdAt" desc`, nowIso),
    one(env, `select count(*) as n from "passIssuerKey" where "epoch" = ?1`, today),
    query<{ at: number }>(env.DB, `select max("at") as at from "auditLog" where "action" = 'cleanup.run'`),
  ]);

  const signals: Signal[] = [];
  signals.push(env.EMAIL && env.EMAIL_FROM ? { label: "Email", kind: "ok", text: "Sending is set up" } : { label: "Email", kind: "warn", text: env.EMAIL ? "No sender address" : "No email binding", note: "Sign-in codes and invitations can't be sent until this is set." });
  const keyAt = key[0]?.createdAt ? Date.parse(key[0].createdAt) : Number.NaN;
  if (!Number.isFinite(keyAt)) signals.push({ label: "Signing key", kind: "off", text: "Not created yet", note: "stem creates one at the first token request." });
  else {
    const ageDays = Math.floor((now - keyAt) / DAY_MS);
    const until = key[0].expiresAt ? Date.parse(key[0].expiresAt) : Number.NaN;
    const dueIn = Number.isFinite(until) ? Math.ceil((until - now) / DAY_MS) : 90 - ageDays;
    const others = new Set(key.map((k) => k.alg || "").filter((a) => a !== (key[0].alg || ""))).size;
    const text = `${key[0].alg ? `${key[0].alg}, ` : ""}${ageDays} days old${others ? `, +${others} more` : ""}`;
    signals.push(dueIn <= 7 ? { label: "Signing key", kind: "warn", text, note: dueIn <= 0 ? "Due for rotation. It rolls on the next token request." : `Rotates in ${dueIn} days, on the first token request after that.` } : { label: "Signing key", kind: "ok", text, note: `Rotates in ${dueIn} days.` });
  }
  if (passesEnabled(env)) signals.push(passKey > 0 ? { label: "Pass key", kind: "ok", text: "Today's key exists" } : { label: "Pass key", kind: "off", text: "None for today yet", note: "Created with the first pass of the day." });
  const cleanupAt = lastCleanup[0]?.at ?? null;
  signals.push(cleanupAt === null ? { label: "Daily cleanup", kind: "off", text: "Hasn't run yet", note: "The cron trigger runs it once a day." } : now - cleanupAt > 36 * 3600 * 1000 ? { label: "Daily cleanup", kind: "warn", text: "Overdue", note: "The last run was more than 36 hours ago. Check the cron trigger." } : { label: "Daily cleanup", kind: "ok", text: "Ran within 36 hours" });
  signals.push(env.TURNSTILE_SITE_KEY && env.TURNSTILE_SECRET ? { label: "Bot check", kind: "ok", text: "Turnstile is on" } : { label: "Bot check", kind: "off", text: "Turnstile is off", note: "Optional. Set both Turnstile variables to turn it on." });
  signals.push(env.OPERATOR_TOKEN && env.OPERATOR_TOKEN.length >= 32 ? { label: "Operator token", kind: "ok", text: "Set" } : { label: "Operator token", kind: "warn", text: "Not set or too short", note: "Client changes are switched off here and in the operator API." });

  const waiting = (await waitingResets(env, now)).length;
  if (waiting) signals.push({ label: "Passkey resets", kind: "warn", text: waiting === 1 ? "1 request waiting" : `${waiting} requests waiting`, note: "Open it under People." });

  const recent = await listAudit(env, { limit: 10 });
  return {
    people, peopleWeek, orgs, orgsWeek, clients, clientsWeek, apps, live, liveWeek,
    passes: passesEnabled(env) ? { today: passesToday, week: passesWeek + passesToday } : null,
    mandates: mandatesOn >= 0 ? { active: mandatesOn, week: mandatesWeek } : null,
    signals, recent: recent.rows, actors: await actorNames(env, recent.rows), cleanupAt,
  };
}

// ---------- apps & clients ----------

export type ClientRow = {
  clientId: string; name: string; app: string; disabled: boolean; skipConsent: boolean; createdAt: unknown; updatedAt: unknown;
  redirectUris: string[]; postLogoutRedirectUris: string[]; uri: string | null; signedIn: number; authMethod: string; sealed: boolean;
};

const list = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : typeof v === "string" && v ? (v.startsWith("[") ? (() => { try { return JSON.parse(v) as string[]; } catch { return [v]; } })() : v.split(/[\s,]+/).filter(Boolean)) : []);

async function signedInCounts(env: Env, now: number) {
  const rows = await query<{ clientId: string; n: number }>(env.DB, `select "clientId", count(distinct "userId") as n from "oauthRefreshToken" where "revoked" is null and "expiresAt" > ?1 group by "clientId"`, iso(now));
  return new Map(rows.map((r) => [r.clientId, Number(r.n)]));
}

const toClient = (c: Record<string, unknown>, signed: Map<string, number>): ClientRow => ({
  clientId: String(c.clientId), name: String(c.name || "Unnamed client"), app: String(asJson(c.metadata).app || ""), disabled: !!c.disabled, skipConsent: !!c.skipConsent,
  createdAt: c.createdAt, updatedAt: c.updatedAt, redirectUris: list(c.redirectUris), postLogoutRedirectUris: list(c.postLogoutRedirectUris), uri: (c.uri as string) || null,
  signedIn: signed.get(String(c.clientId)) || 0, authMethod: String(c.tokenEndpointAuthMethod || "client_secret_basic"), sealed: c.subjectType === "pairwise",
});

export async function clients(env: Env, auth: Auth, now = Date.now()): Promise<ClientRow[]> {
  const { db } = await handles(auth);
  const [rows, signed] = await Promise.all([db.findMany<Record<string, unknown>>({ model: "oauthClient", limit: 500 }), signedInCounts(env, now)]);
  return rows.map((c) => toClient(c, signed)).sort((a, b) => a.app.localeCompare(b.app) || a.name.localeCompare(b.name));
}

export async function clientDetail(env: Env, auth: Auth, clientId: string, now = Date.now()) {
  const { db } = await handles(auth);
  const c = await db.findOne<Record<string, unknown>>({ model: "oauthClient", where: [{ field: "clientId", value: clientId }] });
  if (!c) return null;
  const [signed, resources, activity] = await Promise.all([
    signedInCounts(env, now),
    query<{ resourceId: string }>(env.DB, `select "resourceId" from "oauthClientResource" where "clientId" = ?1 order by "resourceId"`, clientId),
    listAudit(env, { type: "client", target: clientId, limit: 10 }),
  ]);
  return { client: toClient(c, signed), resources: resources.map((r) => r.resourceId), activity: activity.rows, actors: await actorNames(env, activity.rows) };
}

// ---------- teams ----------

export const ORG_SORTS = { name: `o."name" collate nocase`, slug: `o."slug"`, app: `o."app"`, members: `members`, created: `o."createdAt"` } as const;
export type OrgSort = keyof typeof ORG_SORTS;
export const ORG_PAGE = 25;
/** The `app` filter value for stem-wide teams. Not a valid app id, so it can't collide with one. */
export const STEM_WIDE = "_none";

export async function orgList(env: Env, o: { app?: string; sort: OrgSort; dir: "asc" | "desc"; page: number }) {
  const where = o.app === STEM_WIDE ? `where o."app" is null` : o.app ? `where o."app" = ?1` : "";
  const p = o.app && o.app !== STEM_WIDE ? [o.app] : [];
  const total = await one(env, `select count(*) as n from "organization" o ${where}`, ...p);
  const pages = Math.max(1, Math.ceil(total / ORG_PAGE));
  const page = Math.min(Math.max(1, o.page), pages);
  const rows = await query<{ id: string; name: string; slug: string; app: string | null; createdAt: string; members: number }>(
    env.DB,
    `select o."id", o."name", o."slug", o."app", o."createdAt", (select count(*) from "member" m where m."organizationId" = o."id") as members from "organization" o ${where} order by ${ORG_SORTS[o.sort]} ${o.dir === "desc" ? "desc" : "asc"}, o."id" limit ${ORG_PAGE} offset ${(page - 1) * ORG_PAGE}`,
    ...p,
  );
  const apps = (await query<{ app: string }>(env.DB, `select distinct "app" from "organization" where "app" is not null order by "app"`)).map((r) => r.app);
  const all = await one(env, `select count(*) as n from "organization"`);
  const stemWide = await one(env, `select count(*) as n from "organization" where "app" is null`);
  return { rows, total, pages, page, apps, all, stemWide };
}

export async function orgDetail(env: Env, auth: Auth, id: string) {
  const { db } = await handles(auth);
  const org = await db.findOne<Org>({ model: "organization", where: [{ field: "id", value: id }] });
  if (!org) return null;
  const [members, invitations, activity] = await Promise.all([
    query<{ userId: string; role: string; isPrimary: number | null; joinedAt: string; name: string; email: string; emailVerified: number }>(
      env.DB,
      `select m."userId", m."role", m."isPrimary", m."createdAt" as joinedAt, u."name", u."email", u."emailVerified" from "member" m join "user" u on u."id" = m."userId" where m."organizationId" = ?1 order by case m."role" when 'owner' then 0 when 'admin' then 1 else 2 end, m."createdAt", u."email"`,
      id,
    ),
    query<{ id: string; email: string; role: string | null; status: string; expiresAt: string; createdAt: string; inviter: string | null }>(
      env.DB,
      `select i."id", i."email", i."role", i."status", i."expiresAt", i."createdAt", u."name" as inviter from "invitation" i left join "user" u on u."id" = i."inviterId" where i."organizationId" = ?1 order by case i."status" when 'pending' then 0 else 1 end, i."createdAt" desc limit 40`,
      id,
    ),
    listAudit(env, { type: "org", target: id, limit: 10 }),
  ]);
  const pending = invitations.filter((i) => i.status === "pending");
  const others = invitations.filter((i) => i.status !== "pending").slice(0, 20);
  return { org, metadata: asJson(org.metadata), members, pending, others, activity: activity.rows, actors: await actorNames(env, activity.rows) };
}

// ---------- people ----------

export const PEOPLE_PAGE = 50;
const AFTER = /^(\d{1,15})_([0-9a-zA-Z_-]{1,64})$/;

/** Newest accounts first. The cursor is `<createdAt ms>_<id>` of the last row on the previous page. */
export async function peopleList(env: Env, after?: string) {
  const m = after ? AFTER.exec(after) : null;
  const where = m ? `where (u."createdAt" < ?1 or (u."createdAt" = ?1 and u."id" < ?2))` : "";
  const p = m ? [iso(Number(m[1])), m[2]] : [];
  const rows = await query<{ id: string; name: string; email: string; emailVerified: number; createdAt: string; teams: number }>(
    env.DB,
    `select u."id", u."name", u."email", u."emailVerified", u."createdAt", (select count(*) from "member" x where x."userId" = u."id") as teams from "user" u ${where} order by u."createdAt" desc, u."id" desc limit ${PEOPLE_PAGE + 1}`,
    ...p,
  );
  const page = rows.slice(0, PEOPLE_PAGE);
  const last = page.at(-1);
  return { rows: page, next: rows.length > PEOPLE_PAGE && last ? `${Date.parse(last.createdAt)}_${last.id}` : null, total: await one(env, `select count(*) as n from "user"`), cursor: !!m };
}

/** Whether this is the person's last passkey that still signs in. Ones stem no longer takes (src/passkey-algs.ts) don't count. */
export const isLastUsablePasskey = (passkeys: { id: string; usable: boolean }[], passkeyId: string) => !passkeys.some((k) => k.id !== passkeyId && k.usable);

export async function personDetail(env: Env, auth: Auth, userId: string, now = Date.now()) {
  const { db, ia } = await handles(auth);
  const user = await db.findOne<User & { updatedAt: Date }>({ model: "user", where: [{ field: "id", value: userId }] });
  if (!user) return null;
  const [teams, invitations, sessions, passkeys, apps, mandates, quota, activity] = await Promise.all([
    query<{ id: string; name: string; app: string | null; role: string; isPrimary: number | null; joinedAt: string }>(env.DB, `select o."id", o."name", o."app", m."role", m."isPrimary", m."createdAt" as joinedAt from "member" m join "organization" o on o."id" = m."organizationId" where m."userId" = ?1 order by o."name"`, userId),
    query<{ id: string; organizationId: string; orgName: string; role: string | null; expiresAt: string }>(env.DB, `select i."id", i."organizationId", o."name" as orgName, i."role", i."expiresAt" from "invitation" i join "organization" o on o."id" = i."organizationId" where lower(i."email") = ?1 and i."status" = 'pending' order by i."createdAt" desc`, user.email.toLowerCase()),
    ia.listSessions(userId, { onlyActiveSessions: true }),
    db.findMany<{ id: string; name: string | null; deviceType: string; backedUp: boolean | number; aaguid: string | null; createdAt: Date; publicKey: string }>({ model: "passkey", where: [{ field: "userId", value: userId }], limit: 100 }),
    connectedApps(db as never, userId, now),
    mandatesEnabled(env) ? query<{ id: string; purpose: string; status: string; expiresAt: string }>(env.DB, `select "id", "purpose", "status", "expiresAt" from "mandate" where "userId" = ?1 order by "createdAt" desc limit 20`, userId) : Promise.resolve(null),
    query<{ used: number; granted: number }>(env.DB, `select "used", "granted" from "passQuota" where "userId" = ?1 and "day" = ?2`, userId, epochOf(now)),
    listAudit(env, { type: "person", target: userId, limit: 10 }),
  ]);
  return {
    user, teams, invitations, sessions: sessions.filter((s) => new Date(s.expiresAt).getTime() > now).sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()) as Session[],
    passkeys: passkeys.map((k) => ({ ...k, usable: passkeyAccepted(env, k.publicKey) })), apps, mandates, quota: quota[0] || null, activity: activity.rows, actors: await actorNames(env, activity.rows),
  };
}
