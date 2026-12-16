// SPDX-License-Identifier: MIT
// The operator audit log: who changed what on a stem deployment. One row per mutation, written after it
// succeeded. Actors and targets are ids; no IP address, email address, name or secret ever goes in a row.
// Rows are deleted after AUDIT_DAYS (src/cleanup.ts) and shown to the person they are about (src/account.ts).
import type { Env } from "../env";
import { query } from "../db";

export const TARGET_TYPES = ["client", "org", "person", "key", "system", "mandate", "flag"] as const;
export type TargetType = (typeof TARGET_TYPES)[number];

/** The actor is a user id, or "token" (OPERATOR_TOKEN), "cron" or "system". */
export type AuditEntry = { actor: string; action: string; targetType: TargetType; targetId: string; summary: string; detail?: Record<string, unknown> };
export type AuditRow = { id: string; at: number; actor: string; action: string; targetType: string; targetId: string; summary: string; requestId: string | null; detail: Record<string, unknown> | null };

/** What audit() needs from a request: the bindings, and the cf-ray header that links to Cloudflare's logs. */
type Ctx = { env: Env; req: { header(name: string): string | undefined } };

/** Free text from callers (an app name, say) may hold an address. Rows never keep one. The lengths are an address's own limits, and keep the match linear. */
const EMAIL = /[^\s@<>"',;:()]{1,64}@[^\s@<>"',;:()]{1,255}/g;
export const maskEmails = (s: string) => s.replace(EMAIL, "[email]");

/** Writes one row. Call it after the change succeeded, inside the same request. */
export async function audit(c: Ctx, e: AuditEntry, now = Date.now()): Promise<string> {
  const id = crypto.randomUUID();
  const ray = c.req.header("cf-ray");
  await query(
    c.env.DB,
    `insert into "auditLog" ("id", "at", "actor", "action", "targetType", "targetId", "summary", "requestId", "detail") values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`,
    id, now, e.actor.slice(0, 80), e.action.slice(0, 60), e.targetType, maskEmails(e.targetId).slice(0, 200) || "-", maskEmails(e.summary).slice(0, 300), ray ? ray.slice(0, 64) : null, e.detail ? maskEmails(JSON.stringify(e.detail)) : null,
  );
  return id;
}

export type AuditFilter = {
  action?: string;
  type?: string;
  actor?: string;
  target?: string;
  /** UTC dates, YYYY-MM-DD, both inclusive. */
  from?: string;
  to?: string;
  /** Cursor from a previous page: `<at>_<id>`. */
  before?: string;
  limit?: number;
};

const DAY = /^\d{4}-\d{2}-\d{2}$/;
const CURSOR = /^(\d{1,15})_([0-9a-f-]{36})$/i;
const dayStart = (d: string) => Date.parse(`${d}T00:00:00Z`);

const validDay = (d: string) => DAY.test(d) && !Number.isNaN(dayStart(d));

/** Why a filter can't be used, or null. Dates are YYYY-MM-DD, the cursor is one a previous page returned. */
export function auditFilterError(f: AuditFilter): string | null {
  if (f.from && !validDay(f.from)) return "from must be a date, YYYY-MM-DD";
  if (f.to && !validDay(f.to)) return "to must be a date, YYYY-MM-DD";
  if (f.before && !CURSOR.test(f.before)) return "before must be a cursor from a previous page";
  return null;
}

/** Newest first. `next` is the cursor for the following page, or null at the end. A bad filter matches nothing. */
export async function listAudit(env: Env, f: AuditFilter = {}): Promise<{ rows: AuditRow[]; next: string | null }> {
  if (auditFilterError(f)) return { rows: [], next: null };
  const where: string[] = [];
  const p: (string | number | null)[] = [];
  const add = (sql: string, v: string | number) => { p.push(v); where.push(sql.replace("?", `?${p.length}`)); };
  if (f.action) add(`"action" = ?`, f.action);
  if (f.type) add(`"targetType" = ?`, f.type);
  if (f.actor) add(`"actor" = ?`, f.actor);
  if (f.target) add(`"targetId" = ?`, f.target);
  if (f.from) add(`"at" >= ?`, dayStart(f.from));
  if (f.to) add(`"at" < ?`, dayStart(f.to) + 86_400_000);
  if (f.before) {
    const m = CURSOR.exec(f.before)!;
    p.push(Number(m[1]), m[2]);
    where.push(`("at" < ?${p.length - 1} or ("at" = ?${p.length - 1} and "id" < ?${p.length}))`);
  }
  const limit = Math.min(Math.max(Math.trunc(f.limit || 50), 1), 200);
  const rows = await query<Omit<AuditRow, "detail"> & { detail: string | null }>(
    env.DB,
    `select "id", "at", "actor", "action", "targetType", "targetId", "summary", "requestId", "detail" from "auditLog"${where.length ? ` where ${where.join(" and ")}` : ""} order by "at" desc, "id" desc limit ${limit + 1}`,
    ...p,
  );
  const page = rows.slice(0, limit).map((r) => ({ ...r, detail: parse(r.detail) }));
  const last = page.at(-1);
  return { rows: page, next: rows.length > limit && last ? `${last.at}_${last.id}` : null };
}

const parse = (s: string | null) => {
  if (!s) return null;
  try { return JSON.parse(s) as Record<string, unknown>; } catch { return null; }
};

/** For the person's own data export: what operators did on their account, and what they did as an operator. */
export async function operatorActions(env: Env, userId: string) {
  const rows = await query<{ at: number; actor: string; action: string; targetType: string; summary: string }>(
    env.DB,
    `select "at", "actor", "action", "targetType", "summary" from "auditLog" where "actor" = ?1 or ("targetType" = 'person' and "targetId" = ?1) order by "at" desc limit 1000`,
    userId,
  );
  return rows.map((r) => ({ at: new Date(r.at).toISOString(), action: r.action, target_type: r.targetType, summary: r.summary, role: r.actor === userId ? "actor" : "target" }));
}
