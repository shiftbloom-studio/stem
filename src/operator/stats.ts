// SPDX-License-Identifier: MIT
// Daily totals for the operator overview, written by the cron before it deletes what they are counted from.
// Counts only, no personal data. Rows are deleted after DAILY_STAT_DAYS (src/cleanup.ts).
import type { Env } from "../env";
import { query } from "../db";
import { epochOf } from "../passes/issuer";

const DAY_MS = 24 * 3600 * 1000;

/** Yesterday's passes (their counters are deleted two days later), and a snapshot of the rest for today. Safe to run twice. */
export async function writeDailyStats(env: Env, now = Date.now()): Promise<Record<string, number>> {
  const today = epochOf(now);
  const yesterday = epochOf(now - DAY_MS);
  const iso = new Date(now).toISOString();
  const one = async (sql: string, ...p: (string | number)[]) => Number((await query<{ n: number }>(env.DB, sql, ...p))[0]?.n || 0);
  const stats: [string, string, number][] = [
    [yesterday, "passes_issued", await one(`select coalesce(sum("used"), 0) as n from "passQuota" where "day" = ?1`, yesterday)],
    [today, "accounts", await one(`select count(*) as n from "user"`)],
    [today, "organizations", await one(`select count(*) as n from "organization"`)],
    [today, "clients", await one(`select count(*) as n from "oauthClient"`)],
    [today, "sessions_live", await one(`select count(*) as n from "session" where "expiresAt" > ?1`, iso)],
    [today, "mandates_active", await one(`select count(*) as n from "mandate" where "status" = 'active' and "expiresAt" > ?1`, iso)],
  ];
  for (const [day, metric, value] of stats) {
    await query(env.DB, `insert into "dailyStat" ("day", "metric", "value") values (?1, ?2, ?3) on conflict ("day", "metric") do update set "value" = excluded."value"`, day, metric, value);
  }
  return Object.fromEntries(stats.map(([, m, v]) => [m, v]));
}
