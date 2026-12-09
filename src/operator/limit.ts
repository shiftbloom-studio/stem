// SPDX-License-Identifier: MIT
// A per-session limit for the dashboard's POSTs, on top of the per-IP API_RL. Better Auth's rateLimit table is
// reused (these aren't Better Auth routes, so its own limiter can't see them): one row per session, a fixed window.
import type { Env } from "../env";
import { query } from "../db";

export const MUTATIONS_PER_MINUTE = 60;
const WINDOW_MS = 60_000;

/** Counts one mutation for the session. Returns how many seconds to wait when the session is over its limit, else 0. */
export async function mutationLimit(env: Env, sessionId: string, now = Date.now(), scope = "op"): Promise<number> {
  const key = `${scope}:${sessionId}`;
  const [row] = await query<{ count: number; lastRequest: number }>(
    env.DB,
    `insert into "rateLimit" ("id", "key", "count", "lastRequest") values (?1, ?2, 1, ?3)
     on conflict("key") do update set
       "count" = case when ?3 - "lastRequest" >= ?4 then 1 else "count" + 1 end,
       "lastRequest" = case when ?3 - "lastRequest" >= ?4 then ?3 else "lastRequest" end
     returning "count", "lastRequest"`,
    crypto.randomUUID(),
    key,
    now,
    WINDOW_MS,
  );
  if (!row || Number(row.count) <= MUTATIONS_PER_MINUTE) return 0;
  return Math.max(1, Math.ceil((Number(row.lastRequest) + WINDOW_MS - now) / 1000));
}
