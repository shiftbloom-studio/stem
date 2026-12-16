// SPDX-License-Identifier: MIT
// Feature flags per app: one on/off value per app and key, kept in the "appFlag" table.
// Operators change them on /operator/flags (./operator/routes.ts); an app reads its own through the
// AppGateway's flags() (src/gateway.ts, through src/extensions.ts). A flag is one value for the whole app, not per person or team.
// An app decides what a missing flag means, so removing a flag hands the choice back to the app.
import type { Env } from "../env";
import { query } from "../db";

export const FLAG_APP = /^[a-z][a-z0-9-]{1,39}$/;
export const FLAG_KEY = /^[a-z][a-z0-9-]{1,39}$/;
export const FLAG_DESCRIPTION_MAX = 200;
/** Flags one app may have. Keeps the page and the read small. */
export const FLAGS_PER_APP = 50;

export type Flag = { app: string; key: string; enabled: boolean; description: string; createdAt: number; updatedAt: number };
type Row = Omit<Flag, "enabled"> & { enabled: number };

const flag = (r: Row): Flag => ({ ...r, enabled: !!r.enabled });

/** Every flag, by app and key. */
export async function listFlags(env: Env): Promise<Flag[]> {
  return (await query<Row>(env.DB, `select * from "appFlag" order by "app", "key"`)).map(flag);
}

export async function getFlag(env: Env, app: string, key: string): Promise<Flag | null> {
  const [r] = await query<Row>(env.DB, `select * from "appFlag" where "app" = ?1 and "key" = ?2`, app, key);
  return r ? flag(r) : null;
}

/** What an app reads: its flags as key -> on/off. */
export async function flagsOf(env: Env, app: string): Promise<Record<string, boolean>> {
  const out: Record<string, boolean> = {};
  for (const r of await query<{ key: string; enabled: number }>(env.DB, `select "key", "enabled" from "appFlag" where "app" = ?1`, app)) out[r.key] = !!r.enabled;
  return out;
}

/** Adds a flag. False when the app already has one with this key. */
export async function addFlag(env: Env, f: { app: string; key: string; enabled: boolean; description: string }, now = Date.now()): Promise<boolean> {
  const added = await query<{ key: string }>(
    env.DB,
    `insert into "appFlag" ("app", "key", "enabled", "description", "createdAt", "updatedAt") values (?1, ?2, ?3, ?4, ?5, ?5) on conflict ("app", "key") do nothing returning "key"`,
    f.app, f.key, f.enabled ? 1 : 0, f.description, now,
  );
  return added.length > 0;
}

export async function countFlags(env: Env, app: string): Promise<number> {
  const [r] = await query<{ n: number }>(env.DB, `select count(*) as n from "appFlag" where "app" = ?1`, app);
  return Number(r?.n || 0);
}

/** Switches a flag. False when it doesn't exist. */
export async function setFlag(env: Env, app: string, key: string, enabled: boolean, now = Date.now()): Promise<boolean> {
  const done = await query<{ key: string }>(env.DB, `update "appFlag" set "enabled" = ?3, "updatedAt" = ?4 where "app" = ?1 and "key" = ?2 returning "key"`, app, key, enabled ? 1 : 0, now);
  return done.length > 0;
}

/** Removes a flag. False when it doesn't exist. */
export async function removeFlag(env: Env, app: string, key: string): Promise<boolean> {
  return (await query<{ key: string }>(env.DB, `delete from "appFlag" where "app" = ?1 and "key" = ?2 returning "key"`, app, key)).length > 0;
}
