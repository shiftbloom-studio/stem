// SPDX-License-Identifier: MIT
// What the pages of the account dashboard share: the signed-in person, the common page parts, the database.
import type { Context } from "hono";
import type { Env } from "../env";
import { createAuth } from "../auth";
import { csrfToken, ACCOUNT_CSRF, takeFlash } from "../operator/gate";
import type { Base } from "../ui/account/shell";
import { uiOf } from "./ui";

export type Me = { userId: string; email: string; name: string; sessionId: string; operator: boolean };
export type AccountApp = { Bindings: Env; Variables: { me: Me } };
export type C = Context<AccountApp>;

// Better Auth's adapter, as far as the dashboard uses it.
export type Db = {
  findMany<T>(q: { model: string; where?: { field: string; value: unknown }[]; limit?: number }): Promise<T[]>;
};

export const html = (c: C, body: string, status: 200 | 400 | 404 | 422 = 200) => c.html(body, status);

/** The common parts of every page of the dashboard. */
export async function baseOf(c: C): Promise<Base> {
  const me = c.get("me");
  return { ui: uiOf(c.env), email: me.email, name: me.name, csrf: await csrfToken(c.env, me.sessionId, ACCOUNT_CSRF), flash: takeFlash(c) };
}

export const database = async (c: C) => (await createAuth(c.env, c.executionCtx as never).$context).adapter as unknown as Db;
