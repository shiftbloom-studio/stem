// SPDX-License-Identifier: MIT
// The account dashboard at /account: Overview, Security, Teams, Secrets, Apps, Agents, Your data. Each area has its own
// address and is rendered on the server, so reading works without JavaScript; changes are made by /assets/app.js
// (passkeys, sessions, teams, apps, secrets, the name) or by plain forms (agents). Every page is signed-in only, never
// cached, and sends no referrer. Every POST passes the form check in src/operator/gate.ts with its own context.
import { Hono } from "hono";
import { APIError } from "better-auth/api";
import { createAuth } from "../auth";
import { isOperatorUser } from "../operator/gate";
import { connectedApps, listTeams } from "../account";
import { overviewPage } from "../ui/account/overview";
import { securityPage } from "../ui/account/security";
import { teamsPage } from "../ui/account/teams";
import { secretsPage } from "../ui/account/secrets";
import { appsPage } from "../ui/account/apps";
import { dataPage } from "../ui/account/data";
import { baseOf, database, html, type AccountApp, type C, type Db } from "./common";
import { agentRoutes, agentSummary, type Sender } from "./agents-routes";

/** The area's address for the sign-in page to come back to. */
const comeBack = (c: C) => `/sign-in?next=${encodeURIComponent(new URL(c.req.url).pathname)}`;

/** `send` is how the agents area reaches the mandate endpoints; only tests change it. */
export function accountRoutes(send?: Sender) {
  const app = new Hono<AccountApp>();

  // Before everything: a signed-in person, or the sign-in page. Pages are never kept and send no referrer.
  app.use("*", async (c, next) => {
    const s = await createAuth(c.env, c.executionCtx as never).api.getSession({ headers: c.req.raw.headers }).catch((e) => {
      // A missing or broken session is "signed out". Anything else is an outage and must not look like that.
      if (e instanceof APIError && e.statusCode < 500) return null;
      throw e;
    });
    if (!s) return c.redirect(comeBack(c), 302);
    c.set("me", { userId: s.user.id, email: s.user.email, name: s.user.name || "", sessionId: s.session.id, operator: isOperatorUser(c.env, s.user) });
    await next();
    c.header("cache-control", "no-store");
    c.header("referrer-policy", "no-referrer");
  });

  const uid = (c: C) => c.get("me").userId;

  // ---------- overview ----------
  app.get("/", async (c) => {
    const base = await baseOf(c);
    const db = await database(c);
    const [passkeys, teams, apps, agents] = await Promise.all([
      db.findMany<{ id: string }>({ model: "passkey", where: [{ field: "userId", value: uid(c) }], limit: 100 }),
      listTeams(db as never, uid(c)),
      connectedApps(db as never, uid(c)),
      base.ui.mandates ? agentSummary(c, send) : Promise.resolve(null),
    ]);
    return html(c, overviewPage(base, { operator: c.get("me").operator, counts: { passkeys: passkeys.length, teams: teams.length, apps: apps.length, agents: agents ? agents.active : null }, needs: agents ? agents.needs : [] }));
  });

  // ---------- security ----------
  app.get("/security", async (c) => {
    const base = await baseOf(c);
    const auth = createAuth(c.env, c.executionCtx as never);
    const ctx = await auth.$context;
    const [keys, rows] = await Promise.all([
      (ctx.adapter as unknown as Db).findMany<{ id: string; name?: string | null; createdAt: Date; backedUp?: boolean | number | null; credentialID: string }>({ model: "passkey", where: [{ field: "userId", value: uid(c) }], limit: 100 }),
      ctx.internalAdapter.listSessions(uid(c), { onlyActiveSessions: true }),
    ]);
    const now = Date.now();
    const sessions = rows
      .filter((s) => new Date(s.expiresAt).getTime() > now)
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())
      .map((s) => ({ id: s.id, token: s.token, userAgent: s.userAgent || null, ipAddress: s.ipAddress || null, createdAt: s.createdAt, current: s.id === c.get("me").sessionId }));
    const passkeys = keys
      .sort((a, b) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime())
      .map((p) => ({ id: p.id, name: p.name || null, createdAt: p.createdAt, backedUp: !!p.backedUp, credentialID: p.credentialID }));
    return html(c, securityPage(base, { passkeys, sessions }));
  });

  // ---------- teams ----------
  app.get("/teams", async (c) => html(c, teamsPage(await baseOf(c), { teams: await listTeams((await database(c)) as never, uid(c)) })));

  // ---------- secrets ----------
  app.get("/secrets", async (c) => {
    const base = await baseOf(c);
    if (!base.ui.secrets) return c.notFound();
    return html(c, secretsPage(base));
  });

  // ---------- apps ----------
  app.get("/apps", async (c) => html(c, appsPage(await baseOf(c), { apps: await connectedApps((await database(c)) as never, uid(c)) })));

  // ---------- agents ----------
  app.route("/agents", agentRoutes(send));

  // ---------- your data ----------
  app.get("/data", async (c) => html(c, dataPage(await baseOf(c))));

  return app;
}
