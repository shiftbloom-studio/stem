// SPDX-License-Identifier: MIT
// The suite's areas of the account dashboard: Teams and Secrets. They sit behind the dashboard's own sign-in check
// (src/dashboard/routes.ts) and use its frame.
import type { Hono } from "hono";
import { listTeams } from "../account";
import { baseOf, database, html, type AccountApp } from "../dashboard/common";
import { teamsPage } from "./ui/account/teams";
import { secretsPage } from "./ui/account/secrets";

export function accountAreas(app: Hono<AccountApp>) {
  // ---------- teams ----------
  app.get("/teams", async (c) => html(c, teamsPage(await baseOf(c), { teams: await listTeams((await database(c)) as never, c.get("me").userId) })));

  // ---------- secrets ----------
  app.get("/secrets", async (c) => {
    const base = await baseOf(c);
    if (!base.ui.secrets) return c.notFound();
    return html(c, secretsPage(base));
  });
}
