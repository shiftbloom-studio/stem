// SPDX-License-Identifier: MIT
// Who may open /operator: the gate (operator account, passkey sign-in from the last 15 minutes) and the form check
// of its pages. Who counts as an operator is stem's own rule (src/operator/operators.ts); the CSRF token and the
// flash message are shared with the account dashboard (src/forms.ts).
import type { Context, MiddlewareHandler } from "hono";
import type { Env } from "../../env";
import { createAuth } from "../../auth";
import { strengthClaims } from "../../strength";
import { safeNext } from "../../util";
import { audit } from "../../operator/audit";
import { operatorEmails, isOperatorUser, OPERATOR_FRESH_S } from "../../operator/operators";
import { checkCsrfFor, OPERATOR_CSRF } from "../../forms";
import { query } from "../../db";
import { stepUpPage, notHerePage } from "./pages";

export type OperatorSession = { userId: string; email: string; name: string; sessionId: string };
export type OperatorApp = { Bindings: Env; Variables: { operator: OperatorSession } };
type C = Context<OperatorApp>;

const page = (body: string, status: number) => new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer" } });

/**
 * Runs before every route under /operator, in this order:
 * 1. OPERATORS empty: 404 for everyone.
 * 2. No session: to the sign-in page, which brings the person back.
 * 3. Not an operator: the ordinary 404 page. Signed-in people learn nothing about the dashboard.
 * 4. Not a passkey sign-in from the last 15 minutes: a 403 page with a button to the step-up sign-in (not a
 *    redirect, so someone who signs in with an email code can't be bounced in a loop). POSTs do nothing.
 */
export const operatorGate: MiddlewareHandler<OperatorApp> = async (c, next) => {
  // The app's own notFound handler (src/index.ts), so the answer is the same bytes and headers as for any unknown path.
  const notHere = () => c.notFound();
  if (!operatorEmails(c.env).size) return notHere();
  const url = new URL(c.req.url);
  const auth = createAuth(c.env, c.executionCtx as never);
  const s = await auth.api.getSession({ headers: c.req.raw.headers }).catch(() => null);
  if (!s) return c.redirect(`/sign-in?prompt=login&next=${encodeURIComponent(c.req.method === "GET" ? safeNext(url.pathname + url.search, "/operator") : "/operator")}`, 302);
  if (!isOperatorUser(c.env, s.user)) return notHere();
  const db = (await auth.$context).adapter;
  const claims = await strengthClaims(db as never, s.session.id);
  const age = Math.floor(Date.now() / 1000) - (claims.signed_in_at ?? 0);
  if (claims.auth_method !== "passkey" || age > OPERATOR_FRESH_S) {
    const pk = await db.findOne<{ id: string }>({ model: "passkey", where: [{ field: "userId", value: s.user.id }] });
    const back = c.req.method === "GET" ? safeNext(url.pathname + url.search, "/operator") : "/operator";
    return page(stepUpPage(c.env, { hasPasskey: !!pk, next: back, usedPasskey: claims.auth_method === "passkey" }), 403);
  }
  c.set("operator", { userId: s.user.id, email: s.user.email, name: s.user.name, sessionId: s.session.id });
  await enterOnce(c, new Date(s.session.createdAt).getTime());
  await next();
  c.header("cache-control", "no-store");
  c.header("referrer-policy", "no-referrer");
};

/** One audit row per fresh passkey sign-in (the session's creation), not per request. */
async function enterOnce(c: C, signedInAtMs: number) {
  const { userId } = c.get("operator");
  const seen = await query<{ id: string }>(c.env.DB, `select "id" from "auditLog" where "actor" = ?1 and "action" = 'operator.enter' and "at" >= ?2 limit 1`, userId, signedInAtMs);
  if (!seen.length) await audit(c, { actor: userId, action: "operator.enter", targetType: "system", targetId: "-", summary: "Operator signed in to the dashboard" });
}

// ---------- form check ----------

export const checkCsrf = (c: C) => checkCsrfFor(c, c.get("operator").sessionId, OPERATOR_CSRF);

/** The answer to a POST that failed the check. */
export const csrfRejected = (env: Env) => page(notHerePage(env, "Request refused", "That form didn't come from this page. Go back to the dashboard and try again.", "forbidden"), 403);
