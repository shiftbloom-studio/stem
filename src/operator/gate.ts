// SPDX-License-Identifier: MIT
// Who may open /operator, and the protections every page there shares: the gate (operator account, passkey
// sign-in from the last 15 minutes), the CSRF check for forms, and the flash message that survives a redirect.
import type { Context, MiddlewareHandler } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { Env } from "../env";
import { createAuth } from "../auth";
import { strengthClaims } from "../strength";
import { safeNext, timingSafeEqual } from "../util";
import { audit } from "./audit";
import { query } from "../db";
import { stepUpPage, notHerePage } from "./pages";

/** How recent the passkey sign-in must be. The same 15 minutes as Better Auth's session.freshAge in src/auth.ts. */
export const OPERATOR_FRESH_S = 15 * 60;

export type OperatorSession = { userId: string; email: string; name: string; sessionId: string };
export type OperatorApp = { Bindings: Env; Variables: { operator: OperatorSession } };
type C = Context<OperatorApp>;

/** The addresses in OPERATORS, lowercase. */
export const operatorEmails = (env: Env): Set<string> => new Set((env.OPERATORS || "").split(",").map((e) => e.trim().toLowerCase()).filter(Boolean));

/** Only verified accounts count: an unconfirmed account made for an address it doesn't control is nobody. */
export const isOperatorUser = (env: Env, user: { email: string; emailVerified?: boolean | null }) => !!user.emailVerified && operatorEmails(env).has(user.email.trim().toLowerCase());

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

// ---------- CSRF ----------

// base64 only ever has "=" as padding at the end, so dropping every "=" drops exactly the padding.
const b64u = (b: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");

const hmac = async (key: ArrayBuffer | Uint8Array, data: string) =>
  crypto.subtle.sign("HMAC", await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]), new TextEncoder().encode(data));

/** The two CSRF contexts: a token made for one dashboard is worthless on the other. */
export const OPERATOR_CSRF = "stem-operator-csrf-v1";
export const ACCOUNT_CSRF = "stem-account-csrf-v1";

/** The hidden `_csrf` value of every form: an HMAC bound to the session, under a key derived from the auth secret. Stateless; changes with each sign-in. */
export async function csrfToken(env: Env, sessionId: string, context: string = OPERATOR_CSRF): Promise<string> {
  const key = await hmac(new TextEncoder().encode(env.BETTER_AUTH_SECRET), context);
  return b64u(await hmac(key, sessionId));
}

/**
 * For every POST. Better Auth guards /api/auth/*, not these forms, so three checks here:
 * Origin (or Referer) is stem's own origin, Sec-Fetch-Site (when sent) is same-origin or none, and `_csrf` is the session's token.
 */
type FormRequest = { env: Env; req: { header(name: string): string | undefined; parseBody(): Promise<Record<string, unknown>> } };
export async function checkCsrfFor(c: FormRequest, sessionId: string, context: string): Promise<boolean> {
  const own = new URL(c.env.STEM_URL).origin;
  const origin = c.req.header("origin");
  let from: string | null = origin ?? null;
  if (from === null) { try { from = new URL(c.req.header("referer") || "").origin; } catch { from = null; } }
  if (from !== own) return false;
  const site = c.req.header("sec-fetch-site");
  if (site && site !== "same-origin" && site !== "none") return false;
  const form = await c.req.parseBody().catch(() => ({}) as Record<string, unknown>);
  const sent = form["_csrf"];
  return typeof sent === "string" && timingSafeEqual(sent, await csrfToken(c.env, sessionId, context));
}

export const checkCsrf = (c: C) => checkCsrfFor(c, c.get("operator").sessionId, OPERATOR_CSRF);

/** The answer to a POST that failed the check. */
export const csrfRejected = (env: Env) => page(notHerePage(env, "Request refused", "That form didn't come from this page. Go back to the dashboard and try again.", "forbidden"), 403);

// ---------- flash ----------

export type FlashKind = "ok" | "err" | "info";
const FLASH = "__Host-stem.flash";
const KINDS = new Set<string>(["ok", "err", "info"]);

/** A message for the next page, in a __Host- cookie (no Domain, so no sibling subdomain can set it) that lives a minute. Never put ids or addresses in it. */
export function setFlash(c: Context, kind: FlashKind, text: string) {
  setCookie(c, FLASH, `${kind}:${text.slice(0, 200)}`, { path: "/", maxAge: 60, secure: true, httpOnly: true, sameSite: "Lax" });
}

/** Reads the flash message and clears it. */
export function takeFlash(c: Context): { kind: FlashKind; text: string } | null {
  const raw = getCookie(c, FLASH);
  if (!raw) return null;
  deleteCookie(c, FLASH, { path: "/", secure: true });
  const i = raw.indexOf(":");
  const kind = raw.slice(0, i);
  return i > 0 && KINDS.has(kind) ? { kind: kind as FlashKind, text: raw.slice(i + 1, i + 201) } : null;
}
