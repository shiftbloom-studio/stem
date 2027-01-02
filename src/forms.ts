// SPDX-License-Identifier: MIT
// What the server-rendered forms of both dashboards share: the CSRF check for every POST, and the flash message
// that survives a redirect.
import type { Context } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { Env } from "./env";
import { timingSafeEqual } from "./util";

// ---------- CSRF ----------

// base64 only ever has "=" as padding at the end, so dropping every "=" drops exactly the padding.
const b64u = (b: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");

export const hmac = async (key: ArrayBuffer | Uint8Array, data: string) =>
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
