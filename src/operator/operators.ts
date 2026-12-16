// SPDX-License-Identifier: MIT
// Who is an operator. The identity provider decides this itself, from OPERATORS: the dashboard's gate asks here
// (src/suite/operator/gate.ts), and so does the rule for an operator's own passkeys (./passkeys.ts).
import type { Env } from "../env";
import { query } from "../db";
import { strengthClaims } from "../strength";
import { audit } from "./audit";

/** How recent the passkey sign-in must be. The same 15 minutes as Better Auth's session.freshAge in src/auth.ts. */
export const OPERATOR_FRESH_S = 15 * 60;

/** The addresses in OPERATORS, lowercase. */
export const operatorEmails = (env: Env): Set<string> => new Set((env.OPERATORS || "").split(",").map((e) => e.trim().toLowerCase()).filter(Boolean));

/** Only verified accounts count: an unconfirmed account made for an address it doesn't control is nobody. */
export const isOperatorUser = (env: Env, user: { email: string; emailVerified?: boolean | null }) => !!user.emailVerified && operatorEmails(env).has(user.email.trim().toLowerCase());

/** The one app that may act for signed-in operators through the admin gateway (ADMIN_APP), or null when it is off. */
export const adminApp = (env: Env): string | null => {
  const app = (env.ADMIN_APP || "").trim();
  return /^[a-z][a-z0-9-]{1,39}$/.test(app) ? app : null;
};
/** Audience of the access tokens the admin gateway takes (./gateway.ts). Only a client of that app can get one. */
export const adminAudience = (env: Env) => `${env.STEM_URL}/admin`;

/** An operator the rule below accepted for one request. */
export type Operator = { userId: string; email: string; name: string; sessionId: string };

const checked = new WeakSet<Operator>();
/** True only for the object checkOperator returned, so nothing can stand in for it. */
export const isChecked = (o: Operator) => checked.has(o);

export type OperatorCheck =
  | { ok: true; operator: Operator; signedInAtMs: number }
  | { ok: false; reason: "off" | "not_operator" }
  | { ok: false; reason: "needs_passkey"; usedPasskey: boolean };

type Db = Parameters<typeof strengthClaims>[0];
type SignedIn = { user: { id: string; email: string; name?: string | null; emailVerified?: boolean | null }; session: { id: string; createdAt: Date | string } };

/**
 * The rule for acting as an operator, in this order:
 * 1. OPERATORS empty: nobody is one.
 * 2. The account is verified and listed in OPERATORS.
 * 3. The session is a passkey sign-in from the last 15 minutes. The method and the time come from the session's own
 *    row, so a session that ended no longer counts.
 */
export async function checkOperator(env: Env, db: Db, s: SignedIn, now = Date.now()): Promise<OperatorCheck> {
  if (!operatorEmails(env).size) return { ok: false, reason: "off" };
  if (!isOperatorUser(env, s.user)) return { ok: false, reason: "not_operator" };
  const claims = await strengthClaims(db, s.session.id, now);
  const age = Math.floor(now / 1000) - (claims.signed_in_at ?? 0);
  if (claims.auth_method !== "passkey" || age > OPERATOR_FRESH_S) return { ok: false, reason: "needs_passkey", usedPasskey: claims.auth_method === "passkey" };
  const operator: Operator = { userId: s.user.id, email: s.user.email, name: s.user.name || "", sessionId: s.session.id };
  checked.add(operator);
  return { ok: true, operator, signedInAtMs: new Date(s.session.createdAt).getTime() };
}

/** One audit row per fresh passkey sign-in (the session's creation), not per request. `ray` is the request's cf-ray id. */
export async function noteEntry(env: Env, check: Extract<OperatorCheck, { ok: true }>, ray?: string) {
  const { userId } = check.operator;
  const seen = await query<{ id: string }>(env.DB, `select "id" from "auditLog" where "actor" = ?1 and "action" = 'operator.enter' and "at" >= ?2 limit 1`, userId, check.signedInAtMs);
  if (!seen.length) await audit({ env, req: { header: (n) => (n.toLowerCase() === "cf-ray" ? ray : undefined) } }, { actor: userId, action: "operator.enter", targetType: "system", targetId: "-", summary: "Operator signed in to the dashboard" });
}
