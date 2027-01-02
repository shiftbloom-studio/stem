// SPDX-License-Identifier: MIT
// Admin gateway: a named Workers entrypoint for the one Worker that shows the operator pages outside stem.
//
// That Worker binds to it with a service binding that names the entrypoint and its app in `props`:
//   "services": [{ "binding": "ADMIN", "service": "stem", "entrypoint": "AdminGateway", "props": { "app": "<ADMIN_APP>" } }]
// and passes, with every call, the access token stem issued to the operator who is signed in there.
//
// The binding alone opens nothing. stem decides on every call, from its own data, whether the person behind the token
// may act as an operator right now (checkOperator in ./operators.ts: listed in OPERATORS, a passkey sign-in from the
// last 15 minutes, read from the live session). Then the call runs on the operator's Admin (./admin.ts), which checks
// the input and writes the audit row itself. The calling Worker never holds a right of its own. See docs/admin-gateway.md.
import { WorkerEntrypoint } from "cloudflare:workers";
import { jwtVerify, createLocalJWKSet, type JSONWebKeySet } from "jose";
import type { Env } from "../env";
import { createAuth, type Exec } from "../auth";
import { propsApp } from "../gateway";
import { createAdmin, type Admin } from "./admin";
import { adminApp, adminAudience, checkOperator, noteEntry, type Operator } from "./operators";
import { mutationLimit } from "./limit";
import { SIGNING_ALGS, verificationKeys } from "../signing";

/** Every Admin method by name. A change counts toward the operator session's limit of changes per minute. */
const METHODS = {
  settings: "read", overview: "read", clients: "read", clientDetail: "read", orgList: "read", orgDetail: "read",
  peopleList: "read", findPeople: "read", personDetail: "read", deletionCounts: "read", resetList: "read", resetDetail: "read",
  createClient: "change", setClientDisabled: "change", updateClientUris: "change", rotateSecret: "change",
  createOrg: "change", addMember: "change", setRole: "change", removeMember: "change", invite: "change", cancelInvitation: "change",
  endAllSessions: "change", endSession: "change", removePasskey: "change", approveReset: "change", denyReset: "change", personExport: "change", deletePerson: "change",
} as const satisfies Record<keyof Admin, "read" | "change">;

export type AdminMethod = keyof Admin;

/**
 * Why a call didn't run:
 * - off: ADMIN_APP or OPERATORS is unset.
 * - wrong_app: the binding doesn't name the app in ADMIN_APP.
 * - sign_in_required: no valid token, its session ended, or it is not a passkey sign-in from the last 15 minutes.
 *   Send the person through sign-in again (prompt=login) and retry with the new token.
 * - not_operator: the person is signed in but not listed in OPERATORS.
 * - unknown_method, rate_limited (with retryAfter in seconds).
 */
export type AdminRefusal = { granted: false; reason: "off" | "wrong_app" | "sign_in_required" | "not_operator" | "unknown_method" | "rate_limited"; retryAfter?: number };
export type AdminAnswer<T> = { granted: true; value: T } | AdminRefusal;

const refuse = (reason: AdminRefusal["reason"], retryAfter?: number): AdminRefusal => ({ granted: false, reason, ...(retryAfter ? { retryAfter } : {}) });
const RAY = /^[A-Za-z0-9-]{1,64}$/;

type Adapter = { findOne<T>(q: { model: string; where: { field: string; value: unknown }[] }): Promise<T | null> };
type Checked = { ok: true; operator: Operator; check: Extract<Awaited<ReturnType<typeof checkOperator>>, { ok: true }> } | { ok: false; reason: "sign_in_required" | "not_operator" | "off" };

/** Who the token speaks for, if it is one stem issued to the admin app for a session that is still an operator's. */
async function operatorOf(env: Env, exec: Exec | undefined, app: string, token: unknown, now: number): Promise<Checked> {
  const no = { ok: false, reason: "sign_in_required" } as const;
  if (typeof token !== "string" || !token || token.length > 8192) return no;
  // Made only here, where its start-up is awaited on the next line. An instance that is made and then left alone
  // still starts up; when the call ends first, that work is cut off and can stall later calls of the isolate.
  const auth = createAuth(env, exec);
  await auth.$context;
  let claims;
  try {
    // Checking a signature must never create a key, so the keys are read as they are (src/signing.ts).
    const jwks = (await verificationKeys(auth, now)) as unknown as JSONWebKeySet;
    claims = (await jwtVerify(token, createLocalJWKSet(jwks), { issuer: new URL(env.STEM_URL).origin, audience: adminAudience(env), algorithms: [...SIGNING_ALGS], typ: "at+jwt" })).payload;
  } catch {
    return no;
  }
  const clientId = claims.azp ?? claims.client_id;
  // A token a person got by signing in: it names the person and the session. A client's own token names neither.
  if (typeof claims.sub !== "string" || typeof claims.sid !== "string" || typeof clientId !== "string" || claims.sub === clientId) return no;
  const db = (await auth.$context).adapter as unknown as Adapter;
  const client = await db.findOne<{ disabled?: boolean | number | null; metadata?: unknown }>({ model: "oauthClient", where: [{ field: "clientId", value: clientId }] });
  if (!client || client.disabled || appOf(client.metadata) !== app) return no;
  // The session as it is now, not as it was when the token was signed: signing out ends the token's use at once.
  const session = await db.findOne<{ id: string; userId: string; createdAt: Date | string; expiresAt: Date | string }>({ model: "session", where: [{ field: "id", value: claims.sid }] });
  if (!session || session.userId !== claims.sub || !(new Date(session.expiresAt).getTime() > now)) return no;
  const user = await db.findOne<{ id: string; email: string; name?: string | null; emailVerified?: boolean | null }>({ model: "user", where: [{ field: "id", value: claims.sub }] });
  if (!user) return no;
  const check = await checkOperator(env, db as never, { user, session }, now);
  if (!check.ok) return { ok: false, reason: check.reason === "needs_passkey" ? "sign_in_required" : check.reason };
  return { ok: true, operator: check.operator, check };
}

function appOf(metadata: unknown): string | null {
  let m = metadata;
  if (typeof m === "string") {
    try { m = JSON.parse(m); } catch { return null; }
  }
  const app = m && typeof m === "object" ? (m as { app?: unknown }).app : null;
  return typeof app === "string" ? app : null;
}

/**
 * One call. `props` are the caller's binding props, `token` the operator's access token for the admin audience,
 * `meta.ray` the cf-ray id of the request the operator made, kept in audit rows.
 */
export async function adminCall(env: Env, exec: Exec | undefined, props: unknown, token: unknown, method: unknown, args: unknown, meta?: { ray?: unknown }, now = Date.now()): Promise<AdminAnswer<unknown>> {
  const app = adminApp(env);
  if (!app) return refuse("off");
  if (propsApp(props) !== app) return refuse("wrong_app");
  const who = await operatorOf(env, exec, app, token, now);
  if (!who.ok) return refuse(who.reason);
  if (typeof method !== "string" || !Object.hasOwn(METHODS, method)) return refuse("unknown_method");
  const name = method as AdminMethod;
  const ray = typeof meta?.ray === "string" && RAY.test(meta.ray) ? meta.ray : undefined;
  await noteEntry(env, who.check, ray);
  if (METHODS[name] === "change") {
    const wait = await mutationLimit(env, who.operator.sessionId, now);
    if (wait) return refuse("rate_limited", wait);
  }
  const admin = createAdmin(env, exec, who.operator, ray) as unknown as Record<AdminMethod, (...a: unknown[]) => unknown>;
  return { granted: true, value: await admin[name](...(Array.isArray(args) ? args.slice(0, 8) : [])) };
}

/** The entrypoint class (exported from src/index.ts as AdminGateway). */
export class AdminGatewayBase extends WorkerEntrypoint<Env> {
  run<M extends AdminMethod>(token: string, method: M, args: Parameters<Admin[M]>, meta?: { ray?: string }): Promise<AdminAnswer<Awaited<ReturnType<Admin[M]>>>> {
    return adminCall(this.env, this.ctx, this.ctx.props, token, method, args, meta) as Promise<AdminAnswer<Awaited<ReturnType<Admin[M]>>>>;
  }
}
