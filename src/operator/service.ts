// SPDX-License-Identifier: MIT
// What the operator dashboard (and the operator API) change: clients, teams, memberships, and the people stem holds.
// One function per action, so a page and an API route do the same thing. Nothing here writes the audit log or
// answers a request: the caller does that, after the change went through.
import type { Env } from "../env";
import { adminApp, adminAudience } from "./operators";
import { createAuth, directoryAudience, resourceList, SCOPES, DIRECTORY_SCOPE, OPERATOR_HEADER, type Auth } from "../auth";
import { isSealedApp, sealedScopes } from "../sealed";
import { connectedApps, exportData, removeApp, setPrimaryTeam } from "../account";
import { extensionExport } from "../extensions";
import { exportMandates, mandateObject } from "../mandates/plugin";
import { operatorActions } from "./audit";
import { exportResets } from "../recovery/reset";
import { query } from "../db";

export const APP_ID = /^[a-z][a-z0-9-]{1,39}$/;
export const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;
export const EMAIL = /^[^\s@<>]{1,64}@[^\s@<>]{1,190}\.[^\s@<>]{2,}$/;
const DAY_MS = 24 * 3600 * 1000;

type Where = { field: string; value: unknown; operator?: "in" | "lt" | "gt" }[];
export type Adapter = {
  findOne<T>(q: { model: string; where: Where }): Promise<T | null>;
  findMany<T>(q: { model: string; where?: Where; limit?: number; offset?: number; sortBy?: { field: string; direction: "asc" | "desc" } }): Promise<T[]>;
  create<D extends Record<string, unknown>, T>(q: { model: string; data: D }): Promise<T>;
  update<T>(q: { model: string; where: Where; update: Record<string, unknown> }): Promise<T | null>;
  updateMany(q: { model: string; where: Where; update: Record<string, unknown> }): Promise<unknown>;
  delete(q: { model: string; where: Where }): Promise<unknown>;
  deleteMany(q: { model: string; where: Where }): Promise<unknown>;
  count(q: { model: string; where?: Where }): Promise<number>;
};
type Internal = {
  findUserByEmail(email: string): Promise<{ user: User } | null>;
  createUser(data: Record<string, unknown>, ctx?: unknown): Promise<unknown>;
  listSessions(userId: string, o?: { onlyActiveSessions?: boolean }): Promise<Session[]>;
  deleteSession(token: string): Promise<void>;
  deleteSessions(userId: string): Promise<void>;
  deleteUser(userId: string): Promise<void>;
};

export type User = { id: string; email: string; name: string; emailVerified: boolean; createdAt: Date };
export type Session = { id: string; token: string; userId: string; createdAt: Date; expiresAt: Date; userAgent?: string | null; ipAddress?: string | null; authMethod?: string | null; passkeySynced?: boolean | number | null };
export type Org = { id: string; name: string; slug: string; logo?: string | null; metadata?: unknown; app?: string | null; createdAt: Date };
export type Member = { id: string; organizationId: string; userId: string; role: string; isPrimary?: boolean | number | null; createdAt: Date };
export type Invitation = { id: string; organizationId: string; email: string; role: string | null; status: string; expiresAt: Date; createdAt: Date; inviterId: string; redirectTo?: string | null };

export const handles = async (auth: Auth) => {
  const ctx = await auth.$context;
  return { db: ctx.adapter as unknown as Adapter, ia: ctx.internalAdapter as unknown as Internal };
};

/** Client changes go through Better Auth's admin endpoints with the operator token, which only stem's server code holds. */
export const clientMutationsEnabled = (env: Env) => !!env.OPERATOR_TOKEN && env.OPERATOR_TOKEN.length >= 32;
const adminHeaders = (env: Env) => new Headers({ [OPERATOR_HEADER]: env.OPERATOR_TOKEN! });

export const asJson = (v: unknown): Record<string, unknown> => {
  if (!v) return {};
  if (typeof v === "string") { try { return JSON.parse(v); } catch { return {}; } }
  return typeof v === "object" ? (v as Record<string, unknown>) : {};
};

// ---------- people (shared) ----------

export async function findOrCreateUser(ia: Pick<Internal, "findUserByEmail" | "createUser">, email: string, name = ""): Promise<User> {
  const found = await ia.findUserByEmail(email.toLowerCase());
  if (found) return found.user;
  return (await ia.createUser({ email: email.toLowerCase(), name, emailVerified: false }, { method: "admin" })) as unknown as User;
}

/** True when this person is the only owner left in the team. */
export async function lastOwner(db: Adapter, orgId: string, userId: string) {
  const owners = await db.findMany<Member>({ model: "member", where: [{ field: "organizationId", value: orgId }, { field: "role", value: "owner" }], limit: 2 });
  return owners.length === 1 && owners[0].userId === userId;
}

// ---------- clients ----------

export type ClientInput = { app?: string; name?: string; redirect_uris?: string[]; post_logout_redirect_uris?: string[]; resources?: string[]; uri?: string; logo_uri?: string; skip_consent?: boolean; admin?: boolean };
export type ServiceError = { ok: false; error: string; detail?: string };

/** Registers a confidential web client for an app. The secret is in the result, once. */
export async function createClient(env: Env, auth: Auth, b: ClientInput): Promise<{ ok: true; client: Record<string, unknown> } | ServiceError> {
  if (!b.app || !APP_ID.test(b.app)) return { ok: false, error: "invalid_app", detail: "app: lowercase letters, digits and dashes" };
  if (!b.name || !Array.isArray(b.redirect_uris) || !b.redirect_uris.length) return { ok: false, error: "invalid_request", detail: "name and redirect_uris are required" };
  const known = new Set(resourceList(env));
  // The admin audience is never one of the plain resources: only `admin` below links it, and only for one app.
  known.delete(adminAudience(env));
  const admin = b.admin === true;
  if (admin && b.app !== adminApp(env)) return { ok: false, error: "invalid_target", detail: "admin: only for the app named in the ADMIN_APP variable" };
  const resources = (b.resources || []).filter((r) => known.has(r));
  if ((b.resources || []).length !== resources.length) return { ok: false, error: "invalid_target", detail: "every resource must be listed in the RESOURCES variable" };
  // Sealed apps (src/sealed.ts): their own sub per person, no email scope, and opaque access tokens only.
  // Signed access tokens and client-credentials tokens would carry stem's shared user id or reach the directory.
  const sealed = isSealedApp(env, b.app);
  if (sealed && (resources.length || admin)) return { ok: false, error: "invalid_target", detail: "sealed apps get opaque access tokens; read the person from /oauth2/userinfo" };
  const sealedClient = sealed
    ? { subject_type: "pairwise" as const, scope: sealedScopes(SCOPES).join(" "), grant_types: ["authorization_code", "refresh_token"], client_credentials_scopes: undefined, resources: undefined }
    : null;
  const created = await auth.api.adminCreateOAuthClient({
    headers: adminHeaders(env),
    body: {
      client_name: b.name,
      client_uri: b.uri,
      logo_uri: b.logo_uri,
      redirect_uris: b.redirect_uris,
      post_logout_redirect_uris: b.post_logout_redirect_uris?.length ? b.post_logout_redirect_uris : undefined,
      token_endpoint_auth_method: "client_secret_basic",
      grant_types: ["authorization_code", "refresh_token", "client_credentials"],
      response_types: ["code"],
      scope: SCOPES.join(" "),
      client_credentials_scopes: [DIRECTORY_SCOPE],
      resources: [...resources, directoryAudience(env), ...(admin ? [adminAudience(env)] : [])],
      skip_consent: b.skip_consent === true,
      enable_end_session: true,
      require_pkce: true,
      metadata: { app: b.app },
      ...(sealedClient || {}),
    },
  });
  return { ok: true, client: { ...(created as unknown as Record<string, unknown>), _sealed: sealed, _resources: resources.length, _admin: admin } };
}

/** Switches a client off or on. A disabled client can't start sign-ins or get tokens, and its app loses the directory API. */
export async function setClientDisabled(env: Env, auth: Auth, clientId: string, disabled: boolean) {
  await auth.api.adminUpdateOAuthClient({ headers: adminHeaders(env), body: { client_id: clientId, update: { disabled } } });
}

export async function updateClientUris(env: Env, auth: Auth, clientId: string, redirect: string[], logout: string[]) {
  await auth.api.adminUpdateOAuthClient({ headers: adminHeaders(env), body: { client_id: clientId, update: { redirect_uris: redirect, ...(logout.length ? { post_logout_redirect_uris: logout } : {}) } } });
}

/** A new secret. The old one stops working at once. */
export async function rotateSecret(env: Env, auth: Auth, clientId: string): Promise<string> {
  const r = (await auth.api.rotateClientSecret({ headers: adminHeaders(env), body: { client_id: clientId } })) as { client_secret?: string };
  if (!r.client_secret) throw new Error("rotate returned no secret");
  return r.client_secret;
}

/** One URI per line, absolute https (Better Auth refuses http for web clients, even on localhost), at most 20, no duplicates. */
export function parseUris(raw: string, { required }: { required: boolean }): { uris: string[]; error?: string } {
  const lines = raw.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (!lines.length) return required ? { uris: [], error: "Add at least one address." } : { uris: [] };
  if (lines.length > 20) return { uris: [], error: "At most 20 addresses." };
  const out: string[] = [];
  for (const l of lines) {
    let u: URL;
    try { u = new URL(l); } catch { return { uris: [], error: `"${l.slice(0, 60)}" isn't a full address. Start with https://.` }; }
    if (u.protocol !== "https:") return { uris: [], error: `"${l.slice(0, 60)}" must start with https://.` };
    if (u.hash) return { uris: [], error: `"${l.slice(0, 60)}" has a # fragment, which isn't allowed.` };
    if (!out.includes(l)) out.push(l);
  }
  return { uris: out };
}

// ---------- teams ----------

export type OrgInput = { app?: string; stem_wide?: boolean; name?: string; slug?: string; owner_email?: string; owner_primary?: boolean; metadata?: Record<string, unknown> };

/** Creates a team for an app (or a stem-wide one), optionally with a first owner. An account is made for an unknown owner address. */
export async function createOrg(auth: Auth, b: OrgInput): Promise<{ ok: true; org: Org; owner: User | null } | ServiceError & { status: 400 | 409 }> {
  if (b.stem_wide === true ? b.app !== undefined : !b.app || !APP_ID.test(b.app)) return { ok: false, status: 400, error: "invalid_app", detail: "either an app, or stem_wide: true without one" };
  if (!b.name || b.name.length > 120 || !b.slug || !SLUG.test(b.slug)) return { ok: false, status: 400, error: "invalid_request", detail: "name (max 120) and slug (lowercase, digits, dashes) are required" };
  if (b.owner_email && !EMAIL.test(b.owner_email)) return { ok: false, status: 400, error: "invalid_email" };
  const { db, ia } = await handles(auth);
  if (await db.findOne({ model: "organization", where: [{ field: "slug", value: b.slug }] })) return { ok: false, status: 409, error: "slug_taken" };
  const org = await db.create<Record<string, unknown>, Org>({ model: "organization", data: { name: b.name, slug: b.slug, app: b.app || null, metadata: JSON.stringify(b.metadata || {}), createdAt: new Date() } });
  let owner: User | null = null;
  if (b.owner_email) {
    owner = await findOrCreateUser(ia, b.owner_email);
    const m = await db.create<Record<string, unknown>, Member>({ model: "member", data: { organizationId: org.id, userId: owner.id, role: "owner", createdAt: new Date() } });
    if (b.owner_primary === true) await setPrimaryTeam(db as never, m.userId, m.organizationId);
  }
  return { ok: true, org, owner };
}

export type MemberResult = { ok: true; user: User } | { ok: false; error: "no_such_org" | "already_member" | "not_member" | "last_owner" | "no_change"; field?: string };

export async function addMember(auth: Auth, orgId: string, email: string, role: string): Promise<MemberResult> {
  const { db, ia } = await handles(auth);
  if (!(await db.findOne({ model: "organization", where: [{ field: "id", value: orgId }] }))) return { ok: false, error: "no_such_org" };
  const user = await findOrCreateUser(ia, email);
  if (await db.findOne({ model: "member", where: [{ field: "organizationId", value: orgId }, { field: "userId", value: user.id }] })) return { ok: false, error: "already_member", field: "email" };
  await db.create({ model: "member", data: { organizationId: orgId, userId: user.id, role, createdAt: new Date() } });
  return { ok: true, user };
}

export async function setRole(auth: Auth, orgId: string, userId: string, role: string): Promise<MemberResult & { from?: string }> {
  const { db } = await handles(auth);
  const m = await db.findOne<Member>({ model: "member", where: [{ field: "organizationId", value: orgId }, { field: "userId", value: userId }] });
  if (!m) return { ok: false, error: "not_member" };
  if (m.role === role) return { ok: false, error: "no_change" };
  if (m.role === "owner" && (await lastOwner(db, orgId, userId))) return { ok: false, error: "last_owner" };
  await db.update({ model: "member", where: [{ field: "id", value: m.id }], update: { role } });
  const user = await db.findOne<User>({ model: "user", where: [{ field: "id", value: userId }] });
  return { ok: true, user: user!, from: m.role };
}

export async function removeMember(auth: Auth, orgId: string, userId: string): Promise<MemberResult> {
  const { db } = await handles(auth);
  const m = await db.findOne<Member>({ model: "member", where: [{ field: "organizationId", value: orgId }, { field: "userId", value: userId }] });
  if (!m) return { ok: false, error: "not_member" };
  if (m.role === "owner" && (await lastOwner(db, orgId, userId))) return { ok: false, error: "last_owner" };
  await db.delete({ model: "member", where: [{ field: "id", value: m.id }] });
  const user = await db.findOne<User>({ model: "user", where: [{ field: "id", value: userId }] });
  return { ok: true, user: user! };
}

/** Invites by email. The inviter is the operator when they are a member of the team, else its first owner. Any pending invitation for the address is replaced. */
export async function invite(auth: Auth, orgId: string, operatorId: string, email: string, role: string, days: number) {
  const { db } = await handles(auth);
  const org = await db.findOne<Org>({ model: "organization", where: [{ field: "id", value: orgId }] });
  if (!org) return { ok: false as const, error: "no_such_org" as const };
  const addr = email.toLowerCase();
  const own = await db.findOne({ model: "member", where: [{ field: "organizationId", value: orgId }, { field: "userId", value: operatorId }] });
  let inviterId = own ? operatorId : "";
  if (!inviterId) {
    const owner = (await db.findMany<Member>({ model: "member", where: [{ field: "organizationId", value: orgId }, { field: "role", value: "owner" }], limit: 1 }))[0];
    if (!owner) return { ok: false as const, error: "no_owner" as const };
    inviterId = owner.userId;
  }
  const existing = await db.findOne<User>({ model: "user", where: [{ field: "email", value: addr }] });
  if (existing && (await db.findOne({ model: "member", where: [{ field: "organizationId", value: orgId }, { field: "userId", value: existing.id }] }))) return { ok: false as const, error: "already_member" as const };
  await db.updateMany({ model: "invitation", where: [{ field: "organizationId", value: orgId }, { field: "email", value: addr }, { field: "status", value: "pending" }], update: { status: "canceled" } });
  const inv = await db.create<Record<string, unknown>, Invitation>({
    model: "invitation",
    data: { organizationId: orgId, email: addr, role, status: "pending", inviterId, expiresAt: new Date(Date.now() + days * DAY_MS), createdAt: new Date(), redirectTo: null },
  });
  const inviter = await db.findOne<User>({ model: "user", where: [{ field: "id", value: inviterId }] });
  return { ok: true as const, invitation: inv, org, inviterName: inviter?.name || null };
}

export async function cancelInvitation(auth: Auth, orgId: string, invId: string): Promise<boolean> {
  const { db } = await handles(auth);
  const inv = await db.findOne<Invitation>({ model: "invitation", where: [{ field: "id", value: invId }, { field: "organizationId", value: orgId }] });
  if (!inv || inv.status !== "pending") return false;
  await db.update({ model: "invitation", where: [{ field: "id", value: inv.id }], update: { status: "canceled" } });
  return true;
}

// ---------- people ----------

const LIKE_ESCAPE = /[\\%_]/g;

/** Exact match first, then people whose address starts with the text (at most 20). The text is never put in a URL. */
export async function findPeople(env: Env, text: string): Promise<{ exact: { id: string } | null; matches: { id: string; email: string; name: string; emailVerified: number; createdAt: string }[] }> {
  const t = text.trim().toLowerCase();
  const exact = (await query<{ id: string }>(env.DB, `select "id" from "user" where lower("email") = ?1 limit 1`, t))[0] || null;
  if (exact) return { exact, matches: [] };
  const matches = await query<{ id: string; email: string; name: string; emailVerified: number; createdAt: string }>(
    env.DB,
    `select "id", "email", "name", "emailVerified", "createdAt" from "user" where lower("email") like ?1 escape '\\' order by "email" limit 20`,
    `${t.replace(LIKE_ESCAPE, "\\$&")}%`,
  );
  return { exact: null, matches };
}

export async function endSession(auth: Auth, userId: string, sessionId: string): Promise<boolean> {
  const { db, ia } = await handles(auth);
  const s = await db.findOne<Session>({ model: "session", where: [{ field: "id", value: sessionId }, { field: "userId", value: userId }] });
  if (!s) return false;
  // Refresh tokens issued on this session stop too; the session row's deletion would only null the link.
  await db.updateMany({ model: "oauthRefreshToken", where: [{ field: "sessionId", value: s.id }], update: { revoked: new Date() } });
  await ia.deleteSession(s.token);
  return true;
}

/** Ends every session of the person. Returns how many there were. */
export async function endAllSessions(auth: Auth, userId: string, keep?: string): Promise<number> {
  const { db, ia } = await handles(auth);
  const sessions = (await ia.listSessions(userId, { onlyActiveSessions: true })).filter((s) => s.id !== keep);
  for (const s of sessions) await endSession(auth, userId, s.id);
  void db;
  return sessions.length;
}

export async function removePasskey(auth: Auth, userId: string, passkeyId: string): Promise<boolean> {
  const { db } = await handles(auth);
  const pk = await db.findOne<{ id: string }>({ model: "passkey", where: [{ field: "id", value: passkeyId }, { field: "userId", value: userId }] });
  if (!pk) return false;
  await db.delete({ model: "passkey", where: [{ field: "id", value: pk.id }] });
  return true;
}

/** Everything the person could download themselves, plus what operators did on their account. */
export async function personExport(env: Env, auth: Auth, user: { id: string; email: string }) {
  const { db } = await handles(auth);
  return { ...(await exportData(db as never, user)), ...(await extensionExport(env, user.id)), ...(await exportMandates(env, user.id)), ...(await exportResets(env, user.id)), operator_actions: await operatorActions(env, user.id) };
}

/** What deleting an account removes, for the confirmation text. */
export async function deletionCounts(env: Env, auth: Auth, userId: string) {
  const { db, ia } = await handles(auth);
  const [passkeys, sessions, memberships, apps, mandates, owned] = await Promise.all([
    db.count({ model: "passkey", where: [{ field: "userId", value: userId }] }),
    ia.listSessions(userId, { onlyActiveSessions: true }).then((s) => s.length),
    db.findMany<Member>({ model: "member", where: [{ field: "userId", value: userId }], limit: 500 }),
    connectedApps(db as never, userId),
    db.count({ model: "mandate", where: [{ field: "userId", value: userId }, { field: "status", value: "active" }] }).catch(() => 0),
    query<{ name: string }>(env.DB, `select o."name" from "member" m join "organization" o on o."id" = m."organizationId" where m."userId" = ?1 and m."role" = 'owner' and (select count(*) from "member" x where x."organizationId" = m."organizationId" and x."role" = 'owner') = 1`, userId),
  ]);
  return { passkeys, sessions, memberships: memberships.length, apps: apps.length, mandates, soleOwnerOf: owned.map((o) => o.name) };
}

/** Thrown when a step of the deletion failed. Earlier steps already happened; running the deletion again is safe. */
export class DeleteFailed extends Error {
  constructor(readonly step: "stop_mandates" | "revoke_app_tokens" | "revoke_refresh_tokens" | "delete_account", readonly done: { mandates: number; apps: number }, cause: unknown) {
    super(`account deletion failed at ${step}`, { cause });
  }
}

/**
 * Deletes an account for good. Order matters: agents are stopped first (their live state is in Durable Objects and
 * wouldn't notice the row going), then every app's tokens are revoked, then the account goes and the foreign keys
 * take sessions, passkeys, memberships, invitations by this person, consents and pass counters with it.
 * Every step can run twice, so a failure leaves the account in place and a retry finishes the job.
 */
export async function deletePerson(env: Env, auth: Auth, userId: string) {
  const { db, ia } = await handles(auth);
  const done = { mandates: 0, apps: 0 };
  let step: DeleteFailed["step"] = "stop_mandates";
  try {
    done.mandates = await stopMandates(env, db, userId);
    step = "revoke_app_tokens";
    const apps = await connectedApps(db as never, userId);
    for (const a of apps) await removeApp(db as never, userId, a.client_id);
    done.apps = apps.length;
    step = "revoke_refresh_tokens";
    await db.updateMany({ model: "oauthRefreshToken", where: [{ field: "userId", value: userId }], update: { revoked: new Date() } });
    step = "delete_account";
    await ia.deleteUser(userId);
  } catch (e) {
    throw new DeleteFailed(step, { ...done }, e);
  }
  return done;
}

/** Stops the person's active mandates, in batches until none are left: the Durable Object first, then the row. */
export async function stopMandates(env: Env, db: Adapter, userId: string): Promise<number> {
  let stopped = 0;
  // The cap only guards against a row that can't be changed; 100 batches of 500 is far beyond any real person.
  for (let batch = 0; batch < 100; batch++) {
    const rows = await db.findMany<{ id: string }>({ model: "mandate", where: [{ field: "userId", value: userId }, { field: "status", value: "active" }], limit: 500 }).catch(() => []);
    if (!rows.length) break;
    for (const m of rows) {
      if (env.MANDATE) await mandateObject(env, m.id).revoke();
      await db.update({ model: "mandate", where: [{ field: "id", value: m.id }], update: { status: "revoked", revokedAt: new Date() } });
    }
    stopped += rows.length;
  }
  return stopped;
}

/** The typed-confirmation comparison: Unicode-normalised (a composed or look-alike form still matches), trimmed, case-folded, on both sides. */
export const sameAddress = (typed: string, actual: string) => {
  const norm = (s: string) => s.normalize("NFKC").trim().toLowerCase();
  return norm(typed) === norm(actual);
};

export const authFor = (env: Env, exec: unknown) => createAuth(env, exec as never);
