// SPDX-License-Identifier: MIT
// What an operator can see and change, as one object per operator and request. Every change checks its own input,
// runs the action (./service.ts) and writes the audit row itself, so no caller can change something without a trace.
// The dashboard's pages call these methods and nothing below them. An Admin only exists for an operator that
// checkOperator (./operators.ts) accepted.
import type { Env } from "../env";
import { createAuth, resourceList, type Exec } from "../auth";
import { roleNames, isRole } from "../roles";
import { inviteMail, resetApprovedMail, resetDeniedMail, sendMail, type Mail } from "../email";
import { decideReset, resetById, resetCode, takeBackReset, waitingResets } from "../recovery/reset";
import { audit, type AuditEntry } from "./audit";
import { isChecked, type Operator } from "./operators";
import * as read from "./read";
import * as svc from "./service";

const ID = /^[A-Za-z0-9_.:-]{1,200}$/;
const INVITE_DAYS = [3, 7, 14, 30];
const short = (id: string) => `${id.slice(0, 8)}…`;
const str = (v: unknown, max: number) => (typeof v === "string" ? v.trim().slice(0, max) : "");
const uris = (v: unknown) => (Array.isArray(v) ? v.filter((u): u is string => typeof u === "string").slice(0, 21) : []);
/** Better Auth says why it refused an address; pass that on, or a plain fallback. */
const refusal = (e: unknown) => String((e as { body?: { error_description?: string; message?: string } })?.body?.error_description || (e as { body?: { message?: string } })?.body?.message || "stem refused these addresses. Check each one and try again.").slice(0, 240);

export type Failed<E extends string> = { ok: false; error: E; detail?: string };
const fail = <E extends string>(error: E, detail?: string): Failed<E> => ({ ok: false, error, detail });

export type NewClient = { app: string; name: string; redirect_uris: string[]; post_logout_redirect_uris?: string[]; resources?: string[]; uri?: string; skip_consent?: boolean };
export type NewOrg = { app?: string; stem_wide?: boolean; name: string; slug: string; owner_email?: string };
export type OrgListQuery = { app?: string; sort: read.OrgSort; dir: "asc" | "desc"; page: number };

/**
 * The operator's view of this stem. `ray` is the request's cf-ray id, kept in audit rows; `exec` lets mail go out
 * after the answer.
 */
export function createAdmin(env: Env, exec: Exec | undefined, operator: Operator, ray?: string) {
  if (!isChecked(operator)) throw new Error("createAdmin needs an operator from checkOperator");
  // The pages write their own, more specific audit rows here, so the automatic one for client changes stays out (src/auth.ts).
  // Made on first use: an instance nothing waits for still starts up, and a request that ends before that is done cuts
  // it off, which can stall later requests of the isolate. Whatever asks for it here awaits it.
  let made: ReturnType<typeof createAuth> | undefined;
  const auth = () => (made ??= createAuth(env, exec, { dashboard: true }));
  const log = (e: Omit<AuditEntry, "actor">) => audit({ env, req: { header: (n) => (n.toLowerCase() === "cf-ray" ? ray : undefined) } }, { actor: operator.userId, ...e });
  const canChange = () => svc.clientMutationsEnabled(env);
  const clientOf = (id: unknown) => (typeof id === "string" && ID.test(id) ? read.clientDetail(env, auth(), id) : null);
  const orgOf = (id: unknown) => (typeof id === "string" && ID.test(id) ? read.orgDetail(env, auth(), id) : null);
  const personOf = (id: unknown) => (typeof id === "string" && ID.test(id) ? read.personDetail(env, auth(), id) : null);

  const resetOf = async (id: unknown) => (typeof id === "string" && ID.test(id) ? resetById(env, id) : null);
  /** After the answer where that is possible. A failing mail is logged and undoes nothing. */
  const send = async (m: Mail) => {
    const mail = sendMail(env, m).catch((e) => console.error("[mail] passkey reset mail failed", e));
    if (exec) exec.waitUntil(mail);
    else await mail;
  };

  return {
    // ---------- what the pages need to know about the deployment ----------
    settings: async () => ({ clientChanges: canChange(), resources: resourceList(env), roles: roleNames(env.ORG_ROLES) }),
    overview: () => read.overview(env),

    // ---------- apps & clients ----------
    clients: () => read.clients(env, auth()),
    clientDetail: async (id: string) => clientOf(id),

    /** Registers a client. The secret is in the answer, once. */
    async createClient(b: NewClient) {
      if (!canChange()) return fail("client_changes_off");
      const redirect = svc.parseUris(uris(b?.redirect_uris).join("\n"), { required: true });
      if (redirect.error) return fail("invalid_redirect_uris", redirect.error);
      const logout = svc.parseUris(uris(b?.post_logout_redirect_uris).join("\n"), { required: false });
      if (logout.error) return fail("invalid_post_logout_redirect_uris", logout.error);
      const app = str(b.app, 40), name = str(b.name, 120), uri = str(b.uri, 300);
      if (uri) {
        const u = svc.parseUris(uri, { required: true });
        if (u.error || u.uris.length !== 1) return fail("invalid_uri", "Use one full https:// address.");
      }
      // One name per app, so the list of an app's clients tells them apart.
      if (name && (await read.clients(env, auth())).some((x) => x.app === app && x.name.toLowerCase() === name.toLowerCase())) return fail("name_taken", "This app already has a client with that name.");
      let made;
      try {
        made = await svc.createClient(env, auth(), { app, name, redirect_uris: redirect.uris, post_logout_redirect_uris: logout.uris, resources: uris(b.resources), uri: uri || undefined, skip_consent: b.skip_consent === true });
      } catch (e) {
        console.error("[operator] create client failed", e);
        return fail("refused", refusal(e));
      }
      if (!made.ok) return fail(made.error === "invalid_app" ? "invalid_app" : "invalid_resources", made.detail);
      const { _sealed: sealed, _resources: resources, client_secret: secret, ...created } = made.client as Record<string, unknown> & { client_id: string; client_secret?: string };
      // The secret exists now and can't be shown again. A failing audit write must not keep it from the caller.
      await log({ action: "client.create", targetType: "client", targetId: String(created.client_id), summary: `Created client for app ${app}`, detail: { app, sealed, resources } }).catch((e) => console.error("[operator] audit of client.create failed", e));
      return { ok: true as const, clientId: String(created.client_id), secret: secret ? String(secret) : null };
    },

    async setClientDisabled(clientId: string, disabled: boolean) {
      const d = await clientOf(clientId);
      if (!d) return fail("not_found");
      if (!canChange()) return fail("client_changes_off");
      await svc.setClientDisabled(env, auth(), d.client.clientId, disabled === true);
      await log({ action: `client.${disabled === true ? "disable" : "enable"}`, targetType: "client", targetId: d.client.clientId, summary: `${disabled === true ? "Switched off" : "Switched on"} a client of app ${d.client.app}` });
      return { ok: true as const };
    },

    async updateClientUris(clientId: string, redirectUris: string[], logoutUris: string[]) {
      const d = await clientOf(clientId);
      if (!d) return fail("not_found");
      if (!canChange()) return fail("client_changes_off");
      const redirect = svc.parseUris(uris(redirectUris).join("\n"), { required: true });
      if (redirect.error) return fail("invalid_redirect_uris", redirect.error);
      const logout = svc.parseUris(uris(logoutUris).join("\n"), { required: false });
      if (logout.error) return fail("invalid_post_logout_redirect_uris", logout.error);
      try {
        await svc.updateClientUris(env, auth(), d.client.clientId, redirect.uris, logout.uris);
      } catch (e) {
        console.error("[operator] update uris failed", e);
        return fail("refused", refusal(e));
      }
      await log({ action: "client.update_uris", targetType: "client", targetId: d.client.clientId, summary: `Changed the addresses of a client of app ${d.client.app}`, detail: { redirect: redirect.uris.length, logout: logout.uris.length } });
      return { ok: true as const };
    },

    /** A new secret, in the answer once. The old one stops working at once. */
    async rotateSecret(clientId: string) {
      const d = await clientOf(clientId);
      if (!d) return fail("not_found");
      if (!canChange()) return fail("client_changes_off");
      const secret = await svc.rotateSecret(env, auth(), d.client.clientId);
      // The new secret exists and the old one is dead: a failing audit write must not keep it from the caller.
      await log({ action: "client.rotate_secret", targetType: "client", targetId: d.client.clientId, summary: `Rotated the secret of a client of app ${d.client.app}` }).catch((e) => console.error("[operator] audit of client.rotate_secret failed", e));
      return { ok: true as const, secret };
    },

    // ---------- teams ----------
    async orgList(q: OrgListQuery) {
      const sort = (Object.keys(read.ORG_SORTS) as read.OrgSort[]).find((k) => k === q?.sort) || "created";
      const app = typeof q?.app === "string" && (q.app === read.STEM_WIDE || svc.APP_ID.test(q.app)) ? q.app : undefined;
      return read.orgList(env, { app, sort, dir: q?.dir === "asc" ? "asc" : "desc", page: Math.max(1, Math.trunc(Number(q?.page)) || 1) });
    },
    orgDetail: async (id: string) => orgOf(id),

    async createOrg(b: NewOrg) {
      const stemWide = b?.stem_wide === true;
      const app = str(b?.app, 60), ownerEmail = str(b?.owner_email, 254).toLowerCase();
      const made = await svc.createOrg(auth(), { app: stemWide ? undefined : app, stem_wide: stemWide || undefined, name: str(b?.name, 121), slug: str(b?.slug, 64).toLowerCase(), owner_email: ownerEmail || undefined });
      if (!made.ok) return fail(made.error === "slug_taken" ? "slug_taken" : made.error === "invalid_app" ? "invalid_app" : made.error === "invalid_email" ? "invalid_email" : "invalid_request", made.detail);
      await log({ action: "org.create", targetType: "org", targetId: made.org.id, summary: `Created ${stemWide ? "stem-wide team" : `team for app ${app}`}`, detail: { app: stemWide ? null : app, owner: !!made.owner } });
      return { ok: true as const, orgId: made.org.id, owner: !!made.owner };
    },

    async addMember(orgId: string, emailAddress: string, roleName: string) {
      const d = await orgOf(orgId);
      if (!d) return fail("not_found");
      const email = str(emailAddress, 254).toLowerCase(), role = str(roleName, 40);
      if (!svc.EMAIL.test(email)) return fail("invalid_email");
      if (!isRole(role, env.ORG_ROLES)) return fail("invalid_role");
      const r = await svc.addMember(auth(), d.org.id, email, role);
      if (!r.ok) return fail(r.error === "already_member" ? "already_member" : "failed");
      await log({ action: "org.member.add", targetType: "org", targetId: d.org.id, summary: `Added person ${short(r.user.id)} as ${role}`, detail: { user_id: r.user.id, role } });
      return { ok: true as const };
    },

    async setRole(orgId: string, userId: string, roleName: string) {
      const d = await orgOf(orgId);
      if (!d || typeof userId !== "string" || !ID.test(userId)) return fail("not_found");
      const role = str(roleName, 40);
      if (!isRole(role, env.ORG_ROLES)) return fail("invalid_role");
      const r = await svc.setRole(auth(), d.org.id, userId, role);
      if (!r.ok) return fail(r.error === "last_owner" ? "last_owner" : r.error === "no_change" ? "no_change" : "not_member");
      await log({ action: "org.member.role", targetType: "org", targetId: d.org.id, summary: `Changed role to ${role} for person ${short(userId)}`, detail: { user_id: userId, role, from: r.from } });
      return { ok: true as const, role };
    },

    async removeMember(orgId: string, userId: string) {
      const d = await orgOf(orgId);
      const m = d && typeof userId === "string" && ID.test(userId) ? d.members.find((x) => x.userId === userId) : undefined;
      if (!d || !m) return fail("not_found");
      const r = await svc.removeMember(auth(), d.org.id, m.userId);
      if (!r.ok) return fail(r.error === "last_owner" ? "last_owner" : "not_member");
      await log({ action: "org.member.remove", targetType: "org", targetId: d.org.id, summary: `Removed person ${short(m.userId)} from the team`, detail: { user_id: m.userId, role: m.role } });
      return { ok: true as const };
    },

    /** Invites by email and sends the invitation. Never as owner: an owner is added directly. */
    async invite(orgId: string, emailAddress: string, roleName: string, days: number) {
      const d = await orgOf(orgId);
      if (!d) return fail("not_found");
      const email = str(emailAddress, 254).toLowerCase(), role = str(roleName, 40);
      if (!svc.EMAIL.test(email)) return fail("invalid_email");
      if (!isRole(role, env.ORG_ROLES) || role === "owner") return fail("invalid_role");
      if (!INVITE_DAYS.includes(days)) return fail("invalid_days");
      const r = await svc.invite(auth(), d.org.id, operator.userId, email, role, days);
      if (!r.ok) return fail(r.error === "already_member" ? "already_member" : r.error === "no_owner" ? "no_owner" : "failed");
      const link = `${new URL(env.STEM_URL).origin}/invite/${encodeURIComponent(r.invitation.id)}`;
      const mail = sendMail(env, inviteMail(email, r.org.name, r.inviterName, link, days)).catch((e) => console.error("[mail] invitation failed", e));
      if (exec) exec.waitUntil(mail);
      else await mail;
      await log({ action: "org.invite", targetType: "org", targetId: d.org.id, summary: `Invited someone as ${role}`, detail: { invitation: r.invitation.id, role, days } });
      return { ok: true as const };
    },

    async cancelInvitation(orgId: string, invitationId: string) {
      const d = await orgOf(orgId);
      if (!d || typeof invitationId !== "string" || !ID.test(invitationId)) return fail("not_found");
      if (!(await svc.cancelInvitation(auth(), d.org.id, invitationId))) return fail("not_open");
      await log({ action: "org.invite.cancel", targetType: "org", targetId: d.org.id, summary: "Cancelled an invitation", detail: { invitation: invitationId } });
      return { ok: true as const };
    },

    // ---------- people ----------
    peopleList: (after?: string) => read.peopleList(env, typeof after === "string" ? after : undefined),
    /** By address or a part of it, two characters at least. */
    findPeople: async (text: string): ReturnType<typeof svc.findPeople> => (str(text, 254).length < 2 ? { exact: null, matches: [] } : svc.findPeople(env, str(text, 254))),
    personDetail: async (id: string) => personOf(id),
    deletionCounts: async (userId: string) => ((await personOf(userId)) ? svc.deletionCounts(env, auth(), userId) : null),

    async endAllSessions(userId: string) {
      const p = await personOf(userId);
      if (!p) return fail("not_found");
      const n = await svc.endAllSessions(auth(), p.user.id);
      await log({ action: "person.sessions.end_all", targetType: "person", targetId: p.user.id, summary: `Ended ${n} ${n === 1 ? "session" : "sessions"}`, detail: { sessions: n } });
      return { ok: true as const, sessions: n };
    },

    async endSession(userId: string, sessionId: string) {
      const p = await personOf(userId);
      if (!p || typeof sessionId !== "string" || !ID.test(sessionId)) return fail("not_found");
      if (!(await svc.endSession(auth(), p.user.id, sessionId))) return fail("already_ended");
      await log({ action: "person.session.end", targetType: "person", targetId: p.user.id, summary: "Ended a session", detail: { session: short(sessionId) } });
      return { ok: true as const };
    },

    async removePasskey(userId: string, passkeyId: string) {
      const p = await personOf(userId);
      if (!p || typeof passkeyId !== "string" || !ID.test(passkeyId)) return fail("not_found");
      // The dashboard needs a passkey, so removing the operator's own last one would lock them out.
      if (p.user.id === operator.userId && p.passkeys.some((k) => k.id === passkeyId) && read.isLastUsablePasskey(p.passkeys, passkeyId)) return fail("own_last_passkey");
      if (!(await svc.removePasskey(auth(), p.user.id, passkeyId))) return fail("already_gone");
      await log({ action: "person.passkey.remove", targetType: "person", targetId: p.user.id, summary: "Removed a passkey", detail: { passkey: short(passkeyId) } });
      return { ok: true as const };
    },

    // ---------- passkey resets (src/recovery/reset.ts writes the audit row of each decision) ----------
    /** Requests nobody decided about yet, oldest first. */
    resetList: () => waitingResets(env),
    /** One request with what helps to judge it. `own`: it is about the operator's own account, so someone else decides.
     * `code`: what the person needs to start, once approved. Never for the operator's own account. */
    async resetDetail(id: string) {
      const reset = await resetOf(id);
      const p = reset && (await personOf(reset.userId));
      if (!reset || !p) return null;
      const names = reset.decidedBy ? await read.actorNames(env, [{ actor: reset.decidedBy }]) : null;
      const own = p.user.id === operator.userId;
      return {
        reset, own, code: reset.status === "approved" && !own ? await resetCode(env, reset.id) : null, running: reset.status === "used" && reset.expiresAt > Date.now(), decidedBy: names?.get(reset.decidedBy!) ?? null,
        person: { id: p.user.id, email: p.user.email, name: p.user.name, createdAt: p.user.createdAt },
        passkeys: p.passkeys.map((k) => ({ name: k.name, deviceType: k.deviceType, createdAt: k.createdAt })),
        sessions: p.sessions.map((x) => ({ authMethod: x.authMethod ?? null, createdAt: x.createdAt })),
      };
    },

    /** Lets the person start their window. `confirmed`: the operator checked another way than by email that the request is theirs. */
    async approveReset(id: string, confirmed: boolean) {
      const r = await resetOf(id);
      const p = r && (await personOf(r.userId));
      if (!r || !p) return fail("not_found");
      if (r.userId === operator.userId) return fail("own_account");
      if (confirmed !== true) return fail("not_confirmed");
      const done = await decideReset(env, r.id, "approved", operator.userId, ray);
      if (!done) return fail("not_open");
      await send(resetApprovedMail(p.user.email, { url: `${new URL(env.STEM_URL).origin}/recover-me`, until: new Date(done.expiresAt) }));
      return { ok: true as const };
    },

    /** Declines, or takes an approval back as long as it is open. `endSessions` also signs the account out everywhere, for a request that looks like someone else's. */
    async denyReset(id: string, endSessions: boolean) {
      const r = await resetOf(id);
      const p = r && (await personOf(r.userId));
      if (!r || !p) return fail("not_found");
      if (r.userId === operator.userId) return fail("own_account");
      const declined = await decideReset(env, r.id, "denied", operator.userId, ray);
      if (!declined && !(await takeBackReset(env, r.id, operator.userId, ray))) return fail("not_open");
      let sessions = 0;
      if (endSessions === true) {
        sessions = await svc.endAllSessions(auth(), p.user.id);
        await log({ action: "person.sessions.end_all", targetType: "person", targetId: p.user.id, summary: `Ended ${sessions} ${sessions === 1 ? "session" : "sessions"}`, detail: { sessions } });
      }
      await send(resetDeniedMail(p.user.email, { sessionsEnded: endSessions === true, takenBack: !declined }));
      return { ok: true as const, sessions, takenBack: !declined };
    },

    /** Everything stem holds about the person, as they could download it themselves. */
    async personExport(userId: string) {
      const p = await personOf(userId);
      if (!p) return fail("not_found");
      const data = await svc.personExport(env, auth(), p.user);
      await log({ action: "person.export", targetType: "person", targetId: p.user.id, summary: "Exported the person's data" });
      return { ok: true as const, data };
    },

    /** Deletes an account for good. Not the operator's own: that is done on the account page. `confirmEmail` is the
     * person's address as the operator typed it to confirm; without a match nothing is deleted. */
    async deletePerson(userId: string, confirmEmail: string) {
      const p = await personOf(userId);
      if (!p) return fail("not_found");
      if (p.user.id === operator.userId) return fail("own_account");
      if (!svc.sameAddress(str(confirmEmail, 254), p.user.email)) return fail("confirmation_mismatch");
      const counts = await svc.deletionCounts(env, auth(), p.user.id);
      const done = await svc.deletePerson(env, auth(), p.user.id).catch((e) => {
        if (!(e instanceof svc.DeleteFailed)) throw e;
        return e;
      });
      if (done instanceof svc.DeleteFailed) {
        console.error("[operator] account deletion failed", done.step, done.cause);
        // Ids and the step only, no address. The audit write itself must not hide the answer.
        await log({ action: "person.delete_failed", targetType: "person", targetId: p.user.id, summary: `Deleting the account of person ${short(p.user.id)} failed at ${done.step}`, detail: { step: done.step, mandates: done.done.mandates, apps: done.done.apps } }).catch((e) => console.error("[operator] audit failed", e));
        return { ok: false as const, error: "failed" as const, step: done.step, done: done.done };
      }
      await log({ action: "person.delete", targetType: "person", targetId: p.user.id, summary: `Deleted the account of person ${short(p.user.id)}`, detail: { passkeys: counts.passkeys, sessions: counts.sessions, memberships: counts.memberships, apps: done.apps, mandates: done.mandates } });
      return { ok: true as const };
    },
  };
}

export type Admin = ReturnType<typeof createAdmin>;
