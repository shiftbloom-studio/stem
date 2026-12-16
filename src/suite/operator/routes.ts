// SPDX-License-Identifier: MIT
// The operator dashboard at /operator: Overview, Apps & clients, Organizations, People, Flags.
// Every route sits behind operatorGate (./gate.ts), and every POST passes the form check (origin, fetch
// metadata, per-session token) in one middleware before its handler runs. A mutation writes one audit row after it
// succeeded. GET renders, POST changes and then redirects with a flash message, except the two POSTs that show a
// secret once (register a client, rotate its secret): those answer with the page itself, never cached.
import { Hono, type Context } from "hono";
import { operatorGate, checkCsrf, csrfRejected, type OperatorApp } from "./gate";
import { csrfToken, setFlash, takeFlash, type FlashKind } from "../../forms";
import { audit, type AuditEntry } from "../../operator/audit";
import { createAuth, resourceList } from "../../auth";
import { roleNames, isRole } from "../../roles";
import { inviteMail, sendMail } from "../../email";
import { parseLegal } from "../../util";
import * as read from "../../operator/read";
import { mutationLimit } from "../../operator/limit";
import { tooManyPage } from "../ui/operator/overview";
import * as svc from "../../operator/service";
import { overviewPage, type Base } from "../ui/operator/overview";
import { appsPage, clientPage, disablePage, rotatePage, secretOnlyPage, type ClientForm } from "../ui/operator/apps";
import { orgsPage, orgPage, removeMemberPage, type OrgQuery, type TeamForm } from "../ui/operator/orgs";
import { peoplePage, personPage, endSessionPage, endAllPage, removeKeyPage, deletePage } from "../ui/operator/people";
import { flagsPage, flagOffPage, flagRemovePage, type FlagForm } from "../ui/operator/flags";
import * as flags from "../flags";
import { plural, type FieldError } from "../ui/operator/kit";

type C = Context<OperatorApp>;
const ID = /^[A-Za-z0-9_.:-]{1,200}$/;
const short = (id: string) => `${id.slice(0, 8)}…`;
const str = (v: unknown, max = 500) => (typeof v === "string" ? v.trim().slice(0, max) : "");
const raw = (v: unknown, max = 4000) => (typeof v === "string" ? v.slice(0, max) : "");

const base = async (c: C, withFlash = true): Promise<Base> => {
  const o = c.get("operator");
  return { email: o.email, legal: !!parseLegal(c.env.LEGAL), csrf: await csrfToken(c.env, o.sessionId), flash: withFlash ? takeFlash(c) : null };
};
const auth = (c: C) => createAuth(c.env, c.executionCtx as never, { dashboard: true });
const log = (c: C, e: Omit<AuditEntry, "actor">) => audit(c, { actor: c.get("operator").userId, ...e });
const back = (c: C, to: string, kind: FlashKind, text: string) => { setFlash(c, kind, text); return c.redirect(to, 303); };
const secretHeaders = (c: C) => { c.header("cache-control", "no-store"); c.header("referrer-policy", "no-referrer"); };
const canChange = (c: C) => svc.clientMutationsEnabled(c.env);
/** Better Auth says why it refused an address; show that, or a plain fallback. */
const refusal = (e: unknown) => String((e as { body?: { error_description?: string; message?: string } })?.body?.error_description || (e as { body?: { message?: string } })?.body?.message || "stem refused these addresses. Check each one and try again.").slice(0, 240);
const offNote = "Client changes are switched off: OPERATOR_TOKEN isn't set.";

export function operatorRoutes() {
  const op = new Hono<OperatorApp>();
  // Mutations are limited per IP like the APIs, before the gate looks up any session.
  op.use("*", async (c, next) => {
    if (c.req.method !== "GET" && c.env.API_RL && !(await c.env.API_RL.limit({ key: c.req.header("cf-connecting-ip") || "unknown" })).success) {
      return c.text("Too many requests. Wait a minute, then try again.", 429);
    }
    await next();
  });
  op.use("*", operatorGate);
  // The form check for every POST in one place, so no handler can forget it. Then the per-session limit.
  op.use("*", async (c, next) => {
    if (c.req.method === "POST") {
      if (!(await checkCsrf(c))) return csrfRejected(c.env);
      const wait = await mutationLimit(c.env, c.get("operator").sessionId);
      if (wait) {
        c.header("retry-after", String(wait));
        return c.html(tooManyPage(await base(c, false), wait), 429);
      }
    }
    await next();
  });

  // ---------- overview ----------
  op.get("/", async (c) => c.html(overviewPage(await base(c), await read.overview(c.env))));

  // ---------- apps & clients ----------
  const appsView = async (c: C, o: { values?: ClientForm; errors?: FieldError[]; status?: 200 | 422; flash?: boolean } = {}) =>
    c.html(appsPage(await base(c, o.flash !== false), { clients: await read.clients(c.env, auth(c)), canChange: canChange(c), resources: resourceList(c.env), sealed: [], values: o.values, errors: o.errors }), o.status || 200);

  op.get("/apps", (c) => appsView(c));

  op.post("/apps", async (c) => {
    if (!canChange(c)) return back(c, "/operator/apps", "err", offNote);
    const f = await c.req.parseBody({ all: true });
    const values: ClientForm = {
      app: str(f.app, 40), name: str(f.name, 120), redirect_uris: raw(f.redirect_uris), post_logout_redirect_uris: raw(f.post_logout_redirect_uris), uri: str(f.uri, 300),
      skip_consent: f.skip_consent === "1", resources: ([] as unknown[]).concat(f.resources ?? []).map((r) => str(r, 300)).filter(Boolean),
    };
    const errors: FieldError[] = [];
    if (!svc.APP_ID.test(values.app!)) errors.push({ field: "app", message: "Use lowercase letters, digits and dashes, 2 to 40 characters, starting with a letter." });
    if (!values.name) errors.push({ field: "name", message: "Give the client a name people will recognise." });
    const redirect = svc.parseUris(values.redirect_uris!, { required: true });
    if (redirect.error) errors.push({ field: "redirect_uris", message: redirect.error });
    const logout = svc.parseUris(values.post_logout_redirect_uris!, { required: false });
    if (logout.error) errors.push({ field: "post_logout_redirect_uris", message: logout.error });
    if (values.uri) { const u = svc.parseUris(values.uri, { required: true }); if (u.error || u.uris.length !== 1) errors.push({ field: "uri", message: "Use one full https:// address." }); }
    if (!errors.length) {
      const existing = await read.clients(c.env, auth(c));
      if (existing.some((x) => x.app === values.app && x.name.toLowerCase() === values.name!.toLowerCase())) errors.push({ field: "name", message: "This app already has a client with that name." });
    }
    if (errors.length) return appsView(c, { values, errors, status: 422, flash: false });
    let made;
    try {
      made = await svc.createClient(c.env, auth(c), { app: values.app, name: values.name, redirect_uris: redirect.uris, post_logout_redirect_uris: logout.uris, resources: values.resources, uri: values.uri || undefined, skip_consent: values.skip_consent });
    } catch (e) {
      console.error("[operator] create client failed", e);
      return appsView(c, { values, errors: [{ field: "redirect_uris", message: refusal(e) }], status: 422, flash: false });
    }
    if (!made.ok) return appsView(c, { values, errors: [{ field: made.error === "invalid_app" ? "app" : "resources", message: made.detail || "That didn't work." }], status: 422, flash: false });
    const { _sealed: sealed, _resources: resources, client_secret: secret, ...created } = made.client as Record<string, unknown> & { client_id: string; client_secret?: string };
    // The secret exists now and can't be shown again. Nothing after this point may stop it reaching the page.
    secretHeaders(c);
    await log(c, { action: "client.create", targetType: "client", targetId: String(created.client_id), summary: `Created client for app ${values.app}`, detail: { app: values.app, sealed, resources } }).catch((e) => console.error("[operator] audit of client.create failed", e));
    if (!secret) return back(c, "/operator/apps", "ok", "Registered the client, but stem returned no secret. Rotate it to get one.");
    const d = await read.clientDetail(c.env, auth(c), String(created.client_id)).catch((e) => { console.error("[operator] reading the new client failed", e); return null; });
    const shell = await base(c, false);
    if (!d) return c.html(secretOnlyPage(shell, { name: values.name!, clientId: String(created.client_id), secret: String(secret), kind: "created" }));
    return c.html(clientPage(shell, { ...d, canChange: true, secret: { value: String(secret), kind: "created" } }));
  });

  const client = async (c: C) => {
    const id = c.req.param("id") || "";
    return ID.test(id) ? read.clientDetail(c.env, auth(c), id) : null;
  };

  op.get("/apps/:id", async (c) => {
    const d = await client(c);
    return d ? c.html(clientPage(await base(c), { ...d, canChange: canChange(c) })) : c.notFound();
  });
  op.get("/apps/:id/disable", async (c) => { const d = await client(c); return d ? c.html(disablePage(await base(c), d.client)) : c.notFound(); });
  op.get("/apps/:id/rotate", async (c) => { const d = await client(c); return d ? c.html(rotatePage(await base(c), d.client)) : c.notFound(); });

  for (const [verb, disabled] of [["disable", true], ["enable", false]] as const) {
    op.post(`/apps/:id/${verb}`, async (c) => {
      const d = await client(c);
      if (!d) return c.notFound();
      const to = `/operator/apps/${encodeURIComponent(d.client.clientId)}`;
      if (!canChange(c)) return back(c, to, "err", offNote);
      await svc.setClientDisabled(c.env, auth(c), d.client.clientId, disabled);
      await log(c, { action: `client.${verb}`, targetType: "client", targetId: d.client.clientId, summary: `${disabled ? "Switched off" : "Switched on"} a client of app ${d.client.app}` });
      return back(c, to, "ok", disabled ? "Switched off. People can't sign in through this client now." : "Switched on again.");
    });
  }

  op.post("/apps/:id/uris", async (c) => {
    const d = await client(c);
    if (!d) return c.notFound();
    const to = `/operator/apps/${encodeURIComponent(d.client.clientId)}`;
    if (!canChange(c)) return back(c, to, "err", offNote);
    const f = await c.req.parseBody();
    const uriValues = { redirect: raw(f.redirect_uris), logout: raw(f.post_logout_redirect_uris) };
    const errors: FieldError[] = [];
    const redirect = svc.parseUris(uriValues.redirect, { required: true });
    if (redirect.error) errors.push({ field: "redirect_uris", message: redirect.error });
    const logout = svc.parseUris(uriValues.logout, { required: false });
    if (logout.error) errors.push({ field: "post_logout_redirect_uris", message: logout.error });
    if (errors.length) return c.html(clientPage(await base(c, false), { ...d, canChange: true, uriValues, errors }), 422);
    try {
      await svc.updateClientUris(c.env, auth(c), d.client.clientId, redirect.uris, logout.uris);
    } catch (e) {
      console.error("[operator] update uris failed", e);
      return c.html(clientPage(await base(c, false), { ...d, canChange: true, uriValues, errors: [{ field: "redirect_uris", message: refusal(e) }] }), 422);
    }
    await log(c, { action: "client.update_uris", targetType: "client", targetId: d.client.clientId, summary: `Changed the addresses of a client of app ${d.client.app}`, detail: { redirect: redirect.uris.length, logout: logout.uris.length } });
    return back(c, to, "ok", "Saved. Sign-ins use the new addresses right away.");
  });

  op.post("/apps/:id/rotate", async (c) => {
    const d = await client(c);
    if (!d) return c.notFound();
    if (!canChange(c)) return back(c, `/operator/apps/${encodeURIComponent(d.client.clientId)}`, "err", offNote);
    const secret = await svc.rotateSecret(c.env, auth(c), d.client.clientId);
    secretHeaders(c);
    // The new secret exists and the old one is dead: a failing audit write must not keep it from the page.
    await log(c, { action: "client.rotate_secret", targetType: "client", targetId: d.client.clientId, summary: `Rotated the secret of a client of app ${d.client.app}` }).catch((e) => console.error("[operator] audit of client.rotate_secret failed", e));
    return c.html(clientPage(await base(c, false), { ...d, canChange: true, secret: { value: secret, kind: "rotated" } }));
  });

  // ---------- organizations ----------
  const knownApps = async (c: C) => {
    const [clients, orgs] = await Promise.all([read.clients(c.env, auth(c)), read.orgList(c.env, { sort: "name", dir: "asc", page: 1 })]);
    return [...new Set([...clients.map((x) => x.app), ...orgs.apps])].filter(Boolean).sort((a, b) => a.localeCompare(b));
  };
  const orgQuery = (c: C): OrgQuery => {
    const q = c.req.query();
    const sort = (Object.keys(read.ORG_SORTS) as read.OrgSort[]).find((k) => k === q.sort) || "created";
    return { app: q.app && (q.app === read.STEM_WIDE || svc.APP_ID.test(q.app)) ? q.app : undefined, sort, dir: q.dir === "asc" || (q.dir !== "desc" && sort !== "created") ? "asc" : "desc", page: Math.max(1, Math.trunc(Number(q.page)) || 1) };
  };
  const orgsView = async (c: C, o: { values?: TeamForm; errors?: FieldError[]; status?: 200 | 422 } = {}) => {
    const query = orgQuery(c);
    return c.html(orgsPage(await base(c, !o.errors), { list: await read.orgList(c.env, query), query, knownApps: await knownApps(c), values: o.values, errors: o.errors }), o.status || 200);
  };

  op.get("/orgs", (c) => orgsView(c));

  op.post("/orgs", async (c) => {
    const f = await c.req.parseBody();
    const values: TeamForm = { app: str(f.app, 60), name: str(f.name, 120), slug: str(f.slug, 63).toLowerCase(), owner_email: str(f.owner_email, 254).toLowerCase() };
    const errors: FieldError[] = [];
    const apps = await knownApps(c);
    if (!values.app || (values.app !== read.STEM_WIDE && !apps.includes(values.app))) errors.push({ field: "app", message: apps.length ? "Choose one of the apps, or stem-wide." : "No app has a client yet. Register a client first, or choose stem-wide." });
    if (!values.name) errors.push({ field: "name", message: "Give the team a name." });
    if (!values.slug || !svc.SLUG.test(values.slug)) errors.push({ field: "slug", message: "Use lowercase letters, digits and dashes, starting with a letter or digit." });
    if (values.owner_email && !svc.EMAIL.test(values.owner_email)) errors.push({ field: "owner_email", message: "That doesn't look like an email address." });
    if (errors.length) return orgsView(c, { values, errors, status: 422 });
    const stemWide = values.app === read.STEM_WIDE;
    const made = await svc.createOrg(auth(c), { app: stemWide ? undefined : values.app, stem_wide: stemWide || undefined, name: values.name, slug: values.slug, owner_email: values.owner_email || undefined });
    if (!made.ok) return orgsView(c, { values, errors: [{ field: made.error === "slug_taken" ? "slug" : "name", message: made.error === "slug_taken" ? "That slug is taken. Slugs are unique across all apps." : made.detail || "That didn't work." }], status: 422 });
    await log(c, { action: "org.create", targetType: "org", targetId: made.org.id, summary: `Created ${stemWide ? "stem-wide team" : `team for app ${values.app}`}`, detail: { app: stemWide ? null : values.app, owner: !!made.owner } });
    return back(c, `/operator/orgs/${encodeURIComponent(made.org.id)}`, "ok", made.owner ? "Team created, with its first owner." : "Team created. Add its first owner below.");
  });

  const org = async (c: C) => {
    const id = c.req.param("id") || "";
    return ID.test(id) ? read.orgDetail(c.env, auth(c), id) : null;
  };
  const roles = (c: C) => roleNames(c.env.ORG_ROLES);
  const orgView = async (c: C, d: NonNullable<Awaited<ReturnType<typeof org>>>, o: { errors?: FieldError[]; forms?: Parameters<typeof orgPage>[1]["forms"]; formName?: "add" | "invite"; status?: 200 | 422 } = {}) =>
    c.html(orgPage(await base(c, !o.errors), { d, roles: roles(c), inviteRoles: roles(c).filter((r) => r !== "owner"), errors: o.errors, forms: o.forms, formName: o.formName }), o.status || 200);

  op.get("/orgs/:id", async (c) => { const d = await org(c); return d ? orgView(c, d) : c.notFound(); });

  op.post("/orgs/:id/members", async (c) => {
    const d = await org(c);
    if (!d) return c.notFound();
    const f = await c.req.parseBody();
    const email = str(f.email, 254).toLowerCase(), role = str(f.role, 40);
    const forms = { add: { email, role } };
    if (!svc.EMAIL.test(email)) return orgView(c, d, { errors: [{ field: "email", message: "That doesn't look like an email address." }], forms, formName: "add", status: 422 });
    if (!isRole(role, c.env.ORG_ROLES)) return orgView(c, d, { errors: [{ field: "role", message: "Choose one of the listed roles." }], forms, formName: "add", status: 422 });
    const r = await svc.addMember(auth(c), d.org.id, email, role);
    if (!r.ok) return orgView(c, d, { errors: [{ field: "email", message: r.error === "already_member" ? "This person is already in the team. Change their role in the table instead." : "That didn't work." }], forms, formName: "add", status: 422 });
    await log(c, { action: "org.member.add", targetType: "org", targetId: d.org.id, summary: `Added person ${short(r.user.id)} as ${role}`, detail: { user_id: r.user.id, role } });
    return back(c, `/operator/orgs/${encodeURIComponent(d.org.id)}`, "ok", "Added to the team.");
  });

  op.post("/orgs/:id/members/:userId/role", async (c) => {
    const d = await org(c);
    const userId = c.req.param("userId");
    if (!d || !ID.test(userId)) return c.notFound();
    const to = `/operator/orgs/${encodeURIComponent(d.org.id)}`;
    const role = str((await c.req.parseBody()).role, 40);
    if (!isRole(role, c.env.ORG_ROLES)) return back(c, to, "err", "That role isn't one of the listed roles.");
    const r = await svc.setRole(auth(c), d.org.id, userId, role);
    if (!r.ok) return back(c, to, r.error === "no_change" ? "info" : "err", r.error === "last_owner" ? "That person is the last owner. Make someone else an owner first." : r.error === "no_change" ? "Nothing changed: they already have that role." : "They aren't in this team anymore.");
    await log(c, { action: "org.member.role", targetType: "org", targetId: d.org.id, summary: `Changed role to ${role} for person ${short(userId)}`, detail: { user_id: userId, role, from: r.from } });
    return back(c, to, "ok", `Role changed to ${role}.`);
  });

  const member = async (c: C) => {
    const d = await org(c);
    const userId = c.req.param("userId") || "";
    const m = d && ID.test(userId) ? d.members.find((x) => x.userId === userId) : undefined;
    return d && m ? { d, m } : null;
  };
  op.get("/orgs/:id/members/:userId/remove", async (c) => { const x = await member(c); return x ? c.html(removeMemberPage(await base(c), x.d, x.m)) : c.notFound(); });
  op.post("/orgs/:id/members/:userId/remove", async (c) => {
    const x = await member(c);
    if (!x) return c.notFound();
    const to = `/operator/orgs/${encodeURIComponent(x.d.org.id)}`;
    const r = await svc.removeMember(auth(c), x.d.org.id, x.m.userId);
    if (!r.ok) return back(c, to, "err", r.error === "last_owner" ? "That person is the last owner. Make someone else an owner first." : "They aren't in this team anymore.");
    await log(c, { action: "org.member.remove", targetType: "org", targetId: x.d.org.id, summary: `Removed person ${short(x.m.userId)} from the team`, detail: { user_id: x.m.userId, role: x.m.role } });
    return back(c, to, "ok", "Removed from the team.");
  });

  op.post("/orgs/:id/invitations", async (c) => {
    const d = await org(c);
    if (!d) return c.notFound();
    const f = await c.req.parseBody();
    const email = str(f.invite_email, 254).toLowerCase(), role = str(f.invite_role, 40), days = Number(str(f.days, 3));
    const forms = { invite: { email, role, days: String(days) } };
    const errors: FieldError[] = [];
    if (!svc.EMAIL.test(email)) errors.push({ field: "invite_email", message: "That doesn't look like an email address." });
    if (!isRole(role, c.env.ORG_ROLES) || role === "owner") errors.push({ field: "invite_role", message: "Choose a role other than owner." });
    if (![3, 7, 14, 30].includes(days)) errors.push({ field: "days", message: "Choose one of the listed periods." });
    if (errors.length) return orgView(c, d, { errors, forms, formName: "invite", status: 422 });
    const r = await svc.invite(auth(c), d.org.id, c.get("operator").userId, email, role, days);
    if (!r.ok) return orgView(c, d, { errors: [{ field: "invite_email", message: r.error === "already_member" ? "This person is already in the team." : r.error === "no_owner" ? "The team has no owner and you aren't a member, so there is nobody to invite as. Add an owner first." : "That didn't work." }], forms, formName: "invite", status: 422 });
    const link = `${new URL(c.env.STEM_URL).origin}/invite/${encodeURIComponent(r.invitation.id)}`;
    c.executionCtx.waitUntil(sendMail(c.env, inviteMail(email, r.org.name, r.inviterName, link, days)).catch((e) => console.error("[mail] invitation failed", e)));
    await log(c, { action: "org.invite", targetType: "org", targetId: d.org.id, summary: `Invited someone as ${role}`, detail: { invitation: r.invitation.id, role, days } });
    return back(c, `/operator/orgs/${encodeURIComponent(d.org.id)}`, "ok", "Invitation sent.");
  });

  op.post("/orgs/:id/invitations/:invId/cancel", async (c) => {
    const d = await org(c);
    const invId = c.req.param("invId");
    if (!d || !ID.test(invId)) return c.notFound();
    const to = `/operator/orgs/${encodeURIComponent(d.org.id)}`;
    if (!(await svc.cancelInvitation(auth(c), d.org.id, invId))) return back(c, to, "info", "That invitation isn't open anymore.");
    await log(c, { action: "org.invite.cancel", targetType: "org", targetId: d.org.id, summary: "Cancelled an invitation", detail: { invitation: invId } });
    return back(c, to, "ok", "Invitation cancelled.");
  });

  // ---------- people ----------
  op.get("/people", async (c) => c.html(peoplePage(await base(c), { list: await read.peopleList(c.env, c.req.query("after")) })));

  // The address comes in the body and goes out in the page, never in a URL or the Location header.
  op.post("/people/search", async (c) => {
    const email = str((await c.req.parseBody()).email, 254);
    const list = () => read.peopleList(c.env);
    if (email.length < 2) return c.html(peoplePage(await base(c, false), { list: await list(), found: { email, matches: [] }, errors: [{ field: "email", message: "Type at least two characters of the address." }] }), 422);
    const r = await svc.findPeople(c.env, email);
    if (r.exact) return c.redirect(`/operator/people/${encodeURIComponent(r.exact.id)}`, 303);
    return c.html(peoplePage(await base(c, false), { list: await list(), found: { email, matches: r.matches } }));
  });
  op.get("/people/search", (c) => c.redirect("/operator/people", 303));

  const person = async (c: C) => {
    const id = c.req.param("id") || "";
    return ID.test(id) ? read.personDetail(c.env, auth(c), id) : null;
  };

  op.get("/people/:id", async (c) => {
    const p = await person(c);
    return p ? c.html(personPage(await base(c), { p, currentSession: c.get("operator").sessionId, operatorId: c.get("operator").userId })) : c.notFound();
  });

  op.get("/people/:id/sessions/end-all", async (c) => { const p = await person(c); return p ? c.html(endAllPage(await base(c), p)) : c.notFound(); });
  op.post("/people/:id/sessions/end-all", async (c) => {
    const p = await person(c);
    if (!p) return c.notFound();
    const n = await svc.endAllSessions(auth(c), p.user.id);
    await log(c, { action: "person.sessions.end_all", targetType: "person", targetId: p.user.id, summary: `Ended ${n} ${n === 1 ? "session" : "sessions"}`, detail: { sessions: n } });
    return back(c, `/operator/people/${encodeURIComponent(p.user.id)}`, "ok", n ? `Ended ${n} ${n === 1 ? "session" : "sessions"}.` : "There were no open sessions.");
  });

  op.get("/people/:id/sessions/:sid/end", async (c) => {
    const p = await person(c);
    const sid = c.req.param("sid");
    return p && p.sessions.some((s) => s.id === sid) ? c.html(endSessionPage(await base(c), p, sid)) : c.notFound();
  });
  op.post("/people/:id/sessions/:sid/end", async (c) => {
    const p = await person(c);
    const sid = c.req.param("sid");
    if (!p || !ID.test(sid)) return c.notFound();
    const to = `/operator/people/${encodeURIComponent(p.user.id)}`;
    if (!(await svc.endSession(auth(c), p.user.id, sid))) return back(c, to, "info", "That session had already ended.");
    await log(c, { action: "person.session.end", targetType: "person", targetId: p.user.id, summary: "Ended a session", detail: { session: short(sid) } });
    return back(c, to, "ok", "Session ended.");
  });

  const ownLastKey = (c: C, p: { user: { id: string }; passkeys: unknown[] }) => p.user.id === c.get("operator").userId && p.passkeys.length <= 1;
  const ownLastKeyNote = "That is your only passkey, and the dashboard needs one. Add another passkey on your account page first, then remove this one.";

  op.get("/people/:id/passkeys/:pid/remove", async (c) => {
    const p = await person(c);
    const pid = c.req.param("pid");
    if (!p || !p.passkeys.some((k) => k.id === pid)) return c.notFound();
    if (ownLastKey(c, p)) return back(c, `/operator/people/${encodeURIComponent(p.user.id)}`, "err", ownLastKeyNote);
    return c.html(removeKeyPage(await base(c), p, pid));
  });
  op.post("/people/:id/passkeys/:pid/remove", async (c) => {
    const p = await person(c);
    const pid = c.req.param("pid");
    if (!p || !ID.test(pid)) return c.notFound();
    const to = `/operator/people/${encodeURIComponent(p.user.id)}`;
    // Checked here, on the server: the gate needs a passkey, so removing the last one would lock the operator out.
    if (ownLastKey(c, p) && p.passkeys.some((k) => k.id === pid)) return back(c, to, "err", ownLastKeyNote);
    if (!(await svc.removePasskey(auth(c), p.user.id, pid))) return back(c, to, "info", "That passkey was already gone.");
    await log(c, { action: "person.passkey.remove", targetType: "person", targetId: p.user.id, summary: "Removed a passkey", detail: { passkey: short(pid) } });
    return back(c, to, "ok", "Passkey removed.");
  });

  op.post("/people/:id/export", async (c) => {
    const p = await person(c);
    if (!p) return c.notFound();
    const data = await svc.personExport(c.env, auth(c), p.user);
    await log(c, { action: "person.export", targetType: "person", targetId: p.user.id, summary: "Exported the person's data" });
    return new Response(JSON.stringify(data, null, 2), { headers: { "content-type": "application/json; charset=utf-8", "content-disposition": `attachment; filename="stem-data-${p.user.id.slice(0, 8)}-${new Date().toISOString().slice(0, 10)}.json"`, "cache-control": "no-store", "referrer-policy": "no-referrer" } });
  });

  op.get("/people/:id/delete", async (c) => {
    const p = await person(c);
    if (!p) return c.notFound();
    if (p.user.id === c.get("operator").userId) return back(c, `/operator/people/${encodeURIComponent(p.user.id)}`, "err", "You can't delete your own account here. Use the account page.");
    return c.html(deletePage(await base(c), p, await svc.deletionCounts(c.env, auth(c), p.user.id)));
  });
  op.post("/people/:id/delete", async (c) => {
    const p = await person(c);
    if (!p) return c.notFound();
    const to = `/operator/people/${encodeURIComponent(p.user.id)}`;
    if (p.user.id === c.get("operator").userId) return back(c, to, "err", "You can't delete your own account here. Use the account page.");
    const f = await c.req.parseBody();
    const errors: FieldError[] = [];
    if (!svc.sameAddress(str(f.confirm1, 254), p.user.email)) errors.push({ field: "confirm1", message: "That isn't their email address." });
    if (!svc.sameAddress(str(f.confirm2, 254), p.user.email)) errors.push({ field: "confirm2", message: "The second entry doesn't match their email address." });
    const counts = await svc.deletionCounts(c.env, auth(c), p.user.id);
    if (errors.length) return c.html(deletePage(await base(c, false), p, counts, { errors }), 422);
    const done = await svc.deletePerson(c.env, auth(c), p.user.id).catch(async (e) => {
      if (!(e instanceof svc.DeleteFailed)) throw e;
      return e;
    });
    if (done instanceof svc.DeleteFailed) {
      console.error("[operator] account deletion failed", done.step, done.cause);
      // Ids and the step only, no address. The audit write itself must not hide the flash.
      await log(c, { action: "person.delete_failed", targetType: "person", targetId: p.user.id, summary: `Deleting the account of person ${short(p.user.id)} failed at ${done.step}`, detail: { step: done.step, mandates: done.done.mandates, apps: done.done.apps } }).catch((e) => console.error("[operator] audit failed", e));
      const did = [done.done.mandates ? plural(done.done.mandates, "agent") + " stopped" : "", done.done.apps ? `access of ${plural(done.done.apps, "app")} revoked` : ""].filter(Boolean);
      return back(c, to, "err", `The account is still there. ${did.length ? `Already done: ${did.join(", ")}. ` : ""}Nothing is lost by trying again.`);
    }
    await log(c, { action: "person.delete", targetType: "person", targetId: p.user.id, summary: `Deleted the account of person ${short(p.user.id)}`, detail: { passkeys: counts.passkeys, sessions: counts.sessions, memberships: counts.memberships, apps: done.apps, mandates: done.mandates } });
    return back(c, "/operator/people", "ok", "The account is deleted.");
  });

  // ---------- flags ----------
  const flagOf = async (c: C) => {
    const app = c.req.param("app") || "";
    const key = c.req.param("key") || "";
    return flags.FLAG_APP.test(app) && flags.FLAG_KEY.test(key) ? flags.getFlag(c.env, app, key) : null;
  };
  const flagsView = async (c: C, o: { values?: FlagForm; errors?: FieldError[] } = {}, code: 200 | 422 = 200) =>
    c.html(flagsPage(await base(c, !o.errors), { flags: await flags.listFlags(c.env), ...o }), code);

  op.get("/flags", (c) => flagsView(c));

  op.post("/flags", async (c) => {
    const f = await c.req.parseBody();
    const values: FlagForm = { app: str(f.app, 60).toLowerCase(), key: str(f.key, 60).toLowerCase(), description: str(f.description, 400), enabled: f.enabled === "1" };
    const errors: FieldError[] = [];
    if (!flags.FLAG_APP.test(values.app!)) errors.push({ field: "app", message: "Enter the app's name: 2 to 40 lowercase letters, digits or dashes, starting with a letter." });
    if (!flags.FLAG_KEY.test(values.key!)) errors.push({ field: "key", message: "Enter the flag's name: 2 to 40 lowercase letters, digits or dashes, starting with a letter." });
    if (values.description!.length > flags.FLAG_DESCRIPTION_MAX) errors.push({ field: "description", message: `Keep the description to ${flags.FLAG_DESCRIPTION_MAX} characters.` });
    if (!errors.length && (await flags.countFlags(c.env, values.app!)) >= flags.FLAGS_PER_APP) errors.push({ field: "app", message: `${values.app} already has ${flags.FLAGS_PER_APP} flags. Remove one first.` });
    if (!errors.length && !(await flags.addFlag(c.env, { app: values.app!, key: values.key!, enabled: !!values.enabled, description: values.description! }))) errors.push({ field: "key", message: `${values.app} already has a flag called ${values.key}.` });
    if (errors.length) return flagsView(c, { values, errors }, 422);
    await log(c, { action: "flag.create", targetType: "flag", targetId: `${values.app}/${values.key}`, summary: `Added flag ${values.key} for app ${values.app}, switched ${values.enabled ? "on" : "off"}`, detail: { enabled: !!values.enabled } });
    return back(c, "/operator/flags", "ok", `Added, switched ${values.enabled ? "on" : "off"}. ${values.app} picks it up within about a minute.`);
  });

  op.get("/flags/:app/:key/off", async (c) => { const f = await flagOf(c); return f ? c.html(flagOffPage(await base(c), f)) : c.notFound(); });
  op.get("/flags/:app/:key/remove", async (c) => { const f = await flagOf(c); return f ? c.html(flagRemovePage(await base(c), f)) : c.notFound(); });

  for (const [verb, enabled] of [["on", true], ["off", false]] as const) {
    op.post(`/flags/:app/:key/${verb}`, async (c) => {
      const f = await flagOf(c);
      if (!f) return c.notFound();
      if (f.enabled !== enabled) {
        await flags.setFlag(c.env, f.app, f.key, enabled);
        await log(c, { action: `flag.${verb}`, targetType: "flag", targetId: `${f.app}/${f.key}`, summary: `Switched ${verb} flag ${f.key} for app ${f.app}` });
      }
      return back(c, "/operator/flags", "ok", `${f.key} is ${verb} for ${f.app}. The app picks it up within about a minute.`);
    });
  }

  op.post("/flags/:app/:key/remove", async (c) => {
    const f = await flagOf(c);
    if (!f) return c.notFound();
    await flags.removeFlag(c.env, f.app, f.key);
    await log(c, { action: "flag.remove", targetType: "flag", targetId: `${f.app}/${f.key}`, summary: `Removed flag ${f.key} from app ${f.app}`, detail: { was: f.enabled } });
    return back(c, "/operator/flags", "ok", `Removed. ${f.app} uses its own default for ${f.key} now.`);
  });

  return op;
}
