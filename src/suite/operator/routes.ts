// SPDX-License-Identifier: MIT
// The operator dashboard at /operator: Overview, Apps & clients, Organizations, People (with passkey resets), Flags.
// Every route sits behind operatorGate (./gate.ts), and every POST passes the form check (origin, fetch
// metadata, per-session token) in one middleware before its handler runs. What the pages show and change about people,
// teams and clients goes through the operator's Admin (src/operator/admin.ts), which checks the input again and writes
// the audit row of every change itself. Flags are the suite's own and are audited here. GET renders, POST changes and
// then redirects with a flash message, except the two POSTs that show a secret once (register a client, rotate its
// secret): those answer with the page itself, never cached.
import { Hono, type Context } from "hono";
import { operatorGate, checkCsrf, csrfRejected, type OperatorApp } from "./gate";
import { csrfToken, setFlash, takeFlash, type FlashKind } from "../../forms";
import { audit, type AuditEntry } from "../../operator/audit";
import { createAdmin } from "../../operator/admin";
import { parseLegal } from "../../util";
import * as read from "../../operator/read";
import { mutationLimit } from "../../operator/limit";
import { tooManyPage } from "../ui/operator/overview";
import * as svc from "../../operator/service";
import { overviewPage, type Base } from "../ui/operator/overview";
import { appsPage, clientPage, disablePage, rotatePage, secretOnlyPage, type ClientForm } from "../ui/operator/apps";
import { orgsPage, orgPage, removeMemberPage, type OrgQuery, type TeamForm } from "../ui/operator/orgs";
import { peoplePage, personPage, endSessionPage, endAllPage, removeKeyPage, deletePage } from "../ui/operator/people";
import { resetPage } from "../ui/operator/resets";
import { flagsPage, flagOffPage, flagRemovePage, type FlagForm } from "../ui/operator/flags";
import * as flags from "../flags";
import { plural, type FieldError } from "../ui/operator/kit";

type C = Context<OperatorApp>;
const ID = /^[A-Za-z0-9_.:-]{1,200}$/;
const str = (v: unknown, max = 500) => (typeof v === "string" ? v.trim().slice(0, max) : "");
const raw = (v: unknown, max = 4000) => (typeof v === "string" ? v.slice(0, max) : "");

const base = async (c: C, withFlash = true): Promise<Base> => {
  const o = c.get("operator");
  return { email: o.email, legal: !!parseLegal(c.env.LEGAL), csrf: await csrfToken(c.env, o.sessionId), flash: withFlash ? takeFlash(c) : null };
};
/** The operator's view of stem for this request. Every change made through it is audited there. */
const admin = (c: C) => createAdmin(c.env, c.executionCtx as never, c.get("operator"), c.req.header("cf-ray"));
/** The audit row of a flag change. Flags are kept by the suite, not by the Admin. */
const log = (c: C, e: Omit<AuditEntry, "actor">) => audit(c, { actor: c.get("operator").userId, ...e });
const back = (c: C, to: string, kind: FlashKind, text: string) => { setFlash(c, kind, text); return c.redirect(to, 303); };
const secretHeaders = (c: C) => { c.header("cache-control", "no-store"); c.header("referrer-policy", "no-referrer"); };
const canChange = async (c: C) => (await admin(c).settings()).clientChanges;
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
  op.get("/", async (c) => c.html(overviewPage(await base(c), await admin(c).overview())));

  // ---------- apps & clients ----------
  const appsView = async (c: C, o: { values?: ClientForm; errors?: FieldError[]; status?: 200 | 422; flash?: boolean } = {}) =>
    c.html(appsPage(await base(c, o.flash !== false), { clients: await admin(c).clients(), canChange: await canChange(c), resources: (await admin(c).settings()).resources, sealed: [], values: o.values, errors: o.errors }), o.status || 200);

  op.get("/apps", (c) => appsView(c));

  op.post("/apps", async (c) => {
    if (!(await canChange(c))) return back(c, "/operator/apps", "err", offNote);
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
      const existing = await admin(c).clients();
      if (existing.some((x) => x.app === values.app && x.name.toLowerCase() === values.name!.toLowerCase())) errors.push({ field: "name", message: "This app already has a client with that name." });
    }
    if (errors.length) return appsView(c, { values, errors, status: 422, flash: false });
    const made = await admin(c).createClient({ app: values.app!, name: values.name!, redirect_uris: redirect.uris, post_logout_redirect_uris: logout.uris, resources: values.resources, uri: values.uri || undefined, skip_consent: values.skip_consent });
    if (!made.ok) {
      if (made.error === "client_changes_off") return back(c, "/operator/apps", "err", offNote);
      const field = made.error === "invalid_app" ? "app" : made.error === "invalid_uri" ? "uri" : made.error === "name_taken" ? "name" : made.error === "invalid_resources" ? "resources" : made.error === "invalid_post_logout_redirect_uris" ? "post_logout_redirect_uris" : "redirect_uris";
      return appsView(c, { values, errors: [{ field, message: made.detail || "That didn't work." }], status: 422, flash: false });
    }
    // The secret exists now and can't be shown again. Nothing after this point may stop it reaching the page.
    secretHeaders(c);
    if (!made.secret) return back(c, "/operator/apps", "ok", "Registered the client, but stem returned no secret. Rotate it to get one.");
    const d = await admin(c).clientDetail(made.clientId).catch((e) => { console.error("[operator] reading the new client failed", e); return null; });
    const shell = await base(c, false);
    if (!d) return c.html(secretOnlyPage(shell, { name: values.name!, clientId: made.clientId, secret: made.secret, kind: "created" }));
    return c.html(clientPage(shell, { ...d, canChange: true, secret: { value: made.secret, kind: "created" } }));
  });

  const client = async (c: C) => {
    const id = c.req.param("id") || "";
    return ID.test(id) ? admin(c).clientDetail(id) : null;
  };

  op.get("/apps/:id", async (c) => {
    const d = await client(c);
    return d ? c.html(clientPage(await base(c), { ...d, canChange: await canChange(c) })) : c.notFound();
  });
  op.get("/apps/:id/disable", async (c) => { const d = await client(c); return d ? c.html(disablePage(await base(c), d.client)) : c.notFound(); });
  op.get("/apps/:id/rotate", async (c) => { const d = await client(c); return d ? c.html(rotatePage(await base(c), d.client)) : c.notFound(); });

  for (const [verb, disabled] of [["disable", true], ["enable", false]] as const) {
    op.post(`/apps/:id/${verb}`, async (c) => {
      const d = await client(c);
      if (!d) return c.notFound();
      const to = `/operator/apps/${encodeURIComponent(d.client.clientId)}`;
      const r = await admin(c).setClientDisabled(d.client.clientId, disabled);
      if (!r.ok) return r.error === "not_found" ? c.notFound() : back(c, to, "err", offNote);
      return back(c, to, "ok", disabled ? "Switched off. People can't sign in through this client now." : "Switched on again.");
    });
  }

  op.post("/apps/:id/uris", async (c) => {
    const d = await client(c);
    if (!d) return c.notFound();
    const to = `/operator/apps/${encodeURIComponent(d.client.clientId)}`;
    if (!(await canChange(c))) return back(c, to, "err", offNote);
    const f = await c.req.parseBody();
    const uriValues = { redirect: raw(f.redirect_uris), logout: raw(f.post_logout_redirect_uris) };
    const errors: FieldError[] = [];
    const redirect = svc.parseUris(uriValues.redirect, { required: true });
    if (redirect.error) errors.push({ field: "redirect_uris", message: redirect.error });
    const logout = svc.parseUris(uriValues.logout, { required: false });
    if (logout.error) errors.push({ field: "post_logout_redirect_uris", message: logout.error });
    if (errors.length) return c.html(clientPage(await base(c, false), { ...d, canChange: true, uriValues, errors }), 422);
    const r = await admin(c).updateClientUris(d.client.clientId, redirect.uris, logout.uris);
    if (!r.ok) {
      if (r.error === "not_found") return c.notFound();
      if (r.error === "client_changes_off") return back(c, to, "err", offNote);
      return c.html(clientPage(await base(c, false), { ...d, canChange: true, uriValues, errors: [{ field: r.error === "invalid_post_logout_redirect_uris" ? "post_logout_redirect_uris" : "redirect_uris", message: r.detail || "That didn't work." }] }), 422);
    }
    return back(c, to, "ok", "Saved. Sign-ins use the new addresses right away.");
  });

  op.post("/apps/:id/rotate", async (c) => {
    const d = await client(c);
    if (!d) return c.notFound();
    const r = await admin(c).rotateSecret(d.client.clientId);
    if (!r.ok) return r.error === "not_found" ? c.notFound() : back(c, `/operator/apps/${encodeURIComponent(d.client.clientId)}`, "err", offNote);
    secretHeaders(c);
    return c.html(clientPage(await base(c, false), { ...d, canChange: true, secret: { value: r.secret, kind: "rotated" } }));
  });

  // ---------- organizations ----------
  const knownApps = async (c: C) => {
    const [clients, orgs] = await Promise.all([admin(c).clients(), admin(c).orgList({ sort: "name", dir: "asc", page: 1 })]);
    return [...new Set([...clients.map((x) => x.app), ...orgs.apps])].filter(Boolean).sort((a, b) => a.localeCompare(b));
  };
  const orgQuery = (c: C): OrgQuery => {
    const q = c.req.query();
    const sort = (Object.keys(read.ORG_SORTS) as read.OrgSort[]).find((k) => k === q.sort) || "created";
    return { app: q.app && (q.app === read.STEM_WIDE || svc.APP_ID.test(q.app)) ? q.app : undefined, sort, dir: q.dir === "asc" || (q.dir !== "desc" && sort !== "created") ? "asc" : "desc", page: Math.max(1, Math.trunc(Number(q.page)) || 1) };
  };
  const orgsView = async (c: C, o: { values?: TeamForm; errors?: FieldError[]; status?: 200 | 422 } = {}) => {
    const query = orgQuery(c);
    return c.html(orgsPage(await base(c, !o.errors), { list: await admin(c).orgList(query), query, knownApps: await knownApps(c), values: o.values, errors: o.errors }), o.status || 200);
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
    const made = await admin(c).createOrg({ app: stemWide ? undefined : values.app, stem_wide: stemWide, name: values.name!, slug: values.slug!, owner_email: values.owner_email || undefined });
    if (!made.ok) return orgsView(c, { values, errors: [{ field: made.error === "slug_taken" ? "slug" : "name", message: made.error === "slug_taken" ? "That slug is taken. Slugs are unique across all apps." : made.detail || "That didn't work." }], status: 422 });
    return back(c, `/operator/orgs/${encodeURIComponent(made.orgId)}`, "ok", made.owner ? "Team created, with its first owner." : "Team created. Add its first owner below.");
  });

  const org = async (c: C) => {
    const id = c.req.param("id") || "";
    return ID.test(id) ? admin(c).orgDetail(id) : null;
  };
  const roles = async (c: C) => (await admin(c).settings()).roles;
  const isRole = async (c: C, role: string) => (await roles(c)).includes(role);
  const orgView = async (c: C, d: NonNullable<Awaited<ReturnType<typeof org>>>, o: { errors?: FieldError[]; forms?: Parameters<typeof orgPage>[1]["forms"]; formName?: "add" | "invite"; status?: 200 | 422 } = {}) => {
    const all = await roles(c);
    return c.html(orgPage(await base(c, !o.errors), { d, roles: all, inviteRoles: all.filter((r) => r !== "owner"), errors: o.errors, forms: o.forms, formName: o.formName }), o.status || 200);
  };

  op.get("/orgs/:id", async (c) => { const d = await org(c); return d ? orgView(c, d) : c.notFound(); });

  op.post("/orgs/:id/members", async (c) => {
    const d = await org(c);
    if (!d) return c.notFound();
    const f = await c.req.parseBody();
    const email = str(f.email, 254).toLowerCase(), role = str(f.role, 40);
    const forms = { add: { email, role } };
    if (!svc.EMAIL.test(email)) return orgView(c, d, { errors: [{ field: "email", message: "That doesn't look like an email address." }], forms, formName: "add", status: 422 });
    if (!(await isRole(c, role))) return orgView(c, d, { errors: [{ field: "role", message: "Choose one of the listed roles." }], forms, formName: "add", status: 422 });
    const r = await admin(c).addMember(d.org.id, email, role);
    if (!r.ok) return orgView(c, d, { errors: [{ field: "email", message: r.error === "already_member" ? "This person is already in the team. Change their role in the table instead." : "That didn't work." }], forms, formName: "add", status: 422 });
    return back(c, `/operator/orgs/${encodeURIComponent(d.org.id)}`, "ok", "Added to the team.");
  });

  op.post("/orgs/:id/members/:userId/role", async (c) => {
    const d = await org(c);
    const userId = c.req.param("userId");
    if (!d || !ID.test(userId)) return c.notFound();
    const to = `/operator/orgs/${encodeURIComponent(d.org.id)}`;
    const role = str((await c.req.parseBody()).role, 40);
    if (!(await isRole(c, role))) return back(c, to, "err", "That role isn't one of the listed roles.");
    const r = await admin(c).setRole(d.org.id, userId, role);
    if (!r.ok) return back(c, to, r.error === "no_change" ? "info" : "err", r.error === "last_owner" ? "That person is the last owner. Make someone else an owner first." : r.error === "no_change" ? "Nothing changed: they already have that role." : r.error === "invalid_role" ? "That role isn't one of the listed roles." : "They aren't in this team anymore.");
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
    const r = await admin(c).removeMember(x.d.org.id, x.m.userId);
    if (!r.ok) return back(c, to, "err", r.error === "last_owner" ? "That person is the last owner. Make someone else an owner first." : "They aren't in this team anymore.");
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
    if (!(await isRole(c, role)) || role === "owner") errors.push({ field: "invite_role", message: "Choose a role other than owner." });
    if (![3, 7, 14, 30].includes(days)) errors.push({ field: "days", message: "Choose one of the listed periods." });
    if (errors.length) return orgView(c, d, { errors, forms, formName: "invite", status: 422 });
    const r = await admin(c).invite(d.org.id, email, role, days);
    if (!r.ok) return orgView(c, d, { errors: [{ field: "invite_email", message: r.error === "already_member" ? "This person is already in the team." : r.error === "no_owner" ? "The team has no owner and you aren't a member, so there is nobody to invite as. Add an owner first." : "That didn't work." }], forms, formName: "invite", status: 422 });
    return back(c, `/operator/orgs/${encodeURIComponent(d.org.id)}`, "ok", "Invitation sent.");
  });

  op.post("/orgs/:id/invitations/:invId/cancel", async (c) => {
    const d = await org(c);
    const invId = c.req.param("invId");
    if (!d || !ID.test(invId)) return c.notFound();
    const to = `/operator/orgs/${encodeURIComponent(d.org.id)}`;
    const r = await admin(c).cancelInvitation(d.org.id, invId);
    if (!r.ok) return r.error === "not_found" ? c.notFound() : back(c, to, "info", "That invitation isn't open anymore.");
    return back(c, to, "ok", "Invitation cancelled.");
  });

  // ---------- people ----------
  op.get("/people", async (c) => c.html(peoplePage(await base(c), { list: await admin(c).peopleList(c.req.query("after")), resets: await admin(c).resetList() })));

  // The address comes in the body and goes out in the page, never in a URL or the Location header.
  op.post("/people/search", async (c) => {
    const email = str((await c.req.parseBody()).email, 254);
    const list = () => admin(c).peopleList();
    if (email.length < 2) return c.html(peoplePage(await base(c, false), { list: await list(), found: { email, matches: [] }, errors: [{ field: "email", message: "Type at least two characters of the address." }] }), 422);
    const r = await admin(c).findPeople(email);
    if (r.exact) return c.redirect(`/operator/people/${encodeURIComponent(r.exact.id)}`, 303);
    return c.html(peoplePage(await base(c, false), { list: await list(), found: { email, matches: r.matches } }));
  });
  op.get("/people/search", (c) => c.redirect("/operator/people", 303));

  const person = async (c: C) => {
    const id = c.req.param("id") || "";
    return ID.test(id) ? admin(c).personDetail(id) : null;
  };

  op.get("/people/:id", async (c) => {
    const p = await person(c);
    return p ? c.html(personPage(await base(c), { p, currentSession: c.get("operator").sessionId, operatorId: c.get("operator").userId })) : c.notFound();
  });

  op.get("/people/:id/sessions/end-all", async (c) => { const p = await person(c); return p ? c.html(endAllPage(await base(c), p)) : c.notFound(); });
  op.post("/people/:id/sessions/end-all", async (c) => {
    const p = await person(c);
    if (!p) return c.notFound();
    const r = await admin(c).endAllSessions(p.user.id);
    if (!r.ok) return c.notFound();
    const n = r.sessions;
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
    const r = await admin(c).endSession(p.user.id, sid);
    if (!r.ok) return r.error === "not_found" ? c.notFound() : back(c, to, "info", "That session had already ended.");
    return back(c, to, "ok", "Session ended.");
  });

  const ownLastKey = (c: C, p: { user: { id: string }; passkeys: { id: string; usable: boolean }[] }, pid: string) => p.user.id === c.get("operator").userId && read.isLastUsablePasskey(p.passkeys, pid);
  const ownLastKeyNote = "That is your only passkey that signs in, and the dashboard needs one. Add another passkey on your account page first, then remove this one.";

  op.get("/people/:id/passkeys/:pid/remove", async (c) => {
    const p = await person(c);
    const pid = c.req.param("pid");
    if (!p || !p.passkeys.some((k) => k.id === pid)) return c.notFound();
    if (ownLastKey(c, p, pid)) return back(c, `/operator/people/${encodeURIComponent(p.user.id)}`, "err", ownLastKeyNote);
    return c.html(removeKeyPage(await base(c), p, pid));
  });
  op.post("/people/:id/passkeys/:pid/remove", async (c) => {
    const p = await person(c);
    const pid = c.req.param("pid");
    if (!p || !ID.test(pid)) return c.notFound();
    const to = `/operator/people/${encodeURIComponent(p.user.id)}`;
    // Checked on the server (src/operator/admin.ts): the gate needs a passkey, so removing the last one would lock the operator out.
    const r = await admin(c).removePasskey(p.user.id, pid);
    if (!r.ok) return r.error === "not_found" ? c.notFound() : r.error === "own_last_passkey" ? back(c, to, "err", ownLastKeyNote) : back(c, to, "info", "That passkey was already gone.");
    return back(c, to, "ok", "Passkey removed.");
  });

  op.post("/people/:id/export", async (c) => {
    const p = await person(c);
    if (!p) return c.notFound();
    const r = await admin(c).personExport(p.user.id);
    if (!r.ok) return c.notFound();
    return new Response(JSON.stringify(r.data, null, 2), { headers: { "content-type": "application/json; charset=utf-8", "content-disposition": `attachment; filename="stem-data-${p.user.id.slice(0, 8)}-${new Date().toISOString().slice(0, 10)}.json"`, "cache-control": "no-store", "referrer-policy": "no-referrer" } });
  });

  op.get("/people/:id/delete", async (c) => {
    const p = await person(c);
    if (!p) return c.notFound();
    if (p.user.id === c.get("operator").userId) return back(c, `/operator/people/${encodeURIComponent(p.user.id)}`, "err", "You can't delete your own account. Another operator can do it.");
    const counts = await admin(c).deletionCounts(p.user.id);
    return counts ? c.html(deletePage(await base(c), p, counts)) : c.notFound();
  });
  op.post("/people/:id/delete", async (c) => {
    const p = await person(c);
    if (!p) return c.notFound();
    const to = `/operator/people/${encodeURIComponent(p.user.id)}`;
    if (p.user.id === c.get("operator").userId) return back(c, to, "err", "You can't delete your own account. Another operator can do it.");
    const f = await c.req.parseBody();
    const errors: FieldError[] = [];
    if (!svc.sameAddress(str(f.confirm1, 254), p.user.email)) errors.push({ field: "confirm1", message: "That isn't their email address." });
    if (!svc.sameAddress(str(f.confirm2, 254), p.user.email)) errors.push({ field: "confirm2", message: "The second entry doesn't match their email address." });
    const counts = await admin(c).deletionCounts(p.user.id);
    if (!counts) return c.notFound();
    if (errors.length) return c.html(deletePage(await base(c, false), p, counts, { errors }), 422);
    const r = await admin(c).deletePerson(p.user.id, str(f.confirm1, 254));
    if (!r.ok) {
      if (r.error === "not_found") return c.notFound();
      if (r.error === "confirmation_mismatch") return c.html(deletePage(await base(c, false), p, counts, { errors: [{ field: "confirm1", message: "That isn't their email address." }] }), 422);
      if (r.error === "own_account") return back(c, to, "err", "You can't delete your own account. Another operator can do it.");
      const did = [r.done.mandates ? plural(r.done.mandates, "agent") + " stopped" : "", r.done.apps ? `access of ${plural(r.done.apps, "app")} revoked` : ""].filter(Boolean);
      return back(c, to, "err", `The account is still there. ${did.length ? `Already done: ${did.join(", ")}. ` : ""}Nothing is lost by trying again.`);
    }
    return back(c, "/operator/people", "ok", "The account is deleted.");
  });

  // ---------- passkey resets ----------
  // The link in the mail to operators leads here. Opening it changes nothing; only the two forms do.
  const reset = (c: C) => admin(c).resetDetail(c.req.param("id") || "");

  op.get("/resets/:id", async (c) => { const d = await reset(c); return d ? c.html(resetPage(await base(c), d)) : c.notFound(); });

  const ownResetNote = "This request is about your own account. Another operator has to decide.";
  const closedNote = "This request isn't open anymore.";
  op.post("/resets/:id/approve", async (c) => {
    const d = await reset(c);
    if (!d) return c.notFound();
    const to = `/operator/resets/${encodeURIComponent(d.reset.id)}`;
    const r = await admin(c).approveReset(d.reset.id, (await c.req.parseBody()).confirmed === "1");
    if (r.ok) return back(c, to, "ok", "Approved. Now give them the reset code.");
    if (r.error === "not_found") return c.notFound();
    if (r.error === "not_confirmed") return c.html(resetPage(await base(c, false), d, { errors: [{ field: "confirmed", message: "Confirm with them first that the request is theirs, then tick the box." }] }), 422);
    return back(c, to, r.error === "own_account" ? "err" : "info", r.error === "own_account" ? ownResetNote : closedNote);
  });
  op.post("/resets/:id/deny", async (c) => {
    const d = await reset(c);
    if (!d) return c.notFound();
    const to = `/operator/resets/${encodeURIComponent(d.reset.id)}`;
    const end = (await c.req.parseBody()).sessions === "end";
    const r = await admin(c).denyReset(d.reset.id, end);
    if (r.ok) return back(c, to, "ok", `${r.takenBack ? "Approval taken back" : "Declined"}${end ? `, and ${plural(r.sessions, "session")} ended.` : ". They get an email."}`);
    if (r.error === "not_found") return c.notFound();
    return back(c, to, r.error === "own_account" ? "err" : "info", r.error === "own_account" ? ownResetNote : closedNote);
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
