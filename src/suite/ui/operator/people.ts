// SPDX-License-Identifier: MIT
// People: find someone by email (a POST, so the address never reaches a URL), see what stem holds about them,
// help them (end a session, remove a passkey) and fulfil requests (export, delete).
import { operatorPage, head, crumbs, table, row, rowHead, cell, status, when, day, idCode, empty, field, hidden, errorSummary, confirmForm, confirmLink, confirmPage, kv, pager, esc, plural, count, type FieldError } from "./kit";
import type { Base } from "./overview";
import type { peopleList, personDetail } from "../../../operator/read";
import type { waitingResets } from "../../../recovery/reset";
import type { deletionCounts } from "../../../operator/service";
import { browserOf } from "../../../ua";

type People = Awaited<ReturnType<typeof peopleList>>;
type Person = NonNullable<Awaited<ReturnType<typeof personDetail>>>;
type Counts = Awaited<ReturnType<typeof deletionCounts>>;
type Found = { email: string; matches: { id: string; email: string; name: string; emailVerified: number; createdAt: string }[]; tooShort?: boolean };

const stateOf = (verified: unknown) => (verified ? status("ok", "Confirmed") : status("off", "Unconfirmed"));
const err = (errors: FieldError[], f: string) => errors.find((e) => e.field === f)?.message;

function personRow(p: { id: string; name: string; email: string; emailVerified: unknown; createdAt: unknown; teams?: number }) {
  return row([
    rowHead("Person", `<a class="row-link" href="/operator/people/${encodeURIComponent(p.id)}">${esc(p.name || p.email)}</a>${p.name ? `<span class="meta">${esc(p.email)}</span>` : ""}`),
    cell("Status", stateOf(p.emailVerified)),
    cell("Created", day(p.createdAt)),
    ...(p.teams !== undefined ? [cell("Teams", String(p.teams), "num")] : []),
  ]);
}

export function peoplePage(b: Base, o: { list: People; found?: Found; errors?: FieldError[]; resets?: Awaited<ReturnType<typeof waitingResets>> }) {
  const errors = o.errors || [];
  const f = o.found;
  const search = `<form class="find" method="post" action="/operator/people/search" role="search" novalidate>${hidden("_csrf", b.csrf)}${field({ name: "email", label: "Email address", type: "text", value: f?.email, required: true, autocomplete: "off", inputmode: "email", error: err(errors, "email"), hint: "The whole address, or how it starts. The address stays out of the page's URL." })}<button class="ob" type="submit" data-busy="Searching…">Find</button></form>`;
  const results = f
    ? `<section class="blk" aria-labelledby="h-res"><h2 id="h-res">${f.matches.length ? `${plural(f.matches.length, "match", "matches")}` : "No match"}</h2>${f.matches.length ? table({ caption: "Matching accounts", cols: [{ label: "Person" }, { label: "Status" }, { label: "Created" }], rows: f.matches.map((m) => personRow(m)) }) + (f.matches.length === 20 ? `<p class="small">Showing the first 20. Type more of the address to narrow it down.</p>` : "") : empty("Nobody has that address.", "Check the spelling, or type less of it. Addresses are matched from the start.")}</section>`
    : "";
  const newest = o.list.rows.length
    ? table({ caption: "Newest accounts", cols: [{ label: "Person" }, { label: "Status" }, { label: "Created" }, { label: "Teams", cls: "num" }], rows: o.list.rows.map((p) => personRow(p)) }) + pager({ newer: o.list.cursor ? "/operator/people" : null, older: o.list.next ? `/operator/people?after=${encodeURIComponent(o.list.next)}` : null })
    : empty("No accounts yet.", "People appear here after their first sign-in, or when an app invites them to a team.");
  const resets = o.resets?.length
    ? `<section class="blk" aria-labelledby="h-rst"><h2 id="h-rst">Passkey resets waiting</h2>${table({ caption: "Passkey resets waiting for a decision", cols: [{ label: "Person" }, { label: "Asked" }, { label: "Lapses" }], rows: o.resets.map((r) => row([rowHead("Person", `<a class="row-link" href="/operator/resets/${encodeURIComponent(r.id)}">${esc(r.name || r.email)}</a>${r.name ? `<span class="meta">${esc(r.email)}</span>` : ""}`), cell("Asked", when(r.createdAt)), cell("Lapses", when(r.expiresAt))])) })}</section>`
    : "";
  return operatorPage({
    title: "People",
    nav: "people",
    email: b.email,
    legal: b.legal,
    flash: b.flash,
    body: `${head({ eyebrow: "people", title: "People", sub: `${plural(o.list.total, "account")}. Find one to see what stem holds, to help with a lost session or device, or to answer a data request.` })}
${errors.length ? errorSummary(errors) : ""}${resets ? `${resets}<div class="blk">${search}</div>` : search}${results}
<section class="blk" aria-labelledby="h-new"><h2 id="h-new">${o.list.cursor ? "Older accounts" : "Newest accounts"}</h2>${newest}</section>`,
  });
}

const methodLabel = (s: { authMethod?: string | null; passkeySynced?: boolean | number | null }) =>
  s.authMethod === "passkey" ? (s.passkeySynced ? "passkey, synced" : "passkey") : s.authMethod === "email_code" ? "email code" : "unknown method";

export function personPage(b: Base, o: { p: Person; currentSession: string; operatorId: string }) {
  const { p } = o;
  const u = p.user;
  const uid = encodeURIComponent(u.id);
  const name = u.name || u.email;
  const own = u.id === o.operatorId;

  const endAll = confirmForm({ action: `/operator/people/${uid}/sessions/end-all`, csrf: b.csrf, title: `End all sessions of ${name}?`, body: `<p>${plural(p.sessions.length, "session")} end now and apps stop refreshing tokens for them. They can sign in again with a passkey or an email code.${own ? " This includes the session you are using." : ""}</p>`, confirmLabel: "End all sessions", cancelHref: `/operator/people/${uid}`, busyLabel: "Ending…" });
  const sessions = p.sessions.length
    ? `<ul class="list">${p.sessions.map((s) => `<li><span class="main"><strong>${esc(browserOf(s.userAgent))}</strong><span class="meta">${esc(methodLabel(s))} · since ${when(s.createdAt)} · expires ${when(s.expiresAt)}${s.ipAddress ? ` · ${esc(s.ipAddress)}` : ""}</span></span>${s.id === o.currentSession ? `<span class="small">This is your session</span>` : confirmLink({ id: `s-${s.id}`, href: `/operator/people/${uid}/sessions/${encodeURIComponent(s.id)}/end`, label: "End", aria: `End the ${browserOf(s.userAgent)} session`, form: endOne(b, u.id, s.id, name) })}</li>`).join("")}</ul><div class="actions mt">${confirmLink({ id: "s-all", href: `/operator/people/${uid}/sessions/end-all`, label: "End all sessions", form: endAll })}</div>`
    : `<p class="small">No open sessions.</p>`;

  const teams = p.teams.length
    ? `<ul class="list">${p.teams.map((t) => `<li><span class="main"><a href="/operator/orgs/${encodeURIComponent(t.id)}">${esc(t.name)}</a><span class="meta">${esc(t.app || "stem-wide")} · joined ${day(t.joinedAt)}</span></span><span class="st">${esc(t.role)}</span></li>`).join("")}</ul>`
    : `<p class="small">Not in any team.</p>`;
  const invites = p.invitations.length ? `<h3 class="mt">Open invitations</h3><ul class="list">${p.invitations.map((i) => `<li><span class="main"><a href="/operator/orgs/${encodeURIComponent(i.organizationId)}">${esc(i.orgName)}</a><span class="meta">${esc(i.role || "member")} · expires ${when(i.expiresAt)}</span></span></li>`).join("")}</ul>` : "";

  const passkeys = p.passkeys.length
    ? `<ul class="list">${p.passkeys.map((k, i) => `<li><span class="main"><strong>${esc(k.name || "Passkey")}</strong><span class="meta">${esc(k.deviceType === "multiDevice" ? "synced" : "this device only")} · added ${day(k.createdAt)}</span></span>${own && p.passkeys.length <= 1 ? `<span class="small">Needed to open this dashboard</span>` : confirmLink({ id: `k-${i}`, href: `/operator/people/${uid}/passkeys/${encodeURIComponent(k.id)}/remove`, label: "Remove", aria: `Remove passkey ${k.name || ""}`, form: removeKey(b, u.id, k.id, name, k.name) })}</li>`).join("")}</ul><p class="small mt">Their browser learns about a removed passkey the next time they sign in.</p>`
    : `<p class="small">No passkeys. They sign in with email codes.</p>`;

  const apps = p.apps.length ? `<ul class="list">${p.apps.map((a) => `<li><span class="main"><strong>${esc(a.name)}</strong><span class="meta">${esc(a.scopes.join(" "))}</span></span><span class="small">${a.last_used ? `last used ${day(a.last_used)}` : "allowed"}</span></li>`).join("")}</ul>` : `<p class="small">No app can act for them right now.</p>`;
  const agents = p.mandates === null ? "" : `<section class="card" aria-labelledby="h-ag"><h2 id="h-ag">Agents</h2>${p.mandates.length ? `<ul class="list">${p.mandates.map((m) => `<li><span class="main"><strong>${esc(m.purpose)}</strong><span class="meta">expires ${when(m.expiresAt)}</span></span>${status(m.status === "active" ? "live" : "off", m.status)}</li>`).join("")}</ul>` : `<p class="small">They haven't approved any agent.</p>`}</section>`;

  const feed = p.activity.length ? `<ol class="feed">${p.activity.map((r) => `<li>${when(r.at)}<span class="what"><strong>${esc(p.actors.get(r.actor) || r.actor)}</strong> ${esc(r.summary)}<code>${esc(r.action)}</code></span></li>`).join("")}</ol>` : `<p class="small">Nothing has been done to this account from here.</p>`;

  const data = `<section class="card" aria-labelledby="h-data"><h2 id="h-data">Data</h2><p class="small">Export gives you what the person could download themselves. Deleting removes the account for good.</p><div class="actions mt"><form class="inline" method="post" action="/operator/people/${uid}/export">${hidden("_csrf", b.csrf)}<button class="ob quiet" type="submit">Export as JSON</button></form>${own ? `<span class="small">Delete your own account on the <a href="/account">account page</a>.</span>` : `<a class="ob danger" href="/operator/people/${uid}/delete">Delete account…</a>`}</div></section>`;

  return operatorPage({
    title: "Person",
    nav: "people",
    email: b.email,
    legal: b.legal,
    flash: b.flash,
    body: `${crumbs([{ href: "/operator/people", label: "People" }, { label: name }])}
${head({ eyebrow: "person", title: name, meta: `${stateOf(u.emailVerified)}<span class="small">${esc(u.email)} · ID ${idCode(u.id, 12)} · since ${day(u.createdAt)}${u.name ? "" : " · no name set"}</span>` })}
<div class="grid2 blk"><div class="stackv"><section class="card" aria-labelledby="h-ses"><h2 id="h-ses">Sessions (${p.sessions.length})</h2>${sessions}</section><section class="card" aria-labelledby="h-app"><h2 id="h-app">Apps with access</h2>${apps}</section>${data}</div>
<div class="stackv"><section class="card" aria-labelledby="h-team"><h2 id="h-team">Teams (${p.teams.length})</h2>${teams}${invites}</section><section class="card" aria-labelledby="h-pk"><h2 id="h-pk">Passkeys (${p.passkeys.length})</h2>${passkeys}</section>${agents}<section class="card" aria-labelledby="h-q"><h2 id="h-q">Passes today</h2>${p.quota ? `<p>${count(p.quota.used)} used of ${count(p.quota.granted)} granted.</p>` : `<p class="small">None issued today.</p>`}</section><section class="card" aria-labelledby="h-op"><h2 id="h-op">Done from here</h2>${feed}</section></div></div>`,
  });
}

function endOne(b: Base, userId: string, sessionId: string, name: string) {
  return confirmForm({ action: `/operator/people/${encodeURIComponent(userId)}/sessions/${encodeURIComponent(sessionId)}/end`, csrf: b.csrf, title: `End this session of ${name}?`, body: `<p>That browser is signed out and apps stop refreshing tokens for it. They can sign in again.</p>`, confirmLabel: "End session", cancelHref: `/operator/people/${encodeURIComponent(userId)}`, busyLabel: "Ending…" });
}
function removeKey(b: Base, userId: string, keyId: string, name: string, label: string | null) {
  return confirmForm({ action: `/operator/people/${encodeURIComponent(userId)}/passkeys/${encodeURIComponent(keyId)}/remove`, csrf: b.csrf, title: `Remove ${label ? `the passkey "${label}"` : "this passkey"} from ${name}?`, body: `<p>It can't be used to sign in anymore. If it was their only passkey they fall back to email codes, and can't open the operator dashboard until they add a new one.</p>`, confirmLabel: "Remove passkey", cancelHref: `/operator/people/${encodeURIComponent(userId)}`, busyLabel: "Removing…" });
}

export const endSessionPage = (b: Base, p: Person, sessionId: string) => confirmPage({ title: "End session", nav: "people", email: b.email, legal: b.legal, flash: b.flash, crumbs: crumbs([{ href: "/operator/people", label: "People" }, { href: `/operator/people/${encodeURIComponent(p.user.id)}`, label: p.user.name || p.user.email }, { label: "End session" }]), form: endOne(b, p.user.id, sessionId, p.user.name || p.user.email) });
export const endAllPage = (b: Base, p: Person) => confirmPage({ title: "End all sessions", nav: "people", email: b.email, legal: b.legal, flash: b.flash, crumbs: crumbs([{ href: "/operator/people", label: "People" }, { href: `/operator/people/${encodeURIComponent(p.user.id)}`, label: p.user.name || p.user.email }, { label: "End all sessions" }]), form: confirmForm({ action: `/operator/people/${encodeURIComponent(p.user.id)}/sessions/end-all`, csrf: b.csrf, title: `End all sessions of ${p.user.name || p.user.email}?`, body: `<p>${plural(p.sessions.length, "session")} end now. They can sign in again.</p>`, confirmLabel: "End all sessions", cancelHref: `/operator/people/${encodeURIComponent(p.user.id)}`, busyLabel: "Ending…" }) });
export const removeKeyPage = (b: Base, p: Person, keyId: string) => confirmPage({ title: "Remove passkey", nav: "people", email: b.email, legal: b.legal, flash: b.flash, crumbs: crumbs([{ href: "/operator/people", label: "People" }, { href: `/operator/people/${encodeURIComponent(p.user.id)}`, label: p.user.name || p.user.email }, { label: "Remove passkey" }]), form: removeKey(b, p.user.id, keyId, p.user.name || p.user.email, p.passkeys.find((k) => k.id === keyId)?.name || null) });

export function deletePage(b: Base, p: Person, c: Counts, o: { errors?: FieldError[] } = {}) {
  const errors = o.errors || [];
  const uid = encodeURIComponent(p.user.id);
  const name = p.user.name || p.user.email;
  const parts = [plural(c.passkeys, "passkey"), plural(c.sessions, "open session"), plural(c.memberships, "team membership"), c.apps ? `the tokens of ${plural(c.apps, "app")}` : "", c.mandates ? `and stops ${plural(c.mandates, "agent")}` : ""].filter(Boolean);
  const owned = c.soleOwnerOf.length ? `<div class="warnbox" role="note"><p><strong>They are the only owner of ${esc(c.soleOwnerOf.join(", "))}.</strong> ${c.soleOwnerOf.length === 1 ? "That team" : "Those teams"} will have no owner afterwards. Add another owner first if ${c.soleOwnerOf.length === 1 ? "it" : "they"} should go on.</p></div>` : "";
  const form = confirmForm({
    action: `/operator/people/${uid}/delete`, csrf: b.csrf, title: `Delete the account of ${name}?`,
    body: `<p>This removes the account of <strong>${esc(p.user.email)}</strong>, ${esc(parts.join(", "))}. Apps keep only what they stored themselves. It can't be undone, and a fresh passkey sign-in from the last 15 minutes is what lets you do it.</p>${owned}`,
    extra: `<div class="form">${field({ name: "confirm1", label: "Type their email address to confirm", error: err(errors, "confirm1"), required: true, autocomplete: "off", hint: "The address in bold above." })}${field({ name: "confirm2", label: "Type it once more", error: err(errors, "confirm2"), required: true, autocomplete: "off" })}</div>`,
    confirmLabel: "Delete account for good", cancelHref: `/operator/people/${uid}`, busyLabel: "Deleting…",
  });
  return confirmPage({ title: "Delete account", nav: "people", email: b.email, legal: b.legal, flash: b.flash, crumbs: crumbs([{ href: "/operator/people", label: "People" }, { href: `/operator/people/${uid}`, label: name }, { label: "Delete account" }]), form: (errors.length ? errorSummary(errors) : "") + form });
}
