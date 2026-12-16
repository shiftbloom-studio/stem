// SPDX-License-Identifier: MIT
// Organizations: teams per app with their members and open invitations, and the forms that create a team,
// add or invite someone, change a role or remove a member. Renaming and deleting stay with the app's directory API.
import { operatorPage, head, crumbs, table, row, rowHead, cell, when, day, empty, field, hidden, errorSummary, confirmForm, confirmLink, confirmPage, kv, esc, plural, count, type FieldError, type Col } from "./kit";
import type { Base } from "./overview";
import type { orgList, orgDetail, OrgSort } from "../../../operator/read";
import { STEM_WIDE } from "../../../operator/read";

type List = Awaited<ReturnType<typeof orgList>>;
type Detail = NonNullable<Awaited<ReturnType<typeof orgDetail>>>;
const err = (errors: FieldError[], f: string) => errors.find((e) => e.field === f)?.message;

export type OrgQuery = { app?: string; sort: OrgSort; dir: "asc" | "desc"; page: number };
export const orgHref = (q: Partial<OrgQuery> & { app?: string }) => {
  const p = new URLSearchParams();
  if (q.app) p.set("app", q.app);
  if (q.sort && !(q.sort === "created" && q.dir === "desc")) { p.set("sort", q.sort); p.set("dir", q.dir || "asc"); }
  if (q.page && q.page > 1) p.set("page", String(q.page));
  const s = p.toString();
  return `/operator/orgs${s ? `?${s}` : ""}`;
};

export type TeamForm = { app?: string; name?: string; slug?: string; owner_email?: string };

export function orgsPage(b: Base, o: { list: List; query: OrgQuery; knownApps: string[]; values?: TeamForm; errors?: FieldError[] }) {
  const { list, query: q } = o;
  const errors = o.errors || [];
  const v = o.values || {};
  const sortCol = (key: OrgSort, label: string, extra = ""): Col => ({ label, cls: extra, sort: { href: orgHref({ app: q.app, sort: key, dir: q.sort === key && q.dir === "asc" ? "desc" : "asc" }), dir: q.sort === key ? (q.dir === "asc" ? "ascending" : "descending") : null } });
  const rows = list.rows.map((r) =>
    row([
      rowHead("Name", `<a class="row-link" href="/operator/orgs/${encodeURIComponent(r.id)}">${esc(r.name)}</a>`),
      cell("Slug", `<span class="mono">${esc(r.slug)}</span>`),
      cell("App", r.app ? esc(r.app) : `<span class="dim">stem-wide</span>`),
      cell("Members", String(r.members), "num"),
      cell("Created", day(r.createdAt)),
    ]),
  );
  const chip = (label: string, app: string | undefined, n?: number) => `<a class="chip" href="${orgHref({ app, sort: q.sort, dir: q.dir })}"${(q.app || "") === (app || "") ? ` aria-current="true"` : ""}>${esc(label)}${n !== undefined ? ` · ${count(n)}` : ""}</a>`;
  const filters = list.all
    ? `<nav class="filters" aria-label="Filter by app">${chip("All", undefined, list.all)}${list.apps.map((a) => chip(a, a)).join("")}${list.stemWide ? chip("Stem-wide", STEM_WIDE, list.stemWide) : ""}</nav>`
    : "";
  const body = list.total
    ? `${table({ caption: "Teams", cols: [sortCol("name", "Name"), sortCol("slug", "Slug"), sortCol("app", "App"), sortCol("members", "Members", "num"), sortCol("created", "Created")], rows })}${pagerHtml(list, q)}`
    : empty(list.all ? "No teams for this filter." : "No teams yet.", list.all ? "Pick another app above, or create one below." : "A team groups the people of one app. Create the first one below, with its first owner.", `<a class="ob" href="#new-team">Create a team</a>`);

  const appOptions = [{ value: "", label: "Choose an app…" }, ...o.knownApps.map((a) => ({ value: a, label: a })), { value: STEM_WIDE, label: "Stem-wide (every app but sealed ones sees it)" }];
  const form = `<form class="form" method="post" action="/operator/orgs" novalidate>${hidden("_csrf", b.csrf)}
<div class="row2">${field({ name: "app", label: "App", value: v.app, select: appOptions, required: true, error: err(errors, "app") })}${field({ name: "name", label: "Team name", value: v.name, required: true, maxlength: 120, error: err(errors, "name") })}</div>
<div class="row2">${field({ name: "slug", label: "Slug", value: v.slug, required: true, mono: true, maxlength: 63, hint: "Lowercase letters, digits and dashes. Unique across all apps.", error: err(errors, "slug") })}${field({ name: "owner_email", label: "First owner", value: v.owner_email, type: "email", optional: true, autocomplete: "off", hint: "An account is created for an address stem doesn't know yet.", error: err(errors, "owner_email") })}</div>
<div class="actions"><button class="ob" type="submit" data-busy="Creating…">Create team</button></div></form>`;

  return operatorPage({
    title: "Organizations",
    nav: "orgs",
    email: b.email,
    legal: b.legal,
    flash: b.flash,
    body: `${head({ eyebrow: "organizations", title: "Organizations", sub: list.all ? `${plural(list.all, "team")}. Apps manage names and logos through the directory API; here you fix memberships and invitations.` : "Teams group the people of one app.", acts: list.all ? `<a class="ob" href="#new-team">New team</a>` : "" })}
${errors.length ? errorSummary(errors) : ""}${filters}${body}
<section class="blk card" id="new-team" aria-labelledby="h-new"><h2 id="h-new">Create a team</h2>${form}</section>`,
  });
}

const pagerHtml = (list: List, q: OrgQuery) => {
  if (list.pages <= 1) return "";
  const href = (n: number) => orgHref({ ...q, page: n });
  const links: string[] = [];
  const near = new Set([1, list.pages, list.page - 1, list.page, list.page + 1]);
  let last = 0;
  for (let n = 1; n <= list.pages; n++) {
    if (!near.has(n)) continue;
    if (n - last > 1) links.push(`<span aria-hidden="true">…</span>`);
    links.push(`<a href="${esc(href(n))}"${n === list.page ? ` aria-current="page" aria-label="Page ${n}, current"` : ` aria-label="Page ${n}"`}>${n}</a>`);
    last = n;
  }
  return `<nav class="pager" aria-label="Pages">${list.page > 1 ? `<a href="${esc(href(list.page - 1))}">‹ Previous</a>` : `<span aria-disabled="true">‹ Previous</span>`}${links.join("")}${list.page < list.pages ? `<a href="${esc(href(list.page + 1))}">Next ›</a>` : `<span aria-disabled="true">Next ›</span>`}</nav>`;
};

// ---------- one team ----------

export type MemberForms = { add?: { email?: string; role?: string }; invite?: { email?: string; role?: string; days?: string } };

const roleSelect = (roles: string[], current: string, name = "role", id?: string) => `<select name="${name}"${id ? ` id="${id}"` : ""} aria-label="Role" data-role-select data-initial="${esc(current)}">${roles.map((r) => `<option value="${esc(r)}"${r === current ? " selected" : ""}>${esc(r)}</option>`).join("")}</select>`;

function removeForm(b: Base, d: Detail, m: Detail["members"][number]) {
  const person = m.name || m.email;
  return confirmForm({
    action: `/operator/orgs/${encodeURIComponent(d.org.id)}/members/${encodeURIComponent(m.userId)}/remove`, csrf: b.csrf, title: `Remove ${person} from ${d.org.name}?`,
    body: `<p>They lose this team's role in ${d.org.app ? esc(d.org.app) : "every app"} the next time they sign in or refresh a token. Their account stays. You can add them again.</p>`,
    confirmLabel: "Remove from team", cancelHref: `/operator/orgs/${encodeURIComponent(d.org.id)}`, busyLabel: "Removing…",
  });
}

export function orgPage(b: Base, o: { d: Detail; roles: string[]; inviteRoles: string[]; forms?: MemberForms; errors?: FieldError[]; formName?: "add" | "invite" }) {
  const { d } = o;
  const errors = o.errors || [];
  const oid = encodeURIComponent(d.org.id);
  const members = d.members.map((m, i) =>
    row([
      rowHead("Person", `<a class="row-link" href="/operator/people/${encodeURIComponent(m.userId)}">${esc(m.name || m.email)}</a>${m.name ? `<span class="meta">${esc(m.email)}</span>` : ""}${m.emailVerified ? "" : `<span class="meta">unconfirmed</span>`}`),
      cell("Role", `<form class="inline" method="post" action="/operator/orgs/${oid}/members/${encodeURIComponent(m.userId)}/role">${hidden("_csrf", b.csrf)}${roleSelect(o.roles, m.role)}<button class="ob quiet sm" type="submit" data-save>Save role</button></form>`),
      cell("Joined", day(m.joinedAt)),
      cell("", confirmLink({ id: `rm-${i}`, href: `/operator/orgs/${oid}/members/${encodeURIComponent(m.userId)}/remove`, label: "Remove", form: removeForm(b, d, m), aria: `Remove ${m.name || m.email}` }), "act"),
    ]),
  );
  const memberTable = d.members.length
    ? table({ caption: "Members", cols: [{ label: "Person" }, { label: "Role" }, { label: "Joined" }, { label: "Actions", hidden: true }], rows: members })
    : empty("No members yet.", "Add the first person below. Give them the owner role so the team can run itself.");

  const pending = d.pending.length
    ? `<ul class="list">${d.pending.map((i) => `<li><span class="main"><strong>${esc(i.email)}</strong><span class="meta">${esc(i.role || "member")} · expires ${when(i.expiresAt)} · by ${esc(i.inviter || "someone who left")}</span></span><form class="inline" method="post" action="/operator/orgs/${oid}/invitations/${encodeURIComponent(i.id)}/cancel">${hidden("_csrf", b.csrf)}<button class="ob quiet sm" type="submit" data-busy="Cancelling…" aria-label="Cancel the invitation for ${esc(i.email)}">Cancel invitation</button></form></li>`).join("")}</ul>`
    : `<p class="small">No open invitations.</p>`;
  const past = d.others.length
    ? `<details><summary class="small">Earlier invitations (${d.others.length})</summary><ul class="list">${d.others.map((i) => `<li><span class="main">${esc(i.email)}<span class="meta">${esc(i.role || "member")} · ${esc(i.status)} · ${when(i.createdAt)}</span></span></li>`).join("")}</ul></details>`
    : "";

  const addV = o.forms?.add || {};
  const invV = o.forms?.invite || {};
  const eh = (f: string, name: "add" | "invite") => (o.formName === name ? err(errors, f) : undefined);
  const addForm = `<form class="form" method="post" action="/operator/orgs/${oid}/members" novalidate>${hidden("_csrf", b.csrf)}<div class="row2">${field({ name: "email", label: "Email address", type: "email", value: addV.email, required: true, error: eh("email", "add"), hint: "An account is created if stem doesn't know the address." })}${field({ name: "role", label: "Role", value: addV.role || "member", select: o.roles.map((r) => ({ value: r, label: r })), error: eh("role", "add") })}</div><div class="actions"><button class="ob" type="submit" data-busy="Adding…">Add member</button></div></form>`;
  const inviteForm = `<form class="form" method="post" action="/operator/orgs/${oid}/invitations" novalidate>${hidden("_csrf", b.csrf)}<div class="row2">${field({ name: "invite_email", label: "Email address", type: "email", value: invV.email, required: true, error: eh("invite_email", "invite"), hint: "stem emails a link. The person accepts it after signing in." })}${field({ name: "invite_role", label: "Role", value: invV.role || "member", select: o.inviteRoles.map((r) => ({ value: r, label: r })), error: eh("invite_role", "invite"), hint: "Owners are added directly, not invited." })}</div><div class="row2">${field({ name: "days", label: "Expires after", value: invV.days || "7", select: ["3", "7", "14", "30"].map((n) => ({ value: n, label: `${n} days` })) })}</div><div class="actions"><button class="ob" type="submit" data-busy="Sending…">Send invitation</button></div></form>`;

  const meta = Object.keys(d.metadata).length ? `<pre class="json">${esc(JSON.stringify(d.metadata, null, 2))}</pre>` : `<p class="small">No metadata.</p>`;
  const feed = d.activity.length
    ? `<ol class="feed">${d.activity.map((r) => `<li>${when(r.at)}<span class="what"><strong>${esc(d.actors.get(r.actor) || r.actor)}</strong> ${esc(r.summary)}<code>${esc(r.action)}</code></span></li>`).join("")}</ol>`
    : `<p class="small">Nothing recorded for this team yet.</p>`;

  return operatorPage({
    title: d.org.name,
    nav: "orgs",
    email: b.email,
    legal: b.legal,
    flash: b.flash,
    body: `${crumbs([{ href: "/operator/orgs", label: "Organizations" }, { label: d.org.name }])}
${head({ eyebrow: d.org.app ? `team of ${d.org.app}` : "stem-wide team", title: d.org.name, sub: `${plural(d.members.length, "member")}. Renaming, the logo and deletion belong to the app, through the directory API.` })}
${errors.length ? errorSummary(errors) : ""}
<section aria-labelledby="h-mem"><h2 id="h-mem">Members</h2>${memberTable}</section>
<div class="grid2 blk"><section class="card" aria-labelledby="h-add"><h2 id="h-add">Add a member</h2>${addForm}</section><section class="card" aria-labelledby="h-inv"><h2 id="h-inv">Invite by email</h2>${inviteForm}</section></div>
<section class="blk card" aria-labelledby="h-pend"><h2 id="h-pend">Invitations${d.pending.length ? ` (${d.pending.length} open)` : ""}</h2>${pending}${past}</section>
<div class="grid2 blk"><section class="card" aria-labelledby="h-det"><h2 id="h-det">Details</h2>${kv([["App", d.org.app ? esc(d.org.app) : "None, stem-wide"], ["Slug", `<code class="mono">${esc(d.org.slug)}</code>`], ["Team ID", `<code class="mono">${esc(d.org.id)}</code>`], ["Created", when(d.org.createdAt)]])}<h3 class="mt">Metadata</h3>${meta}</section><section class="card" aria-labelledby="h-act"><h2 id="h-act">Recent changes</h2>${feed}</section></div>`,
  });
}

export function removeMemberPage(b: Base, d: Detail, m: Detail["members"][number]) {
  const oid = encodeURIComponent(d.org.id);
  return confirmPage({ title: "Remove member", nav: "orgs", email: b.email, legal: b.legal, flash: b.flash, crumbs: crumbs([{ href: "/operator/orgs", label: "Organizations" }, { href: `/operator/orgs/${oid}`, label: d.org.name }, { label: "Remove member" }]), form: removeForm(b, d, m) });
}
