// SPDX-License-Identifier: MIT
// Apps & clients: every registered client grouped by app, the form that registers one, and a client's own page
// (status, secret rotation, redirect addresses). A secret is rendered once, in the response to the POST that made it.
import { operatorPage, head, crumbs, table, row, rowHead, cell, status, when, day, idCode, empty, field, hidden, errorSummary, confirmForm, confirmLink, confirmPage, secretBlock, kv, esc, plural, type FieldError } from "./kit";
import type { Base } from "./overview";
import type { ClientRow } from "../../../operator/read";
import type { AuditRow } from "../../../operator/audit";

export type ClientForm = { app?: string; name?: string; redirect_uris?: string; post_logout_redirect_uris?: string; uri?: string; skip_consent?: boolean; resources?: string[] };
const err = (errors: FieldError[], f: string) => errors.find((e) => e.field === f)?.message;

const stateOf = (c: ClientRow) => (c.disabled ? status("off", "Switched off") : status("live", "Active"));

const disabledNote = `<div class="warnbox" role="note"><p><strong>Client changes are off.</strong> OPERATOR_TOKEN is not set (or shorter than 32 characters). It is the key to Better Auth's client endpoints, so stem can't register or change clients until it is set. You can still read everything here.</p></div>`;

function newClientForm(b: Base, o: { values: ClientForm; errors: FieldError[]; resources: string[]; sealed: string[] }) {
  const v = o.values;
  const picked = new Set(v.resources || []);
  const res = o.resources.length
    ? `<fieldset class="fld"><legend class="lbl">Resources <span class="opt">(optional)</span></legend><p class="small">APIs that get signed access tokens for this client. Leave empty for opaque tokens. Sealed apps can't have any.</p><div class="chk-list">${o.resources.map((r, i) => `<div class="check"><input type="checkbox" id="f-res-${i}" name="resources" value="${esc(r)}"${picked.has(r) ? " checked" : ""}><label for="f-res-${i}">${esc(r)}</label></div>`).join("")}</div>${err(o.errors, "resources") ? `<p class="field-err" id="f-resources">${esc(err(o.errors, "resources")!)}</p>` : ""}</fieldset>`
    : "";
  return `<form class="form" method="post" action="/operator/apps" novalidate>${hidden("_csrf", b.csrf)}
<div class="row2">${field({ name: "app", label: "App", value: v.app, error: err(o.errors, "app"), required: true, hint: "Lowercase letters, digits and dashes, like drop or flight-school. Teams and the directory API use it.", mono: true, maxlength: 40 })}${field({ name: "name", label: "Client name", value: v.name, error: err(o.errors, "name"), required: true, hint: "What people see on the consent screen.", maxlength: 120 })}</div>
${field({ name: "redirect_uris", label: "Redirect addresses", value: v.redirect_uris, textarea: 3, error: err(o.errors, "redirect_uris"), required: true, mono: true, hint: "One per line, https:// only. They must match exactly." })}
${field({ name: "post_logout_redirect_uris", label: "After sign-out addresses", value: v.post_logout_redirect_uris, textarea: 2, error: err(o.errors, "post_logout_redirect_uris"), optional: true, mono: true, hint: "One per line, same rules." })}
${field({ name: "uri", label: "App home page", value: v.uri, type: "url", error: err(o.errors, "uri"), optional: true, mono: true, placeholder: "https://" })}
${res}
<div class="check"><input type="checkbox" id="f-skip" name="skip_consent" value="1"${v.skip_consent ? " checked" : ""}><label for="f-skip">Skip the consent screen<span class="small">For apps the studio runs itself. Outside apps should ask people.</span></label></div>
<div class="actions"><button class="ob" type="submit" data-busy="Registering…">Register client</button><span class="small">The secret is shown once, on the next page.</span></div></form>`;
}

export function appsPage(b: Base, o: { clients: ClientRow[]; canChange: boolean; resources: string[]; values?: ClientForm; errors?: FieldError[]; sealed: string[] }) {
  const errors = o.errors || [];
  const apps = [...new Set(o.clients.map((c) => c.app || "—"))];
  const groups = apps.map((app) => {
    const list = o.clients.filter((c) => (c.app || "—") === app);
    const rows = list.map((c) =>
      row([
        rowHead("Name", `<a class="row-link" href="/operator/apps/${encodeURIComponent(c.clientId)}">${esc(c.name)}</a>${c.sealed ? `<span class="meta">sealed app</span>` : ""}`),
        cell("Client ID", idCode(c.clientId, 12)),
        cell("Status", stateOf(c)),
        cell("Signed in", `${c.signedIn}`, "num"),
        cell("Created", day(c.createdAt)),
      ], c.disabled ? "off" : ""),
    );
    return `<section class="blk" aria-labelledby="app-${esc(app)}"><h2 id="app-${esc(app)}">${esc(app)}</h2>${table({ caption: `Clients of ${app}`, fixed: true, cols: [{ label: "Name", w: 30 }, { label: "Client ID", w: 24 }, { label: "Status", w: 24 }, { label: "Signed in", cls: "num", w: 14 }, { label: "Created", w: 18 }], rows })}</section>`;
  });

  const list = o.clients.length
    ? groups.join("")
    : `<div class="blk">${empty("No clients yet.", "A client is how an app signs people in through stem. Register the first one below.", o.canChange ? `<a class="ob" href="#new-client">Register the first client</a>` : "")}</div>`;
  const sub = o.clients.length ? `${plural(o.clients.length, "client")} across ${plural(apps.length, "app")}. "Signed in" counts people with a live refresh token.` : "Nothing is registered, so nobody can sign in to an app yet.";

  return operatorPage({
    title: "Apps & clients",
    nav: "apps",
    email: b.email,
    legal: b.legal,
    flash: b.flash,
    body: `${head({ eyebrow: "apps & clients", title: "Apps & clients", sub, acts: o.canChange && o.clients.length ? `<a class="ob" href="#new-client">New client</a>` : "" })}
${errors.length ? errorSummary(errors) : ""}${list}
<section class="blk card" id="new-client" aria-labelledby="h-new"><h2 id="h-new">Register a client</h2>${o.canChange ? newClientForm(b, { values: o.values || {}, errors, resources: o.resources, sealed: o.sealed }) : disabledNote}</section>`,
  });
}

const URIS = (list: string[]) => list.join("\n");

export function clientPage(b: Base, o: { client: ClientRow; resources: string[]; activity: AuditRow[]; actors: Map<string, string>; canChange: boolean; secret?: { value: string; kind: "created" | "rotated" }; uriValues?: { redirect: string; logout: string }; errors?: FieldError[] }) {
  const c = o.client;
  const errors = o.errors || [];
  const id = encodeURIComponent(c.clientId);
  const back = `/operator/apps/${id}`;
  const acts = !o.canChange
    ? ""
    : `${c.disabled
        ? `<form method="post" action="${back}/enable" class="inline">${hidden("_csrf", b.csrf)}<button class="ob" type="submit" data-busy="Switching on…">Switch on</button></form>`
        : confirmLink({ id: "c-disable", href: `${back}/disable`, label: "Switch off", form: disableForm(b, c) })}${confirmLink({ id: "c-rotate", href: `${back}/rotate`, label: "Rotate secret", form: rotateForm(b, c) })}`;
  const secret = o.secret
    ? secretBlock({ secret: o.secret.value, title: o.secret.kind === "created" ? "Client secret" : "New client secret", note: o.secret.kind === "rotated" ? "The old secret no longer works. Give the app this one." : "Give it to the app now." }) +
      `<p class="actions"><a class="ob quiet" href="/operator/apps">Done, I've saved it</a></p>`
    : "";
  const uris = o.uriValues || { redirect: URIS(c.redirectUris), logout: URIS(c.postLogoutRedirectUris) };
  const uriForm = o.canChange
    ? `<form class="form wide" method="post" action="${back}/uris" novalidate>${hidden("_csrf", b.csrf)}<div class="row2">${field({ name: "redirect_uris", label: "Redirect addresses", value: uris.redirect, textarea: 4, required: true, mono: true, error: err(errors, "redirect_uris"), hint: "One per line. An address that isn't listed here can't receive a sign-in." })}${field({ name: "post_logout_redirect_uris", label: "After sign-out addresses", value: uris.logout, textarea: 4, optional: true, mono: true, error: err(errors, "post_logout_redirect_uris"), hint: "One per line." })}</div><div class="actions"><button class="ob" type="submit" data-busy="Saving…">Save addresses</button></div></form>`
    : `<div class="row2"><div><h3>Redirect addresses</h3><pre class="json">${esc(URIS(c.redirectUris) || "—")}</pre></div><div><h3>After sign-out addresses</h3><pre class="json">${esc(URIS(c.postLogoutRedirectUris) || "—")}</pre></div></div>`;
  const feed = o.activity.length
    ? `<ol class="feed">${o.activity.map((r) => `<li>${when(r.at)}<span class="what"><strong>${esc(o.actors.get(r.actor) || r.actor)}</strong> ${esc(r.summary)}<code>${esc(r.action)}</code></span></li>`).join("")}</ol>`
    : `<p class="small">Nothing recorded for this client yet.</p>`;

  return operatorPage({
    title: c.name,
    nav: "apps",
    email: b.email,
    legal: b.legal,
    flash: b.flash,
    body: `${crumbs([{ href: "/operator/apps", label: "Apps & clients" }, { label: c.name }])}
${head({ eyebrow: `client of ${c.app || "no app"}`, title: c.name, sub: c.disabled ? "Switched off. People can't sign in through this client." : undefined, acts })}
${errors.length ? errorSummary(errors) : ""}${secret}
<div class="cols"><section class="card" aria-labelledby="h-det"><h2 id="h-det">Details</h2>${kv([
      ["Status", stateOf(c)],
      ["App", esc(c.app || "—")],
      ["Client ID", `<code class="mono">${esc(c.clientId)}</code>`],
      ["Created", when(c.createdAt)],
      ["Updated", when(c.updatedAt)],
      ["Secret sent as", `<code class="mono">${esc(c.authMethod)}</code>`],
      ["Consent screen", c.skipConsent ? "Skipped" : "Asked for"],
      ["Person id", c.sealed ? "Sealed: its own id per person" : "Shared stem id"],
      ["Signed in", `${plural(c.signedIn, "person", "people")} with a live refresh token`],
    ])}</section>
<section class="card" aria-labelledby="h-res"><h2 id="h-res">Resources</h2>${o.resources.length ? `<ul class="list">${o.resources.map((r) => `<li><span class="main mono">${esc(r)}</span></li>`).join("")}</ul>` : `<p class="small">None.</p>`}</section></div>
<section class="blk card" aria-labelledby="h-uris"><h2 id="h-uris">Addresses</h2>${uriForm}</section>
<section class="blk card" aria-labelledby="h-act"><h2 id="h-act">Recent changes</h2>${feed}</section>`,
  });
}

function disableForm(b: Base, c: ClientRow) {
  return confirmForm({
    action: `/operator/apps/${encodeURIComponent(c.clientId)}/disable`, csrf: b.csrf, title: `Switch off ${c.name}?`,
    body: `<p>People can't sign in through this client while it is off, and the app's directory API calls fail. Nothing is deleted. You can switch it back on at any time.</p>`,
    confirmLabel: "Switch off", cancelHref: `/operator/apps/${encodeURIComponent(c.clientId)}`, busyLabel: "Switching off…",
  });
}
function rotateForm(b: Base, c: ClientRow) {
  return confirmForm({
    action: `/operator/apps/${encodeURIComponent(c.clientId)}/rotate`, csrf: b.csrf, title: `Rotate the secret of ${c.name}?`,
    body: `<p>The current secret stops working the moment you confirm. ${esc(c.app || "The app")} can't sign anyone in or refresh tokens until you give it the new secret.</p><p>The new secret is shown once, on the next page.</p>`,
    confirmLabel: "Rotate secret", cancelHref: `/operator/apps/${encodeURIComponent(c.clientId)}`, busyLabel: "Rotating…",
  });
}

/** The secret and nothing else: used when the client page can't be built after the secret exists. The secret must still reach the operator. */
export function secretOnlyPage(b: Base, o: { name: string; clientId: string; secret: string; kind: "created" | "rotated" }) {
  return operatorPage({
    title: o.name,
    nav: "apps",
    email: b.email,
    legal: b.legal,
    body: `${crumbs([{ href: "/operator/apps", label: "Apps & clients" }, { label: o.name }])}
${head({ eyebrow: "client", title: o.name, sub: "stem couldn't load the rest of this page, so only the secret is shown. Copy it now." })}
${secretBlock({ secret: o.secret, title: o.kind === "created" ? "Client secret" : "New client secret", note: o.kind === "rotated" ? "The old secret no longer works. Give the app this one." : "Give it to the app now." })}
<p class="actions"><a class="ob quiet" href="/operator/apps">Done, I've saved it</a></p>
<p class="small">Client ID: <code class="mono">${esc(o.clientId)}</code></p>`,
  });
}

export const disablePage = (b: Base, c: ClientRow) => confirmPage({ title: "Switch off client", nav: "apps", email: b.email, legal: b.legal, flash: b.flash, crumbs: crumbs([{ href: "/operator/apps", label: "Apps & clients" }, { href: `/operator/apps/${encodeURIComponent(c.clientId)}`, label: c.name }, { label: "Switch off" }]), form: disableForm(b, c) });
export const rotatePage = (b: Base, c: ClientRow) => confirmPage({ title: "Rotate secret", nav: "apps", email: b.email, legal: b.legal, flash: b.flash, crumbs: crumbs([{ href: "/operator/apps", label: "Apps & clients" }, { href: `/operator/apps/${encodeURIComponent(c.clientId)}`, label: c.name }, { label: "Rotate secret" }]), form: rotateForm(b, c) });
