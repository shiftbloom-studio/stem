// SPDX-License-Identifier: MIT
// Flags: every app's feature flags with their switch, the form that adds one, and the two confirm steps
// (switch off, remove). Switching on needs no confirm step.
import { operatorPage, head, crumbs, table, row, rowHead, cell, status, when, empty, field, hidden, errorSummary, confirmForm, confirmLink, confirmPage, esc, plural, type FieldError } from "./kit";
import type { Base } from "./overview";
import type { Flag } from "../../flags";

export type FlagForm = { app?: string; key?: string; description?: string; enabled?: boolean };
const err = (errors: FieldError[], f: string) => errors.find((e) => e.field === f)?.message;
const path = (f: Flag) => `/operator/flags/${encodeURIComponent(f.app)}/${encodeURIComponent(f.key)}`;

function offForm(b: Base, f: Flag) {
  return confirmForm({
    action: `${path(f)}/off`, csrf: b.csrf, title: `Switch off ${f.key} for ${f.app}?`,
    body: `<p>${esc(f.app)} reads its flags about once a minute, so this reaches everyone who uses it shortly after you confirm. Nothing is deleted. You can switch it back on at any time.</p>`,
    confirmLabel: "Switch off", cancelHref: "/operator/flags", busyLabel: "Switching off…",
  });
}
function removeForm(b: Base, f: Flag) {
  return confirmForm({
    action: `${path(f)}/remove`, csrf: b.csrf, title: `Remove ${f.key} from ${f.app}?`,
    body: `<p>stem stops answering for this flag, and ${esc(f.app)} goes back to its own default for it. That default may be on or off: it is the app's choice, not the value shown here.</p>`,
    confirmLabel: "Remove flag", cancelHref: "/operator/flags", busyLabel: "Removing…",
  });
}

function newFlagForm(b: Base, v: FlagForm, errors: FieldError[]) {
  return `<form class="form" method="post" action="/operator/flags" novalidate>${hidden("_csrf", b.csrf)}
<div class="row2">${field({ name: "app", label: "App", value: v.app, error: err(errors, "app"), required: true, hint: "The app's name as in Apps & clients, like drop.", mono: true, maxlength: 40 })}${field({ name: "key", label: "Flag", value: v.key, error: err(errors, "key"), required: true, hint: "The name the app asks for. Lowercase letters, digits and dashes.", mono: true, maxlength: 40 })}</div>
${field({ name: "description", label: "What it switches", value: v.description, error: err(errors, "description"), optional: true, maxlength: 200, hint: "One line for whoever reads this list next." })}
<div class="check"><input type="checkbox" id="f-enabled" name="enabled" value="1"${v.enabled === false ? "" : " checked"}><label for="f-enabled">Start switched on</label></div>
<div class="actions"><button class="ob" type="submit" data-busy="Adding…">Add flag</button></div></form>`;
}

export function flagsPage(b: Base, o: { flags: Flag[]; values?: FlagForm; errors?: FieldError[] }) {
  const errors = o.errors || [];
  const apps = [...new Set(o.flags.map((f) => f.app))];
  const groups = apps.map((app) => {
    const rows = o.flags.filter((f) => f.app === app).map((f) => {
      // Names hold no underscore, so two flags never share an id.
      const id = `${f.app}__${f.key}`;
      const toggle = f.enabled
        ? confirmLink({ id: `off-${id}`, href: `${path(f)}/off`, label: "Switch off", aria: `Switch off ${f.key} for ${f.app}`, form: offForm(b, f) })
        : `<form method="post" action="${path(f)}/on" class="inline">${hidden("_csrf", b.csrf)}<button class="ob sm" type="submit" data-busy="Switching on…" aria-label="Switch on ${esc(f.key)} for ${esc(f.app)}">Switch on</button></form>`;
      return row([
        rowHead("Flag", `<code class="mono">${esc(f.key)}</code>${f.description ? `<span class="desc">${esc(f.description)}</span>` : ""}`),
        cell("Status", f.enabled ? status("live", "On") : status("off", "Off")),
        cell("Changed", when(f.updatedAt)),
        cell("Actions", `${toggle}${confirmLink({ id: `rm-${id}`, href: `${path(f)}/remove`, label: "Remove", aria: `Remove ${f.key} from ${f.app}`, form: removeForm(b, f) })}`, "act"),
      ], f.enabled ? "" : "off");
    });
    return `<section class="blk" aria-labelledby="flags-${esc(app)}"><h2 id="flags-${esc(app)}">${esc(app)}</h2>${table({ caption: `Flags of ${app}`, fixed: true, cols: [{ label: "Flag", w: 30 }, { label: "Status", w: 14 }, { label: "Changed", w: 18 }, { label: "Actions", hidden: true }], rows })}</section>`;
  });
  const list = o.flags.length ? groups.join("") : `<div class="blk">${empty("No flags yet.", "A flag switches one feature of an app on or off without a deploy. Add the first one below.", `<a class="ob" href="#new-flag">Add the first flag</a>`)}</div>`;
  const off = o.flags.filter((f) => !f.enabled).length;
  const sub = o.flags.length ? `${plural(o.flags.length, "flag")} across ${plural(apps.length, "app")}, ${off ? `${off} switched off` : "all switched on"}. Apps pick up a change within about a minute.` : "No app has a flag here, so every app runs on its own defaults.";

  return operatorPage({
    title: "Flags",
    nav: "flags",
    email: b.email,
    legal: b.legal,
    flash: b.flash,
    body: `${head({ eyebrow: "flags", title: "Flags", sub, acts: o.flags.length ? `<a class="ob" href="#new-flag">New flag</a>` : "" })}
${errors.length ? errorSummary(errors) : ""}${list}
<section class="blk card" id="new-flag" aria-labelledby="h-new-flag"><h2 id="h-new-flag">Add a flag</h2><p class="small">An app only follows flags it knows by name. A flag it doesn't ask for does nothing.</p>${newFlagForm(b, o.values || {}, errors)}</section>`,
  });
}

const flagCrumbs = (f: Flag, last: string) => crumbs([{ href: "/operator/flags", label: "Flags" }, { label: `${f.app} · ${f.key}` }, { label: last }]);
export const flagOffPage = (b: Base, f: Flag) => confirmPage({ title: "Switch off flag", nav: "flags", email: b.email, legal: b.legal, flash: b.flash, crumbs: flagCrumbs(f, "Switch off"), form: offForm(b, f) });
export const flagRemovePage = (b: Base, f: Flag) => confirmPage({ title: "Remove flag", nav: "flags", email: b.email, legal: b.legal, flash: b.flash, crumbs: flagCrumbs(f, "Remove"), form: removeForm(b, f) });
