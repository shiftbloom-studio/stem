// SPDX-License-Identifier: MIT
// The operator dashboard's page shell. The components and styles are the shared kit in src/ui/kit.ts, which the
// account dashboard uses too; they are re-exported here so the operator pages import from one place.
import { esc, shell, avatar, type Flash } from "../../../ui/kit";

export * from "../../../ui/kit";

export type NavKey = "overview" | "apps" | "orgs" | "people" | "flags";

const NAV: [NavKey, string, string, string][] = [
  ["overview", "/operator", "Overview", "Overview"],
  ["apps", "/operator/apps", "Apps & clients", "Apps"],
  ["orgs", "/operator/orgs", "Organizations", "Teams"],
  ["people", "/operator/people", "People", "People"],
  ["flags", "/operator/flags", "Flags", "Flags"],
];

export type OperatorShellOpts = {
  title: string;
  nav: NavKey;
  email: string;
  legal: boolean;
  flash?: Flash | null;
  body: string;
};

/** The operator shell: the operator areas in the side bar, and the way back to the account. */
export function operatorPage(o: OperatorShellOpts) {
  return shell({
    title: `${o.title} · operator · stem.`,
    nav: { items: NAV.map(([key, href, label, short]) => ({ key, href, label, short })), current: o.nav, label: "Operator" },
    where: "Operator",
    me: `${avatar(o.email)}<span>${esc(o.email)}</span><a href="/account">Account</a>`,
    legal: o.legal,
    script: "operator",
    flash: o.flash,
    body: o.body,
  });
}

/** A small page for confirmations: crumbs, the form, nothing else. */
export const confirmPage = (o: Omit<OperatorShellOpts, "body"> & { crumbs: string; form: string }) =>
  // On its own page the form's title is the page's h1; in a dialog it stays an h2.
  operatorPage({ ...o, body: `${o.crumbs}<div class="confirm-page card">${o.form.replace("<h2>", "<h1>").replace("</h2>", "</h1>")}</div>` });
