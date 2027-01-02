// SPDX-License-Identifier: MIT
// The operator overview: how big stem is, what needs a look, what operators did lately.
import { operatorPage, head, stat, status, when, empty, esc, count, plural, type Flash } from "./kit";
import type { overview } from "../../../operator/read";

export type Base = { email: string; legal: boolean; csrf: string; flash?: Flash | null };
type Data = Awaited<ReturnType<typeof overview>>;

/** The 429 for a session that sent too many changes: the dashboard's own layout, plain words, a way back. */
export function tooManyPage(b: Base, wait: number) {
  return operatorPage({
    title: "Slow down",
    nav: "overview",
    email: b.email,
    legal: b.legal,
    body: `${head({ title: "That's a lot of changes at once", sub: `This session sent more than 60 changes in a minute, so stem paused it. Nothing was changed by this request. Try again in ${wait} ${wait === 1 ? "second" : "seconds"}.` })}<p><a class="ob" href="/operator">Back to the overview</a></p>`,
  });
}

const words = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven"];
const headline = (warns: number) => (warns === 0 ? "Running fine" : `${words[warns] || warns} ${warns === 1 ? "thing needs" : "things need"} a look`);

export function overviewPage(b: Base, d: Data) {
  const warns = d.signals.filter((s) => s.kind === "warn");
  const rest = warns.length ? d.signals.filter((s) => s.kind !== "warn") : d.signals;
  const week = (n: number) => `+${count(n)} this week`;
  const tiles = [
    stat({ label: "People", value: count(d.people), delta: week(d.peopleWeek), href: "/operator/people" }),
    stat({ label: "Teams", value: count(d.orgs), delta: week(d.orgsWeek), href: "/operator/orgs" }),
    stat({ label: "Clients", value: count(d.clients), delta: `${plural(d.apps, "app")} · ${week(d.clientsWeek)}`, href: "/operator/apps" }),
    stat({ label: "Sessions", value: count(d.live), delta: `live · ${week(d.liveWeek)}`, title: "Signed-out sessions are deleted, so this counts the ones still open." }),
    ...(d.passes ? [stat({ label: "Passes today", value: count(d.passes.today), delta: `${count(d.passes.week)} in 7 days` })] : []),
    ...(d.mandates ? [stat({ label: "Agents", value: count(d.mandates.active), delta: `active · ${week(d.mandates.week)}` })] : []),
  ];
  const sub = `${plural(d.people, "person", "people")} in ${plural(d.orgs, "team")}, signing in through ${plural(d.clients, "client")}.`;

  const attention = warns.length
    ? `<section class="ask" aria-labelledby="h-attn"><h2 id="h-attn">Needs a look</h2><ul class="health">${warns.map((s) => `<li><span class="label">${esc(s.label)}</span><span>${status("warn", s.text)}</span>${s.note ? `<span class="note">${esc(s.note)}</span>` : ""}</li>`).join("")}</ul></section>`
    : "";

  const feed = d.recent.length
    ? `<ol class="feed">${d.recent.map((r) => `<li>${when(r.at)}<span class="what"><strong>${esc(d.actors.get(r.actor) || r.actor)}</strong> ${esc(r.summary)}<code>${esc(r.action)}</code></span></li>`).join("")}</ol>`
    : empty("Nothing yet", "The first thing you do here will appear in this list.");

  const health = `<ul class="health">${rest.map((s) => `<li><span class="label">${esc(s.label)}</span><span>${status(s.kind, s.text)}</span>${s.note ? `<span class="note">${esc(s.note)}</span>` : ""}</li>`).join("")}</ul>`;

  return operatorPage({
    title: "Overview",
    nav: "overview",
    email: b.email,
    legal: b.legal,
    flash: b.flash,
    body: `${head({ title: headline(warns.length), sub })}
${attention}
<section${attention ? ` class="blk"` : ""} aria-labelledby="h-stats"><h2 class="vh" id="h-stats">Totals</h2><div class="stats${tiles.length > 4 ? " more" : ""}${tiles.length === 5 ? " n5" : tiles.length === 4 ? " n4" : ""}">${tiles.join("")}</div></section>
<div class="grid2 wide-first blk"><section class="card" aria-labelledby="h-act"><h2 id="h-act">Recent activity</h2>${feed}</section><section class="card" aria-labelledby="h-health"><h2 id="h-health">${warns.length ? "The rest" : "Health"}</h2>${health}</section></div>`,
  });
}
