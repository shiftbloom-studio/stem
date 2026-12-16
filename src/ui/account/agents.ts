// SPDX-License-Identifier: MIT
// Agents: the list, the page that hands a new mandate's ID to an agent, the detail of an assigned mandate with its
// trail, and the two confirmation pages (stop, throw away). All of it is rendered on the server and works without
// JavaScript; the script only adds the live "an agent is asking" line, the copy buttons and the dialogs.
import { frame, head, esc, stamp, type Base } from "./shell";
import { crumbs, table, row, rowHead, cell, empty, kv, confirmForm, confirmLink, hidden, plural, count } from "../kit";
import type { MandateApps } from "../../mandates/plugin";
import { rightWords, plainTerms, size } from "../../dashboard/agent-form";
import { shown, left, type Shown } from "../../dashboard/agent-state";
import { agentCommand, confirmHref, type Ask, type Assigned, type Draft, type Entry, type Right, type Step } from "../../dashboard/mandate-client";

const badge = (s: Shown) => `<span class="st ${s.cls}"><i aria-hidden="true">${s.glyph}</i>${esc(s.word)}</span>`;
/** The four words, read out with commas so a screen reader doesn't run them together. */
const words = (w: string[]) => `<strong class="words" aria-label="${esc(w.join(", "))}">${esc(w.join(" · "))}</strong>`;
const title = (e: { name: string | null; purpose: string }) => e.name || e.purpose;
const ms = (iso: string | null | undefined) => (iso ? Date.parse(iso) : Number.NaN);
const where = (a: Ask) => `${a.at ? stamp(a.at) : ""}${a.country ? `, from ${esc(countryName(a.country))}` : ""}`;
const countryName = (code: string) => { try { return new Intl.DisplayNames(["en"], { type: "region" }).of(code.toUpperCase()) || code; } catch { return code; } };

/** What the mandate's rights are, short: `drop: Upload files, See the files it uploaded`. */
const canWords = (rights: Right[], apps: MandateApps) =>
  rights.map((r) => `${r.locations.map((l, i) => apps[l]?.name || r.apps?.[i] || l).join(", ")}: ${r.actions.map((a) => r.locations.map((l) => apps[l]?.actions[a]).find(Boolean) || a).join(", ")}`).join("; ") || "—";

/** "214 requests · 38 MB", or "never used". */
function used(e: { budget: { bytes?: number; calls?: number } | null; remaining: { bytes?: number; calls?: number } | null; calls: number | null }): string {
  const b = e.budget, r = e.remaining;
  const calls = b?.calls !== undefined && r?.calls !== undefined ? b.calls - r.calls : e.calls;
  const bytes = b?.bytes !== undefined && r?.bytes !== undefined ? b.bytes - r.bytes : null;
  const parts = [calls ? plural(calls, "request") : "", bytes ? size(bytes) : ""].filter(Boolean);
  return parts.length ? parts.join(" · ") : "never used";
}

const stopForm = (b: Base, id: string, name: string, calls: number | null) =>
  confirmForm({
    action: `/account/agents/${encodeURIComponent(id)}/stop`, csrf: b.csrf, title: `Stop “${name}”?`,
    body: `<p>It and every helper it started will be refused on their next request.${calls ? ` They made ${plural(calls, "request")} so far.` : ""} This can't be undone. To let it work again you make a new mandate.</p>`,
    confirmLabel: "Stop it", cancelLabel: "Keep it", cancelHref: `/account/agents/${encodeURIComponent(id)}`, busyLabel: "Stopping…",
  });
const throwForm = (b: Base, id: string, name: string, back: string) =>
  confirmForm({
    action: `/account/agents/${encodeURIComponent(id)}/stop`, csrf: b.csrf, title: `Throw “${name}” away?`,
    body: `<p>The ID stops working now. Nothing was allowed.</p>`, confirmLabel: "Throw it away", cancelLabel: "Keep it", cancelHref: back, busyLabel: "Throwing away…",
  });

// ---------- the list ----------

export function agentsPage(b: Base, o: { entries: Entry[]; apps: MandateApps; now: number }) {
  const { entries, apps, now } = o;
  const asking = entries.filter((e) => e.state === "asking" && e.asking);
  const waiting = entries.filter((e) => e.kind === "draft" && (e.state === "open" || e.state === "asking"));
  const rest = entries.filter((e) => !(e.kind === "draft" && (e.state === "open" || e.state === "asking")));
  const noneYet = !entries.length;
  const needs = asking.length
    ? `<section class="needs" aria-labelledby="needs-h"><h2 id="needs-h">Needs you</h2><ul class="list">${asking
        .map((e) => `<li><div class="main"><strong>${esc(title(e))}</strong><span class="meta">${badge(shown("asking", null, now))} ${words(e.asking!.words)} · answer within ${esc(left(ms(e.asking!.expires_at), now))}</span></div><div class="acts"><a class="ob sm" href="${esc(confirmHref(e.asking!))}">Review</a></div></li>`)
        .join("")}</ul></section>`
    : "";
  const notYet = waiting.length
    ? `<section class="card" aria-labelledby="wait-h"><h2 id="wait-h">Not handed over yet</h2><p class="hint">Each has an ID your agent needs. An ID works for 24 hours and for one agent.</p><ul class="list">${waiting
        .map((e) => {
          const back = `/account/agents`;
          return `<li><div class="main"><strong>${esc(title(e))}</strong><span class="meta">${esc(canWords(e.rights, apps))} · ID ends in ${esc(left(ms(e.assign_by || e.expires_at), now))}</span></div><div class="acts"><a class="ob quiet sm" href="/account/agents/${encodeURIComponent(e.id)}">Open</a>${confirmLink({ id: `throw-${e.id}`, href: `/account/agents/${encodeURIComponent(e.id)}/stop`, label: "Throw away", aria: `Throw ${title(e)} away`, form: throwForm(b, e.id, title(e), back) })}</div></li>`;
        })
        .join("")}</ul></section>`
    : "";
  const rows = rest.map((e) => {
    const id = encodeURIComponent(e.id);
    const s = shown(e.state, e.kind === "mandate" ? ms(e.expires_at) : null, now);
    const act = `<a class="ob quiet sm" href="/account/agents/${id}">Open</a>${e.kind === "mandate" && e.state === "active" ? confirmLink({ id: `stop-${e.id}`, href: `/account/agents/${id}/stop`, label: "Stop", aria: `Stop ${title(e)}`, form: stopForm(b, e.id, title(e), e.calls) }) : ""}`;
    return row([
      rowHead("Name", `<a href="/account/agents/${id}">${esc(title(e))}</a>${e.name && e.purpose ? `<span class="sub">${esc(e.purpose)}</span>` : ""}`),
      cell("Can", esc(canWords(e.rights, apps))),
      cell("Until", e.kind === "draft" ? `<span class="dim">—</span>` : stamp(e.expires_at, true)),
      cell("Used", e.kind === "draft" ? "never used" : esc(used(e))),
      cell("State", badge(s)),
      cell("Actions", act, "act"),
    ]);
  });
  const agents = rest.length
    ? `<section aria-labelledby="ag-h"><h2 id="ag-h" class="vh">Your agents</h2>${table({ caption: "Your agents, newest first", hideCaption: false, cols: [{ label: "Name" }, { label: "Can" }, { label: "Until" }, { label: "Used" }, { label: "State" }, { label: "Actions", hidden: true, cls: "act" }], rows })}</section>`
    : "";
  const emptyState = noneYet
    ? empty("No agents yet", "An agent is a program that acts for you: it files your receipts, uploads tonight's screenshots, runs the nightly job. Today none of them can touch anything of yours. Write down what one may do, give it the ID, and confirm it with your passkey when it asks.", `<a class="ob" href="/account/agents/new">New mandate</a>`)
    : "";
  const body = `${head({ eyebrow: "your account", title: "Agents", sub: "Programs you let act for you. You write the terms; your passkey decides which agent gets them.", acts: noneYet ? undefined : `<a class="ob" href="/account/agents/new">New mandate</a>` })}
<div class="stackv">${needs}${emptyState}${notYet}${agents}</div>`;
  return frame({ ...b, area: "agents", title: "Agents", body, headExtra: asking.length ? `<noscript><meta http-equiv="refresh" content="30"></noscript>` : undefined });
}

// ---------- a mandate that waits for its agent ----------

/** The "no agent yet" / "an agent is asking" block. `data-live` is what the script replaces while polling. */
export function askBlock(d: Pick<Draft, "state" | "asking" | "id">, csrf: string) {
  if (d.state === "asking" && d.asking) {
    const a = d.asking;
    return `<div class="asking-box" id="ask-status" data-ask="${esc(a.request_id)}" aria-live="polite"><p><strong>An agent is asking now:</strong></p>${words(a.words)}<p class="small">Asked ${where(a)}.</p>
<div class="actions"><a class="ob" href="${esc(confirmHref(a))}">Review and confirm</a><form method="post" action="/account/agents/${encodeURIComponent(d.id)}/not-mine" class="inline">${hidden("_csrf", csrf)}<button class="ob quiet" type="submit">Not my agent</button></form></div></div>`;
  }
  return `<div id="ask-status" aria-live="polite"><p class="live-note">${badge(shown("open", null, 0))} <strong>No agent has asked yet.</strong> When one does, it shows up here and you confirm it with your passkey.</p></div>`;
}

export function idPage(b: Base, o: { d: Draft; apps: MandateApps; now: number }) {
  const { d, apps, now } = o;
  const name = title(d);
  const t = d.terms;
  const terms = t ? plainTerms({ ttl: t.ttl, depth: t.del_max_depth, budget: t.budget, rights: t.rights }, apps) : d.rights.map((r) => rightWords(r, apps)).join(". ");
  const body = `${crumbs([{ href: "/account/agents", label: "Agents" }, { label: name }])}${head({ eyebrow: "agent", title: `“${name}” is ready`, sub: "Now give your agent its ID.", meta: `<span class="st off"><i aria-hidden="true">◌</i>ID ends in ${esc(left(ms(d.assign_by), now))}</span>` })}
<div class="stackv">
<section class="card" aria-labelledby="id-h">
  <h2 id="id-h">The ID</h2>
  <div class="idbox"><code id="mandate-id">${esc(d.id)}</code><button class="ob sm" type="button" data-copy="mandate-id" hidden>Copy ID</button></div>
  <p class="hint mt">Give this ID only to your agent: whoever has it can ask, only you can say yes. It can be used once and ends ${stamp(d.assign_by)}.</p>
</section>
<section class="card" aria-labelledby="cmd-h">
  <h2 id="cmd-h">For your agent</h2>
  <p class="hint">Run this where the agent runs. It asks stem for this mandate and waits for you.</p>
  <pre class="cmd" id="agent-command">${esc(agentCommand(b.ui.origin, d.id))}</pre>
  <div class="actions"><button class="ob quiet sm" type="button" data-copy="agent-command" hidden>Copy this command</button><span class="small" data-copied hidden role="status">Copied.</span></div>
</section>
<section class="card" aria-labelledby="ask-h">
  <h2 id="ask-h">Waiting for your agent</h2>
  ${askBlock(d, b.csrf)}
  <p class="hint mt">This page checks every few seconds. Without JavaScript it reloads itself every five.</p>
</section>
<section class="card" aria-labelledby="terms-h">
  <h2 id="terms-h">What it may do</h2>
  <p>${esc(terms)}</p>
  <p class="small">Purpose, as apps see it: ${esc(d.purpose)}</p>
</section>
<p class="actions">${confirmLink({ id: `throw-${d.id}`, href: `/account/agents/${encodeURIComponent(d.id)}/stop`, label: "Throw this mandate away", form: throwForm(b, d.id, name, `/account/agents/${encodeURIComponent(d.id)}`) })}</p>
</div>`;
  return frame({ ...b, area: "agents", title: name, body, data: { draft: d.id, state: d.state }, headExtra: `<noscript><meta http-equiv="refresh" content="5"></noscript>` });
}

/** A mandate that ended without an agent: ran out of time, or closed after ten asks without a confirmation. */
export function endedPage(b: Base, o: { d: Draft; apps: MandateApps; now: number }) {
  const { d, apps } = o;
  const name = title(d);
  const locked = d.state === "locked";
  const t = d.terms;
  const terms = t ? plainTerms({ ttl: t.ttl, depth: t.del_max_depth, budget: t.budget, rights: t.rights }, apps) : d.rights.map((r) => rightWords(r, apps)).join(". ");
  const body = `${crumbs([{ href: "/account/agents", label: "Agents" }, { label: name }])}${head({ eyebrow: "agent", title: name, sub: d.purpose, meta: badge(shown(d.state, null, 0)) })}
<div class="stackv">
<section class="card" aria-labelledby="end-h">
  <h2 id="end-h">${locked ? "Closed: ten agents asked and none was confirmed" : "No agent was confirmed in time"}</h2>
  <p>${locked ? "Someone else may have the ID. Nothing was allowed." : "So this ID is dead. Nothing was allowed."}</p>
  <div class="actions"><a class="ob" href="/account/agents/new?from=${encodeURIComponent(d.id)}">New mandate with the same terms</a>${confirmLink({ id: `throw-${d.id}`, href: `/account/agents/${encodeURIComponent(d.id)}/stop`, label: "Remove it from the list", form: throwForm(b, d.id, name, `/account/agents/${encodeURIComponent(d.id)}`) })}</div>
</section>
<section class="card" aria-labelledby="terms-h"><h2 id="terms-h">The terms it had</h2><p>${esc(terms)}</p></section>
</div>`;
  return frame({ ...b, area: "agents", title: name, body });
}

// ---------- a mandate with an agent ----------

const outcomeWords: Record<string, string> = { allowed: "Allowed", over_budget: "Refused: over budget", replayed: "Refused: repeated proof", revoked: "Refused: stopped", expired: "Refused: ended" };
const outcome = (o: string) => (o === "allowed" ? `<span class="st live"><i aria-hidden="true">●</i>Allowed</span>` : `<span class="st off"><i aria-hidden="true">○</i>${esc(outcomeWords[o] || `Refused: ${o.replace(/_/g, " ")}`)}</span>`);
const hhmm = (at: number) => `<time datetime="${new Date(at).toISOString()}" data-local>${esc(new Date(at).toISOString().slice(0, 16).replace("T", " "))} UTC</time>`;

export function detailPage(b: Base, o: { m: Assigned; trail: Step[]; apps: MandateApps; now: number }) {
  const { m, trail, apps, now } = o;
  const name = title(m);
  const end = ms(m.expires_at);
  const s = shown(m.state, Number.isFinite(end) ? end : null, now);
  const live = m.state === "active" && end > now;
  const budgetRows: [string, string][] = [];
  if (m.budget && (m.budget.bytes !== undefined || m.budget.calls !== undefined)) {
    if (m.budget.bytes !== undefined) { const u = m.remaining?.bytes !== undefined ? m.budget.bytes - m.remaining.bytes : null; budgetRows.push(["Data", u === null ? `up to ${size(m.budget.bytes)}` : `${size(u)} of ${size(m.budget.bytes)} used${bar(u, m.budget.bytes)}`]); }
    if (m.budget.calls !== undefined) { const u = m.remaining?.calls !== undefined ? m.budget.calls - m.remaining.calls : null; budgetRows.push(["Requests", u === null ? `up to ${count(m.budget.calls)}` : `${count(u)} of ${count(m.budget.calls)} used${bar(u, m.budget.calls)}`]); }
  } else if (m.remaining) {
    if (m.remaining.bytes !== undefined) budgetRows.push(["Data left", size(m.remaining.bytes)]);
    if (m.remaining.calls !== undefined) budgetRows.push(["Requests left", count(m.remaining.calls)]);
  } else budgetRows.push(["Budget", "None set"]);
  const sig = [m.passkey ? `your passkey: ${esc(m.passkey.alg || "unknown type")}${m.passkey.name ? ` (${esc(m.passkey.name)})` : ""}` : "", m.agent?.alg ? `agent key: ${esc(m.agent.alg)}` : ""].filter(Boolean).join(" · ");
  const pairs: [string, string][] = [
    ["Rights", `<ul class="plain">${m.rights.map((r) => `<li>${esc(rightWords(r, apps))}</li>`).join("")}</ul>`],
    ["Lifetime", `${m.assigned_at ? `confirmed ${stamp(m.assigned_at)} · ` : ""}${m.revoked_at ? `stopped ${stamp(m.revoked_at)}` : `ends ${stamp(m.expires_at)}${live ? ` (in ${esc(left(end, now))})` : ""}`}`],
    ...budgetRows.map(([k, v]) => [k, v] as [string, string]),
  ];
  if (m.del_max_depth !== null) pairs.push(["Helpers", m.del_max_depth ? `up to ${plural(m.del_max_depth, "level")} down` : "none: it works alone"]);
  if (m.agent) pairs.push(["Agent key", `${m.agent.words?.length ? `${words(m.agent.words)} ` : ""}<span class="mono dim">${esc(m.agent.thumbprint.slice(0, 8))}…</span>${m.agent.country ? `, asked from ${esc(countryName(m.agent.country))}` : ""}`]);
  if (sig) pairs.push(["Signatures", sig]);
  const helpers = new Map<string, { depth: number; holder: string; n: number; last: number }>();
  for (const t of trail) if (t.depth > 0 && t.holder) { const k = `${t.depth}:${t.holder}`; const h = helpers.get(k) || { depth: t.depth, holder: t.holder, n: 0, last: 0 }; h.n++; h.last = Math.max(h.last, t.at); helpers.set(k, h); }
  const helperList = [...helpers.values()].sort((a, c) => a.depth - c.depth || c.last - a.last);
  const trailRows = trail.map((t) => row([
    rowHead("Time", hhmm(t.at)),
    cell("Level", t.depth ? `helper ${t.depth}` : "agent"),
    cell("What", `${esc(t.action)}${t.path ? ` <code class="id">${esc(t.path)}</code>` : ""}`),
    cell("Size", t.bytes ? esc(size(t.bytes)) : "—", "num"),
    cell("Result", outcome(t.outcome)),
  ]));
  const body = `${crumbs([{ href: "/account/agents", label: "Agents" }, { label: name }])}${head({ eyebrow: "agent", title: name, sub: m.name ? m.purpose : undefined, meta: badge(s), acts: live ? confirmLink({ id: `stop-${m.id}`, href: `/account/agents/${encodeURIComponent(m.id)}/stop`, label: "Stop", aria: `Stop ${name}`, form: stopForm(b, m.id, name, m.calls) }) : undefined })}
<div class="stackv">
<section class="card" aria-labelledby="terms-h"><h2 id="terms-h">Terms</h2>${kv(pairs)}</section>
${helperList.length ? `<section class="card" aria-labelledby="help-h"><h2 id="help-h">Helpers stem has seen</h2><p class="hint">Only helpers that made a request are visible to stem. Counted over the trail below.</p><ul class="list">${helperList.map((h) => `<li><div class="main"><strong>Level ${h.depth}</strong><span class="meta">${esc(h.holder.slice(0, 8))}… · ${plural(h.n, "request")}, last ${hhmm(h.last)}</span></div></li>`).join("")}</ul></section>` : ""}
<section class="gap-lg" aria-labelledby="trail-h">
  <div class="op-head"><div><h2 id="trail-h">Trail</h2><p class="sub">Up to the last 100 requests it or its helpers made through stem's check, newest first.</p></div><div class="acts"><a class="ob quiet sm" href="/account/agents/${encodeURIComponent(m.id)}/trail.json" download>Download .json</a></div></div>
  ${trail.length ? table({ caption: "Trail", cols: [{ label: "Time" }, { label: "Level" }, { label: "What" }, { label: "Size", cls: "num" }, { label: "Result" }], rows: trailRows }) : empty("Nothing yet", "Requests made with this mandate show up here.")}
</section>
</div>`;
  return frame({ ...b, area: "agents", title: name, body });
}

const bar = (n: number, of: number) => `<progress class="meter" value="${Math.min(n, of)}" max="${Math.max(of, 1)}" aria-hidden="true"></progress>`;

// ---------- confirmation pages ----------

export function stopPage(b: Base, o: { m: { id: string; kind: "mandate" | "draft"; name: string | null; purpose: string; calls: number | null } }) {
  const m = o.m, name = title(m);
  const form = m.kind === "draft" ? throwForm(b, m.id, name, `/account/agents/${encodeURIComponent(m.id)}`) : stopForm(b, m.id, name, m.calls);
  const body = `${crumbs([{ href: "/account/agents", label: "Agents" }, { href: `/account/agents/${encodeURIComponent(m.id)}`, label: name }, { label: m.kind === "draft" ? "Throw away" : "Stop" }])}<div class="confirm-page card">${form.replace("<h2>", "<h1>").replace("</h2>", "</h1>")}</div>`;
  return frame({ ...b, area: "agents", title: m.kind === "draft" ? "Throw away" : "Stop", body });
}
