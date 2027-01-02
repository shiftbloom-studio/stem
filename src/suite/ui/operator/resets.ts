// SPDX-License-Identifier: MIT
// One passkey reset: who asks and why, what stem knows that helps to judge it, and the decision.
import { operatorPage, head, crumbs, status, when, day, hidden, errorSummary, kv, esc, plural, type FieldError } from "./kit";
import type { Base } from "./overview";
import type { Admin } from "../../../operator/admin";
import { CODE_TRIES, type ResetStatus } from "../../../recovery/reset";

type Detail = NonNullable<Awaited<ReturnType<Admin["resetDetail"]>>>;

const STATE: Record<ResetStatus, [Parameters<typeof status>[0], string]> = {
  pending: ["warn", "Waiting for a decision"],
  approved: ["live", "Approved, not started yet"],
  used: ["ok", "Used"],
  denied: ["off", "Declined"],
  cancelled: ["off", "Cancelled by a passkey sign-in"],
  blocked: ["off", "Ended after too many wrong codes"],
  expired: ["off", "Lapsed"],
};

export function resetPage(b: Base, d: Detail, o: { errors?: FieldError[] } = {}) {
  const { reset: r, person } = d;
  const errors = o.errors || [];
  const to = `/operator/resets/${encodeURIComponent(r.id)}`;
  const name = person.name || person.email;
  const keySession = d.sessions.find((s) => s.authMethod === "passkey");

  const facts = kv([
    ["Account", `<a href="/operator/people/${encodeURIComponent(person.id)}">${esc(person.email)}</a>, since ${day(person.createdAt)}`],
    ["Asked", when(r.createdAt)],
    ...(r.decidedAt ? [[r.status === "denied" ? "Declined" : "Approved", `${when(r.decidedAt)}${d.decidedBy ? ` by ${esc(d.decidedBy)}` : ""}`] as [string, string]] : []),
    ...(r.status === "pending" ? [["Lapses", when(r.expiresAt)] as [string, string]] : r.status === "approved" ? [["Can start until", when(r.expiresAt)] as [string, string]] : []),
  ]);
  const keys = d.passkeys.length
    ? `<ul class="list">${d.passkeys.map((k) => `<li><span class="main"><strong>${esc(k.name || "Passkey")}</strong><span class="meta">${esc(k.deviceType === "multiDevice" ? "synced" : "this device only")} · added ${day(k.createdAt)}</span></span></li>`).join("")}</ul>`
    : `<p class="small">None left.</p>`;
  const warning = r.status === "pending" && keySession
    ? `<div class="warnbox" role="note"><p><strong>This account has an open session that began with a passkey</strong>, on ${when(keySession.createdAt)}. Ask them about it: someone who lost every passkey can't open a new one like that.</p></div>`
    : "";

  const ends = (label: string) => `<button class="ob danger" type="submit" name="sessions" value="end" data-busy="One moment…">${label} and end ${d.sessions.length === 1 ? "the session" : `all ${plural(d.sessions.length, "session")}`}</button>`;
  const takeBack = `<section class="card" aria-labelledby="h-back"><h2 id="h-back">Take it back</h2><p>${d.running ? "They started and can change passkeys right now. Taking it back stops that at once. Changes they already made stay, so look at the passkeys on their account afterwards." : "Something about this isn't right? Then the approval can't be used anymore."}</p>
<form method="post" action="${to}/deny">${hidden("_csrf", b.csrf)}<div class="actions"><button class="ob quiet" type="submit" name="sessions" value="keep" data-busy="One moment…">Take back the approval</button>${ends("Take back")}</div></form></section>`;
  const code = d.code && `<section class="secret" aria-labelledby="h-code"><h2 id="h-code">Reset code</h2><p>Read it to them on the call, or give it to them in person. They enter it to start. Never send it by email: whoever reads their mailbox could then start in their place.</p><div class="secret-row"><code class="secret-value reset-code">${esc(`${d.code.slice(0, 4)} ${d.code.slice(4)}`)}</code></div><p class="small">It works once, within 24 hours of the approval. After ${CODE_TRIES} wrong tries the approval ends.</p></section>`;

  const decision = d.code || (d.running && !d.own)
    ? `${code || ""}${takeBack}`
    : r.status !== "pending"
    ? ""
    : d.own
      ? `<section class="card" aria-labelledby="h-own"><h2 id="h-own">Someone else decides</h2><p>This is your own account, so another operator has to look at it. Every operator got the same email.</p></section>`
      : `<section class="card" aria-labelledby="h-yes"><h2 id="h-yes">Approve</h2><p>Stay on the call: you get a reset code to read to them. With it they can start once, within 24 hours and after a new code by email. They then have 10 minutes to add and remove passkeys.</p>
<form method="post" action="${to}/approve" novalidate>${hidden("_csrf", b.csrf)}<div class="check"><input type="checkbox" id="confirmed" name="confirmed" value="1" required${errors.length ? ` aria-invalid="true" aria-describedby="confirmed-note"` : ` aria-describedby="confirmed-note"`}><label for="confirmed">I know it's them.<span class="small" id="confirmed-note">I spoke to them in person or on a call. An email isn't enough: whoever reads their mailbox could have sent this request.</span></label></div><div class="actions"><button class="ob" type="submit" data-busy="Approving…">Approve the reset</button></div></form></section>
<section class="card" aria-labelledby="h-no"><h2 id="h-no">Decline</h2><p>Their passkeys stay as they are. If it looks like someone else got in, end all sessions too: then everyone who is signed in to this account is out.</p>
<form method="post" action="${to}/deny">${hidden("_csrf", b.csrf)}<div class="actions"><button class="ob quiet" type="submit" name="sessions" value="keep" data-busy="Declining…">Decline</button>${ends("Decline")}</div></form></section>`;

  return operatorPage({
    title: "Passkey reset",
    nav: "people",
    email: b.email,
    legal: b.legal,
    flash: b.flash,
    body: `${crumbs([{ href: "/operator/people", label: "People" }, { label: "Passkey reset" }])}
${head({ eyebrow: "passkey reset", title: name, meta: d.running ? status("live", "Started, open right now") : status(...STATE[r.status]) })}
${errors.length ? errorSummary(errors) : ""}${warning}
<div class="${decision ? "grid2 " : ""}blk"><div class="stackv"><section class="card" aria-labelledby="h-req"><h2 id="h-req">The request</h2><p class="prewrap">${esc(r.reason)}</p>${facts}</section><section class="card" aria-labelledby="h-pk"><h2 id="h-pk">Passkeys (${d.passkeys.length})</h2>${keys}</section></div>${decision ? `<div class="stackv">${decision}</div>` : ""}</div>`,
  });
}
