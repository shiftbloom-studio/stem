// SPDX-License-Identifier: MIT
// Overview: who is signed in, what needs the person, the four counts, and the name apps see.
import { frame, head, esc, type Base } from "./shell";
import { stat } from "../kit";

export type Needs = { name: string; words: string; href: string };
export type Counts = { passkeys: number; teams: number; apps: number; agents: number | null };

export function overviewPage(b: Base, o: { operator: boolean; counts: Counts; needs: Needs[] }) {
  const first = b.name.trim().split(/\s+/)[0];
  const c = o.counts;
  const tiles = [
    c.agents === null ? "" : stat({ label: "Agents", value: String(c.agents), delta: "active now", href: "/account/agents" }),
    stat({ label: "Passkeys", value: String(c.passkeys), delta: c.passkeys ? "on this account" : "none yet", href: "/account/security" }),
    stat({ label: "Teams", value: String(c.teams), delta: c.teams ? "you belong to" : "none yet", href: "/account/teams" }),
    stat({ label: "Apps", value: String(c.apps), delta: "with access", href: "/account/apps" }),
  ].filter(Boolean);
  const needs = o.needs.length
    ? `<section class="needs" aria-labelledby="needs-h"><h2 id="needs-h">Needs you</h2><ul class="list">${o.needs
        .map((n) => `<li><div class="main"><strong>${esc(n.name)}</strong><span class="meta">An agent is asking: <span aria-label="${esc(n.words.split(" · ").join(", "))}">${esc(n.words)}</span></span></div><div class="acts"><a class="ob sm" href="${esc(n.href)}">Review</a></div></li>`)
        .join("")}</ul></section>`
    : "";
  const noPasskey = c.passkeys === 0
    ? `<section class="card" aria-labelledby="pk-h"><h2 id="pk-h">Add a passkey</h2><p class="hint">You sign in with a code by email. A passkey signs you in with Face ID, a fingerprint or your PIN, and it is what confirms an agent or reveals a shared secret.</p><div class="actions"><a class="ob" href="/account/security">Add a passkey</a></div></section>`
    : "";
  const body = `${head({ eyebrow: "your account", title: first ? `Hello, ${first}.` : "Hello.", sub: `Signed in as ${b.email}.`, acts: o.operator ? `<a class="ob quiet" href="/operator">Operator dashboard</a>` : undefined })}
<div class="stackv">
${needs}
${noPasskey}
<section aria-label="At a glance"><div class="stats${tiles.length === 4 ? " n4" : ""}">${tiles.join("")}</div></section>
<section class="card" aria-labelledby="name-h">
  <h2 id="name-h">Your name</h2>
  <p class="hint">Shown to apps you sign in to.</p>
  <form class="form" id="profile-form" novalidate>
    <div class="fld"><label for="name">Name</label><input name="name" id="name" autocomplete="name" maxlength="80" required value="${esc(b.name)}"></div>
    <div class="actions"><button class="ob" type="submit" data-busy="Saving…">Save</button><span class="small" id="profile-saved" hidden role="status">Saved.</span></div>
  </form>
  <noscript><p class="small">Saving your name needs JavaScript.</p></noscript>
</section>
</div>`;
  return frame({ ...b, area: "overview", title: "Overview", body });
}
