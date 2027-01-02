// SPDX-License-Identifier: MIT
// Overview: who is signed in, what needs the person, the four counts, and the name apps see.
import { frame, head, part, esc, askPanel, type Base } from "./shell";
import { stat } from "../kit";

export type Needs = { name: string; words: string; href: string };
export type Counts = { passkeys: number; teams: number; apps: number; agents: number | null };

export function overviewPage(b: Base, o: { operator: boolean; counts: Counts; needs: Needs[] }) {
  const first = b.name.trim().split(/\s+/)[0];
  const c = o.counts;
  const of = (n: number, one: string) => (n === 1 ? one : `${one}s`);
  const tiles = [
    c.agents === null ? "" : stat({ label: of(c.agents, "Agent"), value: String(c.agents), delta: "active now", href: "/account/agents" }),
    stat({ label: of(c.passkeys, "Passkey"), value: String(c.passkeys), delta: c.passkeys ? "on this account" : "none yet", href: "/account/security" }),
    stat({ label: of(c.teams, "Team"), value: String(c.teams), delta: c.teams ? "you belong to" : "none yet", href: "/account/teams" }),
    stat({ label: of(c.apps, "App"), value: String(c.apps), delta: "with access", href: "/account/apps" }),
  ].filter(Boolean);
  const needs = askPanel(o.needs.map((n) => ({ ...n, words: n.words.split(" · ") })));
  const noPasskey = c.passkeys === 0
    ? part({ id: "pk-h", title: "Add a passkey", hint: "You sign in with a code by email. A passkey signs you in with Face ID, a fingerprint or your PIN, and it is what confirms an agent or reveals a shared secret.", body: `<div class="actions"><a class="ob" href="/account/security">Add a passkey</a></div>` })
    : "";
  const name = part({
    id: "name-h",
    title: "Your name",
    hint: "Shown to apps you sign in to.",
    body: `<form class="form line" id="profile-form" novalidate>
    <div class="fld"><label for="name">Name</label><input name="name" id="name" autocomplete="name" maxlength="80" required value="${esc(b.name)}"></div>
    <button class="ob" type="submit" data-busy="Saving…">Save</button><span class="small" id="profile-saved" hidden role="status">Saved.</span>
  </form>
  <noscript><p class="small">Saving your name needs JavaScript.</p></noscript>`,
  });
  const body = `${head({ title: first ? `Hello, ${first}` : "Hello", sub: `Signed in as ${b.email}`, acts: o.operator ? `<a class="ob quiet" href="/operator">Operator dashboard</a>` : undefined })}
<div class="stackv">
${needs}
<section aria-label="At a glance"><div class="stats${tiles.length === 4 ? " n4" : ""}">${tiles.join("")}</div></section>
${noPasskey}
${name}
</div>`;
  return frame({ ...b, area: "overview", title: "Overview", body, asking: o.needs.length });
}
