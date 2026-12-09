// SPDX-License-Identifier: MIT
// The approval page: the terms in plain words, then the passkey prompt. The passkey signs the hash of
// exactly what the page's script fetched from /api/auth/mandates/prepare, and stem only countersigns
// that, so what is shown here and what is signed come from the same stored request.
import { esc } from "../ui/html";
import { page } from "../ui/layout";
import type { Ui } from "../ui/pages";
import type { MandateApps, RequestTerms } from "./plugin";

const mb = (n: number) => (n >= 1048576 ? `${Math.round((n / 1048576) * 10) / 10} MB` : n >= 1024 ? `${Math.round(n / 1024)} KB` : `${n} bytes`);
export function duration(s: number) {
  if (s % 86400 === 0) return s === 86400 ? "1 day" : `${s / 86400} days`;
  if (s % 3600 === 0) return s === 3600 ? "1 hour" : `${s / 3600} hours`;
  return s >= 60 ? `${Math.round(s / 60)} minutes` : `${s} seconds`;
}

/** Who asks, on the confirmation page of the device flow: everything is derived by stem, nothing is the agent's text. */
export type Asking = { name: string; words: string[]; thumbprint: string; alg: string | null; at: Date; country: string | null };

const countryName = (code: string | null) => {
  if (!code) return null;
  try { return new Intl.DisplayNames(["en"], { type: "region" }).of(code) || code; } catch { return code; }
};
const hhmm = (d: Date) => `${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")} UTC`;

function askingBlock(a: Asking, userCode: string) {
  const where = countryName(a.country);
  const kind = a.alg?.startsWith("ML-DSA") ? "post-quantum key" : a.alg ? `${a.alg} key` : "key";
  return `<div class="panel stack" aria-labelledby="who">
    <p style="margin:0" id="who"><strong>Does your agent show this?</strong></p>
    <p style="margin:0;font-size:22px;line-height:1.4" aria-label="${esc(a.words.join(", "))}"><strong>${a.words.map(esc).join(" · ")}</strong></p>
    <p class="small" style="margin:0">code <strong>${esc(userCode)}</strong> · asked at ${esc(hhmm(a.at))}${where ? `, from ${esc(where)}` : ""} · key <code>${esc(a.thumbprint.slice(0, 8))}…</code> · ${esc(kind)}</p>
    <p class="small" style="margin:0">If your agent shows other words, or you didn't start one just now, someone else has the ID. Press "Not my agent".</p>
  </div>`;
}

/** The confirmation page without a code: asks for the one the agent shows. */
export function codeEntryPage(ui: Ui) {
  return page(
    { title: "Confirm an agent · stem.", legal: ui.legal },
    `<section style="padding-top:clamp(32px,6vw,64px);max-width:36em"><span class="label">agent request</span><h1 style="margin-top:14px">Enter the code your agent shows<em>.</em></h1>
<form method="get" action="/mandates/confirm" class="stack" style="margin-top:18px"><label for="user_code">Code</label><input id="user_code" name="user_code" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="BCDF-GHJK" required>
<button class="btn" type="submit">Continue</button></form></section>`,
  );
}

export function approvePage(ui: Ui, req: { id: string; userCode: string; terms: RequestTerms; expiresAt: Date } | null, apps: MandateApps, hasPasskey: boolean, asking?: Asking) {
  if (!req)
    return page(
      { title: "Agent request · stem.", legal: ui.legal },
      `<section style="padding-top:clamp(32px,6vw,64px);max-width:36em"><span class="label">agent request</span><h1 style="margin-top:14px">This request doesn't work anymore<em>.</em></h1>
<p class="lead">It may have expired or been answered already. Ask the agent for a new link.</p></section>`,
    );
  const t = req.terms;
  const rights = t.rights
    .map((r) => {
      const name = r.locations.map((l) => apps[l]?.name || new URL(l).host).join(", ");
      const acts = r.actions.map((a) => r.locations.map((l) => apps[l]?.actions[a]).find(Boolean) || a);
      const limits = [r.path_prefix !== undefined ? `only names starting with <code>${esc(r.path_prefix)}</code>` : "", r.max_bytes !== undefined ? `up to ${mb(r.max_bytes)} per request` : ""].filter(Boolean);
      return `<li><strong>${esc(name)}</strong>: ${acts.map(esc).join(", ")}${limits.length ? `<br><span class="small">${limits.join(" · ")}</span>` : ""}</li>`;
    })
    .join("");
  const budget = [t.budget.bytes !== undefined ? `${mb(t.budget.bytes)} in total` : "", t.budget.calls !== undefined ? `${t.budget.calls} requests in total` : ""].filter(Boolean);
  const terms = [
    `For ${duration(t.ttl)} from when you approve.`,
    t.del_max_depth ? `It may hand narrower copies to helpers, up to ${t.del_max_depth} level${t.del_max_depth > 1 ? "s" : ""} down. They can never get more than this.` : "It can't hand these rights to anyone else.",
    budget.length ? `Shared by everything it starts: ${budget.join(" and ")}.` : "",
  ].filter(Boolean);
  return page(
    { title: asking ? "Confirm an agent · stem." : "Approve an agent · stem.", page: "mandate", legal: ui.legal, clearance: ui.turnstileSiteKey, data: { request: req.id } },
    `<section class="split">
  <div>
    <span class="label">agent request</span>
    ${asking
      ? `<h1 style="margin-top:14px">An agent asks for "${esc(asking.name)}"<em>.</em></h1>
    <p class="lead">${esc(t.purpose)}</p>
    ${askingBlock(asking, req.userCode)}`
      : `<h1 style="margin-top:14px">An agent asks to act for you<em>.</em></h1>
    <p class="lead">${esc(t.purpose)}</p>
    <p class="small" style="margin-top:18px">Only approve if you started this agent yourself. It should show the code <strong>${esc(req.userCode)}</strong>.</p>`}
  </div>
  <div class="panel stack">
    <p style="margin:0"><strong>It will be able to:</strong></p>
    <ul class="seedlist">${rights}</ul>
    <ul class="seedlist">${terms.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
    ${hasPasskey
      ? asking
        ? `<label style="display:flex;gap:8px;align-items:center"><input type="checkbox" id="words-match"> My agent shows these four words</label>
    <button class="btn wide" type="button" id="approve" disabled>Confirm with your passkey</button>
    <p class="small" style="margin:0">Your passkey signs these exact terms and this agent's key. Not even stem can widen them or hand them to another agent afterwards.</p>
    <noscript><p class="small">Passkeys are a browser feature that needs JavaScript. You can read everything here, but confirming needs it switched on or another browser.</p></noscript>`
        : `<button class="btn wide" type="button" id="approve">Approve with your passkey</button>
    <p class="small" style="margin:0">Your passkey signs these exact terms. Not even stem can widen them afterwards.</p>`
      : `<p style="margin:0">A mandate is signed with a passkey, and your account doesn't have one yet.</p>
    <a class="btn wide" href="/account/security">Add a passkey first</a>`}
    <button class="btn ghost wide" type="button" id="deny">${asking ? "Not my agent" : "Don't allow"}</button>
    <p class="small">You can stop it any time under <a href="/account/agents">Agents</a> in your account.</p>
    <p class="err" id="error" role="alert" hidden></p>
  </div>
</section>`,
  );
}

export function answeredPage(ui: Ui) {
  return page(
    { title: "Agent request · stem.", legal: ui.legal },
    `<section style="padding-top:clamp(32px,6vw,64px);max-width:36em"><span class="label">agent request</span><h1 style="margin-top:14px">Done<em>.</em></h1>
<p class="lead">The agent picks up its answer on its own. You can close this page.</p>
<p style="margin-top:24px"><a class="btn" href="/account/agents">Your agents</a></p></section>`,
  );
}
