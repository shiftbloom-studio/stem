// SPDX-License-Identifier: MIT
// The few pages of the operator dashboard that exist so far: the step-up page, the 404, and the placeholder overview.
import type { Env } from "../env";
import { esc } from "../ui/html";
import { page } from "../ui/layout";
import { messagePage } from "../ui/pages";
import { parseLegal } from "../util";

const ui = (env: Env) => ({ legal: !!parseLegal(env.LEGAL), turnstileSiteKey: null, origin: new URL(env.STEM_URL).origin });

/** The same page and words as any unknown path, so signed-in people can't tell /operator exists. */
export const notHerePage = (env: Env, title = "Not here", text = "This page doesn't exist. Maybe the link is old or has a typo.", status = "not found") => messagePage(ui(env), title, text, status);

/** Shown instead of a redirect when the sign-in isn't a recent passkey one. The button goes to the step-up sign-in. */
export function stepUpPage(env: Env, o: { hasPasskey: boolean; next: string; usedPasskey: boolean }) {
  const why = o.usedPasskey ? "Your passkey sign-in is older than 15 minutes." : "The operator dashboard needs a passkey sign-in, not an email code.";
  const action = o.hasPasskey
    ? `<a class="btn" href="/sign-in?prompt=login&amp;next=${encodeURIComponent(o.next)}">Confirm with your passkey</a>`
    : `<p class="err">This account has no passkey yet.</p><p style="margin-top:16px"><a class="btn" href="/account">Add a passkey on your account page</a></p>`;
  return page(
    { title: "Confirm it's you · operator · stem.", legal: ui(env).legal },
    `<section style="padding-top:clamp(32px,6vw,64px);max-width:36em"><span class="label">forbidden</span><h1 style="margin-top:14px">Confirm it's you<em>.</em></h1><p class="lead">${esc(why)} Sign in again with a passkey to go on.</p><p style="margin-top:24px">${action}</p></section>`,
  );
}

/** Placeholder until the real overview ships. Proves the gate, the flash and the form protection. */
export function overviewPage(env: Env, o: { email: string; csrf: string; flash: { kind: string; text: string } | null }) {
  const flash = o.flash ? `<p class="panel" role="${o.flash.kind === "err" ? "alert" : "status"}" style="margin-top:24px">${esc(o.flash.text)}</p>` : "";
  return page(
    { title: "Overview · operator · stem.", legal: ui(env).legal },
    `<section style="padding-top:clamp(32px,6vw,64px);max-width:36em"><span class="label">operator</span><h1 style="margin-top:14px">Overview<em>.</em></h1><p class="lead">Signed in as ${esc(o.email)}. The dashboard pages are on their way.</p>${flash}
<form method="post" action="/operator" style="margin-top:24px"><input type="hidden" name="_csrf" value="${esc(o.csrf)}"><button class="btn ghost sm" type="submit">Check the form protection</button></form></section>`,
    `<span class="small">${esc(o.email)}</span>`,
  );
}
