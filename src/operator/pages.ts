// SPDX-License-Identifier: MIT
// The pages of the operator dashboard that aren't part of its normal flow: the step-up page and the 404.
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
  // The sign-in page the button leads to also offers an email code. That code signs in, but it never opens this dashboard.
  const only = `<p class="small" style="margin-top:16px"><strong>A code by email will not open the dashboard.</strong> It signs you in, but only a passkey sign-in gets you in here. On the next page, press &ldquo;Confirm with your passkey&rdquo;.</p>`;
  const action = o.hasPasskey
    ? `<a class="btn" href="/sign-in?prompt=login&amp;next=${encodeURIComponent(o.next)}">Confirm with your passkey</a>${only}`
    : `<p class="err">This account has no passkey yet.</p><p style="margin-top:16px"><a class="btn" href="/account/security">Add a passkey on your account page</a></p><p class="small" style="margin-top:16px">A code by email will not open the dashboard. A passkey is needed.</p>`;
  return page(
    { title: "Confirm it's you · operator · stem.", legal: ui(env).legal },
    `<section style="padding-top:clamp(32px,6vw,64px);max-width:36em"><span class="label">forbidden</span><h1 style="margin-top:14px">Confirm it's you<em>.</em></h1><p class="lead">${esc(why)} Sign in again with a passkey to go on.</p><p style="margin-top:24px">${action}</p></section>`,
  );
}
