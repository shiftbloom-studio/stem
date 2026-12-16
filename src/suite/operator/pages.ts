// SPDX-License-Identifier: MIT
// The pages of the operator dashboard that aren't part of its normal flow: the step-up page and the 404.
import type { Env } from "../../env";
import { esc } from "../../ui/html";
import { page } from "../../ui/layout";
import { messagePage } from "../../ui/pages";
import { parseLegal, safeNext } from "../../util";

const ui = (env: Env) => ({ legal: !!parseLegal(env.LEGAL), turnstileSiteKey: null, origin: new URL(env.STEM_URL).origin });

/** The same page and words as any unknown path, so signed-in people can't tell /operator exists. */
export const notHerePage = (env: Env, title = "Not here", text = "This page doesn't exist. Maybe the link is old or has a typo.", status = "not found") => messagePage(ui(env), title, text, status);

// The failure message is focused by the script when the passkey prompt ends without a sign-in.
const stepUpCss = `#stepup-msg{margin-top:14px}#stepup-msg:focus-visible{outline:2px solid var(--root);outline-offset:2px}.stepup-other{margin-top:12px}.stepup-other a{display:inline-flex;align-items:center;min-height:44px}`;

/**
 * Shown instead of a redirect when the sign-in isn't a recent passkey one.
 * With a passkey, the button is a link to the step-up sign-in page, which works as it is without a script. The bundled
 * script (src/client/app.ts, operatorStepUp) turns it into a button that asks for the passkey on this page and goes to
 * `data-next` on success. `next` is checked here again: it is a same-origin path or "/operator", nothing else.
 */
export function stepUpPage(env: Env, o: { hasPasskey: boolean; next: string; usedPasskey: boolean }) {
  const why = o.usedPasskey ? "Your passkey sign-in is older than 15 minutes." : "The operator dashboard needs a passkey sign-in, not an email code.";
  const next = safeNext(o.next, "/operator");
  const full = `/sign-in?prompt=login&next=${encodeURIComponent(next)}`;
  // The sign-in page also offers an email code. That code signs in, but it never opens this dashboard.
  const only = `<p class="small" style="margin-top:16px"><strong>A code by email will not open the dashboard.</strong> It signs you in, but only a passkey sign-in gets you in here.</p>`;
  const action = o.hasPasskey
    ? `<a class="btn" id="stepup-link" href="${esc(full)}" data-next="${esc(next)}" data-busy="Waiting for your passkey…">Confirm with your passkey</a>
<p class="err" id="stepup-msg" role="alert" tabindex="-1" hidden></p>
<p class="small stepup-other" id="stepup-other" hidden>Passkey on another device, or the prompt won't start? <a href="${esc(full)}">Use the full sign-in page</a>.</p>${only}`
    : `<p class="err">This account has no passkey yet.</p><p style="margin-top:16px"><a class="btn" href="/account/security">Add a passkey on your account page</a></p><p class="small" style="margin-top:16px">A code by email will not open the dashboard. A passkey is needed.</p>`;
  return page(
    {
      title: "Confirm it's you · operator · stem.",
      legal: ui(env).legal,
      // Without a passkey there is nothing for the script to do. With one, it asks for it right here.
      page: o.hasPasskey ? "operator" : undefined,
      css: o.hasPasskey ? stepUpCss : undefined,
      // The same background check as the other pages that POST: Cloudflare's clearance cookie, so the passkey call isn't challenged.
      clearance: o.hasPasskey && env.TURNSTILE_SITE_KEY && env.TURNSTILE_SECRET ? env.TURNSTILE_SITE_KEY : null,
    },
    `<section style="padding-top:clamp(32px,6vw,64px);max-width:36em"><span class="label">forbidden</span><h1 style="margin-top:14px">Confirm it's you<em>.</em></h1><p class="lead">${esc(why)} Sign in again with a passkey to go on.</p><div style="margin-top:24px">${action}</div></section>`,
  );
}
