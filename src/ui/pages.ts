// SPDX-License-Identifier: MIT
import { bloomSvg } from "../bloom";
import { esc } from "./html";
import { CODE_LIFETIME_MS, SEND_INTERVAL_MS } from "../limits";
import { page, SOURCE_URL } from "./layout";
import { CONFIRM_TO_ADD_PASSKEY } from "../util";

export type Ui = { legal: boolean; /** The operator's address from LEGAL, where people ask for their account to be deleted. */ contact?: string | null; turnstileSiteKey: string | null; origin: string; mandates?: boolean; secrets?: boolean; /** Operators approve passkey resets (src/recovery), so passkeys are changed from a passkey sign-in. */ recovery?: boolean };

const DESC = "The sign-in behind shiftbloom studio apps. Passkeys or a code by email, no passwords. Open source, on Cloudflare Workers.";

export function landingPage(ui: Ui) {
  return page(
    { title: "stem. · sign-in for shiftbloom studio", index: true, description: DESC, canonical: `${ui.origin}/`, legal: ui.legal, page: "landing" },
    `<section class="split">
  <div>
    <span class="label">shiftbloom studio · sign-in</span>
    <h1 style="margin-top:14px">One way in to everything we build<em>.</em></h1>
    <p class="lead">stem is the account behind shiftbloom studio apps. There's no password to remember: your device signs you in with a passkey, or we email you a short code.</p>
    <div style="display:flex;gap:12px;flex-wrap:wrap;margin-top:28px">
      <a class="btn" href="/account" data-when="in" hidden>Your account</a>
      <a class="btn" href="/sign-in" data-when="out">Sign in</a>
      <a class="btn ghost" href="${SOURCE_URL}">How it works</a>
    </div>
  </div>
  <div class="art" aria-hidden="true">${bloomSvg({ size: 220, id: "hero" })}</div>
</section>
<section class="split" style="padding-top:48px">
  <div class="panel"><h2>What apps get</h2><ul class="seedlist" style="margin-top:14px">
    <li>Your name and email address, once you say yes.</li>
    <li>Which teams you're in for that app or across stem, your role in each, and your primary team.</li>
    <li>Nothing else. No password, no browsing history, no tracking.</li>
  </ul></div>
  <div class="panel"><h2>How you sign in</h2><ul class="seedlist" style="margin-top:14px">
    <li>A passkey on your phone or laptop, with Face ID, a fingerprint or your PIN.</li>
    <li>Or a six-digit code by email. It works once, for ten minutes.</li>
    <li>You see every device that's signed in and can end any of them.</li>
  </ul></div>
</section>`,
  );
}

/**
 * Set when a signed-in person has to prove it's them again (step-up): an app asked for it, or adding a passkey was
 * refused because the session is old. `passkey` is false when the person has none to offer; the email code is always there.
 */
export type StepUp = { email: string; reason?: "add-passkey"; passkey?: boolean };

/** Shown where adding a passkey was refused because the session is older than Better Auth's freshAge. Hidden until then. */
export const confirmNeeded = `<div class="stack" id="confirm-needed" tabindex="-1" role="alert" hidden>
        <p>You signed in a while ago. Confirm it's you to add a passkey.</p>
        <a class="btn sm" href="${esc(CONFIRM_TO_ADD_PASSKEY)}">Confirm it's you</a>
      </div>`;

/** `clientName` is set when an app sent the person here to sign in, `recovering` when they come from or go to /recover-me. */
export function signInPage(ui: Ui, clientName: string | null, stepUp: StepUp | null = null, recovering = false) {
  const target = clientName ? `Sign in to continue to <strong>${esc(clientName)}</strong>.` : "Sign in to your stem account.";
  const adding = stepUp?.reason === "add-passkey";
  const hasKey = !recovering && (!stepUp || stepUp.passkey !== false);
  // With a passkey on the account, a code by email doesn't let anyone change passkeys: only offer what works.
  const keyOnly = adding && hasKey && !!ui.recovery;
  const ask = keyOnly
    ? "Adding, renaming or removing a passkey takes one of the passkeys you already have."
    : adding
    ? `You signed in a while ago. Confirm it's you to add a passkey. ${hasKey ? "Use a passkey you already have, or get a code by email if it isn't at hand." : "We'll email you a code."}`
    : `${clientName ? `<strong>${esc(clientName)}</strong> wants` : "We want"} to make sure it's still you before you go on. Use your passkey, or get a code by email if it isn't at hand.`;
  const intro = recovering
    ? `<span class="label">passkey reset</span>
    <h1 style="margin-top:14px">Get a code by email<em>.</em></h1>
    <p class="lead">It signs you in to ask for a passkey reset, or to start one that was approved.</p>`
    : stepUp
    ? `<span class="label">confirm it's you</span>
    <h1 style="margin-top:14px">One more check<em>.</em></h1>
    <p class="lead">${ask}</p>`
    : `<span class="label">sign in</span>
    <h1 style="margin-top:14px">Welcome back<em>.</em></h1>
    <p class="lead">${target} New here? Same steps: the first code you confirm creates your account.</p>`;
  return page(
    { title: stepUp && !recovering ? "Confirm it's you · stem." : "Sign in · stem.", page: "sign-in", legal: ui.legal, turnstile: !!ui.turnstileSiteKey, data: adding ? { adding: "passkey" } : undefined },
    `<section class="split">
  <div>
    ${intro}
  </div>
  <div class="panel">
    <div class="stack" id="step-start">
      ${hasKey ? `<button class="btn wide" type="button" id="passkey-btn" data-busy="Waiting for your passkey…"${stepUp ? " data-step-up" : ""} hidden>${stepUp ? "Confirm with your passkey" : "Sign in with a passkey"}</button>
      ${keyOnly ? "" : `<div class="or" id="passkey-or" hidden>or</div>`}` : ""}
      ${keyOnly ? "" : `<form class="stack" id="email-form" novalidate>
        <label class="f">Email address<input type="email" name="email" id="email" required autocomplete="username webauthn" inputmode="email" maxlength="254" placeholder="you@example.com"${stepUp ? ` value="${esc(stepUp.email)}"` : ""}></label>
        ${ui.turnstileSiteKey ? `<div class="cf-turnstile" data-sitekey="${esc(ui.turnstileSiteKey)}" data-action="send-code" data-theme="light" data-size="flexible"></div>` : ""}
        <button class="btn wide" type="submit" data-busy="Sending…">Email me a code</button>
      </form>`}
      ${ui.recovery && hasKey ? `<p class="small">Lost all your passkeys? <a href="/recover-me">Ask for a reset</a>.</p>` : ""}
    </div>
    <form class="stack" id="code-form" hidden novalidate data-resend-ms="${SEND_INTERVAL_MS}" data-code-ms="${CODE_LIFETIME_MS}">
      <p style="margin:0">We sent a six-digit code to <strong id="sent-to"></strong>. It works for ten minutes.</p>
      <label class="f">Code<input class="code" name="otp" id="otp" required inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6"></label>
      <button class="btn wide" type="submit" data-busy="Checking…">${adding ? "Confirm it's you" : "Sign in"}</button>
      <div class="resend">
        <button class="btn ghost sm" type="button" id="resend" aria-disabled="true" data-keep-focus data-busy="Sending…">Send a new code</button>
        <button class="linkbtn" type="button" id="restart">Use a different address</button>
      </div>
      <div id="resend-check" tabindex="-1" role="group" aria-label="Bot check"></div>
      <p class="small">Codes can take a minute to arrive. Look in spam first, then ask for a new one.</p>
    </form>
    <form class="stack" id="name-form" hidden novalidate>
      <p style="margin:0"><strong>One more thing.</strong> What should apps call you?</p>
      <label class="f">Your name<input name="name" id="name" required autocomplete="name" maxlength="80"></label>
      <button class="btn wide" type="submit" data-busy="Saving…">Continue</button>
    </form>
    <div class="stack" id="passkey-offer" hidden>
      <p style="margin:0">${adding ? "<strong>That's you.</strong> Now add a passkey: this device signs you in with Face ID, a fingerprint or your PIN." : "<strong>Skip the code next time.</strong> Add a passkey and this device signs you in with Face ID, a fingerprint or your PIN."}</p>
      <button class="btn wide" type="button" id="add-passkey" data-busy="Adding…">Add a passkey</button>
      <button class="btn ghost wide" type="button" id="skip-passkey">Not now</button>
      ${confirmNeeded}
    </div>
    <p class="err" id="error" role="alert" hidden></p>
    <p class="sr" id="live" role="status" aria-live="polite"></p>
    <p class="small" style="margin-top:18px">By signing in you agree that we store what's described in the ${ui.legal ? `<a href="/privacy">privacy policy</a>` : "privacy policy"}. No tracking, no ads.</p>
  </div>
</section>`,
  );
}

export function consentPage(ui: Ui, client: { name: string; uri: string | null }, scopes: string[]) {
  const SCOPE_TEXT: Record<string, string> = {
    openid: "Know that it's you",
    profile: "See your name",
    email: "See your email address",
    offline_access: "Keep you signed in until you sign out",
    orgs: "See which of its teams and stem-wide teams you're in, your role, and your primary team",
  };
  const items = scopes.filter((s) => SCOPE_TEXT[s]).map((s) => `<li>${esc(SCOPE_TEXT[s])}</li>`).join("");
  return page(
    { title: `Allow ${client.name} · stem.`, page: "consent", legal: ui.legal, clearance: ui.turnstileSiteKey },
    `<section class="split">
  <div>
    <span class="label">permission</span>
    <h1 style="margin-top:14px">${esc(client.name)} wants to use your stem account<em>.</em></h1>
    ${client.uri ? `<p class="lead">From <a href="${esc(client.uri)}" rel="noopener">${esc(new URL(client.uri).host)}</a>.</p>` : ""}
  </div>
  <div class="panel stack">
    <p style="margin:0"><strong>It will be able to:</strong></p>
    <ul class="seedlist">${items}</ul>
    <button class="btn wide" type="button" id="allow">Allow</button>
    <button class="btn ghost wide" type="button" id="deny">Cancel</button>
    <p class="small">You can take this back any time on your <a href="/account">stem account page</a>.</p>
    <p class="err" id="error" role="alert" hidden></p>
  </div>
</section>`,
  );
}

export function invitePage(ui: Ui, inv: { id: string; orgName: string; email: string; inviter: string | null } | null) {
  if (!inv)
    return page(
      { title: "Invitation · stem.", legal: ui.legal },
      `<section style="padding-top:clamp(32px,6vw,64px);max-width:36em"><span class="label">invitation</span><h1 style="margin-top:14px">This invitation doesn't work anymore<em>.</em></h1>
<p class="lead">It may have expired, been withdrawn or already been used. Ask the person who invited you to send a new one.</p></section>`,
    );
  return page(
    { title: `Join ${inv.orgName} · stem.`, page: "invite", legal: ui.legal, clearance: ui.turnstileSiteKey, data: { invite: inv.id, email: inv.email } },
    `<section class="split">
  <div>
    <span class="label">invitation</span>
    <h1 style="margin-top:14px">Join ${esc(inv.orgName)}<em>.</em></h1>
    <p class="lead">${inv.inviter ? `${esc(inv.inviter)} invited` : "You've been invited with"} <strong>${esc(inv.email)}</strong>.</p>
  </div>
  <div class="panel stack">
    <p style="margin:0" id="invite-hint">Sign in with that address to accept. If you don't have an account yet, signing in creates one.</p>
    <a class="btn wide" id="invite-sign-in" href="/sign-in?next=${encodeURIComponent(`/invite/${inv.id}`)}">Sign in to accept</a>
    <button class="btn wide" type="button" id="accept" hidden>Accept and join</button>
    <button class="btn ghost wide" type="button" id="decline" hidden>No, thanks</button>
    <p class="err" id="error" role="alert" hidden></p>
  </div>
</section>`,
  );
}

export function messagePage(ui: Ui, title: string, text: string, status = "not found") {
  return page(
    { title: `${title} · stem.`, legal: ui.legal },
    `<section style="padding-top:clamp(32px,6vw,64px);max-width:36em"><span class="label">${esc(status)}</span><h1 style="margin-top:14px">${esc(title)}<em>.</em></h1><p class="lead">${esc(text)}</p>
<p style="margin-top:24px"><a class="btn" href="/">Back to the start</a></p></section>`,
  );
}
