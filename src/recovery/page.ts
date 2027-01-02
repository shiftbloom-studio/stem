// SPDX-License-Identifier: MIT
// The pages of /recover-me. Plain forms: everything here works without JavaScript.
import { esc } from "../ui/html";
import { page } from "../ui/layout";
import { stamp } from "../ui/account/shell";
import type { Ui } from "../ui/pages";
import { RECOVER_SIGN_IN } from "../util";
import { CODE_DIGITS, REASON_MAX, REASON_MIN, WINDOW_MS } from "./reset";

const MINUTES = WINDOW_MS / 60_000;
const css = `textarea{resize:vertical;min-height:120px}.steps{margin:0;padding-left:1.3em;display:grid;gap:10px}.split .lead+.lead{margin-top:12px}`;

const split = (ui: Ui, o: { title: string; heading: string; lead: string; panel: string }) =>
  page(
    { title: `${o.title} · stem.`, page: "recover", legal: ui.legal, jsOptional: true, css },
    `<section class="split">
  <div>
    <span class="label">passkey reset</span>
    <h1 style="margin-top:14px">${o.heading}</h1>
    ${o.lead}
  </div>
  <div class="panel stack">${o.panel}</div>
</section>`,
  );
const lead = (html: string) => `<p class="lead">${html}</p>`;
const toSecurity = `<a class="btn wide" href="/account/security">Open Security</a>`;

/** Signed out: what a reset is, and the way in. */
export const introPage = (ui: Ui) =>
  split(ui, {
    title: "Lost your passkeys?",
    heading: "Lost all your passkeys<em>?</em>",
    lead: `${lead("Ask for a reset here. Once an operator knows it's you, you can add new passkeys and remove the old ones.")}${lead("Until then you still get into your account and your apps with a code by email.")}`,
    panel: `<ol class="steps">
      <li>Sign in with a code by email and say what happened.</li>
      <li>An operator checks with you that the request is yours, and gives you a reset code.</li>
      <li>Sign in with a new code by email and enter the reset code. You then have ${MINUTES} minutes to change your passkeys.</li>
    </ol>
    <a class="btn wide" href="${esc(RECOVER_SIGN_IN)}">Continue with a code by email</a>
    <p class="small">Already approved? Continue here too.</p>
    <p class="small">Do you think someone else got into your account or your mailbox? Then don't ask for a reset${ui.legal ? `, <a href="/imprint">contact us</a> instead` : ", contact the operator instead"}.</p>`,
  });

/** Signed in with a code, with passkeys on the account: the request form. */
export const formPage = (ui: Ui, o: { email: string; csrf: string; last: string | null; reason?: string; error?: string }) =>
  split(ui, {
    title: "Ask for a passkey reset",
    heading: "Ask for a passkey reset<em>.</em>",
    lead: `${lead(`For the account <strong>${esc(o.email)}</strong>. Only ask if none of your passkeys works anymore.`)}${o.last ? lead(esc(o.last)) : ""}`,
    panel: `<form class="stack" method="post" action="/recover-me"><input type="hidden" name="_csrf" value="${esc(o.csrf)}">
      <label class="f" for="reason">What happened to your passkeys?</label>
      <textarea id="reason" name="reason" required minlength="${REASON_MIN}" maxlength="${REASON_MAX}" rows="5" aria-describedby="reason-hint${o.error ? " reason-error" : ""}"${o.error ? ` aria-invalid="true" autofocus` : ""}>${esc(o.reason || "")}</textarea>
      <p class="small" id="reason-hint">For example: my phone broke and my passkeys were only on it. The operators read this.</p>
      ${o.error ? `<p class="err" id="reason-error" role="alert">${esc(o.error)}</p>` : ""}
      <button class="btn wide" type="submit" data-busy="Sending…">Ask for a reset</button>
    </form>
    <p class="small">An operator gets in touch with you to check that the request is yours. You get an email now and one when it's decided.</p>`,
  });

export const waitingPage = (ui: Ui, o: { email: string; createdAt: number; expiresAt: number }) =>
  split(ui, {
    title: "Your request is in",
    heading: "Your request is in<em>.</em>",
    lead: lead(`An operator checks with you that it's yours, and then decides. We email the answer to <strong>${esc(o.email)}</strong>.`),
    panel: `<p style="margin:0">Sent ${stamp(o.createdAt)}.</p>
    <p class="small">It lapses ${stamp(o.expiresAt)} if nobody decides until then. You can ask again after that.</p>
    <p class="small">Found a passkey after all? Sign in with it. That cancels the request.</p>
    <a class="btn ghost wide" href="/account">Go to your account</a>`,
  });

/** Approved, but this sign-in is from before the approval or too old to start. */
export const signInAgainPage = (ui: Ui, o: { expiresAt: number }) =>
  split(ui, {
    title: "Your reset is approved",
    heading: "Your reset is approved<em>.</em>",
    lead: lead("Sign in once more with a new code by email. Then enter the reset code from the operator who checked with you."),
    panel: `<a class="btn wide" href="${esc(RECOVER_SIGN_IN)}">Get a new code</a>
    <p class="small">You can start until ${stamp(o.expiresAt)}. No reset code yet? Ask the operator for it. We never send it by email.</p>`,
  });

export const startPage = (ui: Ui, o: { csrf: string; error?: string }) =>
  split(ui, {
    title: "Your reset is approved",
    heading: "Ready when you are<em>.</em>",
    lead: `${lead(`Enter the reset code from the operator who checked with you. Once you press Start, you have ${MINUTES} minutes to add new passkeys and remove the old ones.`)}${lead("This works once, and only in this browser.")}`,
    panel: `<form class="stack" method="post" action="/recover-me/start"><input type="hidden" name="_csrf" value="${esc(o.csrf)}">
      <label class="f">Reset code<input class="code" name="code" id="reset-code" required inputmode="numeric" autocomplete="off" maxlength="${CODE_DIGITS + 3}" aria-describedby="reset-code-hint${o.error ? " reset-code-error" : ""}"${o.error ? ` aria-invalid="true" autofocus` : ""}></label>
      ${o.error ? `<p class="err" id="reset-code-error" role="alert">${esc(o.error)}</p>` : ""}
      <p class="small" id="reset-code-hint">${CODE_DIGITS} digits. It isn't the code from your email. Have the device or password manager at hand that should keep your new passkey.</p>
      <button class="btn wide" type="submit" data-busy="Starting…">Start my ${MINUTES} minutes</button>
    </form>`,
  });

/** Signed in, and nothing here to do: no passkeys, or a passkey sign-in. */
export const notNeededPage = (ui: Ui, why: "no_passkeys" | "has_access") =>
  split(ui, {
    title: "You don't need a reset",
    heading: "You don't need a reset<em>.</em>",
    lead: lead(why === "no_passkeys" ? "Your account has no passkeys. You can add one right away." : "You signed in with a passkey, so you can add and remove passkeys yourself."),
    panel: toSecurity,
  });

/** An operator, and nobody else is listed who could decide. */
export const nobodyPage = (ui: Ui) =>
  split(ui, {
    title: "This needs a second operator",
    heading: "This needs a second operator<em>.</em>",
    lead: lead("You are the only operator of this stem, and nobody decides about their own account."),
    panel: `<p style="margin:0">Add a second address to <code>OPERATORS</code>, or remove your passkeys in the database as described in the README.</p>`,
  });
