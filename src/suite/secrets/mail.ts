// SPDX-License-Identifier: MIT
// The mail a person gets when a secret is shared with them. It goes out through stem's own sender (src/email.ts).
import { wrap, type Mail } from "../../email";
import { esc } from "../../ui/html";

/** A secret was shared with someone. Never contains the value: it's revealed on the account page, with a passkey. */
export function secretSharedMail(to: string, sharer: string, name: string, account: string): Mail {
  return {
    to,
    subject: `${sharer} shared "${name}" with you`,
    text: `${sharer} shared a secret with you on stem: "${name}".\n\nSign in to stem and open your account page to reveal it with your passkey: ${account}\n\nThe secret itself is never sent by email. If you don't know ${sharer}, you can ignore this email.`,
    html: wrap(`${sharer} shared a secret with you`, `<p style="margin:0 0 12px"><strong>${esc(sharer)}</strong> shared a secret with you on stem: <strong>${esc(name)}</strong>.</p>
<p style="margin:0 0 20px">Sign in to stem and reveal it on your account page with your passkey.</p>
<p style="margin:0 0 20px"><a href="${esc(account)}" style="display:inline-block;background:#FF2E52;color:#ffffff;text-decoration:none;font-weight:600;padding:12px 20px;border-radius:999px">Open your account</a></p>
<p style="margin:0;color:#6b6266">The secret itself is never sent by email.</p>`, "stem is the sign-in for shiftbloom studio apps. If you don't know the person who shared this, you can ignore this email."),
  };
}
