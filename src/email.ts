// SPDX-License-Identifier: MIT
import type { Env } from "./env";
import { esc } from "./ui/html";

export type Mail = { to: string; subject: string; text: string; html: string };

/** "stem <login@example.com>" → { name, email }. A bare address works too. */
export function parseFrom(raw: string): { email: string; name: string } | string {
  // Plain string scanning instead of one backtracking regex, so long inputs stay linear.
  const s = raw.trim();
  const lt = s.lastIndexOf("<");
  if (lt < 0 || !s.endsWith(">")) return s;
  const email = s.slice(lt + 1, -1);
  const name = s.slice(0, lt).trim();
  // The address: no spaces or angle brackets, and an "@" with something on both sides.
  if (!/^[^<>\s]+$/.test(email) || !email.slice(1, -1).includes("@") || /[\n\r\u2028\u2029]/.test(name)) return s;
  return name ? { name: name.replace(/^"|"$/g, ""), email } : email;
}

/** Local development: STEM_URL points at this machine. */
export function isLocal(env: Pick<Env, "STEM_URL">): boolean {
  try {
    return ["localhost", "127.0.0.1", "[::1]"].includes(new URL(env.STEM_URL).hostname);
  } catch {
    return false;
  }
}

export async function sendMail(env: Env, mail: Mail): Promise<void> {
  if (isLocal(env) && (env.DEV_LOG_EMAIL === "true" || !env.EMAIL || !env.EMAIL_FROM)) {
    // Local development only: the code shows up in `wrangler dev` output.
    console.log(`[mail] to=${mail.to} subject=${JSON.stringify(mail.subject)}\n${mail.text}`);
    return;
  }
  // Anywhere else, codes never go to the logs: a deployment without email fails loudly instead.
  if (!env.EMAIL || !env.EMAIL_FROM) throw new Error("email is not configured: set the EMAIL binding and EMAIL_FROM");
  await withTimeout(env.EMAIL.send({ from: parseFrom(env.EMAIL_FROM), to: mail.to, subject: mail.subject, text: mail.text, html: mail.html }), MAIL_TIMEOUT_MS);
}

/** The send binding can't be aborted, so a stuck send is abandoned: callers run it in waitUntil and must not hang on it. */
export const MAIL_TIMEOUT_MS = 10_000;
async function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  p.catch(() => {}); // a send that fails after we gave up is not an unhandled rejection
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      // Only the event name: no address, no subject.
      console.error("[mail] mail.timeout");
      reject(new Error("mail.timeout"));
    }, ms);
  });
  try { return await Promise.race([p, late]); } finally { clearTimeout(timer); }
}

const IGNORE = "stem is the sign-in for shiftbloom studio apps. If you didn't ask for this email, you can ignore it.";
const wrap = (title: string, body: string, footer = IGNORE) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title></head>
<body style="margin:0;background:#ffffff;color:#1A1216;font:16px/1.6 -apple-system,'Segoe UI',Helvetica,Arial,sans-serif">
<div style="max-width:520px;margin:0 auto;padding:40px 24px">
<p style="margin:0 0 28px;font-weight:600;font-size:20px;letter-spacing:-.02em">stem<span style="color:#FF2E52">.</span></p>
${body}
<p style="margin:36px 0 0;font-size:13px;color:#6b6266">${esc(footer)}</p>
</div></body></html>`;

export function codeMail(to: string, code: string, type: string): Mail {
  const purpose = type === "email-verification" ? "confirm your email address" : "sign in";
  return {
    to,
    subject: `${code} is your stem code`,
    text: `Your code to ${purpose}: ${code}\n\nIt works for 10 minutes and only once. If you didn't ask for it, ignore this email. Nobody from shiftbloom studio will ever ask you for this code.`,
    html: wrap("Your stem code", `<p style="margin:0 0 12px">Here's your code to ${purpose}:</p>
<p style="margin:0 0 20px;font:600 32px/1.2 ui-monospace,Menlo,Consolas,monospace;letter-spacing:.18em">${esc(code)}</p>
<p style="margin:0;color:#6b6266">It works for 10 minutes and only once. Nobody from shiftbloom studio will ever ask you for this code.</p>`),
  };
}

export function inviteMail(to: string, orgName: string, inviter: string | null, url: string, days = 7): Mail {
  const who = inviter ? `${inviter} invited you` : "You've been invited";
  return {
    to,
    subject: `Join ${orgName}`,
    text: `${who} to join ${orgName}.\n\nAccept here: ${url}\n\nThe link works for ${days === 1 ? "one day" : `${days} days`}. You sign in with this email address; no password needed.`,
    html: wrap(`Join ${orgName}`, `<p style="margin:0 0 20px">${esc(who)} to join <strong>${esc(orgName)}</strong>.</p>
<p style="margin:0 0 20px"><a href="${esc(url)}" style="display:inline-block;background:#FF2E52;color:#ffffff;text-decoration:none;font-weight:600;padding:12px 20px;border-radius:999px">Accept the invitation</a></p>
<p style="margin:0;color:#6b6266">The link works for ${days === 1 ? "one day" : `${days} days`}. You sign in with this email address; no password needed.</p>`),
  };
}

export function passkeyAddedMail(to: string, pk: { name: string | null; synced: boolean; at: Date; account: string }): Mail {
  const when = pk.at.toLocaleString("en-GB", { day: "numeric", month: "long", year: "numeric", hour: "2-digit", minute: "2-digit", timeZone: "UTC", timeZoneName: "short" });
  const what = `${pk.name ? `"${pk.name}"` : "A passkey"}${pk.synced ? ", synced through a password manager," : ""}`;
  const ifNot = `If that wasn't you, remove it on your account page and end any sessions you don't recognize: ${pk.account}`;
  return {
    to,
    subject: "A passkey was added to your stem account",
    text: `${what} was added to your stem account on ${when}. It can sign you in from now on.\n\n${ifNot}\n\nIf it was you, there's nothing to do.`,
    html: wrap("A passkey was added", `<p style="margin:0 0 12px">${pk.name ? `<strong>${esc(pk.name)}</strong>` : "A passkey"}${pk.synced ? ", synced through a password manager," : ""} was added to your stem account on ${esc(when)}. It can sign you in from now on.</p>
<p style="margin:0 0 20px">If that wasn't you, remove it and end any sessions you don't recognize.</p>
<p style="margin:0 0 20px"><a href="${esc(pk.account)}" style="display:inline-block;background:#FF2E52;color:#ffffff;text-decoration:none;font-weight:600;padding:12px 20px;border-radius:999px">Open your account</a></p>
<p style="margin:0;color:#6b6266">If it was you, there's nothing to do.</p>`, "stem is the sign-in for shiftbloom studio apps. We send this email whenever a passkey is added to your account."),
  };
}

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
