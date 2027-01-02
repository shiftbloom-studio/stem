// SPDX-License-Identifier: MIT
// Pure helpers for the sign-in page: the resend countdown, the limiter's answers and passkey timeouts.
// No DOM and no imports, so Node can test them.

/** What the server enforces between two codes for one address (SEND_INTERVAL_MS in src/limits.ts). */
export const DEFAULT_RESEND_MS = 60_000;
/** A passkey prompt that ends in "not allowed" after this long was most likely left to time out. */
export const PASSKEY_IDLE_MS = 10_000;

/** The moment the next code may be asked for, counted from when the last one was sent. */
export const nextSendAt = (sentAt: number, intervalMs = DEFAULT_RESEND_MS) => sentAt + intervalMs;

/** Milliseconds left until `at`, never below zero. */
export const remainingMs = (at: number, now: number) => Math.max(0, at - now);

/** "1:00", "0:42", "0:01". Rounds up, so the display never reaches 0:00 before the wait is over. */
export function formatCountdown(ms: number): string {
  const s = Math.ceil(Math.max(0, ms) / 1000);
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/** The label of the resend control. It only promises what the limiter will allow. */
export function resendLabel(ms: number): string {
  return ms > 0 ? `Send a new code in ${formatCountdown(ms)}` : "Send a new code";
}

/** The one-off sentence for the screen reader when the wait starts. Seconds tick silently. */
export function resendAnnouncement(ms: number): string {
  const s = Math.ceil(ms / 1000);
  return s >= 60 ? "You can ask for a new code in a minute." : `You can ask for a new code in ${s} seconds.`;
}

/** How long a resend waits for the bot check before it gives up and says so. */
export const CAPTCHA_WAIT_MS = 60_000;

export type CaptchaStep = "send" | "show" | "wait" | "give-up";

/**
 * What a resend does about the bot check. Every send needs a fresh token when the page has a widget.
 * Without a token the widget is brought next to the resend control (once), then we wait for it, up to `maxMs`.
 */
export function resendCaptchaStep(s: { hasWidget: boolean; token: string; shown: boolean; waitedMs: number; maxMs?: number }): CaptchaStep {
  if (!s.hasWidget || s.token) return "send";
  if (s.waitedMs >= (s.maxMs ?? CAPTCHA_WAIT_MS)) return "give-up";
  return s.shown ? "wait" : "show";
}

export const CAPTCHA_NEEDED_MESSAGE = "One more step before the new code: Cloudflare checks that you are a person. If it shows a “Verify you are human” checkbox below, tick it. The code goes out as soon as the check passes.";
export const CAPTCHA_FAILED_MESSAGE = "The bot check didn't finish. Reload the page, or use a different address, then try again.";

export type SendFailure = {
  message: string;
  /** "later": try again after the usual wait. "tomorrow": the daily allowance is used up, stop offering. */
  retry: "later" | "tomorrow";
};

type Err = { code?: string; message?: string; status?: number } | null | undefined;

/**
 * Turns a refused send into what the page shows. The limiter's own message is kept word for word
 * (it already says what to do); only its daily lockout is told apart from the one-minute wait.
 */
export function sendFailure(err: Err): SendFailure {
  const message = (err?.message || "").trim();
  if ((err?.code === "EMAIL_RATE_LIMITED" || err?.code === "EMAIL_DAILY_LIMIT") && message) return { message, retry: err.code === "EMAIL_DAILY_LIMIT" ? "tomorrow" : "later" };
  if (err?.status === 429) return { message: "Too many requests from this connection. Give it a few minutes, then try again.", retry: "later" };
  return { message: message || "We couldn't send the code. Try again in a moment.", retry: "later" };
}

const BY_CODE: Record<string, string> = {
  USER_NOT_FOUND: "We couldn't find an account for that address. Check it for typos.",
  INVALID_EMAIL: "That doesn't look like an email address.",
  INVALID_OTP_TYPE: "That kind of code isn't available here. Reload the page and start again.",
  PASSKEY_NOT_FOUND: "That passkey isn't linked to a stem account anymore. Get a code by email instead.",
  PASSKEY_NOT_ACCEPTED: "stem no longer takes this kind of passkey. Use another one, or sign in with a code by email.",
  SESSION_EXPIRED: "Your session ran out. Sign in again, then try once more.",
  RATE_LIMITED: "Too many attempts. Wait a minute, then try again.",
};

/** Copy for the Better Auth codes stem can produce, or undefined when we have none. */
export const messageForCode = (code: string | undefined): string | undefined => (code ? BY_CODE[code] : undefined);

/** A passkey prompt that ended as cancelled or "not allowed" only after sitting there: most likely the browser timed it out. */
export function passkeyTimedOut(err: Err, elapsedMs: number): boolean {
  return /cancel|abort|NotAllowed/i.test(err?.message || "") && elapsedMs > PASSKEY_IDLE_MS;
}

export const PASSKEY_TIMEOUT_MESSAGE = "Your passkey didn't respond. Try again, or get a code by email.";

/**
 * Better Auth's code when a session is older than session.freshAge (SESSION_NOT_FRESH in @better-auth/core's error
 * codes, answered with 403). Adding a passkey needs a fresh session. The code, not the status: a 403 also comes from the bot check.
 */
export const NOT_FRESH_CODE = "SESSION_NOT_FRESH";
export const isNotFresh = (err: Err): boolean => err?.code === NOT_FRESH_CODE;

/**
 * A return address that can only point back at this site: a path (with query and hash) on `origin`, or `fallback`.
 * Same rules as safeNext on the server. Control characters matter: the URL parser drops tabs and newlines, so
 * "/\t/evil.example" would turn into "//evil.example".
 */
export function sameOriginPath(raw: string | null | undefined, origin: string, fallback: string): string {
  const n = raw || "";
  if (!n || n.length > 512 || !n.startsWith("/") || n.startsWith("//") || n.includes("\\") || /[\u0000-\u001f]/.test(n)) return fallback;
  try {
    const u = new URL(n, origin);
    // Rebuilt on our own origin, so the result can only ever point back at this site.
    return u.origin === origin ? `${u.pathname}${u.search}${u.hash}` : fallback;
  } catch {
    return fallback;
  }
}

/**
 * What the operator step-up page says when the passkey prompt did not end in a sign-in. The email code is never
 * offered here (it can't open the dashboard); the way out is the full sign-in page, which is always on the page.
 */
export const STEP_UP_CANCELLED = "The passkey prompt was closed before it finished. Press the button to try again.";
export const STEP_UP_TIMED_OUT = "Your passkey didn't respond. Press the button to try again, or use the full sign-in page.";
export const STEP_UP_NOT_STARTED = "Your browser couldn't start the passkey prompt. Use the full sign-in page instead.";
export function stepUpFailure(err: Err, elapsedMs: number): string {
  if (err?.code === "PASSKEY_NOT_FOUND") return "That passkey isn't linked to a stem account anymore. Try another one on the full sign-in page.";
  if (err?.code === "PASSKEY_NOT_ACCEPTED") return "stem no longer takes this kind of passkey. Try another one on the full sign-in page.";
  if (err?.status === 400 && /cancel|abort|NotAllowed/i.test(err.message || "")) return passkeyTimedOut(err, elapsedMs) ? STEP_UP_TIMED_OUT : STEP_UP_CANCELLED;
  if (err?.status === 429) return "Too many attempts. Wait a minute, then try again.";
  if (err?.status === 403 && !err.code) return "Our bot check stopped this request. Reload the page, then try again.";
  return messageForCode(err?.code) || "That didn't work. Press the button to try again, or use the full sign-in page.";
}

/** sessionStorage key for the code step: this tab only, and nothing but what's in `Pending`. */
export const PENDING_KEY = "stem_pending_code";
export type Pending = { email: string; sentAt: number };

export const encodePending = (p: Pending): string => JSON.stringify({ email: p.email, sentAt: p.sentAt });

/**
 * A code step to bring back after a reload: only while the code can still be valid, and only if the
 * stored value is exactly what we wrote. Anything else (tampered, expired, from the future) is dropped.
 */
/**
 * The shape check for an address before it is sent or restored: one "@" with text before it, no white space, and a
 * domain with a dot that has text before it and at least two characters after it. Written without a pattern so its
 * running time stays linear in the length of the input.
 */
export function looksLikeEmail(s: string): boolean {
  if (/\s/.test(s)) return false;
  const at = s.indexOf("@");
  if (at < 1 || at !== s.lastIndexOf("@")) return false;
  const domain = s.slice(at + 1);
  return domain.slice(1, -2).includes(".");
}

export function restorePending(raw: string | null, now: number, lifetimeMs: number): Pending | null {
  if (!raw) return null;
  let v: unknown;
  try { v = JSON.parse(raw); } catch { return null; }
  const p = v as Partial<Pending> | null;
  if (!p || typeof p.email !== "string" || typeof p.sentAt !== "number") return null;
  if (p.email.length > 254 || !looksLikeEmail(p.email)) return null;
  if (!Number.isFinite(p.sentAt) || p.sentAt > now + 60_000 || now - p.sentAt >= lifetimeMs) return null;
  return { email: p.email, sentAt: p.sentAt };
}
