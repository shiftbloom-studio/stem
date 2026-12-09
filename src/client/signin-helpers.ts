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
  if (err?.code === "EMAIL_RATE_LIMITED" && message) return { message, retry: /tomorrow/i.test(message) ? "tomorrow" : "later" };
  if (err?.status === 429) return { message: "Too many requests from this connection. Give it a few minutes, then try again.", retry: "later" };
  return { message: message || "We couldn't send the code. Try again in a moment.", retry: "later" };
}

const BY_CODE: Record<string, string> = {
  USER_NOT_FOUND: "We couldn't find an account for that address. Check it for typos.",
  INVALID_EMAIL: "That doesn't look like an email address.",
  INVALID_OTP_TYPE: "That kind of code isn't available here. Reload the page and start again.",
  PASSKEY_NOT_FOUND: "That passkey isn't linked to a stem account anymore. Get a code by email instead.",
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
