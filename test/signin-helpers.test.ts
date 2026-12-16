// SPDX-License-Identifier: MIT
import { describe, it, expect } from "vitest";
import { PENDING_KEY, encodePending, restorePending, looksLikeEmail, CAPTCHA_WAIT_MS, resendCaptchaStep, DEFAULT_RESEND_MS, PASSKEY_IDLE_MS, formatCountdown, messageForCode, nextSendAt, passkeyTimedOut, remainingMs, resendAnnouncement, resendLabel, sameOriginPath, sendFailure, stepUpFailure, STEP_UP_CANCELLED, STEP_UP_TIMED_OUT, STEP_UP_NOT_STARTED } from "../src/client/signin-helpers";
import { SEND_INTERVAL_MS } from "../src/limits";

describe("sign-in helpers", () => {
  it("formats a countdown, rounding up", () => {
    expect(formatCountdown(60_000)).toBe("1:00");
    expect(formatCountdown(59_001)).toBe("1:00");
    expect(formatCountdown(42_000)).toBe("0:42");
    expect(formatCountdown(1)).toBe("0:01");
    expect(formatCountdown(0)).toBe("0:00");
    expect(formatCountdown(-5)).toBe("0:00");
  });

  it("works out when the next send may happen", () => {
    expect(nextSendAt(1_000)).toBe(1_000 + DEFAULT_RESEND_MS);
    expect(remainingMs(nextSendAt(1_000, 5_000), 3_000)).toBe(3_000);
    expect(remainingMs(10, 99)).toBe(0);
  });

  it("matches the server's interval, so the page never promises sooner than the limiter allows", () => {
    expect(DEFAULT_RESEND_MS).toBe(SEND_INTERVAL_MS);
  });

  it("labels the control by what it can do now", () => {
    expect(resendLabel(42_000)).toBe("Send a new code in 0:42");
    expect(resendLabel(0)).toBe("Send a new code");
    expect(resendAnnouncement(60_000)).toMatch(/in a minute/);
    expect(resendAnnouncement(20_000)).toMatch(/in 20 seconds/);
  });

  it("keeps the limiter's words and tells the daily lockout from the short wait", () => {
    const wait = sendFailure({ code: "EMAIL_RATE_LIMITED", status: 429, message: "We just sent a code. Wait a minute before asking for another." });
    expect(wait).toEqual({ message: "We just sent a code. Wait a minute before asking for another.", retry: "later" });
    expect(sendFailure({ code: "EMAIL_DAILY_LIMIT", status: 429, message: "Whatever the wording is." }).retry).toBe("tomorrow");
    // The wording no longer decides: "tomorrow" under the wait code is still just a wait.
    expect(sendFailure({ code: "EMAIL_RATE_LIMITED", status: 429, message: "Try again tomorrow." }).retry).toBe("later");
    expect(sendFailure({ status: 429 }).retry).toBe("later");
    expect(sendFailure(null).message).toMatch(/couldn't send/);
  });

  it("has copy for the codes stem produces and none for strangers", () => {
    for (const c of ["USER_NOT_FOUND", "INVALID_EMAIL", "INVALID_OTP_TYPE", "PASSKEY_NOT_FOUND", "SESSION_EXPIRED", "RATE_LIMITED"]) expect(messageForCode(c)).toBeTruthy();
    expect(messageForCode("SOMETHING_ELSE")).toBeUndefined();
    expect(messageForCode(undefined)).toBeUndefined();
  });

  it("calls a passkey prompt timed out only after it sat for a while", () => {
    const err = { status: 400, message: "auth cancelled" };
    expect(passkeyTimedOut(err, PASSKEY_IDLE_MS + 1)).toBe(true);
    expect(passkeyTimedOut(err, 2_000)).toBe(false);
    expect(passkeyTimedOut({ message: "network down" }, 60_000)).toBe(false);
  });
});

describe("resend and the bot check", () => {
  const base = { hasWidget: true, token: "", shown: false, waitedMs: 0 };
  it("sends straight away without a widget or with a fresh token", () => {
    expect(resendCaptchaStep({ ...base, hasWidget: false })).toBe("send");
    expect(resendCaptchaStep({ ...base, token: "abc" })).toBe("send");
  });
  it("shows the widget once, then waits, then gives up", () => {
    expect(resendCaptchaStep(base)).toBe("show");
    expect(resendCaptchaStep({ ...base, shown: true, waitedMs: 5_000 })).toBe("wait");
    expect(resendCaptchaStep({ ...base, shown: true, waitedMs: CAPTCHA_WAIT_MS })).toBe("give-up");
    expect(resendCaptchaStep({ ...base, waitedMs: 10_000, maxMs: 10_000 })).toBe("give-up");
  });
});

describe("keeping the code step across a reload", () => {
  const now = 1_000_000_000_000;
  const raw = (o: object) => JSON.stringify(o);
  it("round-trips exactly the email and the send time", () => {
    const p = { email: "a@example.com", sentAt: now - 30_000 };
    expect(encodePending(p)).toBe(raw(p));
    expect(restorePending(encodePending({ ...p, extra: 1 } as typeof p), now, 600_000)).toEqual(p);
  });
  it("restores only while the code can still be valid", () => {
    expect(restorePending(raw({ email: "a@example.com", sentAt: now - 599_000 }), now, 600_000)).not.toBeNull();
    expect(restorePending(raw({ email: "a@example.com", sentAt: now - 600_000 }), now, 600_000)).toBeNull();
  });
  it("drops anything it didn't write", () => {
    for (const bad of [null, "", "nope", "[]", raw({}), raw({ email: "x", sentAt: now }), raw({ email: "a@example.com", sentAt: "1" }), raw({ email: "a@example.com", sentAt: now + 3_600_000 }), raw({ email: "a@example.com", sentAt: null })])
      expect(restorePending(bad, now, 600_000)).toBeNull();
  });
  it("uses a key of its own", () => {
    expect(PENDING_KEY).toMatch(/^stem_/);
  });
});

describe("the operator step-up helpers", () => {
  const origin = "https://stem.test";
  it("keeps a same-origin path and nothing else", () => {
    expect(sameOriginPath("/operator", origin, "/operator")).toBe("/operator");
    expect(sameOriginPath("/operator/audit?filter=a#top", origin, "/operator")).toBe("/operator/audit?filter=a#top");
    for (const bad of [undefined, null, "", "operator", "https://evil.example/operator", "//evil.example", "/\\evil.example", "/\t/evil.example", "/\n/evil.example", "javascript:alert(1)", "/" + "a".repeat(600)])
      expect(sameOriginPath(bad, origin, "/operator")).toBe("/operator");
  });

  it("words each way the passkey prompt can end, and never offers the email code", () => {
    const cancelled = { status: 400, message: "The operation either timed out or was not allowed (NotAllowedError)" };
    expect(stepUpFailure(cancelled, 2_000)).toBe(STEP_UP_CANCELLED);
    expect(stepUpFailure(cancelled, PASSKEY_IDLE_MS + 1)).toBe(STEP_UP_TIMED_OUT);
    expect(stepUpFailure({ code: "PASSKEY_NOT_FOUND" }, 0)).toMatch(/isn't linked/);
    expect(stepUpFailure({ status: 429 }, 0)).toMatch(/Too many attempts/);
    expect(stepUpFailure({ status: 403 }, 0)).toMatch(/bot check/);
    expect(stepUpFailure(null, 0)).toMatch(/full sign-in page/);
    for (const m of [STEP_UP_CANCELLED, STEP_UP_TIMED_OUT, STEP_UP_NOT_STARTED, stepUpFailure({ code: "PASSKEY_NOT_FOUND" }, 0), stepUpFailure({ status: 500 }, 0)]) expect(m).not.toMatch(/email/i);
  });
});

describe("looksLikeEmail", () => {
  it("accepts and rejects exactly what the earlier pattern did", () => {
    const earlier = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
    const cases = ["a@example.com", "a@b.co", "a.b+c@sub.example.org", "a@b.c", "a@.co", "a@b.", "a@b", "@b.co", "a@@b.co", "a@b@c.co", "a b@c.co", "a@b c.co", "a@b.c o", "a@b..co", "a@b.co.", "a@..cc", "", "@", "a@\tb.co", "ä@ö.de", "a@b.c\u00a0d"];
    for (const c of cases) expect(looksLikeEmail(c), JSON.stringify(c)).toBe(earlier.test(c));
  });
  it("stays fast on a long hostile input", () => {
    const hostile = `a@${".".repeat(200_000)}`;
    const t = performance.now();
    looksLikeEmail(hostile);
    expect(performance.now() - t).toBeLessThan(200);
  });
});
