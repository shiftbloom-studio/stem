// SPDX-License-Identifier: MIT
// Outbound timeouts: font fetches, and EMAIL.send in the background and in sendMail.
import { describe, it, expect, vi, afterEach } from "vitest";
import app from "../src/index";
import { FALLBACK_CSS } from "../src/assets";
import { sendMail, codeMail, MAIL_TIMEOUT_MS } from "../src/email";
import { makeEnv, ctx, pending, ORIGIN } from "./support";

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

/** A fetch that never answers, but gives up when its signal fires, as the real one does. */
const hanging = () =>
  vi.fn((_u: unknown, init?: RequestInit) => new Promise<Response>((_, reject) => init?.signal?.addEventListener("abort", () => reject(init.signal!.reason))));
const noCache = () => vi.stubGlobal("caches", { default: { match: async () => undefined, put: async () => {} } });

describe("fonts", () => {
  it("answers with system-font fallback CSS within about 3 s when the upstream hangs", async () => {
    noCache();
    const f = hanging();
    vi.stubGlobal("fetch", f);
    const t = Date.now();
    const r = await app.fetch(new Request(`${ORIGIN}/assets/fonts.css`), makeEnv(), ctx as never);
    const took = Date.now() - t;
    expect(took).toBeGreaterThanOrEqual(2900);
    expect(took).toBeLessThan(4500);
    expect(r.status).toBe(200);
    expect(r.headers.get("content-type")).toContain("text/css");
    expect(r.headers.get("cache-control")).toBe("public, max-age=60");
    const css = await r.text();
    expect(css).toContain(FALLBACK_CSS);
    for (const family of ["Clash Display", "General Sans", "JetBrains Mono"]) expect(css).toContain(`font-family:'${family}'`);
    expect(css).toContain("local('Segoe UI')");
    expect(f.mock.calls[0][1]?.signal).toBeInstanceOf(AbortSignal);
  }, 10_000);

  it("keeps the live stylesheet for a day when the upstream answers", async () => {
    noCache();
    vi.stubGlobal("fetch", async () => new Response("@font-face{font-family:'Clash Display';src:url(https://cdn.fontshare.com/wf/ABC/clash.woff2)}"));
    const r = await app.fetch(new Request(`${ORIGIN}/assets/fonts.css`), makeEnv(), ctx as never);
    const css = await r.text();
    expect(css).toContain("/assets/x?u=");
    expect(css).not.toContain(FALLBACK_CSS);
    expect(r.headers.get("cache-control")).toContain("max-age=86400");
  });

  it("answers 502 within about 3 s when a font file hangs", async () => {
    noCache();
    vi.stubGlobal("fetch", hanging());
    const u = encodeURIComponent("https://cdn.fontshare.com/wf/ABC/clash.woff2");
    const t = Date.now();
    const r = await app.fetch(new Request(`${ORIGIN}/assets/x?u=${u}`), makeEnv(), ctx as never);
    expect(Date.now() - t).toBeLessThan(4500);
    expect(r.status).toBe(502);
  }, 10_000);
});

describe("mail", () => {
  const sendEnv = (send: () => Promise<unknown>) => makeEnv({ EMAIL: { send } as unknown as SendEmail });

  it("sendMail gives up after the timeout and logs mail.timeout without the address", async () => {
    vi.useFakeTimers();
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    const result = sendMail(sendEnv(() => new Promise(() => {})), codeMail("pat@example.test", "123456", "sign-in")).then(() => null, (e: Error) => e);
    await vi.advanceTimersByTimeAsync(MAIL_TIMEOUT_MS - 1);
    expect(err).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect((await result)?.message).toBe("mail.timeout");
    expect(err).toHaveBeenCalledWith("[mail] mail.timeout");
    expect(JSON.stringify(err.mock.calls)).not.toContain("pat@example.test");
  });

  it("a send that works is not slowed down and leaves no timer behind", async () => {
    vi.useFakeTimers();
    const send = vi.fn(async () => ({ messageId: "m" }));
    await sendMail(sendEnv(send), codeMail("pat@example.test", "123456", "sign-in"));
    expect(send).toHaveBeenCalledOnce();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("a stuck send in the sign-in flow ends in the log, not in a hung request", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    const env = sendEnv(() => new Promise(() => {}));
    const r = await app.fetch(
      new Request(`${ORIGIN}/api/auth/email-otp/send-verification-otp`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: ORIGIN, "cf-connecting-ip": "203.0.113.9" },
        body: JSON.stringify({ email: "pat@example.test", type: "sign-in" }),
      }),
      env,
      ctx as never,
    );
    expect(r.status).toBe(200);
    await vi.advanceTimersByTimeAsync(MAIL_TIMEOUT_MS);
    await Promise.all(pending.splice(0));
    expect(err.mock.calls.map((c) => String(c[0]))).toContain("[mail] mail.timeout");
    expect(err.mock.calls.some((c) => c[0] === "[mail] send failed")).toBe(true);
    expect(JSON.stringify(err.mock.calls.map((c) => String(c[0])))).not.toContain("pat@example.test");
  });
});
