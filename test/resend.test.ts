// SPDX-License-Identifier: MIT
// The resend control against the real limiter: what the page promises is what the server allows.
import { describe, it, expect, beforeAll } from "vitest";
import type { DatabaseSync } from "node:sqlite";
import type { Env } from "../src/env";
import { CODE_LIFETIME_MS, SEND_INTERVAL_MS, SENDS_PER_DAY } from "../src/limits";
import { sendFailure, nextSendAt } from "../src/client/signin-helpers";
import { Browser, makeEnv, sent } from "./support";

const SEND = "/api/auth/email-otp/send-verification-otp";

describe("resend", () => {
  let env: Env;
  beforeAll(() => { env = makeEnv(); });
  const ageLastSend = (ms: number) => (env.DB as unknown as DatabaseSync).prepare(`update emailLimit set lastSend = ?`).run(new Date(Date.now() - ms).toISOString());

  it("puts the server's interval on the page", async () => {
    const html = await (await new Browser(env, "203.0.113.50").fetch("/sign-in")).text();
    expect(html).toContain(`data-resend-ms="${SEND_INTERVAL_MS}"`);
    expect(html).toContain(`data-code-ms="${CODE_LIFETIME_MS}"`);
    expect(html).toContain('id="resend"');
    expect(html).toContain("<noscript>");
    // No inline style in the note, so the CSP stays tight.
    expect(/<noscript>[^]*?<\/noscript>/.exec(html)![0]).not.toContain("style=");
  });

  it("is refused inside the interval, allowed at its end, and capped per day", async () => {
    const email = "resend@example.com";
    const ask = (n: number) => new Browser(env, `198.51.100.${n}`).json(SEND, { email, type: "sign-in" });
    const first = await ask(1);
    expect(first.status).toBe(200);
    // Too early: the page would not have offered this, and the answer is shown as the server words it.
    const early = await ask(2);
    expect(early.status).toBe(429);
    const failure = sendFailure({ ...(await early.json() as object), status: early.status });
    expect(failure.retry).toBe("later");
    expect(failure.message).toMatch(/Wait a minute/);
    // The countdown ends exactly when the server lets the next code through.
    expect(nextSendAt(0)).toBe(SEND_INTERVAL_MS);
    ageLastSend(SEND_INTERVAL_MS);
    expect((await ask(3)).status).toBe(200);
    expect(sent.filter((m) => m.to === email)).toHaveLength(2);
    // Use up the day. Each send waits out the interval, like the page would.
    for (let i = 2; i < SENDS_PER_DAY; i++) {
      ageLastSend(SEND_INTERVAL_MS);
      expect((await ask(10 + i)).status).toBe(200);
    }
    ageLastSend(SEND_INTERVAL_MS);
    const spent = await ask(40);
    expect(spent.status).toBe(429);
    expect(sendFailure({ ...(await spent.json() as object), status: spent.status }).retry).toBe("tomorrow");
  });
});
