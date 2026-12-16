// SPDX-License-Identifier: MIT
// The per-address counters on the real runtime, where every D1 statement is a round trip and requests truly overlap.
// Real: D1 and the Worker's own request path. Stand-in: the mail binding counts instead of sending.
import { env } from "cloudflare:workers";
import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import worker from "../../src/index";
import { SENDS_PER_DAY, VERIFY_PER_DAY } from "../../src/limits";

const ORIGIN = env.STEM_URL;
const SEND = "/api/auth/email-otp/send-verification-otp";
const VERIFY = "/api/auth/sign-in/email-otp";

const mails: string[] = [];
// No bot check and no per-IP binding here: this file is about the counters that follow the address.
const testEnv = { ...env, TURNSTILE_SECRET: undefined, TURNSTILE_SITE_KEY: "", AUTH_RL: undefined, EMAIL: { send: async (m: { to: string }) => { mails.push(m.to); return { messageId: "m" }; } } } as unknown as typeof env;

async function post(path: string, body: unknown, ip: string) {
  const ctx = createExecutionContext();
  const res = await worker.fetch(new Request(new URL(path, ORIGIN), { method: "POST", body: JSON.stringify(body), headers: { "content-type": "application/json", origin: ORIGIN, "cf-connecting-ip": ip } }) as never, testEnv, ctx);
  await waitOnExecutionContext(ctx);
  return res.status;
}
const counters = async () => (await env.DB.prepare(`select "sends", "verifies" from "emailLimit"`).all<{ sends: number; verifies: number }>()).results;
const reset = () => env.DB.prepare(`delete from "emailLimit"`).run();
const sentTo = (email: string) => mails.filter((m) => m === email).length;

describe("per-address counters with overlapping requests", () => {
  it("sends one code when many requests ask at once", async () => {
    await reset();
    const email = "together@example.com";
    const statuses = await Promise.all(Array.from({ length: 12 }, (_, i) => post(SEND, { email, type: "sign-in" }, `198.51.100.${i + 1}`)));
    expect(statuses.filter((s) => s === 200)).toHaveLength(1);
    expect(statuses.filter((s) => s === 429)).toHaveLength(11);
    expect(sentTo(email)).toBe(1);
    expect(await counters()).toEqual([{ sends: 1, verifies: 0 }]);
  });

  it("never sends more than the daily allowance, even in bursts", async () => {
    await reset();
    const email = "bursts@example.com";
    for (let round = 0; round < SENDS_PER_DAY + 2; round++) {
      await Promise.all(Array.from({ length: 4 }, (_, i) => post(SEND, { email, type: "sign-in" }, `198.51.${round}.${i + 1}`)));
      // The next round is outside the one-minute wait.
      await env.DB.prepare(`update "emailLimit" set "lastSend" = ?1`).bind(new Date(Date.now() - 61_000).toISOString()).run();
    }
    expect(sentTo(email)).toBe(SENDS_PER_DAY);
    expect((await counters())[0].sends).toBe(SENDS_PER_DAY);
  });

  it("counts every attempt that arrives together, and stops at the daily allowance", async () => {
    await reset();
    const email = "guesses@example.com";
    expect(await post(SEND, { email, type: "sign-in" }, "198.51.100.1")).toBe(200);
    const statuses = await Promise.all(Array.from({ length: VERIFY_PER_DAY + 10 }, (_, i) => post(VERIFY, { email, otp: String(100000 + i) }, `198.51.101.${i + 1}`)));
    expect(statuses.every((s) => s >= 400)).toBe(true);
    expect(statuses.filter((s) => s === 429)).toHaveLength(10);
    expect(await counters()).toEqual([{ sends: 1, verifies: VERIFY_PER_DAY }]);
  });

  it("starts a new day once, and keeps what was counted after it", async () => {
    await reset();
    const email = "newday@example.com";
    expect(await post(SEND, { email, type: "sign-in" }, "198.51.100.1")).toBe(200);
    const old = new Date(Date.now() - 25 * 3600 * 1000).toISOString();
    await env.DB.prepare(`update "emailLimit" set "windowStart" = ?1, "lastSend" = ?1, "sends" = ?2, "verifies" = 3`).bind(old, SENDS_PER_DAY).run();
    const statuses = await Promise.all(Array.from({ length: 5 }, (_, i) => post(SEND, { email, type: "sign-in" }, `198.51.102.${i + 1}`)));
    expect(statuses.filter((s) => s === 200)).toHaveLength(1);
    expect(statuses.filter((s) => s === 429)).toHaveLength(4);
    expect(await counters()).toEqual([{ sends: 1, verifies: 0 }]);
  });
});
