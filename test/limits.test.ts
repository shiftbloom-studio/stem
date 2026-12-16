// SPDX-License-Identifier: MIT
// The per-address counters and the cleanup: a counter that is cleaned up while a request holds it.
// Overlapping requests are in test/workerd/limits.test.ts; this lane runs one statement at a time, so the
// moment is made here: the counter's row goes right before the statement that starts its new day.
import { describe, it, expect } from "vitest";
import type { DatabaseSync } from "node:sqlite";
import { Browser, makeEnv, sent } from "./support";
import { SENDS_PER_DAY } from "../src/limits";

const SEND = "/api/auth/email-otp/send-verification-otp";

describe("a counter that is cleaned up while a request holds it", () => {
  it("counts the request on a new counter", async () => {
    const env = makeEnv();
    const real = env.DB as unknown as DatabaseSync;
    let armed = false;
    // The same database, with one statement watched.
    env.DB = new Proxy(real, {
      get(target, prop) {
        if (prop === "prepare")
          return (sql: string) => {
            if (armed && /^update "emailLimit" set "windowStart"/i.test(sql)) {
              armed = false;
              target.exec(`delete from "emailLimit"`);
            }
            return target.prepare(sql);
          };
        const v = Reflect.get(target, prop, target);
        return typeof v === "function" ? v.bind(target) : v;
      },
    }) as never;
    const email = "cleaned@example.com";
    const mails = () => sent.filter((m) => m.to === email).length;
    const counter = () => real.prepare(`select "sends", "lastSend" from "emailLimit"`).all() as { sends: number; lastSend: string | null }[];

    expect((await new Browser(env, "198.51.100.1").json(SEND, { email, type: "sign-in" })).status).toBe(200);
    // Three days later the counter is old enough for the cleanup, and its day is over.
    const old = new Date(Date.now() - 3 * 24 * 3600 * 1000).toISOString();
    real.prepare(`update "emailLimit" set "windowStart" = ?, "lastSend" = ?, "sends" = ?`).run(old, old, SENDS_PER_DAY);

    armed = true;
    expect((await new Browser(env, "198.51.100.2").json(SEND, { email, type: "sign-in" })).status).toBe(200);
    expect(armed).toBe(false);
    expect(mails()).toBe(2);
    const rows = counter();
    expect(rows).toHaveLength(1);
    expect(rows[0].sends).toBe(1);
    expect(rows[0].lastSend).not.toBeNull();
    // Counted, so the one-minute wait holds for the next request.
    expect((await new Browser(env, "198.51.100.3").json(SEND, { email, type: "sign-in" })).status).toBe(429);
    expect(mails()).toBe(2);
  });
});
