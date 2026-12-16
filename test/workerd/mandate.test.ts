// SPDX-License-Identifier: MIT
// The Mandate Durable Object on the real runtime: its SQLite storage and its alarm.
import { env } from "cloudflare:workers";
import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { describe, it, expect } from "vitest";

const use = (n: number) => ({ holder: "agent", depth: 0, action: "upload", bytes: 1, popJti: `jti-${n}`, popIat: Math.floor(Date.now() / 1000), location: "drop.test" });

describe("Mandate durable object", () => {
  it("opens, reports status, spends the budget and expires when the alarm fires", async () => {
    const stub = env.MANDATE!.get(env.MANDATE!.idFromName("root-1"));
    const exp = Math.floor(Date.now() / 1000) + 3600;
    expect(await stub.open(exp, { calls: 2 })).toBe(true);
    expect(await stub.open(exp, { calls: 99 })).toBe(false);
    expect(await stub.status()).toMatchObject({ status: "active", exp, remaining: { calls: 2 }, calls: 0 });
    // open() set the alarm for the expiry.
    expect(await runInDurableObject(stub, (_o, state) => state.storage.getAlarm())).toBe(exp * 1000);

    expect((await stub.use(use(1))).outcome).toBe("allowed");
    expect((await stub.use(use(1))).outcome).toBe("replayed");
    expect((await stub.use(use(2))).outcome).toBe("allowed");
    expect((await stub.use(use(3))).outcome).toBe("over_budget");
    const trail = await stub.trail();
    expect(trail.map((t) => t.outcome)).toEqual(["over_budget", "allowed", "replayed", "allowed"]);

    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect((await stub.status()).status).toBe("expired");
    expect((await stub.use(use(4))).outcome).toBe("expired");
    expect(await runDurableObjectAlarm(stub)).toBe(false);
  });

  it("stops at once when revoked, and unknown mandates are unknown", async () => {
    const stub = env.MANDATE!.get(env.MANDATE!.idFromName("root-2"));
    expect((await stub.status()).status).toBe("unknown");
    await stub.open(Math.floor(Date.now() / 1000) + 3600, {});
    expect(await stub.revoke()).toBe(true);
    expect((await stub.use(use(1))).outcome).toBe("revoked");
  });

  it("keeps a stop that arrives before it is opened, and sets no alarm for it", async () => {
    const stub = env.MANDATE!.get(env.MANDATE!.idFromName("root-3"));
    const exp = Math.floor(Date.now() / 1000) + 3600;
    expect(await stub.revoke()).toBe(false);
    expect(await stub.open(exp, { calls: 5 })).toBe(false);
    expect((await stub.status()).status).toBe("revoked");
    expect((await stub.use(use(1))).outcome).toBe("revoked");
    expect(await runInDurableObject(stub, (_o, state) => state.storage.getAlarm())).toBeNull();
  });
});
