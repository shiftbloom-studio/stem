// SPDX-License-Identifier: MIT
// session() tells "signed out" from "the database is down": an outage is an error page, never a redirect to sign-in.
import { describe, it, expect, vi, afterEach } from "vitest";
import { makeEnv, ctx, Browser, signIn, pending } from "./support";
import app from "../src/index";

afterEach(() => vi.restoreAllMocks());

describe("session() on an outage", () => {
  it("shows the error page instead of redirecting to sign-in", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const env = makeEnv();
    const b = new Browser(env);
    await signIn(b, "pat@example.test");
    expect((await b.fetch("/account")).status).toBe(200);

    // Same browser and cookies, but the database is gone.
    const down = makeEnv();
    down.BETTER_AUTH_SECRET = env.BETTER_AUTH_SECRET;
    down.DB = new Proxy(down.DB, { get: () => () => { throw new Error("db is down"); } });
    const r = await app.fetch(new Request("https://stem.test/account", { headers: { cookie: [...b.cookies].map(([k, v]) => `${k}=${v}`).join("; ") } }), down, ctx as never);
    await Promise.all(pending.splice(0));
    expect(r.status).toBe(500);
    expect(r.headers.get("location")).toBeNull();
    expect(await r.text()).toContain("Something broke");
  });

  it("still sends signed-out people to sign in", async () => {
    const b = new Browser(makeEnv());
    const r = await b.fetch("/account");
    expect(r.status).toBe(302);
    expect(r.headers.get("location")).toBe("/sign-in?next=%2Faccount");
  });

  it("treats a forged cookie as signed out", async () => {
    const b = new Browser(makeEnv());
    b.cookies.set("stem.session_token", "forged.value");
    expect((await b.fetch("/account")).status).toBe(302);
  });
});
