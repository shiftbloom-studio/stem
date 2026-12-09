// SPDX-License-Identifier: MIT
// The misconfiguration guard and the error page: 503 for everything when a variable is wrong, one log line,
// and a static page that needs no env.
import { describe, it, expect, vi, afterEach } from "vitest";
import { makeEnv, ctx } from "./support";

const call = (app: { fetch: (r: Request, e: never, c: never) => Response | Promise<Response> }, env: unknown, path: string) =>
  Promise.resolve(app.fetch(new Request(new URL(path, "https://stem.test"), { headers: { "cf-ray": "abc123-FRA" } }), env as never, ctx as never));

afterEach(() => vi.restoreAllMocks());

describe("misconfiguration guard", () => {
  it("answers 503 JSON on API routes, a static page on HTML routes, and logs once", async () => {
    vi.resetModules();
    const { default: app } = await import("../src/index");
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    const env = makeEnv({ STEM_URL: "not a url", BETTER_AUTH_SECRET: "short" });

    for (const p of ["/api/v1/operator/apps", "/api/auth/get-session", "/.well-known/openid-configuration", "/api/passes/issue"]) {
      const r = await call(app, env, p);
      expect(r.status, p).toBe(503);
      expect(await r.json()).toEqual({ error: "misconfigured" });
    }
    const h = await call(app, env, "/health");
    expect(h.status).toBe(503);
    expect(await h.json()).toEqual({ ok: false });

    for (const p of ["/", "/sign-in", "/account", "/nothing-here"]) {
      const r = await call(app, env, p);
      expect(r.status, p).toBe(503);
      expect(r.headers.get("content-type")).toContain("text/html");
      expect(r.headers.get("content-security-policy")).toContain("default-src 'none'");
      const body = await r.text();
      expect(body).toContain("Temporarily unavailable");
      expect(body).not.toContain("not a url");
    }

    const lines = err.mock.calls.filter((c) => c[0] === "[stem] misconfigured");
    expect(lines).toHaveLength(1);
    const logged = JSON.parse(lines[0][1] as string) as { errors: { name: string; rule: string }[] };
    expect(logged.errors.map((e) => e.name).sort()).toEqual(["BETTER_AUTH_SECRET", "STEM_URL"]);
    expect(JSON.stringify(logged)).not.toContain("short");
    expect(JSON.stringify(logged)).not.toContain("not a url");
  });

  it("still serves robots.txt and the favicon", async () => {
    const { default: app } = await import("../src/index");
    const env = makeEnv({ STEM_URL: "nope" });
    expect((await call(app, env, "/robots.txt")).status).toBe(200);
    expect((await call(app, env, "/favicon.svg")).status).toBe(200);
  });

  it("changes nothing for a correct deploy", async () => {
    const { default: app } = await import("../src/index");
    const env = makeEnv();
    const h = await call(app, env, "/health");
    expect(h.status).toBe(200);
    expect(await h.json()).toEqual({ ok: true });
    expect((await call(app, env, "/")).status).toBe(200);
  });
});

describe("error page", () => {
  it("renders without env and logs err, path and ray", async () => {
    const { default: app } = await import("../src/index");
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    // A good env whose database blows up: the page can't use env, and doesn't.
    const env = makeEnv();
    env.DB = new Proxy(env.DB, { get: () => () => { throw new Error("db is down"); } });
    const r = await call(app, env, "/invite/00000000-0000-0000-0000-000000000000");
    expect(r.status).toBe(500);
    expect(await r.text()).toContain("Something broke");
    const line = err.mock.calls.find((c) => c[0] === "[stem] unhandled")!;
    const logged = JSON.parse(line[1] as string);
    expect(logged).toMatchObject({ path: "/invite/:id", ray: "abc123-FRA" });
    expect(logged.err).toContain("db is down");
  });
});
