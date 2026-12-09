// SPDX-License-Identifier: MIT
// The gateway through real service bindings (see vitest.config.ts): props, HTTP and typed RPC.
// Real: `gateway.fetch` and the RPC calls cross a service binding. Operator calls go through `app.fetch` in the test isolate.
import { env } from "cloudflare:workers";
import { createExecutionContext } from "cloudflare:test";
import { describe, it, expect } from "vitest";
import app from "../../src/index";
import type { AppGateway } from "../../src/index";

type Gateway = Fetcher & Pick<AppGateway, "roles" | "listOrgs">;
const gateway = (env as unknown as { GATEWAY: Gateway }).GATEWAY;
const bare = (env as unknown as { GATEWAY_NO_APP: Gateway }).GATEWAY_NO_APP;

/** The operator API on the real Worker, on real D1 (the same calls an operator makes with curl). */
const operator = (path: string, body: unknown) =>
  app.fetch(new Request(`https://stem.example.com/api/v1/operator${path}`, { method: "POST", body: JSON.stringify(body), headers: { authorization: `Bearer ${env.OPERATOR_TOKEN}`, "content-type": "application/json" } }), env, createExecutionContext());

describe("AppGateway over a service binding", () => {
  it("answers HTTP like the public hostname", async () => {
    const res = await gateway.fetch("https://stem.example.com/health");
    expect(res.status).toBe(200);
  });

  it("serves typed RPC calls scoped by the binding's props", async () => {
    // The app "demo-app" needs a client, as in production.
    expect((await operator("/clients", { app: "demo-app", name: "Demo", uri: "https://app.example.com", redirect_uris: ["https://app.example.com/cb"] })).status).toBe(201);
    expect(await gateway.roles()).toEqual(expect.arrayContaining(["owner", "admin", "member"]));
    expect(await gateway.listOrgs()).toEqual([]);
    expect((await operator("/orgs", { app: "demo-app", name: "Team", slug: "team", owner_email: "owner@example.com" })).status).toBe(201);
    expect((await gateway.listOrgs()).map((o) => o.slug)).toEqual(["team"]);
  });

  it("refuses a binding without an app in its props", async () => {
    const res = await bare.fetch("https://stem.example.com/health");
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: "gateway_needs_app" });
    // workerd logs "uncaught exception ... gateway_needs_app" for the throw inside the entrypoint even though we handle it here. Expected.
    const error = await bare.roles().then(() => null, (e: unknown) => e);
    expect(error).toMatchObject({ code: "gateway_needs_app", status: 403 });
  });
});
