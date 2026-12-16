// SPDX-License-Identifier: MIT
// Feature flags per app: the operator's Flags page and the app's read through the AppGateway. Runs the real Worker
// on in-memory SQLite with a software passkey for the operator, in a file of its own so its changes don't count
// toward the per-session limit of the other page tests.
import { describe, it, expect, beforeAll } from "vitest";
import { ctx } from "./support";
import { makeEnv, db, rows, freshOperator, tokenOf } from "./operator-support";
import { AppGateway } from "../src/index";
import type { Env } from "../src/env";

const URLENC = { "content-type": "application/x-www-form-urlencoded" };

let env: Env;
let ops: Awaited<ReturnType<typeof freshOperator>>;
let csrf = "";

beforeAll(async () => {
  env = makeEnv();
  ops = await freshOperator(env);
  csrf = tokenOf(await (await ops.b.fetch("/operator/flags")).text());
});

const post = (path: string, fields: Record<string, string> = {}) => ops.b.fetch(path, { method: "POST", body: new URLSearchParams({ _csrf: csrf, ...fields }), headers: URLENC });
const get = async (path: string) => { const r = await ops.b.fetch(path); return { r, html: await r.text() }; };
const audits = (action: string) => rows<{ actor: string; targetId: string; summary: string }>(env, `select * from "auditLog" where "action" = ?`, action);

describe("flags", () => {
  const stored = (app: string) => rows<{ key: string; enabled: number; description: string }>(env, `select "key", "enabled", "description" from "appFlag" where "app" = ? order by "key"`, app);
  const gateway = (app: string) => new AppGateway({ ...ctx, props: { app } } as never, env);

  it("adds a flag, shows it, and the app reads it through the gateway", async () => {
    const r = await post("/operator/flags", { app: "flagged", key: "ledger", description: "Corrections for what an agent was told", enabled: "1" });
    expect(r.status).toBe(303);
    expect(r.headers.get("location")).toBe("/operator/flags");
    expect((await post("/operator/flags", { app: "flagged", key: "dreaming" })).status).toBe(303);
    expect(stored("flagged")).toEqual([{ key: "dreaming", enabled: 0, description: "" }, { key: "ledger", enabled: 1, description: "Corrections for what an agent was told" }]);
    const { html } = await get("/operator/flags");
    expect(html).toContain("Corrections for what an agent was told");
    expect(html).toContain('action="/operator/flags/flagged/dreaming/on"');
    expect(html).toContain('href="/operator/flags/flagged/ledger/off"');
    expect(await gateway("flagged").flags()).toEqual({ ledger: true, dreaming: false });
    // Another app sees none of them.
    expect(await gateway("someone-else").flags()).toEqual({});
    const [a] = audits("flag.create").filter((x) => x.targetId === "flagged/ledger");
    expect(a.actor).toBe(ops.user.id);
    expect(a.summary).toBe("Added flag ledger for app flagged, switched on");
  });

  it("switches a flag off and on, and audits only real changes", async () => {
    await post("/operator/flags", { app: "switched", key: "records", enabled: "1" });
    expect((await post("/operator/flags/switched/records/off")).status).toBe(303);
    expect(await gateway("switched").flags()).toEqual({ records: false });
    expect((await post("/operator/flags/switched/records/off")).status).toBe(303);
    expect(audits("flag.off").filter((x) => x.targetId === "switched/records")).toHaveLength(1);
    expect((await get("/operator/flags")).html).toContain("records is off for switched");
    expect((await post("/operator/flags/switched/records/on")).status).toBe(303);
    expect(await gateway("switched").flags()).toEqual({ records: true });
    expect(audits("flag.on").filter((x) => x.targetId === "switched/records")).toHaveLength(1);
  });

  it("removes a flag, so the app is back on its own default", async () => {
    await post("/operator/flags", { app: "removed", key: "open-loops" });
    expect((await post("/operator/flags/removed/open-loops/remove")).status).toBe(303);
    expect(await gateway("removed").flags()).toEqual({});
    expect(audits("flag.remove").filter((x) => x.targetId === "removed/open-loops")).toHaveLength(1);
    expect((await post("/operator/flags/removed/open-loops/remove")).status).toBe(404);
    expect((await post("/operator/flags/removed/open-loops/on")).status).toBe(404);
  });

  it("refuses bad names, a second flag with the same name, and more than the limit, and keeps what was typed", async () => {
    const bad = await post("/operator/flags", { app: "Bad App", key: "x", description: "kept text" });
    const html = await bad.text();
    expect(bad.status).toBe(422);
    expect(html).toContain('href="#f-app"');
    expect(html).toContain('href="#f-key"');
    expect(html).toContain('value="kept text"');
    expect((await post("/operator/flags", { app: "twice", key: "same" })).status).toBe(303);
    const again = await post("/operator/flags", { app: "twice", key: "same", enabled: "1" });
    expect(again.status).toBe(422);
    expect(await again.text()).toContain("twice already has a flag called same");
    expect(stored("twice")).toEqual([{ key: "same", enabled: 0, description: "" }]);
    expect((await post("/operator/flags", { app: "twice", key: "long", description: "x".repeat(201) })).status).toBe(422);
    for (let i = 0; i < 50; i++) db(env).prepare(`insert into "appFlag" ("app", "key", "enabled", "createdAt", "updatedAt") values ('full', ?, 1, 0, 0)`).run(`flag-${i}`);
    const full = await post("/operator/flags", { app: "full", key: "one-more" });
    expect(full.status).toBe(422);
    expect(await full.text()).toContain("full already has 50 flags");
  });

  it("gives every row's confirm forms an id of their own", async () => {
    await post("/operator/flags", { app: "a-b", key: "cc", enabled: "1" });
    await post("/operator/flags", { app: "aa", key: "b-cc", enabled: "1" });
    const ids = [...(await get("/operator/flags")).html.matchAll(/<template id="([^"]+)"/g)].map((m) => m[1]);
    expect(ids).toContain("off-a-b__cc");
    expect(ids).toContain("off-aa__b-cc");
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("needs an app in the binding props", async () => {
    await expect(new AppGateway({ ...ctx, props: {} } as never, env).flags()).rejects.toThrow("gateway_needs_app");
  });
});
