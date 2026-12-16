// The operator dashboard's pages: Overview, Apps & clients, Organizations, People, Flags. Runs the real Worker on in-memory
// SQLite with a software passkey for the operator. One shared deployment per file (Better Auth seeds token
// resources once per process), so each test uses its own names and addresses.
import { describe, it, expect, beforeAll } from "vitest";
import { Browser, login, signIn, type Client } from "./support";
import { makeEnv, browser, db, rows, SoftPasskey, freshOperator, raw, tokenOf, form } from "./operator-support";
import { operatorRoutes } from "../src/suite/operator/routes";
import { handles, stopMandates, sameAddress } from "../src/operator/service";
import { overview } from "../src/operator/read";
import { createAuth } from "../src/auth";
import type { Env } from "../src/env";

const URLENC = { "content-type": "application/x-www-form-urlencoded" };
const CB = "https://drop.example/auth/cb";

let env: Env;
let ops: Awaited<ReturnType<typeof freshOperator>>;
let csrf = "";

beforeAll(async () => {
  env = makeEnv();
  ops = await freshOperator(env);
  csrf = tokenOf(await (await ops.b.fetch("/operator/people")).text());
});

/** A form POST from the operator's browser. */
const post = (path: string, fields: Record<string, string | string[]> = {}, b: Browser = ops.b) => {
  const body = new URLSearchParams({ _csrf: csrf });
  for (const [k, v] of Object.entries(fields)) for (const x of ([] as string[]).concat(v)) body.append(k, x);
  return b.fetch(path, { method: "POST", body, headers: URLENC });
};
const get = async (path: string) => { const r = await ops.b.fetch(path); return { r, html: await r.text() }; };
const audits = (action: string) => rows<{ actor: string; targetId: string; summary: string; detail: string | null }>(env, `select * from "auditLog" where "action" = ?`, action);
const idOf = (html: string) => /Client ID<\/dt><dd><code class="mono">([^<]+)<\/code>/.exec(html)![1];
const secretOf = (html: string) => /<code class="secret-value" id="secret-value">([^<]+)<\/code>/.exec(html)![1];

/** Registers a client through the page. Skips consent so tests can run the code flow without a consent step. */
async function newClient(app: string, name: string, uris = CB) {
  const r = await post("/operator/apps", { app, name, redirect_uris: uris, skip_consent: "1" });
  const html = await r.text();
  expect(r.status, html.slice(0, 400)).toBe(200);
  return { r, html, id: idOf(html), secret: secretOf(html) };
}
const asClient = (c: { id: string; secret: string }): Client => ({ client_id: c.id, client_secret: c.secret });
const person = (email: string) => { const b = browser(env); return signIn(b, email).then((user) => ({ b, user })); };

describe("every page", () => {
  it("renders with one h1, no inline script, no address in a link, and a label on every table cell", async () => {
    const c = await newClient("render", "Render web");
    const t = await person("render.person@example.com");
    const team = await post("/operator/orgs", { app: "render", name: "Render team", slug: "render-team", owner_email: "render.person@example.com" });
    expect(team.status).toBe(303);
    const orgId = team.headers.get("location")!.split("/").pop()!;
    expect((await post("/operator/flags", { app: "render", key: "render-flag", description: "For the render test", enabled: "1" })).status).toBe(303);
    const paths = ["/operator/flags", "/operator/flags/render/render-flag/off", "/operator/flags/render/render-flag/remove", "/operator", "/operator/apps", `/operator/apps/${c.id}`, `/operator/apps/${c.id}/disable`, `/operator/apps/${c.id}/rotate`, "/operator/orgs", `/operator/orgs/${orgId}`, "/operator/people", `/operator/people/${t.user.id}`, `/operator/people/${t.user.id}/delete`, `/operator/people/${t.user.id}/sessions/end-all`];
    for (const p of paths) {
      const { r, html } = await get(p);
      expect(r.status, p).toBe(200);
      expect(html.match(/<h1[ >]/g), p).toHaveLength(1);
      expect(html, p).not.toMatch(/<script(?![^>]*\ssrc=)/i);
      expect(html, p).not.toMatch(/\son[a-z]+\s*=/i);
      expect(html, p).not.toMatch(/<[a-z][^>]*\sstyle=/i);
      expect(html, p).not.toMatch(/(href|action)="[^"]*(@|email=|%40)/);
      expect(html, p).not.toMatch(/https?:\/\/(?!stem\.test|github\.com\/shiftbloom-studio|shiftbloom\.studio|www\.w3\.org)[^"'\s<]*\.(js|css|png|svg)/);
      for (const td of html.match(/<td\b[^>]*>/g) || []) expect(td, p).toContain("data-label=");
      expect(r.headers.get("cache-control"), p).toBe("no-store");
      expect(r.headers.get("referrer-policy"), p).toBe("no-referrer");
    }
    // Primary text is there.
    expect((await get("/operator")).html).toContain("Running fine");
    expect((await get("/operator/people")).html).toContain("Find");
  });

  it("answers 404 for unknown ids and tolerates odd query strings", async () => {
    for (const p of ["/operator/flags/nope/nope/off", "/operator/flags/nope/nope/remove", "/operator/flags/Bad%20App/x/off", "/operator/apps/nope", "/operator/orgs/nope", "/operator/people/nope", "/operator/people/nope/delete"]) expect((await get(p)).r.status, p).toBe(404);
    expect((await get("/operator/orgs?sort=drop%20table&dir=sideways&page=-4&app=%27")).r.status).toBe(200);
    expect((await get("/operator/people?after=garbage")).r.status).toBe(200);
  });
});

describe("every POST", () => {
  it("goes through the gate and the form check", async () => {
    const posts = operatorRoutes().routes.filter((r) => r.method === "POST").map((r) => `/operator${r.path === "/" ? "" : r.path}`.replace(/:[A-Za-z]+/g, "x"));
    expect(posts.length).toBeGreaterThan(15);
    const anon = browser(env);
    const plain = await person("gate.plain@example.com");
    for (const p of [...new Set(posts)]) {
      expect((await anon.fetch(p, { method: "POST", body: form(csrf), headers: URLENC })).status, `anon ${p}`).toBe(302);
      expect((await plain.b.fetch(p, { method: "POST", body: form(csrf), headers: URLENC })).status, `non-operator ${p}`).toBe(404);
      expect((await ops.b.fetch(p, { method: "POST", body: form(null), headers: URLENC })).status, `no token ${p}`).toBe(403);
      expect((await raw(ops.b, p, { method: "POST", headers: { origin: "https://evil.example" }, body: form(csrf) })).status, `foreign origin ${p}`).toBe(403);
    }
  });
});

describe("the per-session limit", () => {
  it("pauses a session after 60 changes a minute, in the dashboard's layout, and only that session", async () => {
    const other = await freshOperator(env, "other@example.com");
    const token = tokenOf(await (await other.b.fetch("/operator/people")).text());
    const send = (b: Browser, t: string) => b.fetch("/operator/people/search", { method: "POST", body: new URLSearchParams({ _csrf: t, email: "zz" }), headers: URLENC });
    for (let i = 0; i < 60; i++) expect((await send(other.b, token)).status).toBe(200);
    const r = await send(other.b, token);
    const html = await r.text();
    expect(r.status).toBe(429);
    expect(Number(r.headers.get("retry-after"))).toBeGreaterThan(0);
    expect(html).toContain("That&#39;s a lot of changes at once");
    expect(html).toContain('class="op-nav"');
    // Reading still works, and the first operator's session has its own count.
    expect((await other.b.fetch("/operator/people")).status).toBe(200);
    expect((await post("/operator/people/search", { email: "zz" })).status).toBe(200);
  });
});

describe("apps and clients", () => {
  it("shows a new secret once, never stores it, and audits the creation", async () => {
    const c = await newClient("once", "Once web");
    expect(c.r.headers.get("cache-control")).toBe("no-store");
    expect(c.r.headers.get("referrer-policy")).toBe("no-referrer");
    expect(c.html).toContain("Shown once");
    expect(c.secret.length).toBeGreaterThan(20);
    for (const p of [`/operator/apps/${c.id}`, "/operator/apps", "/operator"]) expect((await get(p)).html, p).not.toContain(c.secret);
    const log = audits("client.create");
    expect(log.find((a) => a.targetId === c.id)).toMatchObject({ actor: ops.user.id, summary: "Created client for app once" });
    // Nowhere in the database, outside Better Auth's hash.
    const flash = ops.b.cookies.get("__Host-stem.flash") || "";
    expect(flash).not.toContain(c.secret);
    expect(JSON.stringify(rows(env, `select * from "auditLog"`))).not.toContain(c.secret);
    expect(JSON.stringify(rows(env, `select "clientSecret" from "oauthClient" where "clientId" = ?`, c.id))).not.toContain(c.secret);
    // The client works with it.
    const p = await person("once.person@example.com");
    expect((await login(p.b, asClient(c), CB, "openid")).idToken.sub).toBe(p.user.id);
  });

  it("refuses bad input with field errors and keeps what was typed", async () => {
    const r = await post("/operator/apps", { app: "Bad App", name: "", redirect_uris: "http://insecure.example/cb", uri: "nope" });
    const html = await r.text();
    expect(r.status).toBe(422);
    expect(html.match(/aria-invalid="true"/g)!.length).toBeGreaterThanOrEqual(3);
    expect(html).toContain('role="alert" tabindex="-1" data-error-summary');
    expect(html).toContain("Bad App");
    expect(html).toContain("http://insecure.example/cb");
    expect(audits("client.create").some((a) => a.summary.includes("Bad App"))).toBe(false);
    const dup = await newClient("dupe", "Same name");
    expect(dup.id).toBeTruthy();
    const again = await post("/operator/apps", { app: "dupe", name: "same NAME", redirect_uris: CB });
    expect(again.status).toBe(422);
    expect(await again.text()).toContain("already has a client with that name");
  });

  it("rotates a secret: the old one stops, the new one works, shown once, audited", async () => {
    const c = await newClient("rotate", "Rotate web");
    const p = await person("rotate.person@example.com");
    await login(p.b, asClient(c), CB, "openid");
    expect((await get(`/operator/apps/${c.id}/rotate`)).r.status).toBe(200);
    const r = await post(`/operator/apps/${c.id}/rotate`);
    const html = await r.text();
    expect(r.status).toBe(200);
    expect(r.headers.get("cache-control")).toBe("no-store");
    const next = secretOf(html);
    expect(next).not.toBe(c.secret);
    await expect(login(p.b, { client_id: c.id, client_secret: c.secret }, CB, "openid")).rejects.toThrow();
    expect((await login(p.b, { client_id: c.id, client_secret: next }, CB, "openid")).idToken.sub).toBe(p.user.id);
    expect((await get(`/operator/apps/${c.id}`)).html).not.toContain(next);
    expect(audits("client.rotate_secret").filter((a) => a.targetId === c.id)).toHaveLength(1);
    expect(JSON.stringify(rows(env, `select * from "auditLog"`))).not.toContain(next);
  });

  it("still shows a new or rotated secret when the audit write fails", async () => {
    // A real failure: the database refuses these two audit rows.
    db(env).exec(`create trigger no_secret_audit before insert on "auditLog" when new."action" in ('client.create', 'client.rotate_secret') begin select raise(abort, 'audit down'); end`);
    try {
      const made = await post("/operator/apps", { app: "audit-down", name: "Audit down web", redirect_uris: CB, skip_consent: "1" });
      const html = await made.text();
      expect(made.status).toBe(200);
      expect(made.headers.get("cache-control")).toBe("no-store");
      const first = secretOf(html);
      const id = idOf(html);
      expect(audits("client.create").some((a) => a.targetId === id)).toBe(false);
      const rotated = await post(`/operator/apps/${id}/rotate`);
      expect(rotated.status).toBe(200);
      expect(rotated.headers.get("cache-control")).toBe("no-store");
      const next = secretOf(await rotated.text());
      expect(next).not.toBe(first);
      const p = await person("audit.down@example.com");
      expect((await login(p.b, { client_id: id, client_secret: next }, CB, "openid")).idToken.sub).toBe(p.user.id);
    } finally {
      db(env).exec(`drop trigger no_secret_audit`);
    }
  });

  it("switches a client off and on", async () => {
    const c = await newClient("toggle", "Toggle web");
    const p = await person("toggle.person@example.com");
    expect((await get(`/operator/apps/${c.id}/disable`)).r.status).toBe(200);
    const off = await post(`/operator/apps/${c.id}/disable`);
    expect(off.status).toBe(303);
    expect((await get(`/operator/apps/${c.id}`)).html).toContain("Switched off");
    await expect(login(p.b, asClient(c), CB, "openid")).rejects.toThrow();
    expect((await post(`/operator/apps/${c.id}/enable`)).status).toBe(303);
    expect((await login(p.b, asClient(c), CB, "openid")).idToken.sub).toBe(p.user.id);
    expect(audits("client.disable").some((a) => a.targetId === c.id)).toBe(true);
    expect(audits("client.enable").some((a) => a.targetId === c.id)).toBe(true);
  });

  it("changes the redirect addresses: the old one stops working", async () => {
    const c = await newClient("uris", "Uris web");
    const p = await person("uris.person@example.com");
    const next = "https://drop.example/new/cb";
    expect((await post(`/operator/apps/${c.id}/uris`, { redirect_uris: "not a uri" })).status).toBe(422);
    expect((await post(`/operator/apps/${c.id}/uris`, { redirect_uris: next })).status).toBe(303);
    await expect(login(p.b, asClient(c), CB, "openid")).rejects.toThrow();
    expect((await login(p.b, asClient(c), next, "openid")).idToken.sub).toBe(p.user.id);
    expect(audits("client.update_uris").some((a) => a.targetId === c.id)).toBe(true);
  });

  it("switches client changes off without OPERATOR_TOKEN, and says why", async () => {
    const other = makeEnv({ OPERATOR_TOKEN: undefined });
    const o = await freshOperator(other);
    const html = await (await o.b.fetch("/operator/apps")).text();
    expect(html).toContain("Client changes are off");
    const t = tokenOf(await (await o.b.fetch("/operator/people")).text());
    const r = await o.b.fetch("/operator/apps", { method: "POST", body: new URLSearchParams({ _csrf: t, app: "x1", name: "X", redirect_uris: CB }), headers: URLENC });
    expect(r.status).toBe(303);
    expect(rows(other, `select * from "oauthClient"`)).toHaveLength(0);
  });
});

describe("organizations", () => {
  it("creates a team with its first owner", async () => {
    const r = await post("/operator/orgs", { app: "orgs1", name: "Alpha", slug: "alpha-1", owner_email: "alpha.owner@example.com" });
    expect(r.status).toBe(422);
    await newClient("orgs1", "Orgs one");
    const ok = await post("/operator/orgs", { app: "orgs1", name: "Alpha", slug: "alpha-1", owner_email: "alpha.owner@example.com" });
    expect(ok.status).toBe(303);
    const id = ok.headers.get("location")!.split("/").pop()!;
    expect(rows<{ role: string; app: string }>(env, `select m."role", o."app" from "member" m join "organization" o on o."id" = m."organizationId" where o."id" = ?`, id)).toEqual([{ role: "owner", app: "orgs1" }]);
    expect(audits("org.create").find((a) => a.targetId === id)).toMatchObject({ actor: ops.user.id });
    expect(JSON.stringify(rows(env, `select * from "auditLog"`))).not.toContain("alpha.owner@example.com");
    const dup = await post("/operator/orgs", { app: "orgs1", name: "Again", slug: "alpha-1" });
    expect(dup.status).toBe(422);
    expect(await dup.text()).toContain("slug is taken");
  });

  it("keeps the last owner: no demotion, no removal; with a second owner both work", async () => {
    await newClient("orgs2", "Orgs two");
    const made = await post("/operator/orgs", { app: "orgs2", name: "Beta", slug: "beta-2", owner_email: "beta.owner@example.com" });
    const id = made.headers.get("location")!.split("/").pop()!;
    const first = rows<{ id: string }>(env, `select "id" from "user" where "email" = 'beta.owner@example.com'`)[0].id;
    const roleOf = (uid: string) => rows<{ role: string }>(env, `select "role" from "member" where "organizationId" = ? and "userId" = ?`, id, uid)[0]?.role;
    const demote = await post(`/operator/orgs/${id}/members/${first}/role`, { role: "member" });
    expect(demote.status).toBe(303);
    expect(roleOf(first)).toBe("owner");
    expect(await (await ops.b.fetch(demote.headers.get("location")!)).text()).toContain("last owner");
    await post(`/operator/orgs/${id}/members/${first}/remove`);
    expect(roleOf(first)).toBe("owner");
    // Add a second person as owner, then the first can be demoted and removed.
    expect((await post(`/operator/orgs/${id}/members`, { email: "beta.second@example.com", role: "owner" })).status).toBe(303);
    const second = rows<{ id: string }>(env, `select "id" from "user" where "email" = 'beta.second@example.com'`)[0].id;
    expect((await post(`/operator/orgs/${id}/members`, { email: "beta.second@example.com", role: "member" })).status).toBe(422);
    await post(`/operator/orgs/${id}/members/${first}/role`, { role: "member" });
    expect(roleOf(first)).toBe("member");
    expect((await post(`/operator/orgs/${id}/members/${second}/role`, { role: "nonsense" })).status).toBe(303);
    expect(roleOf(second)).toBe("owner");
    await post(`/operator/orgs/${id}/members/${first}/remove`);
    expect(roleOf(first)).toBeUndefined();
    expect(audits("org.member.role").filter((a) => a.targetId === id)).toHaveLength(1);
    expect(audits("org.member.remove").filter((a) => a.targetId === id)).toHaveLength(1);
    expect(audits("org.member.add").filter((a) => a.targetId === id)).toHaveLength(1);
  });

  it("invites and cancels", async () => {
    await newClient("orgs3", "Orgs three");
    const made = await post("/operator/orgs", { app: "orgs3", name: "Gamma", slug: "gamma-3", owner_email: "gamma.owner@example.com" });
    const id = made.headers.get("location")!.split("/").pop()!;
    expect((await post(`/operator/orgs/${id}/invitations`, { invite_email: "gamma.guest@example.com", invite_role: "owner", days: "7" })).status).toBe(422);
    expect((await post(`/operator/orgs/${id}/invitations`, { invite_email: "gamma.guest@example.com", invite_role: "member", days: "7" })).status).toBe(303);
    const inv = rows<{ id: string; status: string }>(env, `select "id", "status" from "invitation" where "organizationId" = ?`, id);
    expect(inv).toMatchObject([{ status: "pending" }]);
    expect((await get(`/operator/orgs/${id}`)).html).toContain("1 open");
    expect((await post(`/operator/orgs/${id}/invitations/${inv[0].id}/cancel`)).status).toBe(303);
    expect(rows<{ status: string }>(env, `select "status" from "invitation" where "id" = ?`, inv[0].id)[0].status).toBe("canceled");
  });
});

describe("people", () => {
  it("finds by address without the address reaching a URL", async () => {
    const t = await person("find.me.please@example.com");
    const exact = await post("/operator/people/search", { email: "Find.Me.Please@Example.com" });
    expect(exact.status).toBe(303);
    expect(exact.headers.get("location")).toBe(`/operator/people/${t.user.id}`);
    expect(exact.headers.get("set-cookie") || "").not.toContain("find.me");
    await person("find.me.too@example.com");
    const some = await post("/operator/people/search", { email: "find.me." });
    const html = await some.text();
    expect(some.status).toBe(200);
    expect(some.headers.get("location")).toBeNull();
    expect(html).toContain("find.me.please@example.com");
    expect(html).toContain("find.me.too@example.com");
    expect(html).not.toMatch(/(href|action)="[^"]*(@|email=|%40)/);
    const none = await post("/operator/people/search", { email: "zzz-nobody" });
    expect(await none.text()).toContain("Nobody has that address");
    expect((await post("/operator/people/search", { email: "a" })).status).toBe(422);
    // A wildcard is text, not a pattern.
    expect(await (await post("/operator/people/search", { email: "%" })).text()).toContain("Nobody has that address");
    expect((await ops.b.fetch("/operator/people/search")).status).toBe(303);
  });

  it("ends one session, then all", async () => {
    const t = await person("sessions.person@example.com");
    const now = new Date();
    // A second browser, as a session row (a second email code for the same address would hit the code limit).
    db(env).prepare(`insert into "session" ("id", "expiresAt", "token", "createdAt", "updatedAt", "userId", "userAgent") values ('second-session', ?, 'second-token', ?, ?, ?, 'Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/150.0')`).run(new Date(now.getTime() + 864e5).toISOString(), now.toISOString(), now.toISOString(), t.user.id);
    const sessions = rows<{ id: string }>(env, `select "id" from "session" where "userId" = ? order by "createdAt"`, t.user.id);
    expect(sessions).toHaveLength(2);
    const alive = async (b: Browser) => ((await (await b.fetch("/api/auth/get-session")).text()) || "null") !== "null";
    expect(await alive(t.b)).toBe(true);
    expect((await get(`/operator/people/${t.user.id}/sessions/${sessions[0].id}/end`)).r.status).toBe(200);
    expect((await post(`/operator/people/${t.user.id}/sessions/${sessions[0].id}/end`)).status).toBe(303);
    expect(await alive(t.b)).toBe(false);
    expect(rows(env, `select 1 from "session" where "id" = 'second-session'`)).toHaveLength(1);
    expect((await post(`/operator/people/${t.user.id}/sessions/end-all`)).status).toBe(303);
    expect(rows(env, `select 1 from "session" where "userId" = ?`, t.user.id)).toHaveLength(0);
    expect(audits("person.session.end").filter((a) => a.targetId === t.user.id)).toHaveLength(1);
    expect(audits("person.sessions.end_all").filter((a) => a.targetId === t.user.id)).toHaveLength(1);
  });

  it("removes a passkey", async () => {
    const t = await person("passkey.person@example.com");
    new SoftPasskey(env, t.user.id);
    const [pk] = rows<{ id: string }>(env, `select "id" from "passkey" where "userId" = ?`, t.user.id);
    expect((await get(`/operator/people/${t.user.id}/passkeys/${pk.id}/remove`)).r.status).toBe(200);
    expect((await post(`/operator/people/${t.user.id}/passkeys/${pk.id}/remove`)).status).toBe(303);
    expect(rows(env, `select 1 from "passkey" where "userId" = ?`, t.user.id)).toHaveLength(0);
    expect(audits("person.passkey.remove").filter((a) => a.targetId === t.user.id)).toHaveLength(1);
  });

  it("refuses to remove the operator's own last passkey, but not one of two", async () => {
    const own = () => rows<{ id: string }>(env, `select "id" from "passkey" where "userId" = ?`, ops.user.id);
    const [only] = own();
    expect(only).toBeTruthy();
    expect(own()).toHaveLength(1);
    const shown = (await get(`/operator/people/${ops.user.id}`)).html;
    expect(shown).toContain("Needed to open this dashboard");
    const refused = await post(`/operator/people/${ops.user.id}/passkeys/${only.id}/remove`);
    expect(refused.status).toBe(303);
    expect(await (await ops.b.fetch(refused.headers.get("location")!)).text()).toContain("your only passkey");
    expect(own()).toHaveLength(1);
    expect((await get(`/operator/people/${ops.user.id}/passkeys/${only.id}/remove`)).r.status).toBe(303);
    // With a second one, one can go. The second is removed, so the signed-in operator keeps theirs.
    new SoftPasskey(env, ops.user.id);
    const second = own().find((k) => k.id !== only.id)!;
    expect((await post(`/operator/people/${ops.user.id}/passkeys/${second.id}/remove`)).status).toBe(303);
    expect(own()).toEqual([only]);
    expect(audits("person.passkey.remove").filter((a) => a.targetId === ops.user.id)).toHaveLength(1);
  });

  it("exports what the person could download, and audits it", async () => {
    const t = await person("export.person@example.com");
    const r = await post(`/operator/people/${t.user.id}/export`);
    expect(r.status).toBe(200);
    expect(r.headers.get("content-disposition")).toMatch(/^attachment; filename="stem-data-[0-9a-f]{8}-\d{4}-\d{2}-\d{2}\.json"$/);
    const own = (await (await t.b.fetch("/api/auth/stem/export")).json()) as { account: { email: string }; sessions: unknown[] };
    const theirs = (await r.json()) as { account: { email: string }; sessions: unknown[]; operator_actions: { action: string }[] };
    expect(theirs.account.email).toBe(own.account.email);
    expect(theirs.sessions).toHaveLength(own.sessions.length);
    expect(Array.isArray(theirs.operator_actions)).toBe(true);
    expect(audits("person.export").filter((a) => a.targetId === t.user.id)).toHaveLength(1);
  });

  it("deletes an account only after the address was typed twice, and stops everything first", async () => {
    const c = await newClient("erase", "Erase web");
    const email = "erase.me@example.com";
    const t = await person(email);
    const held = await login(t.b, asClient(c), CB, "openid offline_access");
    expect(held.refreshToken).toBeTruthy();
    const basic = "Basic " + btoa(`${c.id}:${c.secret}`);
    const introspect = async (token: string, hint: string) => ((await (await ops.b.fetch("/api/auth/oauth2/introspect", { method: "POST", headers: { authorization: basic, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ token, token_type_hint: hint }) })).json()) as { active?: boolean }).active;
    const refresh = async () => (await ops.b.fetch("/api/auth/oauth2/token", { method: "POST", headers: { authorization: basic, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: held.refreshToken! }) })).status;
    // Before the delete both tokens are live, so the checks after it mean something.
    expect(await introspect(held.accessToken, "access_token")).toBe(true);
    expect(await introspect(held.refreshToken!, "refresh_token")).toBe(true);
    new SoftPasskey(env, t.user.id);
    const org = await post("/operator/orgs", { app: "erase", name: "Erase team", slug: "erase-team", owner_email: "erase.owner@example.com" });
    await post(`/operator/orgs/${org.headers.get("location")!.split("/").pop()}/members`, { email, role: "member" });
    db(env).prepare(`insert into "passQuota" ("userId", "day", "used", "granted") values (?, ?, 1, 5)`).run(t.user.id, new Date().toISOString().slice(0, 10));
    const now = new Date().toISOString();
    db(env).prepare(`insert into "mandate" ("id", "userId", "purpose", "rights", "agentThumbprint", "passkeyId", "status", "createdAt", "expiresAt") values ('m-1', ?, 'test', '[]', 'x', 'y', 'active', ?, ?)`).run(t.user.id, now, new Date(Date.now() + 3600_000).toISOString());
    expect(rows(env, `select 1 from "oauthRefreshToken" where "userId" = ? and "revoked" is null`, t.user.id).length).toBeGreaterThan(0);

    const page = (await get(`/operator/people/${t.user.id}/delete`)).html;
    expect(page).toContain("1 passkey");
    expect(page).toContain("1 team membership");
    const exists = () => rows(env, `select 1 from "user" where "id" = ?`, t.user.id).length;
    // Wrong, then only one of two right.
    expect((await post(`/operator/people/${t.user.id}/delete`, { confirm1: "wrong@example.com", confirm2: "wrong@example.com" })).status).toBe(422);
    const half = await post(`/operator/people/${t.user.id}/delete`, { confirm1: email, confirm2: "erase.mee@example.com" });
    expect(half.status).toBe(422);
    expect(await half.text()).toContain("doesn&#39;t match");
    expect(exists()).toBe(1);
    expect(audits("person.delete")).toHaveLength(0);
    // Right, in another case.
    const done = await post(`/operator/people/${t.user.id}/delete`, { confirm1: email.toUpperCase(), confirm2: ` ${email} ` });
    expect(done.status).toBe(303);
    expect(done.headers.get("location")).toBe("/operator/people");
    expect(exists()).toBe(0);
    for (const table of ["session", "passkey", "member", "passQuota", "mandate", "oauthRefreshToken", "oauthConsent"]) expect(rows(env, `select 1 from "${table}" where "userId" = ?`, t.user.id), table).toHaveLength(0);
    const [row] = audits("person.delete");
    expect(row).toMatchObject({ actor: ops.user.id, targetId: t.user.id });
    expect(JSON.parse(row.detail!)).toMatchObject({ mandates: 1, apps: 1, passkeys: 1 });
    expect(JSON.stringify(row)).not.toContain(email);
    // The tokens the app held don't work anymore: introspection, the refresh grant and userinfo all refuse them.
    expect(await introspect(held.accessToken, "access_token")).toBe(false);
    expect(await introspect(held.refreshToken!, "refresh_token")).toBe(false);
    expect(await refresh()).toBeGreaterThanOrEqual(400);
    expect((await ops.b.fetch("/api/auth/oauth2/userinfo", { headers: { authorization: `Bearer ${held.accessToken}` } })).status).toBeGreaterThanOrEqual(400);
    expect((await ops.b.fetch(`/operator/people/${t.user.id}`)).status).toBe(404);
  });

  it("records a failed deletion, says what was already done, and a retry finishes it", async () => {
    const email = "stuck.delete@example.com";
    const t = await person(email);
    const now = new Date().toISOString();
    db(env).prepare(`insert into "mandate" ("id", "userId", "purpose", "rights", "agentThumbprint", "passkeyId", "status", "createdAt", "expiresAt") values ('m-stuck', ?, 'test', '[]', 'x', 'y', 'active', ?, ?)`).run(t.user.id, now, new Date(Date.now() + 3600_000).toISOString());
    // A real failure at the last step: the database refuses to delete this one user.
    db(env).exec(`create trigger stuck_delete before delete on "user" when old."id" = '${t.user.id}' begin select raise(abort, 'stuck'); end`);
    const typed = { confirm1: email, confirm2: email };
    const failed = await post(`/operator/people/${t.user.id}/delete`, typed);
    expect(failed.status).toBe(303);
    expect(failed.headers.get("location")).toBe(`/operator/people/${t.user.id}`);
    const page = await (await ops.b.fetch(failed.headers.get("location")!)).text();
    expect(page).toContain("The account is still there");
    expect(page).toContain("1 agent stopped");
    expect(page).toContain("Nothing is lost by trying again");
    expect(rows(env, `select 1 from "user" where "id" = ?`, t.user.id)).toHaveLength(1);
    expect(rows<{ status: string }>(env, `select "status" from "mandate" where "id" = 'm-stuck'`)[0].status).toBe("revoked");
    const [row] = audits("person.delete_failed");
    expect(row).toMatchObject({ actor: ops.user.id, targetId: t.user.id });
    expect(JSON.parse(row.detail!)).toMatchObject({ step: "delete_account", mandates: 1 });
    expect(JSON.stringify(row)).not.toContain(email);
    expect(audits("person.delete").filter((a) => a.targetId === t.user.id)).toHaveLength(0);
    // Retry once the cause is gone.
    db(env).exec(`drop trigger stuck_delete`);
    expect((await post(`/operator/people/${t.user.id}/delete`, typed)).headers.get("location")).toBe("/operator/people");
    expect(rows(env, `select 1 from "user" where "id" = ?`, t.user.id)).toHaveLength(0);
  });

  it("compares the typed address after Unicode normalisation", () => {
    expect(sameAddress("ｅｒａｓｅ.ｍｅ＠ｅｘａｍｐｌｅ.ｃｏｍ", "erase.me@example.com")).toBe(true);
    expect(sameAddress("  Erase.Me@Example.com ", "erase.me@example.com")).toBe(true);
    expect(sameAddress("erase.mee@example.com", "erase.me@example.com")).toBe(false);
  });

  it("stops more than one batch of mandates", async () => {
    const t = await person("many.mandates@example.com");
    const ins = db(env).prepare(`insert into "mandate" ("id", "userId", "purpose", "rights", "agentThumbprint", "passkeyId", "status", "createdAt", "expiresAt") values (?, ?, 'bulk', '[]', 'x', 'y', 'active', ?, ?)`);
    const now = new Date().toISOString();
    for (let i = 0; i < 501; i++) ins.run(`bulk-${i}`, t.user.id, now, new Date(Date.now() + 3600_000).toISOString());
    const { db: adapter } = await handles(createAuth(env));
    expect(await stopMandates(env, adapter, t.user.id)).toBe(501);
    expect(rows(env, `select 1 from "mandate" where "userId" = ? and "status" = 'active'`, t.user.id)).toHaveLength(0);
  });

  it("won't delete the operator's own account", async () => {
    const r = await post(`/operator/people/${ops.user.id}/delete`, { confirm1: "ops@example.com", confirm2: "ops@example.com" });
    expect(r.status).toBe(303);
    expect(rows(env, `select 1 from "user" where "id" = ?`, ops.user.id)).toHaveLength(1);
  });
});

describe("the signing key on the overview", () => {
  it("reads the live key in both shapes Better Auth writes", async () => {
    const e = makeEnv();
    const now = Date.parse("2026-12-09T12:00:00.000Z");
    const at = (days: number) => new Date(now + days * 24 * 3600 * 1000).toISOString();
    const key = async () => (await overview(e, now)).signals.find((s) => s.label === "Signing key")!;
    const ins = db(e).prepare(`insert into "jwks" ("id", "publicKey", "privateKey", "createdAt", "expiresAt", "alg") values (?, 'pub', 'priv', ?, ?, ?)`);
    expect((await key()).text).toBe("Not created yet");
    // Better Auth 1.7: the live key has no expiry.
    ins.run("old", at(-10), null, "EdDSA");
    expect(await key()).toMatchObject({ kind: "ok", text: "EdDSA, 10 days old", note: "Rotates in 80 days." });
    // Better Auth 1.8: every key carries its rotation date, and an expired one doesn't count.
    db(e).prepare(`delete from "jwks"`).run();
    ins.run("gone", at(-100), at(-10), "EdDSA");
    expect((await key()).text).toBe("Not created yet");
    ins.run("ed", at(-3), at(87), "EdDSA");
    ins.run("pq", at(-2), at(5), "ML-DSA-65");
    expect(await key()).toMatchObject({ kind: "warn", text: "ML-DSA-65, 2 days old, +1 more" });
    expect((await key()).note).toContain("Rotates in 5 days");
  });
});
