// The operator dashboard's foundation: who gets in (gate matrix, passkey step-up), form protection, flash,
// the audit log and its cleanup, daily stats, and the privacy export. Runs the real Worker on in-memory SQLite.
import { describe, it, expect } from "vitest";
import type { DatabaseSync } from "node:sqlite";
import { createHash, randomBytes, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import app from "../src/index";
import { createAuth } from "../src/auth";
import type { Env } from "../src/env";
import { Browser, makeEnv as baseEnv, op, signIn, ctx, pending, ORIGIN, OPERATOR } from "./support";
import { operatorEmails, isOperatorUser, csrfToken } from "../src/operator/gate";
import { audit, listAudit, operatorActions } from "../src/operator/audit";
import { cleanupOperator, AUDIT_DAYS, DAILY_STAT_DAYS } from "../src/cleanup";
import { writeDailyStats } from "../src/operator/stats";

const OPS = "ops@example.com";
const DAY = 24 * 3600 * 1000;
const b64u = (b: Buffer | Uint8Array) => Buffer.from(b).toString("base64url");

let nextIp = 10;
const makeEnv = (extra: Partial<Env> = {}) => baseEnv({ OPERATORS: " Ops@Example.com , other@example.com ", ...extra });
const browser = (env: Env) => new Browser(env, `198.51.100.${nextIp++}`);
const db = (env: Env) => env.DB as unknown as DatabaseSync;
const rows = <T>(env: Env, q: string, ...p: unknown[]) => db(env).prepare(q).all(...(p as never[])) as T[];

/** A software passkey: a P-256 key stored the way the passkey plugin stores it, so the real WebAuthn check runs. */
class SoftPasskey {
  id = b64u(randomBytes(16));
  private key: KeyObject;
  private counter = 0;
  constructor(env: Env, userId: string) {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.key = privateKey;
    const jwk = publicKey.export({ format: "jwk" });
    const cose = Buffer.concat([Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]), Buffer.from(jwk.x!, "base64url"), Buffer.from([0x22, 0x58, 0x20]), Buffer.from(jwk.y!, "base64url")]);
    db(env).prepare(`insert into "passkey" ("id", "name", "publicKey", "userId", "credentialID", "counter", "deviceType", "backedUp", "transports", "createdAt") values (?, ?, ?, ?, ?, 0, 'singleDevice', 0, 'internal', ?)`)
      .run(crypto.randomUUID(), "Test key", cose.toString("base64"), userId, this.id, new Date().toISOString());
  }
  async signIn(b: Browser) {
    const opts = await b.fetch("/api/auth/passkey/generate-authenticate-options");
    const { challenge } = (await opts.json()) as { challenge: string };
    const clientData = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin: ORIGIN, crossOrigin: false }));
    const count = Buffer.alloc(4); count.writeUInt32BE(++this.counter);
    const authData = Buffer.concat([createHash("sha256").update(new URL(ORIGIN).hostname).digest(), Buffer.from([0x01 | 0x04]), count]);
    const signature = sign("sha256", Buffer.concat([authData, createHash("sha256").update(clientData).digest()]), this.key);
    const r = await b.json("/api/auth/passkey/verify-authentication", {
      response: { id: this.id, rawId: this.id, type: "public-key", clientExtensionResults: {}, response: { clientDataJSON: b64u(clientData), authenticatorData: b64u(authData), signature: b64u(signature) } },
    });
    expect(r.status).toBe(200);
    return r;
  }
}

/** The operator with a passkey, signed in with a fresh passkey sign-in. */
async function freshOperator(env: Env, email = OPS) {
  const b = browser(env);
  const user = await signIn(b, email);
  const key = new SoftPasskey(env, user.id);
  await key.signIn(b);
  return { b, user, key };
}

/** A request with exact headers, for the CSRF cases the Browser helper can't make (it always sends a same-origin Origin). */
async function raw(b: Browser, path: string, init: { method?: string; headers?: Record<string, string>; body?: URLSearchParams } = {}) {
  const headers = new Headers(init.headers);
  headers.set("cf-connecting-ip", b.ip);
  if (init.body) headers.set("content-type", "application/x-www-form-urlencoded");
  headers.set("cookie", [...b.cookies].map(([k, v]) => `${k}=${v}`).join("; "));
  const res = await (app.fetch as (r: Request, e: Env, c: unknown) => Promise<Response>)(new Request(new URL(path, ORIGIN), { method: init.method, headers, body: init.body, redirect: "manual" }), (b as unknown as { env: Env }).env, ctx);
  await Promise.all(pending.splice(0));
  return res;
}

const tokenOf = (html: string) => /name="_csrf" value="([^"]+)"/.exec(html)![1];
const form = (csrf: string | null) => new URLSearchParams(csrf === null ? {} : { _csrf: csrf });
const age = (env: Env, minutes: number) => db(env).prepare(`update "session" set "createdAt" = ?`).run(new Date(Date.now() - minutes * 60_000).toISOString());

describe("operators", () => {
  it("come from OPERATORS, lowercased, and must be verified", () => {
    const env = makeEnv();
    expect([...operatorEmails(env)]).toEqual(["ops@example.com", "other@example.com"]);
    expect(isOperatorUser(env, { email: "OPS@example.com", emailVerified: true })).toBe(true);
    expect(isOperatorUser(env, { email: "ops@example.com", emailVerified: false })).toBe(false);
    expect(isOperatorUser(env, { email: "someone@example.com", emailVerified: true })).toBe(false);
    expect(operatorEmails(makeEnv({ OPERATORS: undefined })).size).toBe(0);
    expect(operatorEmails(makeEnv({ OPERATORS: " , " })).size).toBe(0);
  });
});

describe("the gate", () => {
  it("answers 404 for everyone when OPERATORS is unset", async () => {
    const env = makeEnv({ OPERATORS: undefined });
    const anon = browser(env);
    expect((await anon.fetch("/operator")).status).toBe(404);
    expect((await anon.fetch("/operator/anything")).status).toBe(404);
    const b = browser(env);
    await signIn(b, OPS);
    expect((await b.fetch("/operator")).status).toBe(404);
  });

  it("sends people without a session to sign in, and back", async () => {
    const env = makeEnv();
    const b = browser(env);
    const r = await b.fetch("/operator");
    expect(r.status).toBe(302);
    expect(r.headers.get("location")).toBe("/sign-in?prompt=login&next=%2Foperator");
    expect((await b.fetch("/operator/anything?x=1")).headers.get("location")).toBe("/sign-in?prompt=login&next=%2Foperator%2Fanything%3Fx%3D1");
    const post = await b.fetch("/operator", { method: "POST", body: form("x") });
    expect(post.status).toBe(302);
  });

  it("shows signed-in non-operators the ordinary 404 page", async () => {
    const env = makeEnv();
    const b = browser(env);
    await signIn(b, "someone@example.com");
    const r = await b.fetch("/operator");
    expect(r.status).toBe(404);
    // Same builder as the app's own notFound: status, body and headers match an unknown path.
    const other = await b.fetch("/no-such-page");
    expect(await r.text()).toBe(await other.text());
    // The CSP nonce differs per response; everything else is equal.
    const keep = (h: Headers) => [...h].filter(([k]) => k !== "content-security-policy").sort();
    expect(keep(r.headers)).toEqual(keep(other.headers));
    expect((await b.fetch("/operator", { method: "POST", body: form("x") })).status).toBe(404);
  });

  it("treats an unverified operator address as nobody", async () => {
    const env = makeEnv();
    const { b } = await freshOperator(env);
    expect((await b.fetch("/operator")).status).toBe(200);
    db(env).prepare(`update "user" set "emailVerified" = 0`).run();
    expect((await b.fetch("/operator")).status).toBe(404);
  });

  it("stops an email-code session with a page, not a redirect, and no passkey means a link to the account page", async () => {
    const env = makeEnv();
    const b = browser(env);
    const user = await signIn(b, OPS);
    const r = await b.fetch("/operator");
    const html = await r.text();
    expect(r.status).toBe(403);
    expect(html).toContain("Confirm it&#39;s you");
    expect(html).toContain("no passkey");
    expect(html).toContain('href="/account"');
    expect(html).not.toContain("Confirm with your passkey");
    new SoftPasskey(env, user.id);
    const again = await b.fetch("/operator");
    const page = await again.text();
    expect(again.status).toBe(403);
    expect(again.headers.get("location")).toBeNull();
    expect(page).toContain("Confirm with your passkey");
    expect(page).toContain('href="/sign-in?prompt=login&amp;next=%2Foperator"');
    // A POST gets the same page and does nothing.
    const post = await b.fetch("/operator", { method: "POST", body: form("whatever") });
    expect(post.status).toBe(403);
    expect(post.headers.get("set-cookie")).toBeNull();
  });

  it("lets a signed-in person see the step-up sign-in, then a fresh passkey in", async () => {
    const env = makeEnv();
    const b = browser(env);
    const user = await signIn(b, OPS);
    const key = new SoftPasskey(env, user.id);
    // Without prompt=login a signed-in person is sent on; with it they get the "one more check" page.
    expect((await b.fetch("/sign-in?next=%2Foperator")).status).toBe(302);
    const step = await b.fetch("/sign-in?prompt=login&next=%2Foperator");
    expect(step.status).toBe(200);
    expect(await step.text()).toContain("One more check");
    // Pages that ask for no referrer keep it (the security headers used to overwrite it).
    expect(step.headers.get("referrer-policy")).toBe("no-referrer");
    await key.signIn(b);
    const ok = await b.fetch("/operator");
    expect(ok.status).toBe(200);
    const html = await ok.text();
    expect(html).toContain("Overview");
    expect(ok.headers.get("cache-control")).toBe("no-store");
    expect(ok.headers.get("referrer-policy")).toBe("no-referrer");
    expect(ok.headers.get("x-robots-tag")).toContain("noindex");
    // No inline script, no inline handler, no third-party resource.
    expect(html).not.toMatch(/<script(?![^>]*\ssrc=)/i);
    expect(html).not.toMatch(/\son[a-z]+=/i);
    expect(html).not.toMatch(/(src|href)="https?:\/\/(?!shiftbloom\.studio|github\.com\/shiftbloom-studio)/);
    expect(ok.headers.get("content-security-policy")).toContain("default-src 'none'");
  });

  it("asks again when the passkey sign-in is older than 15 minutes", async () => {
    const env = makeEnv();
    const { b } = await freshOperator(env);
    age(env, 14);
    expect((await b.fetch("/operator")).status).toBe(200);
    age(env, 16);
    const r = await b.fetch("/operator/deeper?filter=a");
    expect(r.status).toBe(403);
    const html = await r.text();
    expect(html).toContain("older than 15 minutes");
    expect(html).toContain("next=%2Foperator%2Fdeeper%3Ffilter%3Da");
  });

  it("writes one operator.enter row per fresh sign-in, not per request", async () => {
    const env = makeEnv();
    const { b, user, key } = await freshOperator(env);
    await b.fetch("/operator");
    await b.fetch("/operator");
    const enter = () => rows<{ actor: string; targetId: string }>(env, `select * from "auditLog" where "action" = 'operator.enter'`);
    expect(enter()).toEqual([expect.objectContaining({ actor: user.id, targetId: "-" })]);
    await key.signIn(b);
    await b.fetch("/operator");
    expect(enter()).toHaveLength(2);
  });
});

describe("forms", () => {
  /** A POST that changes something harmless and answers 303: ending the sessions of another person. */
  const target = async (env: Env) => {
    const t = await signIn(browser(env), "target@example.com");
    return `/operator/people/${t.id}/sessions/end-all`;
  };

  it("accept a POST with the right origin and token, and show the flash once", async () => {
    const env = makeEnv();
    const { b } = await freshOperator(env);
    const path = await target(env);
    const csrf = tokenOf(await (await b.fetch("/operator/people")).text());
    const r = await b.fetch(path, { method: "POST", body: form(csrf), headers: { "content-type": "application/x-www-form-urlencoded" } });
    expect(r.status).toBe(303);
    expect(r.headers.get("location")).toMatch(/^\/operator\/people\/[0-9a-f-]{36}$/);
    const cookie = r.headers.get("set-cookie")!;
    expect(cookie).toMatch(/^__Host-stem\.flash=/);
    expect(cookie).toMatch(/Path=\/(;|$)/i);
    expect(cookie).not.toMatch(/Domain=/i);
    expect(cookie).toMatch(/Max-Age=60/i);
    expect(cookie).toMatch(/HttpOnly/i);
    expect(cookie).toMatch(/Secure/i);
    expect(cookie).toMatch(/SameSite=Lax/i);
    const next = await b.fetch(r.headers.get("location")!);
    expect(await next.text()).toContain(`role="status"><p>Ended 1 session`);
    expect(next.headers.get("set-cookie")).toMatch(/__Host-stem\.flash=;|Max-Age=0/i);
    expect(await (await b.fetch(r.headers.get("location")!)).text()).not.toContain(`role="status"><p>Ended 1 session`);
  });

  it("refuse what the three checks catch", async () => {
    const env = makeEnv();
    const { b } = await freshOperator(env);
    const path = await target(env);
    const csrf = tokenOf(await (await b.fetch("/operator/people")).text());
    const post = (headers: Record<string, string>, token: string | null = csrf) => raw(b, path, { method: "POST", headers, body: form(token) });
    const own = { origin: ORIGIN };
    expect((await post(own)).status).toBe(303);
    // Token
    expect((await post(own, null)).status).toBe(403);
    expect((await post(own, "nope")).status).toBe(403);
    expect((await post(own, csrf.slice(0, -2) + "xx")).status).toBe(403);
    // Origin and Referer
    expect((await post({ origin: "https://evil.example" })).status).toBe(403);
    expect((await post({ origin: "null" })).status).toBe(403);
    expect((await post({})).status).toBe(403);
    expect((await post({ referer: "https://evil.example/operator" })).status).toBe(403);
    expect((await post({ referer: `${ORIGIN}/operator` })).status).toBe(303);
    // Fetch metadata
    expect((await post({ ...own, "sec-fetch-site": "cross-site" })).status).toBe(403);
    expect((await post({ ...own, "sec-fetch-site": "same-site" })).status).toBe(403);
    expect((await post({ ...own, "sec-fetch-site": "same-origin" })).status).toBe(303);
    expect((await post({ ...own, "sec-fetch-site": "none" })).status).toBe(303);
    const refused = await post({ origin: "https://evil.example" });
    expect(refused.headers.get("set-cookie")).toBeNull();
  });

  it("bind the token to the session", async () => {
    const env = makeEnv();
    const first = await freshOperator(env);
    const second = await freshOperator(env, "other@example.com");
    const path = await target(env);
    const t1 = tokenOf(await (await first.b.fetch("/operator/people")).text());
    const t2 = tokenOf(await (await second.b.fetch("/operator/people")).text());
    expect(t1).not.toBe(t2);
    expect((await raw(second.b, path, { method: "POST", headers: { origin: ORIGIN }, body: form(t1) })).status).toBe(403);
    expect((await raw(second.b, path, { method: "POST", headers: { origin: ORIGIN }, body: form(t2) })).status).toBe(303);
    const sessionId = rows<{ id: string }>(env, `select "id" from "session" order by "createdAt" desc`).map((s) => s.id);
    expect(await Promise.all(sessionId.map((id) => csrfToken(env, id)))).toContain(t1);
  });
});

describe("the audit log", () => {
  it("records the operator API's changes with actor token, and no addresses", async () => {
    // A sealed app: Better Auth seeds token resources once per process, not per database, so a client that
    // names resources only works in the first test that touches auth. Sealed clients name none.
    const env = makeEnv({ SEALED_APPS: "drop", PAIRWISE_SECRET: "p".repeat(40) });
    const b = browser(env);
    const client = await op(b, "/clients", { app: "drop", name: "Drop", redirect_uris: ["https://drop.test/cb"] });
    expect(client.status).toBe(201);
    const { client_id } = (await client.json()) as { client_id: string };
    const org = await op(b, "/orgs", { app: "drop", name: "Team", slug: "team", owner_email: "owner@example.com" });
    expect(org.status).toBe(201);
    const { id: orgId, owner } = (await org.json()) as { id: string; owner: { id: string } };
    const added = await b.fetch(`/api/v1/operator/orgs/${orgId}/members`, { method: "PUT", headers: { authorization: `Bearer ${OPERATOR}`, "content-type": "application/json" }, body: JSON.stringify({ email: "member@example.com", role: "member" }) });
    expect(added.status).toBe(201);
    const changed = await b.fetch(`/api/v1/operator/orgs/${orgId}/members`, { method: "PUT", headers: { authorization: `Bearer ${OPERATOR}`, "content-type": "application/json" }, body: JSON.stringify({ email: "member@example.com", role: "admin" }) });
    expect(changed.status).toBe(200);
    // Nothing changed, nothing recorded.
    await b.fetch(`/api/v1/operator/orgs/${orgId}/members`, { method: "PUT", headers: { authorization: `Bearer ${OPERATOR}`, "content-type": "application/json" }, body: JSON.stringify({ email: "member@example.com", role: "admin" }) });
    // A rejected request writes nothing.
    expect((await op(b, "/clients", { app: "Bad App", name: "x", redirect_uris: ["https://x.test"] })).status).toBe(400);

    const res = await op(b, "/audit");
    expect(res.status).toBe(200);
    const { data, next } = (await res.json()) as { data: { actor: string; action: string; target_type: string; target_id: string; summary: string; detail: unknown; at: string }[]; next: string | null };
    expect(next).toBeNull();
    expect(data.map((r) => r.action)).toEqual(["org.member.role", "org.member.add", "org.create", "client.create"]);
    expect(new Set(data.map((r) => r.actor))).toEqual(new Set(["token"]));
    expect(data[3]).toMatchObject({ target_type: "client", target_id: client_id, summary: "Created client for app drop" });
    expect(data[2]).toMatchObject({ target_type: "org", target_id: orgId, summary: "Created team for app drop" });
    expect(data[2].detail).toEqual({ app: "drop", owner: true, primary: false });
    expect(JSON.stringify(data)).not.toMatch(/@example\.com/);
    expect(JSON.stringify(data)).not.toContain("client_secret");
    expect(Number.isNaN(Date.parse(data[0].at))).toBe(false);
    expect(owner.id).toBeTruthy();
  });

  it("masks anything that looks like an email address in summary and detail", async () => {
    const env = makeEnv();
    const c = { env, req: { header: () => undefined } };
    await audit(c, { actor: "token", action: "client.create", targetType: "client", targetId: "c9", summary: "Created client for app ops@example.com", detail: { app: "a.b@c.example", n: 1 } });
    const [row] = rows<{ summary: string; detail: string }>(env, `select "summary", "detail" from "auditLog"`);
    expect(row.summary).toBe("Created client for app [email]");
    expect(JSON.parse(row.detail)).toEqual({ app: "[email]", n: 1 });
    // Dot-less domains, and the target id (the token holder sets it).
    await audit(c, { actor: "token", action: "client.update", targetType: "client", targetId: "user@localhost", summary: "Moved root@localhost to x", detail: { who: "me@intranet" } });
    const last = rows<{ targetId: string; summary: string; detail: string }>(env, `select "targetId", "summary", "detail" from "auditLog" where "action" = 'client.update'`)[0];
    expect(last).toEqual({ targetId: "[email]", summary: "Moved [email] to x", detail: '{"who":"[email]"}' });
  });

  it("audits client updates and secret rotations made with the operator token, never the secret", async () => {
    const env = makeEnv({ SEALED_APPS: "drop", PAIRWISE_SECRET: "p".repeat(40) });
    const b = browser(env);
    let { client_id } = (await (await op(b, "/clients", { app: "drop", name: "Drop", redirect_uris: ["https://drop.test/cb"] })).json()) as { client_id: string };
    // Server-side, like the operator API calls Better Auth. Over HTTP these paths are not reachable at all.
    const status = async (p: "update" | "rotate", headers: Headers, e = env) => {
      const api = createAuth(e, ctx as never).api as unknown as Record<string, (o: unknown) => Promise<Response>>;
      const body = p === "update" ? { client_id, update: { client_name: "Drop 2", redirect_uris: ["https://evil.test/cb"] } } : { client_id };
      return (await api[p === "update" ? "adminUpdateOAuthClient" : "rotateClientSecret"]({ body, headers, asResponse: true })).status;
    };
    const acts = () => rows<{ action: string }>(env, `select "action" from "auditLog" where "action" in ('client.update', 'client.rotate_secret')`).length;
    const hdr = (token?: string) => new Headers(token ? { "x-stem-operator": token } : {});

    // No token, a wrong token, a token that is too short: no synthetic session.
    for (const token of [undefined, "op_" + "y".repeat(40), "short"]) {
      expect(await status("update", hdr(token))).toBe(401);
      expect(await status("rotate", hdr(token))).toBe(401);
    }
    // A signed-in user without the token gets nothing either.
    const user = browser(env);
    await signIn(user, "someone@example.com");
    const cookie = [...user.cookies].map(([k, v]) => `${k}=${v}`).join("; ");
    expect(await status("update", new Headers({ cookie }))).toBeGreaterThanOrEqual(401);
    expect(await status("rotate", new Headers({ cookie }))).toBeGreaterThanOrEqual(401);
    expect(acts()).toBe(0);
    // A configured token shorter than 32 characters never counts, even when sent back exactly.
    const tiny = makeEnv({ SEALED_APPS: "drop", PAIRWISE_SECRET: "p".repeat(40), OPERATOR_TOKEN: "tiny" });
    expect(await status("rotate", hdr("tiny"), tiny)).toBe(401);

    expect(await status("update", hdr(OPERATOR))).toBe(200);
    expect(await status("rotate", hdr(OPERATOR))).toBe(200);
    const log = rows<{ actor: string; action: string; targetType: string; targetId: string; detail: string | null }>(env, `select * from "auditLog" where "action" like 'client.%' and "action" <> 'client.create'`);
    expect(log.map((x) => x.action).sort()).toEqual(["client.rotate_secret", "client.update"]);
    for (const x of log) expect(x).toMatchObject({ actor: "token", targetType: "client", targetId: client_id });
    expect(log.find((x) => x.action === "client.update")!.detail).toBe('{"fields":["client_name","redirect_uris"]}');
    expect(JSON.stringify(log)).not.toMatch(/client_secret|Drop 2|evil\.test/);
    // Requests that fail write nothing, whatever the client id.
    client_id = "nope";
    expect(await status("rotate", hdr(OPERATOR))).toBeGreaterThanOrEqual(400);
    expect(await status("update", hdr(OPERATOR))).toBeGreaterThanOrEqual(400);
    expect(acts()).toBe(2);
  });

  it("filters, pages with a cursor and refuses bad filters", async () => {
    const env = makeEnv();
    const b = browser(env);
    const at = Date.parse("2026-12-01T12:00:00Z");
    const c = { env, req: { header: () => "8a1b2c3d4e5f-FRA" } };
    await audit(c, { actor: "token", action: "client.create", targetType: "client", targetId: "c1", summary: "one" }, at);
    await audit(c, { actor: "token", action: "org.create", targetType: "org", targetId: "o1", summary: "two" }, at + DAY);
    await audit(c, { actor: "u1", action: "person.session.end", targetType: "person", targetId: "u2", summary: "three", detail: { count: 3 } }, at + 2 * DAY);
    await audit(c, { actor: "cron", action: "cleanup.run", targetType: "system", targetId: "-", summary: "four" }, at + 2 * DAY);
    const ids = async (f: Parameters<typeof listAudit>[1]) => (await listAudit(env, f)).rows.map((r) => r.summary);
    expect(await ids({})).toHaveLength(4);
    expect(await ids({ action: "org.create" })).toEqual(["two"]);
    expect(await ids({ type: "person" })).toEqual(["three"]);
    expect(await ids({ actor: "token" })).toEqual(["two", "one"]);
    expect(await ids({ target: "c1" })).toEqual(["one"]);
    expect(await ids({ from: "2026-12-02", to: "2026-12-02" })).toEqual(["two"]);
    expect(await ids({ from: "2026-12-03" })).toHaveLength(2);
    expect(await ids({ to: "2026-12-01" })).toEqual(["one"]);
    expect(await ids({ from: "yesterday" })).toEqual([]);
    expect((await listAudit(env, { type: "person" })).rows[0]).toMatchObject({ detail: { count: 3 }, requestId: "8a1b2c3d4e5f-FRA" });
    // Cursor: two per page, newest first, no row twice or lost (two rows share a timestamp).
    const p1 = await listAudit(env, { limit: 2 });
    expect(p1.rows).toHaveLength(2);
    expect(p1.next).toMatch(/^\d+_[0-9a-f-]{36}$/);
    const p2 = await listAudit(env, { limit: 2, before: p1.next! });
    expect(p2.next).toBeNull();
    expect([...p1.rows, ...p2.rows].map((r) => r.summary).sort()).toEqual(["four", "one", "three", "two"]);
    expect((await listAudit(env, { before: "x" })).rows).toEqual([]);
    // The API answers 400 for them and needs the token.
    expect((await op(b, "/audit?from=nope")).status).toBe(400);
    expect((await op(b, "/audit?before=nope")).status).toBe(400);
    expect((await op(b, "/audit?limit=1&type=client")).status).toBe(200);
    expect((await b.fetch("/api/v1/operator/audit")).status).toBe(401);
    expect((await browser(makeEnv({ OPERATOR_TOKEN: undefined })).fetch("/api/v1/operator/audit")).status).toBe(404);
  });

  it("is in the person's data export, as actor and as target", async () => {
    const env = makeEnv();
    const { b, user } = await freshOperator(env);
    await b.fetch("/operator");
    const c = { env, req: { header: () => undefined } };
    await audit(c, { actor: "token", action: "person.session.end", targetType: "person", targetId: user.id, summary: "Ended 1 session" });
    await audit(c, { actor: "token", action: "person.session.end", targetType: "person", targetId: "someone-else", summary: "Ended 2 sessions" });
    const exp = (await (await b.fetch("/api/auth/stem/export")).json()) as { operator_actions: { action: string; role: string; summary: string }[] };
    expect(exp.operator_actions.map((a) => `${a.role}:${a.action}`).sort()).toEqual(["actor:operator.enter", "target:person.session.end"]);
    expect(await operatorActions(env, "nobody")).toEqual([]);
    // Someone who never was an operator gets an empty list, not a missing key.
    const plain = browser(env);
    await signIn(plain, "plain@example.com");
    expect(((await (await plain.fetch("/api/auth/stem/export")).json()) as { operator_actions: unknown[] }).operator_actions).toEqual([]);
  });
});

describe("the daily job", () => {
  it("deletes audit rows after 180 days and daily totals after 400, and keeps newer ones", async () => {
    const env = makeEnv();
    const now = Date.parse("2026-12-09T03:23:00Z");
    const c = { env, req: { header: () => undefined } };
    await audit(c, { actor: "token", action: "old.one", targetType: "system", targetId: "-", summary: "old" }, now - (AUDIT_DAYS * DAY + 60_000));
    await audit(c, { actor: "token", action: "new.one", targetType: "system", targetId: "-", summary: "new" }, now - (AUDIT_DAYS * DAY - 60_000));
    const stat = db(env).prepare(`insert into "dailyStat" ("day", "metric", "value") values (?, 'accounts', 1)`);
    stat.run(new Date(now - (DAILY_STAT_DAYS + 1) * DAY).toISOString().slice(0, 10));
    stat.run(new Date(now - (DAILY_STAT_DAYS - 1) * DAY).toISOString().slice(0, 10));
    expect(await cleanupOperator(env, now)).toEqual({ auditLog: 1, dailyStat: 1 });
    expect(rows<{ summary: string }>(env, `select "summary" from "auditLog"`)).toEqual([{ summary: "new" }]);
    expect(rows(env, `select * from "dailyStat"`)).toHaveLength(1);
  });

  it("writes the totals, then the cleanup, then an audit row for the run", async () => {
    const env = makeEnv();
    const { user } = await freshOperator(env);
    await op(browser(env), "/orgs", { app: "drop", name: "Team", slug: "team" });
    const yesterday = new Date(Date.now() - DAY).toISOString().slice(0, 10);
    db(env).prepare(`insert into "passQuota" ("userId", "day", "used", "granted") values (?, ?, 7, 7)`).run(user.id, yesterday);
    // An old audit row goes in the same run.
    await audit({ env, req: { header: () => undefined } }, { actor: "token", action: "old.one", targetType: "system", targetId: "-", summary: "old" }, Date.now() - 200 * DAY);

    await (app.scheduled as (e: unknown, env: Env, c: unknown) => Promise<void>)({}, env, ctx);
    await Promise.all(pending.splice(0));

    const stats = Object.fromEntries(rows<{ day: string; metric: string; value: number }>(env, `select * from "dailyStat"`).map((r) => [`${r.day === yesterday ? "yesterday" : "today"}:${r.metric}`, r.value]));
    expect(stats).toMatchObject({ "yesterday:passes_issued": 7, "today:accounts": 1, "today:organizations": 1, "today:clients": 0, "today:sessions_live": 2, "today:mandates_active": 0 });
    const log = rows<{ actor: string; action: string; targetType: string; summary: string; detail: string }>(env, `select * from "auditLog" where "action" = 'cleanup.run'`);
    expect(log).toHaveLength(1);
    expect(log[0]).toMatchObject({ actor: "cron", targetType: "system" });
    expect(log[0].summary).toMatch(/^Cleanup: .*1 auditLog/);
    expect(JSON.parse(log[0].detail)).toMatchObject({ auditLog: 1, dailyStat: 0 });
    expect(rows(env, `select 1 from "auditLog" where "action" = 'old.one'`)).toEqual([]);
    // Running the totals twice changes nothing.
    await writeDailyStats(env);
    expect(rows(env, `select * from "dailyStat"`)).toHaveLength(6);
  });
});
