// Mandates end to end: an agent asks, the person signs with a passkey, stem countersigns, the agent
// narrows offline for sub-agents, apps authorize calls, the stop button and the shared budget hold.
// The passkey is simulated in Node (ML-DSA-44, same bytes a real authenticator sends).
import { describe, it, expect, beforeAll, afterEach, vi } from "vitest";
import { DatabaseSync } from "node:sqlite";
import { readFileSync, readdirSync } from "node:fs";
import { createHash, createPublicKey, randomBytes, generateKeyPairSync, sign as nodeSign, type KeyObject } from "node:crypto";
import { SignJWT, generateKeyPair, exportJWK, importJWK, decodeJwt, decodeProtectedHeader, type JWK, type JSONWebKeySet } from "jose";
import app, { MandateGateway } from "../src/index";
import type { Env } from "../src/env";
import { MAX_DEPTH, coseToJwk, UnsupportedPasskey, resetMlDsaSupport } from "../src/mandates/plugin";
import { createAuth } from "../src/auth";
import { deletePerson } from "../src/operator/service";
import { cleanupMandates } from "../src/cleanup";
import { MandateState, type Sql, trailHash } from "../src/mandates/object";
import { verifyMandate, verifyHumanProof, canonicalize, narrower, allows, parseAuthorization, rootChallenge, MandateError, type Right } from "../src/mandates/verify";
// @ts-expect-error plain JS module
import { newKey, requestJwt, derive, headers, proof, assignMandate, dpop, DEVICE_GRANT } from "../tools/mandate-agent.mjs";

const ORIGIN = "https://stem.test";
const DROP = "https://drop.test";
const RP = "stem.test";
const sent: { to: string; text: string }[] = [];
const pending: Promise<unknown>[] = [];
const ctx = { waitUntil: (p: Promise<unknown>) => void pending.push(p), passThroughOnException() {}, props: {} };
const b64u = (b: Uint8Array | Buffer) => Buffer.from(b).toString("base64url");

/** Durable Object stand-in: the real MandateState on node:sqlite, one database per name. */
function fakeNamespace(clock: () => number = Date.now) {
  const objects = new Map<string, MandateState>();
  const sql = (db: DatabaseSync): Sql => ({ exec: (q: string, ...args: unknown[]) => { const rows = db.prepare(q).all(...(args as never[])); return { toArray: () => rows as never } } });
  const get = (name: string) => {
    let o = objects.get(name);
    if (!o) objects.set(name, (o = new MandateState(sql(new DatabaseSync(":memory:")), clock)));
    const s = o;
    return { open: async (exp: number, b: object) => s.open(exp, b), status: async () => s.status(), use: async (i: never) => s.use(i), revoke: async () => s.revoke(), trail: async (n?: number) => s.trail(n) };
  };
  return { idFromName: (n: string) => n, get, objects } as never as DurableObjectNamespace & { objects: Map<string, MandateState> };
}

function makeEnv(extra: Partial<Env> = {}): Env {
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys = ON");
  for (const f of readdirSync("migrations").filter((f) => f.endsWith(".sql")).sort()) db.exec(readFileSync(`migrations/${f}`, "utf8"));
  return {
    DB: db as unknown as D1Database,
    ASSETS: { fetch: async () => new Response("") } as unknown as Fetcher,
    EMAIL: { send: async (m: { to: string; text: string }) => { sent.push(m); return { messageId: "m" }; } } as unknown as SendEmail,
    EMAIL_FROM: "stem <login@stem.test>",
    STEM_URL: ORIGIN,
    BETTER_AUTH_SECRET: randomBytes(32).toString("base64url"),
    SIGNING_ALG: process.env.STEM_TEST_SIGNING_ALG,
    MANDATE: fakeNamespace() as never,
    MANDATE_APPS: JSON.stringify({ [DROP]: { name: "drop", actions: { upload: "Upload files", list: "See the files it uploaded", delete: "Delete the files it uploaded" } } }),
    ...extra,
  };
}

class Browser {
  cookies = new Map<string, string>();
  constructor(private env: Env) {}
  async fetch(path: string, init: RequestInit = {}) {
    const headers = new Headers(init.headers);
    headers.set("origin", ORIGIN);
    headers.set("cf-connecting-ip", "203.0.113.9");
    if (this.cookies.size) headers.set("cookie", [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; "));
    const res = await app.fetch(new Request(new URL(path, ORIGIN), { ...init, headers, redirect: "manual" }), this.env, ctx as never);
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(";");
      const i = pair.indexOf("=");
      if (pair.slice(i + 1)) this.cookies.set(pair.slice(0, i), pair.slice(i + 1)); else this.cookies.delete(pair.slice(0, i));
    }
    await Promise.all(pending.splice(0));
    return res;
  }
  json(path: string, body: unknown) {
    return this.fetch(path, { method: "POST", body: JSON.stringify(body), headers: { "content-type": "application/json" } });
  }
}

/** An agent talks to stem without cookies or an Origin header. */
const agentPost = (env: Env, path: string, body: unknown) =>
  app.fetch(new Request(new URL(path, ORIGIN), { method: "POST", body: JSON.stringify(body), headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.4" } }), env, ctx as never);

async function signIn(b: Browser, email: string) {
  await b.json("/api/auth/email-otp/send-verification-otp", { email, type: "sign-in" });
  const code = /(\d{6})/.exec(sent.filter((m) => m.to === email).at(-1)!.text)![1];
  const r = await b.json("/api/auth/sign-in/email-otp", { email, otp: code });
  expect(r.status).toBe(200);
  return ((await r.json()) as { user: { id: string } }).user;
}

/** COSE algorithm ids of the ML-DSA parameter sets (label 3 of an AKP key, kty 7). */
const COSE_ML_DSA = { "ML-DSA-44": -48, "ML-DSA-65": -49, "ML-DSA-87": -50 } as const;
type PasskeyAlg = "ES256" | keyof typeof COSE_ML_DSA | "Ed448";
/** CBOR: a negative integer from -24 down to -256 (one extra byte), and a byte string with a two-byte length. */
const cborNeg = (n: number) => Buffer.from([0x38, -1 - n]);
const cborBytes = (b: Buffer) => Buffer.concat([b.length < 256 ? Buffer.from([0x58, b.length]) : Buffer.from([0x59, b.length >> 8, b.length & 0xff]), b]);

/** A platform authenticator in Node, stored on the account like Better Auth stores it. ML-DSA-44 by default, as Chrome
 * makes it when the server offers ML-DSA first ({1: 7, 3: -48, -1: pub}); P-256 and Ed448 as keys mandates don't take. */
class Passkey {
  id = b64u(randomBytes(16));
  counter = 0;
  key: KeyObject;
  cose: Buffer;
  constructor(public uv = true, public alg: PasskeyAlg = "ML-DSA-44") {
    if (alg === "ES256") {
      const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
      this.key = privateKey;
      const jwk = publicKey.export({ format: "jwk" });
      this.cose = Buffer.concat([Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]), Buffer.from(jwk.x!, "base64url"), Buffer.from([0x22, 0x58, 0x20]), Buffer.from(jwk.y!, "base64url")]);
    } else if (alg === "Ed448") {
      const { privateKey, publicKey } = generateKeyPairSync("ed448");
      this.key = privateKey;
      // {1: 1 (OKP), 3: -8 (EdDSA), -1: 7 (Ed448), -2: x}
      this.cose = Buffer.concat([Buffer.from([0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x07, 0x21]), cborBytes(Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url"))]);
    } else {
      const { privateKey, publicKey } = generateKeyPairSync(alg.toLowerCase() as "ml-dsa-44");
      this.key = privateKey;
      const pub = Buffer.from((publicKey.export({ format: "jwk" }) as { pub: string }).pub, "base64url");
      this.cose = Buffer.concat([Buffer.from([0xa3, 0x01, 0x07, 0x03]), cborNeg(COSE_ML_DSA[alg]), Buffer.from([0x20]), cborBytes(pub)]);
    }
  }
  enrol(env: Env, userId: string) {
    (env.DB as unknown as DatabaseSync).prepare(`insert into passkey (id, name, publicKey, userId, credentialID, counter, deviceType, backedUp, transports, createdAt) values (?, ?, ?, ?, ?, 0, 'singleDevice', 0, 'internal', ?)`)
      .run(crypto.randomUUID(), "Test key", this.cose.toString("base64"), userId, this.id, new Date().toISOString());
  }
  assert(challenge: string, origin = ORIGIN, rpId = RP) {
    this.counter++;
    const authData = Buffer.concat([createHash("sha256").update(rpId).digest(), Buffer.from([this.uv ? 0x05 : 0x01]), Buffer.from([0, 0, 0, this.counter])]);
    const clientData = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin, crossOrigin: false }));
    // ES256 signs SHA-256 and DER encodes; ML-DSA and Ed448 sign the bytes themselves, raw.
    const sig = nodeSign(this.alg === "ES256" ? "sha256" : null, Buffer.concat([authData, createHash("sha256").update(clientData).digest()]), this.key);
    return { id: this.id, rawId: this.id, type: "public-key", clientExtensionResults: {}, response: { authenticatorData: b64u(authData), clientDataJSON: b64u(clientData), signature: b64u(sig) } };
  }
}

const ROOT_RIGHTS: Right[] = [{ type: "stem_mandate", locations: [DROP], actions: ["upload", "list", "delete"], path_prefix: "screens/", max_bytes: 50_000_000 }];

async function approvedMandate(env: Env, b: Browser, pk: Passkey, terms: Record<string, unknown> = {}) {
  const agent = await newKey();
  const r = await agentPost(env, "/api/auth/mandates/request", { request: await requestJwt(agent, { authorization_details: ROOT_RIGHTS, purpose: "Publish tonight's screenshots", ttl: 86400, del_max_depth: 2, ...terms }) });
  expect(r.status).toBe(200);
  const req = (await r.json()) as { request_id: string; user_code: string; approve_url: string };
  const prep = await b.json("/api/auth/mandates/prepare", { request_id: req.request_id });
  expect(prep.status).toBe(200);
  const p = (await prep.json()) as { mandate: Record<string, unknown>; publicKey: { challenge: string } };
  const ok = await b.json("/api/auth/mandates/approve", { request_id: req.request_id, response: pk.assert(p.publicKey.challenge) });
  expect(ok.status).toBe(200);
  const c = (await (await agentPost(env, "/api/auth/mandates/collect", { request_id: req.request_id })).json()) as { status: string; mandate: string };
  expect(c.status).toBe("approved");
  // mandates.mldsa87.test.ts runs this whole file with the root signed by ML-DSA-87.
  if (process.env.STEM_TEST_SIGNING_ALG) expect(decodeProtectedHeader(c.mandate).alg).toBe(process.env.STEM_TEST_SIGNING_ALG.split(",")[0]);
  return { chain: [c.mandate], key: agent, id: decodeJwt(c.mandate).jti as string };
}

// ---------- the device flow: the person writes the mandate, the agent asks for it by ID ----------

/** The agent talks to stem through the tool module, from an address of its own (the device endpoint allows 10 a minute per address). */
const agentFetch = (env: Env) => (url: string, init: RequestInit = {}) =>
  app.fetch(new Request(url, { ...init, headers: { ...(init.headers as Record<string, string>), "cf-connecting-ip": `198.51.${randomBytes(1)[0]}.${randomBytes(1)[0]}`, "cf-ipcountry": "DE" } }), env, ctx as never);
const noSleep = async () => {};
type Asking = { request_id: string; user_code: string; words: string[]; thumbprint: string; alg: string; at: string; country: string | null };
type DraftBody = { id: string; state: string; asking: Asking | null; flows_left: number; mandate_id: string | null };

async function createDraft(b: Browser, terms: Record<string, unknown> = {}, name = "Screenshot bot") {
  const r = await b.json("/api/auth/mandates/create", { name, terms: { authorization_details: ROOT_RIGHTS, purpose: "Publish tonight's screenshots", ttl: 3600, del_max_depth: 2, ...terms } });
  expect(r.status).toBe(200);
  return ((await r.json()) as { mandate_id: string }).mandate_id;
}
const draftOf = async (b: Browser, id: string) => (await (await b.fetch(`/api/auth/mandates/draft?id=${id}`)).json()) as DraftBody;

async function confirmRequest(b: Browser, pk: Passkey, requestId: string) {
  const prep = await b.json("/api/auth/mandates/prepare", { request_id: requestId });
  expect(prep.status).toBe(200);
  const p = (await prep.json()) as { publicKey: { challenge: string } };
  return b.json("/api/auth/mandates/approve", { request_id: requestId, response: pk.assert(p.publicKey.challenge) });
}

/** The whole new path: create, device request by the tool, confirm with the passkey, the tool's poll returns the root. */
async function assignedMandate(env: Env, b: Browser, pk: Passkey, terms: Record<string, unknown> = {}, alg = "ML-DSA-65") {
  const id = await createDraft(b, terms);
  const ask = await assignMandate(ORIGIN, id, { alg, fetch: agentFetch(env), sleep: noSleep });
  const d = await draftOf(b, id);
  expect(d.state).toBe("asking");
  expect(d.asking!.words.join(" ")).toBe(ask.key_words);
  expect((await confirmRequest(b, pk, d.asking!.request_id)).status).toBe(200);
  const wallet = (await ask.wait()) as { chain: string[]; key: { pub: JWK; priv: JWK }; mandate_id: string };
  if (process.env.STEM_TEST_SIGNING_ALG) expect(decodeProtectedHeader(wallet.chain[0]).alg).toBe(process.env.STEM_TEST_SIGNING_ALG.split(",")[0]);
  return { ...wallet, id };
}

/** One poll of the token endpoint, by hand: the device code, proven by `key`. */
async function poll(env: Env, deviceCode: string, key: { pub: JWK; priv: JWK }) {
  const url = `${ORIGIN}/api/auth/oauth2/token`;
  const r = await agentFetch(env)(url, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", dpop: await dpop(key, "POST", url) },
    body: new URLSearchParams({ grant_type: DEVICE_GRANT, device_code: deviceCode, client_id: "stem-agent" }).toString(),
  });
  return { status: r.status, body: (await r.json()) as Record<string, unknown> };
}

describe("mandates: the whole flow", () => {
  const env = makeEnv();
  const gw = new MandateGateway(ctx as never, env);
  const b = new Browser(env);
  const pk = new Passkey();
  let user: { id: string };
  beforeAll(async () => {
    user = await signIn(b, "ada@example.com");
    pk.enrol(env, user.id);
  });

  it("refuses requests for apps and actions it doesn't know, and unsigned ones", async () => {
    const agent = await newKey();
    const unknownApp = await agentPost(env, "/api/auth/mandates/request", { request: await requestJwt(agent, { authorization_details: [{ ...ROOT_RIGHTS[0], locations: ["https://evil.test"] }], purpose: "x" }) });
    expect(unknownApp.status).toBe(400);
    const unknownAction = await agentPost(env, "/api/auth/mandates/request", { request: await requestJwt(agent, { authorization_details: [{ ...ROOT_RIGHTS[0], actions: ["admin"] }], purpose: "x" }) });
    expect(unknownAction.status).toBe(400);
    const forged = (await requestJwt(agent, { authorization_details: ROOT_RIGHTS, purpose: "x" })).replace(/\.[^.]+$/, ".AAAA");
    expect((await agentPost(env, "/api/auth/mandates/request", { request: forged })).status).toBe(400);
  });

  it("shows the terms and the user code, then issues a root the passkey signed", async () => {
    const agent = await newKey();
    const r = await agentPost(env, "/api/auth/mandates/request", { request: await requestJwt(agent, { authorization_details: ROOT_RIGHTS, purpose: "Publish tonight's screenshots", ttl: 86400, del_max_depth: 2, budget: { bytes: 200_000_000 } }) });
    const req = (await r.json()) as { request_id: string; user_code: string; approve_url: string };
    expect(req.approve_url).toBe(`${ORIGIN}/mandates/approve?request=${req.request_id}`);
    expect(((await (await agentPost(env, "/api/auth/mandates/collect", { request_id: req.request_id })).json()) as { status: string }).status).toBe("pending");

    // Signed out: the approval page sends you to sign in first.
    const anon = await new Browser(env).fetch(`/mandates/approve?request=${req.request_id}`);
    expect(anon.status).toBe(302);
    expect(anon.headers.get("location")).toBe(`/sign-in?next=${encodeURIComponent(`/mandates/approve?request=${req.request_id}`)}`);
    const pageRes = await b.fetch(`/mandates/approve?request=${req.request_id}`);
    expect(pageRes.status).toBe(200);
    const html = await pageRes.text();
    expect(html).toContain(req.user_code);
    expect(html).toContain("Publish tonight&#39;s screenshots");
    expect(html).toContain("Upload files");

    const prep = (await (await b.json("/api/auth/mandates/prepare", { request_id: req.request_id })).json()) as { mandate: Record<string, unknown>; publicKey: { challenge: string; allowCredentials: { id: string }[] } };
    expect(prep.publicKey.allowCredentials.map((c) => c.id)).toEqual([pk.id]);
    expect(prep.publicKey.challenge).toBe(await rootChallenge(prep.mandate));

    // A passkey that signed something else, or without user verification, doesn't count.
    expect((await b.json("/api/auth/mandates/approve", { request_id: req.request_id, response: pk.assert(b64u(randomBytes(32))) })).status).toBe(400);
    const noUv = new Passkey(false);
    noUv.enrol(env, user.id);
    expect((await b.json("/api/auth/mandates/approve", { request_id: req.request_id, response: noUv.assert(prep.publicKey.challenge) })).status).toBe(400);

    expect((await b.json("/api/auth/mandates/approve", { request_id: req.request_id, response: pk.assert(prep.publicKey.challenge) })).status).toBe(200);
    // Answered once is answered.
    expect((await b.json("/api/auth/mandates/approve", { request_id: req.request_id, response: pk.assert(prep.publicKey.challenge) })).status).toBe(400);
    const c = (await (await agentPost(env, "/api/auth/mandates/collect", { request_id: req.request_id })).json()) as { mandate: string };
    const root = decodeJwt(c.mandate);
    expect(root).toMatchObject({ iss: ORIGIN, sub: user.id, del_depth: 0, del_max_depth: 2, authorization_details: ROOT_RIGHTS, budget: { bytes: 200_000_000 } });
    expect(root.cnf).toEqual({ jwk: agent.pub });
  });

  it("lets a sub-agent upload inside its folder and refuses it outside", async () => {
    const root = await approvedMandate(env, b, pk);
    const sub = await newKey();
    const t1 = await derive(root, { holder: sub.pub, rights: [{ type: "stem_mandate", locations: [DROP], actions: ["upload"], path_prefix: "screens/2026-11/", max_bytes: 1_000_000 }], ttl: 600 });
    const wallet = { chain: [...root.chain, t1], key: sub };
    const url = `${DROP}/api/upload`;
    const call = async (path: string, bytes = 1000, action = "upload") => {
      const h = await headers(wallet, "POST", url);
      return gw.authorize({ chain: parseAuthorization(h.authorization)!, pop: h["mandate-pop"], method: "POST", url, action, path, bytes });
    };
    const ok = await call("screens/2026-11/a.png");
    expect(ok).toMatchObject({ allowed: true, mandate: root.id, depth: 1 });
    expect(await call("private/b.png")).toMatchObject({ allowed: false, reason: "outside_mandate" });
    expect(await call("screens/2026-11/big.png", 2_000_000)).toMatchObject({ allowed: false, reason: "outside_mandate" });
    expect(await call("screens/2026-11/a.png", 10, "delete")).toMatchObject({ allowed: false, reason: "outside_mandate" });

    // The same proof twice is a replay.
    const h = await headers(wallet, "POST", url);
    const once = { chain: parseAuthorization(h.authorization)!, pop: h["mandate-pop"], method: "POST", url, action: "upload", path: "screens/2026-11/c.png", bytes: 1 };
    expect(await gw.authorize(once)).toMatchObject({ allowed: true });
    expect(await gw.authorize(once)).toMatchObject({ allowed: false, reason: "replayed" });
    // A proof for another URL or method doesn't fit.
    const other = await headers(wallet, "POST", `${DROP}/api/list`);
    expect(await gw.authorize({ ...once, pop: other["mandate-pop"] })).toMatchObject({ allowed: false, reason: "invalid_pop" });
    // A proof signed by the parent instead of the leaf doesn't fit either.
    expect(await gw.authorize({ ...once, pop: await proof(root, "POST", url) })).toMatchObject({ allowed: false, reason: "invalid_pop" });
  });

  it("refuses children that are wider, deeper or longer-lived than their parent", async () => {
    const root = await approvedMandate(env, b, pk, { del_max_depth: 1 });
    const url = `${DROP}/api/upload`;
    const tryChain = async (wallet: { chain: string[]; key: { pub: JWK; priv: JWK } }) => {
      const h = await headers(wallet, "POST", url);
      return gw.authorize({ chain: parseAuthorization(h.authorization)!, pop: h["mandate-pop"], method: "POST", url, action: "upload", path: "screens/x", bytes: 1 });
    };
    const a = await newKey();
    const wider = await derive(root, { holder: a.pub, rights: [{ ...ROOT_RIGHTS[0], actions: ["upload", "admin"] }] });
    expect(await tryChain({ chain: [...root.chain, wider], key: a })).toMatchObject({ allowed: false, reason: "wider_than_parent" });
    const noPrefix = await derive(root, { holder: a.pub, rights: [{ type: "stem_mandate", locations: [DROP], actions: ["upload"] }] });
    expect(await tryChain({ chain: [...root.chain, noPrefix], key: a })).toMatchObject({ allowed: false, reason: "wider_than_parent" });
    const ok = await derive(root, { holder: a.pub, rights: [{ ...ROOT_RIGHTS[0], actions: ["upload"] }] });
    const b2 = await newKey();
    const tooDeep = await derive({ chain: [...root.chain, ok], key: a }, { holder: b2.pub, rights: [{ ...ROOT_RIGHTS[0], actions: ["upload"] }] });
    expect(await tryChain({ chain: [...root.chain, ok, tooDeep], key: b2 })).toMatchObject({ allowed: false, reason: "too_deep" });
    // A child that doesn't name its real parent.
    const other = await approvedMandate(env, b, pk);
    const foreign = await derive(other, { holder: a.pub, rights: [{ ...ROOT_RIGHTS[0], actions: ["upload"] }] });
    expect(await tryChain({ chain: [...root.chain, foreign], key: a })).toMatchObject({ allowed: false, reason: "invalid_chain" });
    expect(await tryChain({ chain: [...root.chain, ok], key: a })).toMatchObject({ allowed: true });
  });

  it("shares one budget across every branch", async () => {
    const root = await approvedMandate(env, b, pk, { budget: { calls: 3, bytes: 5000 } });
    const url = `${DROP}/api/upload`;
    const branch = async () => {
      const k = await newKey();
      return { chain: [...root.chain, await derive(root, { holder: k.pub, rights: [{ ...ROOT_RIGHTS[0], actions: ["upload"] }] })], key: k };
    };
    const [x, y] = [await branch(), await branch()];
    const up = async (w: typeof x, bytes: number) => {
      const h = await headers(w, "POST", url);
      return gw.authorize({ chain: parseAuthorization(h.authorization)!, pop: h["mandate-pop"], method: "POST", url, action: "upload", path: "screens/a", bytes });
    };
    expect(await up(x, 2000)).toMatchObject({ allowed: true, remaining: { calls: 2, bytes: 3000 } });
    expect(await up(y, 2000)).toMatchObject({ allowed: true, remaining: { calls: 1, bytes: 1000 } });
    expect(await up(x, 2000)).toMatchObject({ allowed: false, reason: "over_budget" });
    expect(await up(y, 500)).toMatchObject({ allowed: true, remaining: { calls: 0, bytes: 500 } });
    expect(await up(x, 1)).toMatchObject({ allowed: false, reason: "over_budget" });
  });

  it("stop kills the root and every branch on the next call; the account page shows it all", async () => {
    const root = await approvedMandate(env, b, pk);
    const k = await newKey();
    const sub = { chain: [...root.chain, await derive(root, { holder: k.pub, rights: [{ ...ROOT_RIGHTS[0], actions: ["upload"] }] })], key: k };
    const url = `${DROP}/api/upload`;
    const up = async (w: { chain: string[]; key: { pub: JWK; priv: JWK } }) => {
      const h = await headers(w, "POST", url);
      return gw.authorize({ chain: parseAuthorization(h.authorization)!, pop: h["mandate-pop"], method: "POST", url, action: "upload", path: "screens/z", bytes: 5 });
    };
    expect(await up(root)).toMatchObject({ allowed: true });
    expect(await up(sub)).toMatchObject({ allowed: true });
    // Someone else can't stop it.
    const eve = new Browser(env);
    await signIn(eve, "eve@example.com");
    expect((await eve.json("/api/auth/mandates/revoke", { id: root.id })).status).toBe(404);
    expect((await b.json("/api/auth/mandates/revoke", { id: root.id })).status).toBe(200);
    expect(await up(root)).toMatchObject({ allowed: false, reason: "revoked" });
    expect(await up(sub)).toMatchObject({ allowed: false, reason: "revoked" });

    const list = (await (await b.fetch("/api/auth/mandates/list")).json()) as { id: string; status: string; rights: { apps: string[] }[] }[];
    const mine = list.find((m) => m.id === root.id)!;
    expect(mine.status).toBe("revoked");
    expect(mine.rights[0].apps).toEqual(["drop"]);
    expect(((await (await eve.fetch("/api/auth/mandates/list")).json()) as unknown[]).length).toBe(0);
    const trail = (await (await b.fetch(`/api/auth/mandates/trail?id=${root.id}`)).json()) as { seq: number; at: number; holder: string; depth: number; location: string; action: string; path: string | null; bytes: number; outcome: string; hash: string }[];
    expect(trail.map((t) => t.outcome)).toEqual(["revoked", "revoked", "allowed", "allowed"]);
    // The trail is hash-chained: anyone can recompute it.
    let prev = "";
    for (const t of [...trail].reverse()) {
      expect(t.hash).toBe(await trailHash(prev, t as never));
      prev = t.hash;
    }
    expect((await eve.fetch(`/api/auth/mandates/trail?id=${root.id}`)).status).toBe(404);
    // The account dashboard has the Agents area, with the mandate in its list.
    const area = await (await b.fetch("/account/agents")).text();
    expect(area).toContain("<h1>Agents</h1>");
    expect(area).toContain(`href="/account/agents/${root.id}"`);
  });

  it("answers over HTTP for apps without a service binding", async () => {
    const root = await approvedMandate(env, b, pk);
    const url = `${DROP}/api/list`;
    const h = await headers(root, "GET", url);
    const res = await agentPost(env, "/api/mandates/authorize", { chain: parseAuthorization(h.authorization), pop: h["mandate-pop"], method: "GET", url, action: "list", path: "screens/" });
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ allowed: true, mandate: root.id });
    const bad = await agentPost(env, "/api/mandates/authorize", { chain: ["x"], pop: "y", method: "GET", url, action: "list" });
    expect(bad.status).toBe(403);
  });

  it("answers input of the wrong shape with invalid_request, over HTTP and over the binding", async () => {
    // The tests above used this connection's allowance for new requests; this one is about something else.
    (env.DB as unknown as DatabaseSync).exec(`delete from rateLimit`);
    const root = await approvedMandate(env, b, pk);
    const url = `${DROP}/api/list`;
    const h = await headers(root, "GET", url);
    const good = { chain: parseAuthorization(h.authorization)!, pop: h["mandate-pop"], method: "GET", url, action: "list", path: "screens/" };
    for (const bad of [{ ...good, url: "not a url" }, { ...good, url: "/api/list" }, { ...good, path: 7 }, { ...good, path: { a: 1 } }, { ...good, chain: [1, 2] }, { ...good, chain: "x" }, "text", null, []]) {
      const res = await agentPost(env, "/api/mandates/authorize", bad);
      expect(res.status, JSON.stringify(bad).slice(0, 80)).toBe(400);
      expect(await res.json()).toMatchObject({ allowed: false, reason: "invalid_request" });
    }
    const notJson = await app.fetch(new Request(new URL("/api/mandates/authorize", ORIGIN), { method: "POST", body: "{", headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.4" } }), env, ctx as never);
    expect(notJson.status).toBe(400);
    // The binding answers the same way instead of throwing.
    expect(await gw.authorize({ ...good, url: "not a url" })).toMatchObject({ allowed: false, reason: "invalid_request" });
    expect(await gw.authorize({ ...good, path: 7 as never })).toMatchObject({ allowed: false, reason: "invalid_request" });
    // A path of null is a call without a path, as when it is left out. The same proof still works afterwards: nothing above used it.
    expect(await gw.authorize({ ...good, path: null as never })).toMatchObject({ allowed: false, reason: "outside_mandate" });
    expect(await gw.authorize(good)).toMatchObject({ allowed: true, mandate: root.id });
  });

  it("asks people without a passkey to add one first, and lets them say no", async () => {
    const env2 = makeEnv();
    const c = new Browser(env2);
    await signIn(c, "no-passkey@example.com");
    const agent = await newKey();
    const req = (await (await agentPost(env2, "/api/auth/mandates/request", { request: await requestJwt(agent, { authorization_details: ROOT_RIGHTS, purpose: "x" }) })).json()) as { request_id: string };
    expect(await (await c.fetch(`/mandates/approve?request=${req.request_id}`)).text()).toContain("Add a passkey first");
    const prep = await c.json("/api/auth/mandates/prepare", { request_id: req.request_id });
    expect(prep.status).toBe(400);
    expect(((await prep.json()) as { code: string }).code).toBe("NO_PASSKEY");
    expect((await c.json("/api/auth/mandates/deny", { request_id: req.request_id })).status).toBe(200);
    expect(((await (await agentPost(env2, "/api/auth/mandates/collect", { request_id: req.request_id })).json()) as { status: string }).status).toBe("denied");
  });

  it("is off without the Durable Object binding or app list", async () => {
    const off = makeEnv({ MANDATE: undefined, MANDATE_APPS: undefined });
    const agent = await newKey();
    expect((await agentPost(off, "/api/auth/mandates/request", { request: await requestJwt(agent, { authorization_details: ROOT_RIGHTS, purpose: "x" }) })).status).toBe(404);
    expect((await new Browser(off).fetch("/mandates/approve?request=x")).status).toBe(404);
  });

  it("refuses mandates for sealed apps: a mandate names the person by stem's shared id", async () => {
    const operator = "op_" + "y".repeat(40);
    const sealed = makeEnv({ OPERATOR_TOKEN: operator, SEALED_APPS: "drop", PAIRWISE_SECRET: "p".repeat(40) });
    const reg = await new Browser(sealed).fetch("/api/v1/operator/clients", {
      method: "POST",
      headers: { authorization: `Bearer ${operator}`, "content-type": "application/json" },
      body: JSON.stringify({ app: "drop", name: "drop", redirect_uris: [`${DROP}/cb`], skip_consent: true }),
    });
    expect(reg.status).toBe(201);
    const agent = await newKey();
    const r = await agentPost(sealed, "/api/auth/mandates/request", { request: await requestJwt(agent, { authorization_details: ROOT_RIGHTS, purpose: "x" }) });
    expect(r.status).toBe(400);
    expect(((await r.json()) as { code: string }).code).toBe("SEALED_APP");
  });
});

// Its own stem, so these requests don't draw on the first describe's per-connection allowance.
describe("mandates: what stem takes from an app and from an agent", () => {
  const env = makeEnv();

  it("reads at most 128 KB of a request to authorize", async () => {
    const post = (body: string, headers: Record<string, string> = {}) => app.fetch(new Request(new URL("/api/mandates/authorize", ORIGIN), { method: "POST", body, headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.4", ...headers } }), env, ctx as never);
    const big = JSON.stringify({ chain: ["x".repeat(200_000)], pop: "y", method: "GET", url: `${DROP}/api/list`, action: "list" });
    const res = await post(big);
    expect(res.status).toBe(413);
    expect(await res.json()).toMatchObject({ allowed: false, reason: "invalid_request" });
    // Without a declared length the body is counted while it is read.
    const stream = new ReadableStream<Uint8Array>({ start(c) { for (let i = 0; i < 20; i++) c.enqueue(new TextEncoder().encode("x".repeat(10_000))); c.close(); } });
    const chunked = await app.fetch(new Request(new URL("/api/mandates/authorize", ORIGIN), { method: "POST", body: stream, headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.4" }, duplex: "half" } as RequestInit), env, ctx as never);
    expect(chunked.status).toBe(413);
    // Just under the limit is read and answered on its merits.
    const under = await post(JSON.stringify({ chain: ["x".repeat(100_000)], pop: "y", method: "GET", url: `${DROP}/api/list`, action: "list" }));
    expect(under.status).toBe(403);
  });

  it("keeps only the public members of the agent's key, and takes ML-DSA keys only", async () => {
    const agent = await newKey();
    const request = await new SignJWT({ authorization_details: ROOT_RIGHTS, purpose: "x" })
      .setProtectedHeader({ alg: "ML-DSA-65", typ: "mandate-request+jwt", jwk: { ...agent.pub, kid: "mine", use: "sig", note: "n".repeat(2000) } as never })
      .setIssuedAt()
      .sign(await importJWK(agent.priv, "ML-DSA-65"));
    const r = await agentPost(env, "/api/auth/mandates/request", { request });
    expect(r.status).toBe(200);
    const { request_id } = (await r.json()) as { request_id: string };
    const row = (env.DB as unknown as DatabaseSync).prepare(`select agentJwk from mandateRequest where id = ?`).get(request_id) as { agentJwk: string };
    expect(JSON.parse(row.agentJwk)).toEqual({ kty: "AKP", alg: "ML-DSA-65", pub: agent.pub.pub });

    // The largest key fits, with the most rights a request can name.
    const big = await newKey("ML-DSA-87");
    const many: Right[] = Array.from({ length: 16 }, (_, n) => ({ ...ROOT_RIGHTS[0], path_prefix: `screens/project-${n}/` }));
    expect((await agentPost(env, "/api/auth/mandates/request", { request: await requestJwt(big, { authorization_details: many, purpose: "x" }) })).status).toBe(200);

    for (const alg of ["EdDSA", "ES256"]) {
      const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true });
      const classical = await new SignJWT({ authorization_details: ROOT_RIGHTS, purpose: "x" }).setProtectedHeader({ alg, typ: "mandate-request+jwt", jwk: await exportJWK(publicKey) }).setIssuedAt().sign(privateKey);
      expect((await agentPost(env, "/api/auth/mandates/request", { request: classical })).status).toBe(400);
      const url = `${ORIGIN}/api/auth/mandates/device`;
      const dpopJwt = await new SignJWT({ htm: "POST", htu: url }).setProtectedHeader({ alg, typ: "dpop+jwt", jwk: await exportJWK(publicKey) }).setIssuedAt().setJti(crypto.randomUUID()).sign(privateKey);
      const device = await agentFetch(env)(url, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", dpop: dpopJwt }, body: new URLSearchParams({ client_id: "stem-agent", authorization_details: JSON.stringify([{ type: "stem_mandate", identifier: crypto.randomUUID() }]) }).toString() });
      expect(device.status).toBe(400);
      expect(((await device.json()) as { error: string }).error).toBe("invalid_dpop_proof");
    }
  });

  it("keeps a stop that arrives before the object is opened", async () => {
    const stub = (env.MANDATE as unknown as { get(n: string): { open(exp: number, b: object): Promise<boolean>; revoke(): Promise<boolean>; status(): Promise<{ status: string }>; use(i: never): Promise<{ outcome: string }> } }).get("stopped-early");
    const exp = Math.floor(Date.now() / 1000) + 3600;
    expect(await stub.revoke()).toBe(false);
    expect(await stub.open(exp, {})).toBe(false);
    expect((await stub.status()).status).toBe("revoked");
    expect((await stub.use({ holder: "a", depth: 0, action: "list", bytes: 0, popJti: "j", popIat: Math.floor(Date.now() / 1000), location: DROP } as never)).outcome).toBe("revoked");
    // An object nobody stopped or opened is still unknown.
    const other = (env.MANDATE as unknown as { get(n: string): { status(): Promise<{ status: string }> } }).get("never-seen");
    expect((await other.status()).status).toBe("unknown");
  });
});

describe("mandates: asking whether one still stands", () => {
  // Its own stem: the flow above uses up the request limit of the agent's address.
  const env = makeEnv();
  const gw = new MandateGateway(ctx as never, env);
  const b = new Browser(env);
  const pk = new Passkey();
  beforeAll(async () => {
    pk.enrol(env, (await signIn(b, "ada@example.com")).id);
  });

  it("tells an app the state and the dates, and leaves no trace in the trail", async () => {
    const root = await approvedMandate(env, b, pk);
    const objects = (env.MANDATE as unknown as { objects: Map<string, MandateState> }).objects;
    const active = await gw.status(root.id);
    expect(active).toMatchObject({ status: "active", revoked_at: null });
    expect(new Date(active.expires_at!).getTime() - new Date(active.created_at!).getTime()).toBeGreaterThan(86_000_000);
    // Nothing about the person or the rights.
    expect(Object.keys(active).sort()).toEqual(["created_at", "expires_at", "revoked_at", "status"]);

    // An id nobody issued is unknown, and asking about it creates no object.
    const made = objects.size;
    const nobody = crypto.randomUUID();
    for (const id of [nobody, "", "../etc", 42, null]) expect(await gw.status(id as never)).toEqual({ status: "unknown", created_at: null, expires_at: null, revoked_at: null });
    expect(objects.size).toBe(made);
    expect(objects.has(nobody)).toBe(false);

    const db = env.DB as unknown as DatabaseSync;
    const until = (db.prepare(`select expiresAt from mandate where id = ?`).get(root.id) as { expiresAt: string }).expiresAt;
    db.prepare(`update mandate set expiresAt = ? where id = ?`).run(new Date(Date.now() - 1000).toISOString(), root.id);
    expect(await gw.status(root.id)).toMatchObject({ status: "expired" });
    db.prepare(`update mandate set expiresAt = ? where id = ?`).run(until, root.id);
    expect(await gw.status(root.id)).toMatchObject({ status: "active" });

    // A stop that reached the object but not yet the list still counts.
    objects.get(root.id)!.revoke();
    expect(await gw.status(root.id)).toMatchObject({ status: "revoked", revoked_at: null });
    expect((await b.json("/api/auth/mandates/revoke", { id: root.id })).status).toBe(200);
    const stopped = await gw.status(root.id);
    expect(stopped.status).toBe("revoked");
    expect(Date.parse(stopped.revoked_at!)).toBeGreaterThan(Date.now() - 60_000);

    expect(((await (await b.fetch(`/api/auth/mandates/trail?id=${root.id}`)).json()) as unknown[]).length).toBe(0);
  });

  it("knows nothing when mandates are off", async () => {
    expect(await new MandateGateway(ctx as never, makeEnv({ MANDATE: undefined })).status(crypto.randomUUID())).toMatchObject({ status: "unknown" });
  });
});

describe("mandates: the verifier on its own", () => {
  // A stem of our own, to forge what a stolen signing key could produce.
  async function setup({ uv = true, passkey = "ML-DSA-44" as PasskeyAlg, rootAlg = "ML-DSA-65", holder = undefined as JWK | undefined } = {}) {
    const stem = await generateKeyPair(rootAlg, { extractable: true });
    const jwk = { ...(await exportJWK(stem.publicKey)), kid: "k1", alg: rootAlg };
    const jwks: JSONWebKeySet = { keys: [jwk] };
    const agent = await newKey();
    const pk = new Passkey(uv, passkey);
    const now = Math.floor(Date.now() / 1000);
    const core = { iss: ORIGIN, sub: "u1", aud: [DROP], jti: crypto.randomUUID(), iat: now, exp: now + 3600, cnf: { jwk: holder ?? agent.pub }, authorization_details: ROOT_RIGHTS, del_depth: 0, del_max_depth: 1, purpose: "p" };
    const a = pk.assert(await rootChallenge(core));
    const hp = { id: pk.id, jwk: coseToJwk(pk.cose.toString("base64")), ...a.response };
    const signRoot = (payload: object) => new SignJWT(payload as never).setProtectedHeader({ alg: rootAlg, typ: "mandate+jwt", kid: "k1" }).sign(stem.privateKey);
    return { jwks, agent, core, hp, signRoot };
  }
  const url = `${DROP}/api/upload`;

  it("verifies a good root and refuses one stem widened after the passkey signed", async () => {
    const s = await setup();
    const good = { chain: [await s.signRoot({ ...s.core, hp: s.hp })], key: s.agent };
    const v = await verifyMandate(good.chain, await proof(good, "POST", url), { jwks: s.jwks, issuer: ORIGIN, method: "POST", url });
    expect(v.rights).toEqual(ROOT_RIGHTS);
    const widened = { chain: [await s.signRoot({ ...s.core, authorization_details: [{ ...ROOT_RIGHTS[0], actions: ["upload", "list", "delete", "admin"] }], hp: s.hp })], key: s.agent };
    await expect(verifyMandate(widened.chain, await proof(widened, "POST", url), { jwks: s.jwks, issuer: ORIGIN, method: "POST", url })).rejects.toMatchObject({ code: "invalid_human_proof" });
    // Another issuer's key, or a root without its human proof.
    const noHp = { chain: [await s.signRoot(s.core)], key: s.agent };
    await expect(verifyMandate(noHp.chain, await proof(noHp, "POST", url), { jwks: s.jwks, issuer: ORIGIN, method: "POST", url })).rejects.toBeInstanceOf(MandateError);
    const other = await generateKeyPair("ML-DSA-65", { extractable: true });
    await expect(verifyMandate(good.chain, await proof(good, "POST", url), { jwks: { keys: [{ ...(await exportJWK(other.publicKey)), kid: "k1", alg: "ML-DSA-65" }] }, issuer: ORIGIN, method: "POST", url })).rejects.toMatchObject({ code: "invalid_chain" });
    // Too old a proof.
    const later = Math.floor(Date.now() / 1000) + 200;
    await expect(verifyMandate(good.chain, await proof(good, "POST", url), { jwks: s.jwks, issuer: ORIGIN, method: "POST", url, now: later })).rejects.toMatchObject({ code: "invalid_pop" });
  });

  it("refuses a passkey assertion without user verification", async () => {
    const s = await setup({ uv: false });
    const w = { chain: [await s.signRoot({ ...s.core, hp: s.hp })], key: s.agent };
    await expect(verifyMandate(w.chain, await proof(w, "POST", url), { jwks: s.jwks, issuer: ORIGIN, method: "POST", url })).rejects.toMatchObject({ code: "invalid_human_proof", message: "user was not verified" });
  });

  it("takes ML-DSA only: a classical root, passkey, hop or proof is refused although its signature is right", async () => {
    const at = { issuer: ORIGIN, method: "POST", url };
    for (const rootAlg of ["EdDSA", "ES256", "ML-DSA-44"]) {
      const s = await setup({ rootAlg });
      const w = { chain: [await s.signRoot({ ...s.core, hp: s.hp })], key: s.agent };
      await expect(verifyMandate(w.chain, await proof(w, "POST", url), { jwks: s.jwks, ...at })).rejects.toMatchObject({ code: "invalid_chain" });
    }
    const es = await setup({ passkey: "ES256" });
    const signed = { chain: [await es.signRoot({ ...es.core, hp: es.hp })], key: es.agent };
    await expect(verifyMandate(signed.chain, await proof(signed, "POST", url), { jwks: es.jwks, ...at })).rejects.toMatchObject({ code: "invalid_human_proof", message: "unsupported passkey type" });
    // A root handed to an Ed25519 or P-256 key before: neither its proofs nor its hops count any more.
    for (const alg of ["EdDSA", "ES256"]) {
      const old = await generateKeyPair(alg, { extractable: true });
      const s = await setup({ holder: await exportJWK(old.publicKey) });
      const root = await s.signRoot({ ...s.core, hp: s.hp });
      const hash = (t: string) => b64u(createHash("sha256").update(t).digest());
      const pop = (key: Parameters<SignJWT["sign"]>[0], a: string, last: string) => new SignJWT({ htm: "POST", htu: url, ath: hash(last) }).setProtectedHeader({ alg: a, typ: "mandate-pop+jwt" }).setIssuedAt().setJti(crypto.randomUUID()).sign(key);
      await expect(verifyMandate([root], await pop(old.privateKey, alg, root), { jwks: s.jwks, ...at })).rejects.toMatchObject({ code: "invalid_pop" });
      const helper = await newKey();
      const hop = await new SignJWT({ par_hash: hash(root), cnf: { jwk: helper.pub }, authorization_details: ROOT_RIGHTS, del_depth: 1 } as never).setProtectedHeader({ alg, typ: "mandate+jwt" }).setIssuedAt().setExpirationTime("10m").sign(old.privateKey);
      await expect(verifyMandate([root, hop], await pop((await importJWK(helper.priv, "ML-DSA-65")) as CryptoKey, "ML-DSA-65", hop), { jwks: s.jwks, ...at })).rejects.toMatchObject({ code: "invalid_chain" });
    }
  });

  it("canonicalizes like RFC 8785 and checks narrowing", () => {
    expect(canonicalize({ b: 1, a: [true, null, "x"], c: { z: 1.5, y: -0 } })).toBe('{"a":[true,null,"x"],"b":1,"c":{"y":0,"z":1.5}}');
    const r = (o: Partial<Right>): Right => ({ type: "stem_mandate", locations: [DROP], actions: ["upload"], ...o });
    expect(narrower([r({ path_prefix: "a/b/" })], [r({ path_prefix: "a/" })])).toBe(true);
    expect(narrower([r({})], [r({ path_prefix: "a/" })])).toBe(false);
    expect(narrower([r({ max_bytes: 10 })], [r({ max_bytes: 5 })])).toBe(false);
    expect(narrower([r({ locations: ["https://x.test"] })], [r({})])).toBe(false);
    expect(allows([r({ path_prefix: "a/" })], { location: DROP, action: "upload" })).toBe(false);
    expect(allows([r({ path_prefix: "a/" })], { location: DROP, action: "upload", path: "a/1" })).toBe(true);
    expect(parseAuthorization("Mandate a~b~c")).toEqual(["a", "b", "c"]);
    expect(parseAuthorization("Bearer abc")).toBeNull();
  });
});

describe("mandates: ML-DSA passkeys", () => {
  // With webcrypto_modern_algorithms on, Better Auth offers ML-DSA first and Chrome makes an ML-DSA-44 passkey.
  const env = makeEnv();
  const gw = new MandateGateway(ctx as never, env);
  const b = new Browser(env);
  const pq = new Passkey(true, "ML-DSA-44");
  beforeAll(async () => {
    pq.enrol(env, (await signIn(b, "ada@example.com")).id);
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
    resetMlDsaSupport();
  });

  it("maps the three ML-DSA parameter sets from COSE to JWK", () => {
    for (const alg of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
      const k = new Passkey(true, alg);
      const jwk = coseToJwk(k.cose.toString("base64"));
      expect(jwk).toEqual({ kty: "AKP", alg, pub: (createPublicKey(k.key).export({ format: "jwk" }) as { pub: string }).pub });
    }
    // An RSA key is taken only with RS256 (-257): {1: 3 (RSA), 3: -37 (PS256), -1: n, -2: e} is not.
    const ps256 = Buffer.concat([Buffer.from([0xa4, 0x01, 0x03, 0x03]), cborNeg(-37), Buffer.from([0x20]), cborBytes(randomBytes(256)), Buffer.from([0x21, 0x43, 0x01, 0x00, 0x01])]);
    expect(() => coseToJwk(ps256.toString("base64"))).toThrow(UnsupportedPasskey);
  });

  it("signs a mandate with an ML-DSA-44 passkey, and apps accept it", async () => {
    const root = await approvedMandate(env, b, pq);
    const hp = decodeJwt(root.chain[0]).hp as { jwk: JWK };
    expect(hp.jwk).toMatchObject({ kty: "AKP", alg: "ML-DSA-44" });
    const url = `${DROP}/api/upload`;
    // A minute on: the gateway's JWKS cache, filled by the describes above with another stem's keys, has run out.
    vi.useFakeTimers({ now: Date.now() + 61_000, toFake: ["Date"] });
    const h = await headers(root, "POST", url);
    expect(await gw.authorize({ chain: parseAuthorization(h.authorization)!, pop: h["mandate-pop"], method: "POST", url, action: "upload", path: "screens/a.png", bytes: 1 })).toMatchObject({ allowed: true, mandate: root.id });
  });

  it("refuses a tampered ML-DSA signature, and fails closed where the runtime has no ML-DSA", async () => {
    const challenge = b64u(randomBytes(32));
    const a = pq.assert(challenge);
    const hp = { id: pq.id, jwk: coseToJwk(pq.cose.toString("base64")), ...a.response };
    await expect(verifyHumanProof(hp, challenge, ORIGIN, RP)).resolves.toBeUndefined();
    const sig = Buffer.from(a.response.signature, "base64url");
    sig[100] ^= 1;
    await expect(verifyHumanProof({ ...hp, signature: b64u(sig) }, challenge, ORIGIN, RP)).rejects.toMatchObject({ code: "invalid_human_proof", message: "the passkey signature is wrong" });
    const importKey = crypto.subtle.importKey.bind(crypto.subtle);
    vi.spyOn(crypto.subtle, "importKey").mockImplementation(((...args: Parameters<SubtleCrypto["importKey"]>) =>
      String((args[2] as { name?: string }).name ?? args[2]).startsWith("ML-DSA") ? Promise.reject(new DOMException("Unrecognized algorithm name", "NotSupportedError")) : importKey(...args)) as never);
    await expect(verifyHumanProof(hp, challenge, ORIGIN, RP)).rejects.toMatchObject({ code: "unsupported_passkey" });
  });

  it("answers 400 with a sentence the page shows for a passkey type it can't use", async () => {
    const c = new Browser(env);
    const user = await signIn(c, "bob@example.com");
    const ed448 = new Passkey(true, "Ed448");
    ed448.enrol(env, user.id);
    const agent = await newKey();
    const ask = async () => ((await (await agentPost(env, "/api/auth/mandates/request", { request: await requestJwt(agent, { authorization_details: ROOT_RIGHTS, purpose: "x" }) })).json()) as { request_id: string }).request_id;
    const id = await ask();
    const only = await c.json("/api/auth/mandates/prepare", { request_id: id });
    expect(only.status).toBe(400);
    expect(((await only.json()) as { code: string }).code).toBe("UNSUPPORTED_PASSKEY");
    // P-256 is as unusable here, whatever PQ_PASSKEYS_ONLY says about signing in with it.
    const es = new Passkey(true, "ES256");
    es.enrol(env, user.id);
    expect((await c.json("/api/auth/mandates/prepare", { request_id: id })).status).toBe(400);
    // With a usable passkey next to them, only that one is offered, and signing with another is a 400, not a 500.
    const usable = new Passkey();
    usable.enrol(env, user.id);
    const prep = await c.json("/api/auth/mandates/prepare", { request_id: id });
    const p = (await prep.json()) as { publicKey: { challenge: string; allowCredentials: { id: string }[] } };
    expect(p.publicKey.allowCredentials.map((x) => x.id)).toEqual([usable.id]);
    for (const other of [ed448, es]) {
      const r = await c.json("/api/auth/mandates/approve", { request_id: id, response: other.assert(p.publicKey.challenge) });
      expect(r.status).toBe(400);
      expect(await r.json()).toMatchObject({ code: "UNSUPPORTED_PASSKEY", message: "This passkey can't sign mandates. Use a post-quantum (ML-DSA) passkey." });
    }
  });

  it("refuses ML-DSA passkeys in prepare and the gateway where the runtime has no ML-DSA-44", async () => {
    const root = await approvedMandate(env, b, pq); // signed while the runtime had it
    const c = new Browser(env);
    new Passkey(true, "ML-DSA-44").enrol(env, (await signIn(c, "carol@example.com")).id);
    const agent = await newKey();
    const id = ((await (await agentPost(env, "/api/auth/mandates/request", { request: await requestJwt(agent, { authorization_details: ROOT_RIGHTS, purpose: "x" }) })).json()) as { request_id: string }).request_id;
    // Only the passkey's parameter set goes away: in the ML-DSA-65 run the root's own signature stays verifiable.
    resetMlDsaSupport();
    const importKey = crypto.subtle.importKey.bind(crypto.subtle);
    vi.spyOn(crypto.subtle, "importKey").mockImplementation(((...args: Parameters<SubtleCrypto["importKey"]>) =>
      (args[2] as { name?: string }).name === "ML-DSA-44" ? Promise.reject(new DOMException("Unrecognized algorithm name", "NotSupportedError")) : importKey(...args)) as never);
    const prep = await c.json("/api/auth/mandates/prepare", { request_id: id });
    expect(prep.status).toBe(400);
    expect(((await prep.json()) as { code: string }).code).toBe("UNSUPPORTED_PASSKEY");
    // Two minutes on: the gateway's JWKS cache holds this stem's keys or none.
    vi.useFakeTimers({ now: Date.now() + 122_000, toFake: ["Date"] });
    const url = `${DROP}/api/upload`;
    const h = await headers(root, "POST", url);
    expect(await gw.authorize({ chain: parseAuthorization(h.authorization)!, pop: h["mandate-pop"], method: "POST", url, action: "upload", path: "screens/a.png", bytes: 1 })).toMatchObject({ allowed: false, reason: "unsupported_passkey" });
  });
});

// Root plus MAX_DEPTH hops, every hop carrying the root's full rights: the largest chain stem issues. The whole chain travels in
// the Authorization header, the proof in Mandate-PoP. Sizes are in docs/mandates.md. This describe has its own stem (request limits).
describe("mandates: size of a full chain", () => {
  const env = makeEnv();
  const b = new Browser(env);
  const pk = new Passkey();

  it("measures the root alone, one hop and four hops, all of them far below the 128 KB of headers Workers take", async () => {
    pk.enrol(env, (await signIn(b, "ada@example.com")).id);
    const url = `${DROP}/api/upload`;
    const n = (t: string) => Buffer.byteLength(t);
    const sizes = (h: { authorization: string; "mandate-pop": string }) => ({ authorization: n(h.authorization), pop: n(h["mandate-pop"]), headers: n(h.authorization) + n(h["mandate-pop"]) });
    const measure = async (rights: Right[], alg: string) => {
      const root = await assignedMandate(env, b, pk, { authorization_details: rights, del_max_depth: MAX_DEPTH }, alg);
      let wallet = { chain: [...root.chain], key: root.key };
      const rootAlone = sizes(await headers(wallet, "POST", url));
      let rootPlusOneHop = rootAlone;
      for (let i = 0; i < MAX_DEPTH; i++) {
        const next = await newKey(alg);
        wallet = { chain: [...wallet.chain, await derive(wallet, { holder: next.pub, rights, ttl: 600 })], key: next };
        if (i === 0) rootPlusOneHop = sizes(await headers(wallet, "POST", url));
      }
      const h = await headers(wallet, "POST", url);
      // Straight to the verifier with this stem's JWKS: the gateway caches one JWKS per isolate, shared with the describes above.
      const jwks = (await (await b.fetch("/api/auth/jwks")).json()) as JSONWebKeySet;
      expect((await verifyMandate(parseAuthorization(h.authorization)!, h["mandate-pop"], { jwks, issuer: ORIGIN, method: "POST", url })).depth).toBe(MAX_DEPTH);
      return { root: n(root.chain[0]), hop: n(wallet.chain[1]), rootAlone, rootPlusOneHop, rootPlusFourHops: sizes(h) };
    };
    const many: Right[] = Array.from({ length: 16 }, (_, i) => ({ type: "stem_mandate", locations: [DROP], actions: ["upload", "list", "delete"], path_prefix: `screens/project-${i}/`, max_bytes: 50_000_000 }));
    const result = {
      alg: process.env.STEM_TEST_SIGNING_ALG || "ML-DSA-65", passkey: pk.alg,
      agent44: await measure(ROOT_RIGHTS, "ML-DSA-44"), agent65: await measure(ROOT_RIGHTS, "ML-DSA-65"), agent87: await measure(ROOT_RIGHTS, "ML-DSA-87"),
      agent65SixteenRights: await measure(many, "ML-DSA-65"),
    };
    console.log("[mandate chain sizes]", JSON.stringify(result));
    for (const m of [result.agent44, result.agent65, result.agent87, result.agent65SixteenRights]) expect(m.rootPlusFourHops.headers).toBeLessThan(128 * 1024);
  });
});

describe("mandates: first call after a switch of the signer", () => {
  it("signs the root with ML-DSA-87 although an ML-DSA-65 key is the only live one", async () => {
    const env = makeEnv({ SIGNING_ALG: "ML-DSA-65" });
    const b = new Browser(env);
    const pk = new Passkey();
    pk.enrol(env, (await signIn(b, "ada@example.com")).id);
    await b.fetch("/api/auth/jwks"); // the ML-DSA-65 key exists
    const switched = { ...env, SIGNING_ALG: "ML-DSA-87" };
    const sb = new Browser(switched);
    sb.cookies = b.cookies;
    const root = await approvedMandate(switched, sb, pk);
    expect(decodeProtectedHeader(root.chain[0]).alg).toBe("ML-DSA-87");
  });
});

// Last: its gateway calls fill the isolate's JWKS cache with this stem's keys.
describe("mandates: the person writes it, the agent asks for it by ID", () => {
  const env = makeEnv();
  const gw = new MandateGateway(ctx as never, env);
  const b = new Browser(env);
  const pk = new Passkey();
  let user: { id: string };
  beforeAll(async () => {
    user = await signIn(b, "ada@example.com");
    pk.enrol(env, user.id);
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  for (const alg of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]) {
    it(`hands the mandate to one ${alg} key: create, device request, confirm, token, authorize`, async () => {
      const id = await createDraft(b, { budget: { calls: 10 } });
      expect((await draftOf(b, id)).state).toBe("open");
      const ask = await assignMandate(ORIGIN, id, { alg, fetch: agentFetch(env), sleep: noSleep });
      expect(ask).toMatchObject({ verification_uri: `${ORIGIN}/mandates/confirm`, verification_uri_complete: `${ORIGIN}/mandates/confirm?user_code=${ask.user_code}`, expires_in: 600, interval: 5 });
      expect(ask.device_code).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(ask.key_words.split(" ")).toHaveLength(4);
      // Before the person answers, the poll says so.
      expect((await poll(env, ask.device_code, ask.key)).body.error).toBe("authorization_pending");

      // The person sees who asks next to their own terms; nobody else sees anything.
      const d = await draftOf(b, id);
      expect(d.asking).toMatchObject({ user_code: ask.user_code, alg, country: "DE" });
      const page = await b.fetch(`/mandates/confirm?user_code=${ask.user_code.toLowerCase().replace("-", "")}`);
      expect(page.status).toBe(200);
      const html = await page.text();
      for (const w of ask.key_words.split(" ")) expect(html).toContain(w);
      expect(html).toContain("Screenshot bot");
      expect(html).toContain("My agent shows these four words");
      expect(html).not.toContain("198.51.");

      expect((await confirmRequest(b, pk, d.asking!.request_id)).status).toBe(200);
      const wallet = await ask.wait();
      expect(wallet.mandate_id).toBe(id);
      const root = decodeJwt(wallet.chain[0]);
      expect(root).toMatchObject({ jti: id, sub: user.id, authorization_details: ROOT_RIGHTS, budget: { calls: 10 }, del_max_depth: 2 });
      expect(root.cnf).toEqual({ jwk: ask.key.pub });
      expect(root.exp! - root.iat!).toBe(3600);

      // The token response is the root, typed Mandate, and the same key may fetch it again.
      const again = await poll(env, ask.device_code, ask.key);
      expect(again.status).toBe(200);
      expect(again.body).toMatchObject({ access_token: wallet.chain[0], token_type: "Mandate", mandate_id: id, authorization_details: ROOT_RIGHTS });
      expect(again.body.refresh_token).toBeUndefined();

      // The agent acts, and a helper with a key of the same kind acts below it.
      const url = `${DROP}/api/upload`;
      vi.useFakeTimers({ now: Date.now() + 300_000, toFake: ["Date"] }); // the gateway's JWKS cache holds the stems of the describes above
      const h = await headers(wallet, "POST", url);
      expect(await gw.authorize({ chain: parseAuthorization(h.authorization)!, pop: h["mandate-pop"], method: "POST", url, action: "upload", path: "screens/a.png", bytes: 1 })).toMatchObject({ allowed: true, mandate: id, depth: 0 });
      const helper = await newKey(alg);
      const sub = { chain: [...wallet.chain, await derive(wallet, { holder: helper.pub, rights: [{ ...ROOT_RIGHTS[0], actions: ["upload"] }] })], key: helper };
      expect(decodeProtectedHeader(sub.chain[1]).alg).toBe(alg);
      const hs = await headers(sub, "POST", url);
      expect(decodeProtectedHeader(hs["mandate-pop"]).alg).toBe(alg);
      expect(await gw.authorize({ chain: parseAuthorization(hs.authorization)!, pop: hs["mandate-pop"], method: "POST", url, action: "upload", path: "screens/b.png", bytes: 1 })).toMatchObject({ allowed: true, mandate: id, depth: 1 });
      vi.useRealTimers();

      // The person's views.
      expect(await draftOf(b, id)).toMatchObject({ state: "assigned", mandate_id: id });
      const detail = (await (await b.fetch(`/api/auth/mandates/detail?id=${id}`)).json()) as Record<string, unknown>;
      expect(detail).toMatchObject({ kind: "mandate", id, name: "Screenshot bot", state: "active", budget: { calls: 10 }, agent: { thumbprint: d.asking!.thumbprint, words: d.asking!.words, alg, country: "DE" }, passkey: { alg: "ML-DSA-44" } });
      const list = (await (await b.fetch("/api/auth/mandates/list")).json()) as { id: string; kind: string; state: string; algs: unknown }[];
      expect(list.find((m) => m.id === id)).toMatchObject({ kind: "mandate", state: "active", algs: { agent: alg, passkey: "ML-DSA-44" } });
      // Nothing went into the OAuth token tables.
      const db = env.DB as unknown as DatabaseSync;
      expect((db.prepare(`select count(*) as n from "oauthAccessToken"`).get() as { n: number }).n).toBe(0);
    });
  }

  it("gives nothing to another key polling with the device code", async () => {
    const id = await createDraft(b);
    const ask = await assignMandate(ORIGIN, id, { alg: "ML-DSA-65", fetch: agentFetch(env), sleep: noSleep });
    const thief = await newKey();
    expect(await poll(env, ask.device_code, thief)).toMatchObject({ status: 400, body: { error: "invalid_dpop_proof" } });
    expect((await confirmRequest(b, pk, (await draftOf(b, id)).asking!.request_id)).status).toBe(200);
    const stolen = await poll(env, ask.device_code, thief);
    expect(stolen).toMatchObject({ status: 400, body: { error: "invalid_dpop_proof" } });
    expect(stolen.body.access_token).toBeUndefined();
    expect((await poll(env, ask.device_code, ask.key)).status).toBe(200);
    // An unknown device code and a missing proof.
    expect((await poll(env, "x".repeat(43), ask.key)).body.error).toBe("invalid_grant");
    const url = `${ORIGIN}/api/auth/oauth2/token`;
    const bare = await agentFetch(env)(url, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: DEVICE_GRANT, device_code: ask.device_code, client_id: "stem-agent" }).toString() });
    expect(((await bare.json()) as { error: string }).error).toBe("invalid_dpop_proof");
  });

  it("holds one pending request per mandate: another key is refused, the same key replaces its own", async () => {
    const id = await createDraft(b);
    const first = await assignMandate(ORIGIN, id, { alg: "ML-DSA-65", fetch: agentFetch(env), sleep: noSleep });
    await expect(assignMandate(ORIGIN, id, { alg: "ML-DSA-65", fetch: agentFetch(env), sleep: noSleep })).rejects.toMatchObject({ code: "MANDATE_BUSY" });
    // The same key again: a new code, and the first one stops working.
    const second = await assignMandate(ORIGIN, id, { key: first.key, fetch: agentFetch(env), sleep: noSleep });
    expect(second.device_code).not.toBe(first.device_code);
    expect((await poll(env, first.device_code, first.key)).body.error).toBe("expired_token");
    // Polling faster than the interval costs a slow_down.
    expect((await poll(env, second.device_code, first.key)).body.error).toBe("authorization_pending");
    expect((await poll(env, second.device_code, first.key)).body.error).toBe("slow_down");
    // Two other keys at once: still nobody else gets in.
    const both = await Promise.allSettled([0, 1].map(() => assignMandate(ORIGIN, id, { alg: "ML-DSA-65", fetch: agentFetch(env), sleep: noSleep })));
    expect(both.map((r) => r.status)).toEqual(["rejected", "rejected"]);
    // "Not my agent" frees the slot and tells the agent.
    expect((await b.json("/api/auth/mandates/deny", { request_id: (await draftOf(b, id)).asking!.request_id })).status).toBe(200);
    expect((await poll(env, second.device_code, first.key)).body.error).toBe("access_denied");
    expect((await draftOf(b, id)).state).toBe("open");
    const other = await assignMandate(ORIGIN, id, { alg: "ML-DSA-65", fetch: agentFetch(env), sleep: noSleep });
    expect(other.user_code).toMatch(/^[A-Z]{4}-[A-Z]{4}$/);
  });

  it("two keys asking at the same moment: one gets a code, the other MANDATE_BUSY", async () => {
    const id = await createDraft(b);
    const both = await Promise.allSettled([0, 1].map(() => assignMandate(ORIGIN, id, { alg: "ML-DSA-65", fetch: agentFetch(env), sleep: noSleep })));
    expect(both.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    expect(both.find((r) => r.status === "rejected")).toMatchObject({ reason: { code: "MANDATE_BUSY" } });
  });

  it("two approvals at once give one root", async () => {
    const id = await createDraft(b);
    const ask = await assignMandate(ORIGIN, id, { alg: "ML-DSA-65", fetch: agentFetch(env), sleep: noSleep });
    const requestId = (await draftOf(b, id)).asking!.request_id;
    const prep = (await (await b.json("/api/auth/mandates/prepare", { request_id: requestId })).json()) as { publicKey: { challenge: string } };
    const objects = (env.MANDATE as unknown as { objects: Map<string, MandateState> }).objects;
    const open = vi.spyOn(MandateState.prototype, "open");
    const [x, y] = await Promise.all([0, 1].map(() => b.json("/api/auth/mandates/approve", { request_id: requestId, response: pk.assert(prep.publicKey.challenge) })));
    expect([x.status, y.status].sort()).toEqual([200, 409]);
    expect(((await (x.status === 409 ? x : y).json()) as { code: string }).code).toBe("ALREADY_ASSIGNED");
    expect(open.mock.calls.length).toBe(1);
    expect(objects.has(id)).toBe(true);
    const db = env.DB as unknown as DatabaseSync;
    expect((db.prepare(`select count(*) as n from "mandate" where "id" = ?`).get(id) as { n: number }).n).toBe(1);
    expect((await ask.wait()).mandate_id).toBe(id);
    // Assigned is assigned: no further flow.
    await expect(assignMandate(ORIGIN, id, { alg: "ML-DSA-65", fetch: agentFetch(env), sleep: noSleep })).rejects.toMatchObject({ code: "MANDATE_ASSIGNED" });
  });

  it("never hands a written mandate out through the old collect endpoint, by request id alone", async () => {
    // The create endpoint allows 20 a minute per address, and this file's tests share one: start a new minute.
    vi.useFakeTimers({ now: Date.now() + 120_000, toFake: ["Date"] });
    const id = await createDraft(b);
    const ask = await assignMandate(ORIGIN, id, { alg: "ML-DSA-65", fetch: agentFetch(env), sleep: noSleep });
    const requestId = (await draftOf(b, id)).asking!.request_id;
    const collect = async () => (await (await agentPost(env, "/api/auth/mandates/collect", { request_id: requestId })).json()) as Record<string, unknown>;
    // Waiting, and approved: the answer is the same, and it carries no root.
    expect(await collect()).toEqual({ status: "expired" });
    expect((await confirmRequest(b, pk, requestId)).status).toBe(200);
    expect(await collect()).toEqual({ status: "expired" });
    // The agent that holds the key still gets it through the device grant.
    expect((await ask.wait()).mandate_id).toBe(id);
    // The agent-first flow collects as before.
    const old = await approvedMandate(env, b, pk);
    expect(old.chain[0]).toBeTruthy();
  });

  it("puts the person's mandates in 'Download my data', written and handed over, without tokens or keys", async () => {
    vi.useFakeTimers({ now: Date.now() + 240_000, toFake: ["Date"] }); // a new minute for the create limit
    const c = new Browser(env);
    const u = await signIn(c, "export@example.com");
    const cpk = new Passkey();
    cpk.enrol(env, u.id);
    const w = await assignedMandate(env, c, cpk, { budget: { calls: 5 } });
    const waiting = await createDraft(c, {}, "Night run");
    const text = await (await c.fetch("/api/auth/stem/export")).text();
    const data = JSON.parse(text) as { mandates: Record<string, unknown>[]; mandates_not_handed_over: Record<string, unknown>[] };
    expect(data.mandates).toHaveLength(1);
    expect(data.mandates[0]).toMatchObject({
      id: w.id, name: "Screenshot bot", purpose: "Publish tonight's screenshots", state: "active", rights: ROOT_RIGHTS, budget: { calls: 5 },
      agent_key_alg: "ML-DSA-65", assigned_from_country: "DE", agent_key_thumbprint: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
    });
    expect(data.mandates_not_handed_over).toHaveLength(1);
    expect(data.mandates_not_handed_over[0]).toMatchObject({ id: waiting, name: "Night run", state: "open", lifetime_seconds: 3600, helper_levels: 2 });
    // Nothing that works as a credential: no root token, no private key, no public key of the agent.
    expect(text).not.toContain(w.chain[0]);
    expect(text).not.toContain((w.key.priv as { priv: string }).priv);
    expect(text).not.toContain('"jwk"');
    // Another person's export holds none of it.
    const other = JSON.parse(await (await b.fetch("/api/auth/stem/export")).text()) as { mandates: { id: string }[] };
    expect(other.mandates.some((m) => m.id === w.id)).toBe(false);
    // Stopped: the export says so.
    expect((await c.json("/api/auth/mandates/revoke", { id: w.id })).status).toBe(200);
    const after = JSON.parse(await (await c.fetch("/api/auth/stem/export")).text()) as { mandates: { state: string; stopped_at: string | null }[] };
    expect(after.mandates[0]).toMatchObject({ state: "revoked", stopped_at: expect.any(String) });
  });

  it("a failure while handing over is not 'already assigned': nothing is taken, and confirming again works", async () => {
    const id = await createDraft(b);
    const ask = await assignMandate(ORIGIN, id, { alg: "ML-DSA-65", fetch: agentFetch(env), sleep: noSleep });
    const requestId = (await draftOf(b, id)).asking!.request_id;
    const db = env.DB as unknown as DatabaseSync;
    const rows = () => (db.prepare(`select count(*) as n from "mandate" where "id" = ?`).get(id) as { n: number }).n;
    const status = () => (db.prepare(`select "status" from "mandateDraft" where "id" = ?`).get(id) as { status: string }).status;
    vi.spyOn(console, "error").mockImplementation(() => {});

    // The database fails when the mandate row is written.
    db.exec(`create trigger fail_mandate before insert on "mandate" begin select raise(abort, 'disk I/O error'); end`);
    const dbDown = await confirmRequest(b, pk, requestId);
    db.exec(`drop trigger fail_mandate`);
    expect(dbDown.status).toBe(503);
    expect(((await dbDown.json()) as { code: string }).code).toBe("TRY_AGAIN");
    expect(status()).toBe("open");
    expect(rows()).toBe(0);

    // The object fails to open: the row it wrote goes again, and the mandate is open.
    const open = vi.spyOn(MandateState.prototype, "open").mockImplementationOnce(() => { throw new Error("object unavailable"); });
    const objectDown = await confirmRequest(b, pk, requestId);
    expect(objectDown.status).toBe(503);
    expect(((await objectDown.json()) as { code: string }).code).toBe("TRY_AGAIN");
    expect(status()).toBe("open");
    expect(rows()).toBe(0);
    expect(open).toHaveBeenCalledTimes(1);
    expect((await draftOf(b, id)).state).toBe("asking");

    // Nothing was burned: the same request, confirmed again, hands the mandate over.
    expect((await confirmRequest(b, pk, requestId)).status).toBe(200);
    expect((await ask.wait()).mandate_id).toBe(id);
    expect(rows()).toBe(1);
    expect(status()).toBe("assigned");
  });

  it("hands the root out once: a poll within a minute gets it again, a later one is expired", async () => {
    const id = await createDraft(b);
    const ask = await assignMandate(ORIGIN, id, { alg: "ML-DSA-65", fetch: agentFetch(env), sleep: noSleep });
    expect((await confirmRequest(b, pk, (await draftOf(b, id)).asking!.request_id)).status).toBe(200);
    const first = await poll(env, ask.device_code, ask.key);
    expect(first.status).toBe(200);
    // The answer was lost on the way: the same key asks again at once and gets the same root.
    const retry = await poll(env, ask.device_code, ask.key);
    expect(retry.status).toBe(200);
    expect(retry.body.access_token).toBe(first.body.access_token);
    // After a minute the code is spent, for the right key as well.
    vi.useFakeTimers({ now: Date.now() + 61_000, toFake: ["Date"] });
    expect(await poll(env, ask.device_code, ask.key)).toMatchObject({ status: 400, body: { error: "expired_token" } });
    expect(await poll(env, ask.device_code, ask.key)).toMatchObject({ status: 400, body: { error: "expired_token" } });
    // The mandate itself stays assigned.
    expect((await draftOf(b, id)).state).toBe("assigned");
  });

  it("keeps the country out of the audit row for an ask: the owner sees it, operators do not need it", async () => {
    vi.useFakeTimers({ now: Date.now() + 360_000, toFake: ["Date"] }); // a new minute for the create limit
    const id = await createDraft(b);
    await assignMandate(ORIGIN, id, { alg: "ML-DSA-65", fetch: agentFetch(env), sleep: noSleep });
    const db = env.DB as unknown as DatabaseSync;
    const row = db.prepare(`select "detail" from "auditLog" where "action" = 'mandate.ask' and "targetId" = ?`).get(id) as { detail: string };
    expect(JSON.parse(row.detail)).toEqual({ thumbprint: expect.any(String), alg: "ML-DSA-65" });
    // The owner still sees it on the request.
    expect((await draftOf(b, id)).asking).toMatchObject({ country: "DE" });
  });

  it("answers 404 to everyone but the mandate's owner", async () => {
    const id = await createDraft(b);
    const ask = await assignMandate(ORIGIN, id, { alg: "ML-DSA-65", fetch: agentFetch(env), sleep: noSleep });
    const requestId = (await draftOf(b, id)).asking!.request_id;
    const eve = new Browser(env);
    const evePk = new Passkey();
    evePk.enrol(env, (await signIn(eve, "eve@example.com")).id);
    expect((await eve.fetch(`/api/auth/mandates/draft?id=${id}`)).status).toBe(404);
    expect((await eve.fetch(`/api/auth/mandates/detail?id=${id}`)).status).toBe(404);
    expect((await eve.json("/api/auth/mandates/discard", { id })).status).toBe(404);
    expect((await eve.fetch(`/mandates/confirm?user_code=${ask.user_code}`)).status).toBe(404);
    expect((await eve.fetch(`/mandates/confirm?request=${requestId}`)).status).toBe(404);
    expect((await eve.json("/api/auth/mandates/prepare", { request_id: requestId })).status).toBe(404);
    expect((await eve.json("/api/auth/mandates/approve", { request_id: requestId, response: evePk.assert(b64u(randomBytes(32))) })).status).toBe(404);
    expect((await eve.json("/api/auth/mandates/deny", { request_id: requestId })).status).toBe(404);
    expect(((await (await eve.fetch("/api/auth/mandates/list")).json()) as unknown[]).length).toBe(0);
    // Still waiting for the owner.
    expect((await draftOf(b, id)).state).toBe("asking");
  });

  it("refuses new flows for discarded, lapsed, locked and unknown mandates, and validates what the agent sends", async () => {
    const flow = (id: string, o: { alg?: string; key?: unknown } = { alg: "ML-DSA-65" }) => assignMandate(ORIGIN, id, { ...o, fetch: agentFetch(env), sleep: noSleep });
    // Discarded: the pending request dies with it.
    const gone = await createDraft(b);
    const ask = await flow(gone);
    expect((await b.json("/api/auth/mandates/discard", { id: gone })).status).toBe(200);
    expect((await poll(env, ask.device_code, ask.key)).body.error).toBe("access_denied");
    await expect(flow(gone)).rejects.toMatchObject({ code: "MANDATE_ENDED" });
    expect((await draftOf(b, gone)).state).toBe("discarded");
    // Past its 24 hours, before and after the daily cleanup marked it.
    const old = await createDraft(b);
    const db = env.DB as unknown as DatabaseSync;
    db.prepare(`update "mandateDraft" set "assignBy" = ? where "id" = ?`).run(new Date(Date.now() - 1000).toISOString(), old);
    await expect(flow(old)).rejects.toMatchObject({ code: "MANDATE_ENDED" });
    expect((await draftOf(b, old)).state).toBe("lapsed");
    const auth = (await import("../src/auth")).createAuth(env);
    expect(await cleanupMandates(env, (await auth.$context).adapter as never)).toMatchObject({ mandatesLapsed: 1 });
    expect((db.prepare(`select "status" from "mandateDraft" where "id" = ?`).get(old) as { status: string }).status).toBe("lapsed");
    await cleanupMandates(env, (await auth.$context).adapter as never, Date.now() + 8 * 86_400_000);
    for (const gone2 of [gone, old]) expect(db.prepare(`select "id" from "mandateDraft" where "id" = ?`).get(gone2)).toBeUndefined();
    // Ten flows without a confirmation close it.
    const busy = await createDraft(b);
    const key = await newKey();
    for (let i = 0; i < 10; i++) await flow(busy, { key });
    await expect(flow(busy, { key })).rejects.toMatchObject({ code: "MANDATE_LOCKED" });
    expect((await draftOf(b, busy)).state).toBe("locked");
    // An unknown ID, a malformed one, terms from the agent, another client, a forged proof.
    await expect(flow(crypto.randomUUID())).rejects.toMatchObject({ code: "MANDATE_UNKNOWN" });
    await expect(flow("not-an-id")).rejects.toMatchObject({ code: "MANDATE_UNKNOWN" });
    const live = await createDraft(b);
    const send = async (body: Record<string, string>, proofOf: string | null) => {
      const url = `${ORIGIN}/api/auth/mandates/device`;
      const r = await agentFetch(env)(url, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", ...(proofOf ? { dpop: proofOf } : {}) }, body: new URLSearchParams(body).toString() });
      return { status: r.status, body: (await r.json()) as Record<string, unknown> };
    };
    const url = `${ORIGIN}/api/auth/mandates/device`;
    const k = await newKey();
    const details = (e: object) => JSON.stringify([{ type: "stem_mandate", identifier: live, ...e }]);
    expect((await send({ client_id: "stem-agent", authorization_details: details({ actions: ["delete"] }) }, await dpop(k, "POST", url))).body).toMatchObject({ error: "invalid_authorization_details", stem_code: "MANDATE_UNKNOWN" });
    expect((await send({ client_id: "other", authorization_details: details({}) }, await dpop(k, "POST", url))).body).toMatchObject({ error: "invalid_client" });
    expect((await send({ client_id: "stem-agent", authorization_details: details({}) }, null)).body).toMatchObject({ error: "invalid_dpop_proof" });
    const forged = (await dpop(k, "POST", url)).replace(/\.[^.]+$/, ".AAAA");
    expect((await send({ client_id: "stem-agent", authorization_details: details({}) }, forged)).body).toMatchObject({ error: "invalid_dpop_proof" });
    expect((await send({ client_id: "stem-agent", authorization_details: details({}) }, await dpop(k, "POST", `${ORIGIN}/api/auth/oauth2/token`))).body).toMatchObject({ error: "invalid_dpop_proof" });
    // A proof works once.
    const once = await dpop(k, "POST", url);
    expect((await send({ client_id: "stem-agent", authorization_details: details({}) }, once)).status).toBe(200);
    expect((await send({ client_id: "stem-agent", authorization_details: details({}) }, once)).body).toMatchObject({ error: "invalid_dpop_proof" });
    // None of the refused attempts used one of the mandate's flows.
    expect((await draftOf(b, live)).flows_left).toBe(9);
  });

  it("checks the terms when the person writes them, and lists mandates no agent has yet", async () => {
    const bad = await b.json("/api/auth/mandates/create", { name: "x", terms: { authorization_details: [{ ...ROOT_RIGHTS[0], actions: ["admin"] }], purpose: "x" } });
    expect(bad.status).toBe(400);
    expect(((await bad.json()) as { code: string }).code).toBe("UNKNOWN_ACTION");
    expect(((await (await b.json("/api/auth/mandates/create", { name: "", terms: { authorization_details: ROOT_RIGHTS, purpose: "x" } })).json()) as { code: string }).code).toBe("NAME_REQUIRED");
    const id = await createDraft(b, {}, "Night run");
    const list = (await (await b.fetch("/api/auth/mandates/list")).json()) as { id: string; kind: string; state: string; name: string; rights: { apps: string[] }[] }[];
    expect(list.find((m) => m.id === id)).toMatchObject({ kind: "draft", state: "open", name: "Night run", rights: [{ apps: ["drop"] }] });
    // Signed out: no.
    expect((await new Browser(env).json("/api/auth/mandates/create", { name: "x", terms: {} })).status).toBe(401);
  });

  it("advertises the device endpoint and the grant in discovery", async () => {
    const meta = (await (await b.fetch("/.well-known/oauth-authorization-server")).json()) as Record<string, unknown>;
    expect(meta.device_authorization_endpoint).toBe(`${ORIGIN}/api/auth/mandates/device`);
    expect(meta.authorization_details_types_supported).toEqual(["stem_mandate"]);
    expect(meta.grant_types_supported).toContain(DEVICE_GRANT);
  });

  it("fails closed on a runtime without ML-DSA: the device request and the verifier refuse such keys", async () => {
    const id = await createDraft(b);
    // An algorithm only the agent uses: not the passkey's and not the one stem signs with in this run.
    const alg = process.env.STEM_TEST_SIGNING_ALG === "ML-DSA-87" ? "ML-DSA-65" : "ML-DSA-87";
    const ask = await assignMandate(ORIGIN, id, { alg, fetch: agentFetch(env), sleep: noSleep });
    expect((await confirmRequest(b, pk, (await draftOf(b, id)).asking!.request_id)).status).toBe(200);
    const wallet = await ask.wait();
    // Everything the agent signs is made first: the agent's own runtime may still have ML-DSA.
    const deviceUrl = `${ORIGIN}/api/auth/mandates/device`;
    const later = await createDraft(b);
    const proofLater = await dpop(ask.key, "POST", deviceUrl);
    const url = `${DROP}/api/upload`;
    const h = await headers(wallet, "POST", url);
    const jwks = (await (await b.fetch("/api/auth/jwks")).json()) as JSONWebKeySet;
    const importKey = crypto.subtle.importKey.bind(crypto.subtle);
    vi.spyOn(crypto.subtle, "importKey").mockImplementation(((...args: Parameters<SubtleCrypto["importKey"]>) =>
      (args[2] as { name?: string }).name === alg ? Promise.reject(new DOMException("Unrecognized algorithm name", "NotSupportedError")) : importKey(...args)) as never);
    const refused = await agentFetch(env)(deviceUrl, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", dpop: proofLater },
      body: new URLSearchParams({ client_id: "stem-agent", authorization_details: JSON.stringify([{ type: "stem_mandate", identifier: later }]) }).toString(),
    });
    expect(refused.status).toBe(400);
    expect(((await refused.json()) as { error: string }).error).toBe("invalid_dpop_proof");
    await expect(verifyMandate(parseAuthorization(h.authorization)!, h["mandate-pop"], { jwks, issuer: ORIGIN, method: "POST", url })).rejects.toMatchObject({ code: "invalid_pop" });
  });

  it("stops the person's mandates in their objects when the account is deleted", async () => {
    const c = new Browser(env);
    const u = await signIn(c, "leaving@example.com");
    const cpk = new Passkey();
    cpk.enrol(env, u.id);
    const w = await assignedMandate(env, c, cpk);
    await deletePerson(env, createAuth(env), u.id);
    const objects = (env.MANDATE as unknown as { objects: Map<string, MandateState> }).objects;
    expect(objects.get(w.id)!.status().status).toBe("revoked");
  });
});
