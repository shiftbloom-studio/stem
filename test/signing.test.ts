// SIGNING_ALG: ML-DSA-65 signed by Better Auth itself (jwt plugin + oauth-provider), and the staged rollout
// between EdDSA and ML-DSA-65. Runs on Node, where jose has ML-DSA natively; the Workers side is covered by
// the wrangler dev run described in the spike report.
import { describe, it, expect, beforeAll, afterEach, vi } from "vitest";
import { createHash, randomBytes } from "node:crypto";
import { createLocalJWKSet, jwtVerify, decodeProtectedHeader, decodeJwt, type JSONWebKeySet } from "jose";
import type { DatabaseSync } from "node:sqlite";
import { Browser, makeEnv, op, signIn, ORIGIN } from "./support";
import { signingAlgs, jwksOptions } from "../src/signing";
import type { Env } from "../src/env";

const API = "https://shared.test/api";
const CALLBACK = "https://app.test/auth/callback";
const LOGOUT = "https://app.test/";

const jwksOf = async (b: Browser) => (await (await b.fetch("/api/auth/jwks")).json()) as JSONWebKeySet;
const discovery = async (b: Browser) => (await (await b.fetch("/.well-known/openid-configuration")).json()) as { id_token_signing_alg_values_supported: string[] };
const basic = (c: { client_id: string; client_secret: string }) => "Basic " + btoa(`${c.client_id}:${c.client_secret}`);
const form = (b: Browser, path: string, c: { client_id: string; client_secret: string }, body: Record<string, string>) =>
  b.fetch(path, { method: "POST", headers: { authorization: basic(c), "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(body) });

type Tokens = { access_token: string; id_token: string; refresh_token?: string };
async function codeFlow(b: Browser, c: { client_id: string; client_secret: string }, resource?: string): Promise<Tokens> {
  const verifier = randomBytes(32).toString("base64url");
  const q = new URLSearchParams({ response_type: "code", client_id: c.client_id, redirect_uri: CALLBACK, scope: "openid profile email offline_access", state: "s", nonce: "n", code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256" });
  if (resource) q.set("resource", resource);
  const r = await b.fetch(`/api/auth/oauth2/authorize?${q}`);
  const code = new URL(r.headers.get("location")!).searchParams.get("code");
  expect(code, `authorize ${r.status} ${r.headers.get("location")}`).toBeTruthy();
  const tr = await form(b, "/api/auth/oauth2/token", c, { grant_type: "authorization_code", code: code!, redirect_uri: CALLBACK, code_verifier: verifier });
  const t = (await tr.json()) as Tokens;
  expect(tr.status, JSON.stringify(t)).toBe(200);
  return t;
}
const clientCredentials = async (b: Browser, c: { client_id: string; client_secret: string }) =>
  ((await (await form(b, "/api/auth/oauth2/token", c, { grant_type: "client_credentials", scope: "directory", resource: `${ORIGIN}/api/v1` })).json()) as { access_token: string }).access_token;

/** at_hash for ML-DSA-65: SHAKE256 of the access token, 64 bytes, left half. */
const shakeHash = (t: string) => createHash("shake256", { outputLength: 64 }).update(t, "ascii").digest().subarray(0, 32).toString("base64url");

async function setup(alg: string) {
  const env = makeEnv({ SIGNING_ALG: alg });
  const b = new Browser(env);
  const rc = await op(b, "/clients", { app: "demo", name: "Demo", uri: "https://app.test", redirect_uris: [CALLBACK], post_logout_redirect_uris: [LOGOUT], resources: [API], skip_consent: true });
  expect(rc.status).toBe(201);
  const client = (await rc.json()) as { client_id: string; client_secret: string };
  await signIn(b, "ada@example.com");
  return { env, b, client };
}

describe("SIGNING_ALG parsing", () => {
  it("defaults to EdDSA, takes a list and refuses typos", () => {
    expect(signingAlgs({})).toEqual(["EdDSA"]);
    expect(signingAlgs({ SIGNING_ALG: "ML-DSA-65, EdDSA" })).toEqual(["ML-DSA-65", "EdDSA"]);
    expect(() => signingAlgs({ SIGNING_ALG: "ML-DSA-66" })).toThrow(/unsupported/);
    expect(jwksOptions({ SIGNING_ALG: "EdDSA,ML-DSA-65" }).keyPairConfigs).toEqual([{ alg: "ML-DSA-65" }]);
  });
});

describe("ML-DSA-65 through Better Auth", () => {
  afterEach(() => { vi.useRealTimers(); });
  let env: Env, b: Browser, client: { client_id: string; client_secret: string };
  beforeAll(async () => ({ env, b, client } = await setup("ML-DSA-65")));

  it("publishes an RFC 9964 AKP key and advertises the algorithm", async () => {
    const keys = (await jwksOf(b)).keys;
    expect(keys).toHaveLength(1);
    expect(keys[0]).toMatchObject({ kty: "AKP", alg: "ML-DSA-65" });
    expect(keys[0]).toHaveProperty("pub");
    expect(keys[0]).not.toHaveProperty("priv");
    expect((await discovery(b)).id_token_signing_alg_values_supported).toEqual(["ML-DSA-65"]);
  });

  it("stores the private key encrypted", () => {
    const row = (env.DB as unknown as DatabaseSync).prepare("select alg, privateKey from jwks").get() as { alg: string; privateKey: string };
    expect(row.alg).toBe("ML-DSA-65");
    expect(row.privateKey).not.toContain("priv");
    expect(row.privateKey).not.toContain("AKP");
  });

  it("code flow: JWT access token and ID token with a correct at_hash", async () => {
    const t = await codeFlow(b, client, API);
    const jwks = createLocalJWKSet(await jwksOf(b));
    const at = await jwtVerify(t.access_token, jwks, { issuer: ORIGIN, audience: API, algorithms: ["ML-DSA-65"] });
    expect(at.protectedHeader).toMatchObject({ alg: "ML-DSA-65", typ: "at+jwt" });
    const id = await jwtVerify(t.id_token, jwks, { issuer: ORIGIN, audience: client.client_id, algorithms: ["ML-DSA-65"] });
    expect(id.payload.at_hash).toBe(shakeHash(t.access_token));
    expect(id.payload.nonce).toBe("n");
    expect(t.access_token.length).toBeGreaterThan(4000);
  });

  it("rotates: a new ML-DSA-65 key signs once the old one expires; the old one stays published for the grace period", async () => {
    const db = env.DB as unknown as DatabaseSync;
    const kid = (t: string) => decodeProtectedHeader(t).kid as string;
    const before = kid((await codeFlow(b, client, API)).access_token);
    const day = 24 * 3600 * 1000;
    db.prepare("update jwks set expiresAt = ?").run(new Date(Date.now() - day).toISOString());
    const after = kid((await codeFlow(b, client, API)).access_token);
    expect(after).not.toBe(before);
    expect((await jwksOf(b)).keys.map((k) => k.kid).sort()).toEqual([before, after].sort());
    // Past the 30 day grace period the old key leaves the JWKS.
    db.prepare("update jwks set expiresAt = ? where id = ?").run(new Date(Date.now() - 31 * day).toISOString(), before);
    expect((await jwksOf(b)).keys.map((k) => k.kid)).toEqual([after]);
  });

  it("userinfo, introspect, revoke and end-session work through Better Auth's own verification", async () => {
    const jwtTokens = await codeFlow(b, client, API);
    const opaque = await codeFlow(b, client);
    for (const token of [jwtTokens.access_token, opaque.access_token]) {
      const ui = await b.fetch("/api/auth/oauth2/userinfo", { headers: { authorization: `Bearer ${token}` } });
      expect(ui.status).toBe(200);
      expect(((await ui.json()) as { email: string }).email).toBe("ada@example.com");
      const intro = await form(b, "/api/auth/oauth2/introspect", client, { token });
      expect(((await intro.json()) as { active: boolean }).active).toBe(true);
    }
    const rev = await form(b, "/api/auth/oauth2/revoke", client, { token: opaque.access_token, token_type_hint: "access_token" });
    expect(rev.status).toBe(200);
    expect(((await (await form(b, "/api/auth/oauth2/introspect", client, { token: opaque.access_token })).json()) as { active: boolean }).active).toBe(false);
    const rr = await form(b, "/api/auth/oauth2/revoke", client, { token: jwtTokens.refresh_token!, token_type_hint: "refresh_token" });
    expect(rr.status).toBe(200);

    const q = new URLSearchParams({ id_token_hint: opaque.id_token, post_logout_redirect_uri: LOGOUT, state: "x" });
    const out = await b.fetch(`/api/auth/oauth2/end-session?${q}`);
    expect(out.status, await out.clone().text()).toBe(302);
    expect(out.headers.get("location")).toContain(LOGOUT);
  });

  it("client credentials: the directory API accepts the ML-DSA-65 token", async () => {
    const token = await clientCredentials(b, client);
    expect(decodeProtectedHeader(token).alg).toBe("ML-DSA-65");
    const r = await b.fetch("/api/v1/orgs", { headers: { authorization: `Bearer ${token}` } });
    expect(r.status).toBe(200);
  });

  it("publishes the next key a week before it signs, then switches when the old one expires", async () => {
    const day = 24 * 3600 * 1000;
    const kid = (t: string) => decodeProtectedHeader(t).kid as string;
    const t0 = Date.now();
    vi.useFakeTimers({ toFake: ["Date"], now: t0 });
    const current = kid(await clientCredentials(b, client));
    const keys = async () => (await jwksOf(b)).keys.map((k) => k.kid);
    // 60 days in (rotation at 90): nothing new yet.
    vi.setSystemTime(t0 + 60 * day);
    expect(kid(await clientCredentials(b, client))).toBe(current);
    expect(await keys()).toEqual([current]);
    // 84 days in: the successor is published, the old key still signs.
    vi.setSystemTime(t0 + 84 * day);
    expect(kid(await clientCredentials(b, client))).toBe(current);
    const published = await keys();
    expect(published).toHaveLength(2);
    expect(published).toContain(current);
    const next = published.find((k) => k !== current)!;
    // Asking again does not publish a third key.
    await clientCredentials(b, client);
    expect(await keys()).toHaveLength(2);
    // 91 days in: the old key has expired, the successor signs, the old one stays published for the grace period.
    vi.setSystemTime(t0 + 91 * day);
    expect(kid(await clientCredentials(b, client))).toBe(next);
    expect((await keys()).sort()).toEqual([current, next].sort());
  });
});
