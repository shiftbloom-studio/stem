// SIGNING_ALG=ML-DSA-65 signed by Better Auth itself (jwt plugin + oauth-provider): JWKS, code flow, client credentials,
// userinfo, introspect, revoke, end-session and rotation. The staged ML-DSA-65/ML-DSA-87 states are in signing-staged.test.ts,
// the fail-closed guard in signing-closed.test.ts. Node only (jose has ML-DSA natively); workerd runs are in the spike report.
import { describe, it, expect, beforeAll, afterEach, vi } from "vitest";
import { createLocalJWKSet, jwtVerify, decodeProtectedHeader } from "jose";
import type { DatabaseSync } from "node:sqlite";
import { Browser, ORIGIN } from "./support";
import { API, CALLBACK, LOGOUT, jwksOf, discovery, form, codeFlow, clientCredentials, shakeHash, setup } from "./signing-support";
import { signingAlgs, jwksOptions } from "../src/signing";
import type { Env } from "../src/env";

describe("SIGNING_ALG parsing", () => {
  it("defaults to ML-DSA-65, takes a list and refuses typos and classical algorithms", () => {
    expect(signingAlgs({})).toEqual(["ML-DSA-65"]);
    expect(signingAlgs({ SIGNING_ALG: "ML-DSA-87, ML-DSA-65" })).toEqual(["ML-DSA-87", "ML-DSA-65"]);
    for (const bad of ["ML-DSA-66", "EdDSA", "ML-DSA-65,EdDSA", "ES256", "RS256"]) expect(() => signingAlgs({ SIGNING_ALG: bad })).toThrow(/unsupported/);
    expect(jwksOptions({ SIGNING_ALG: "ML-DSA-65,ML-DSA-87" }).keyPairConfigs).toEqual([{ alg: "ML-DSA-87" }]);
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
