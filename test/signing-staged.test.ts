// Staged rollout between EdDSA and ML-DSA-65 (SIGNING_ALG as a list). Its own file: Better Auth seeds resources once per
// process, so each test database needs a fresh module state. Runs on Node, where jose has ML-DSA natively; the Workers side is covered by
// the wrangler dev run described in the spike report.
import { describe, it, expect } from "vitest";
import { createHash, randomBytes } from "node:crypto";
import { createLocalJWKSet, jwtVerify, decodeProtectedHeader, decodeJwt, type JSONWebKeySet } from "jose";
import type { DatabaseSync } from "node:sqlite";
import { Browser, makeEnv, op, signIn, ORIGIN } from "./support";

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

describe("staged rollout", () => {
  it("publishes both, signs EdDSA, switches to ML-DSA-65 and back; old tokens keep verifying", async () => {
    const { env, b, client } = await setup("EdDSA");
    const asEnv = (alg: string): Browser => { const nb = new Browser({ ...env, SIGNING_ALG: alg }); nb.cookies = b.cookies; return nb; };
    const algOf = (t: string) => decodeProtectedHeader(t).alg;

    // 1. EdDSA only (today): one key, discovery lists EdDSA.
    const t0 = await codeFlow(b, client, API);
    expect(algOf(t0.access_token)).toBe("EdDSA");
    expect((await discovery(b)).id_token_signing_alg_values_supported).toEqual(["EdDSA"]);

    // 1b. A single other value switches too. Left to Better Auth 1.8.0-beta.13 alone, the live EdDSA key (not in
    // keyPairConfigs) would keep signing; src/signing.ts mints the signer's key first. Back to EdDSA afterwards.
    const solo = asEnv("ML-DSA-65");
    expect(algOf((await codeFlow(solo, client, API)).access_token)).toBe("ML-DSA-65");
    expect(algOf((await codeFlow(asEnv("EdDSA"), client, API)).access_token)).toBe("EdDSA");

    // 2. Publish ML-DSA-65 as well, keep signing EdDSA.
    const s2 = asEnv("EdDSA,ML-DSA-65");
    const keys2 = (await jwksOf(s2)).keys;
    expect(keys2.map((k) => k.alg).sort()).toEqual(["EdDSA", "ML-DSA-65"]);
    expect((await discovery(s2)).id_token_signing_alg_values_supported).toEqual(["EdDSA", "ML-DSA-65"]);
    const t2 = await codeFlow(s2, client, API);
    expect(algOf(t2.access_token)).toBe("EdDSA");
    expect(algOf(t2.id_token)).toBe("EdDSA");

    // Per-client pin (oauthClient.idTokenSignedResponseAlg): this client's ID tokens move first, access tokens stay EdDSA.
    (env.DB as unknown as DatabaseSync).prepare("update oauthClient set idTokenSignedResponseAlg = 'ML-DSA-65'").run();
    const tp = await codeFlow(s2, client, API);
    expect(algOf(tp.access_token)).toBe("EdDSA");
    expect(algOf(tp.id_token)).toBe("ML-DSA-65");
    expect(decodeJwt(tp.id_token).at_hash).toBe(shakeHash(tp.access_token));
    (env.DB as unknown as DatabaseSync).prepare("update oauthClient set idTokenSignedResponseAlg = null").run();

    // 3. Switch: ML-DSA-65 signs, EdDSA stays published.
    const s3 = asEnv("ML-DSA-65,EdDSA");
    const t3 = await codeFlow(s3, client, API);
    expect(algOf(t3.access_token)).toBe("ML-DSA-65");
    expect(algOf(t3.id_token)).toBe("ML-DSA-65");
    const jwks3 = createLocalJWKSet(await jwksOf(s3));
    for (const t of [t0.access_token, t2.access_token, t3.access_token]) await jwtVerify(t, jwks3, { issuer: ORIGIN, audience: API, algorithms: ["EdDSA", "ML-DSA-65"] });
    expect((await s3.fetch("/api/auth/oauth2/userinfo", { headers: { authorization: `Bearer ${t0.access_token}` } })).status).toBe(200);
    expect((await discovery(s3)).id_token_signing_alg_values_supported).toEqual(["ML-DSA-65", "EdDSA"]);

    // 4. Switch back: the same EdDSA key signs again, no new key.
    const s4 = asEnv("EdDSA,ML-DSA-65");
    const t4 = await codeFlow(s4, client, API);
    expect(algOf(t4.access_token)).toBe("EdDSA");
    expect(((await jwksOf(s4)).keys)).toHaveLength(2);
    expect(decodeProtectedHeader(t4.access_token).kid).toBe(decodeProtectedHeader(t0.access_token).kid);
  });
});
