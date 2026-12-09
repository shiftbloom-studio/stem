// Staged rollout between EdDSA and ML-DSA-65 (SIGNING_ALG as a list). Its own file: Better Auth seeds resources once per
// process, so each test database needs a fresh module state. Runs on Node, where jose has ML-DSA natively; the Workers side is covered by
// the wrangler dev run described in the spike report.
import { describe, it, expect } from "vitest";
import { createLocalJWKSet, jwtVerify, decodeProtectedHeader, decodeJwt } from "jose";
import type { DatabaseSync } from "node:sqlite";
import { Browser, ORIGIN } from "./support";
import { API, CALLBACK, LOGOUT, jwksOf, discovery, form, codeFlow, clientCredentials, shakeHash, setup } from "./signing-support";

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
