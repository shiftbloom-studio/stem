// Staged rollout between ML-DSA-65 and ML-DSA-87 (SIGNING_ALG as a list). Its own file: Better Auth seeds resources once per
// process, so each test database needs a fresh module state. Runs on Node, where jose has ML-DSA natively; the Workers side is covered by
// the wrangler dev run described in the spike report.
import { describe, it, expect } from "vitest";
import { createLocalJWKSet, jwtVerify, decodeProtectedHeader, decodeJwt } from "jose";
import type { DatabaseSync } from "node:sqlite";
import { Browser, ORIGIN } from "./support";
import { API, CALLBACK, LOGOUT, jwksOf, discovery, form, codeFlow, clientCredentials, shakeHash, setup } from "./signing-support";

describe("staged rollout", () => {
  it("publishes both, signs ML-DSA-65, switches to ML-DSA-87 and back; old tokens keep verifying", async () => {
    const { env, b, client } = await setup("ML-DSA-65");
    const asEnv = (alg: string): Browser => { const nb = new Browser({ ...env, SIGNING_ALG: alg }); nb.cookies = b.cookies; return nb; };
    const algOf = (t: string) => decodeProtectedHeader(t).alg;

    // 1. ML-DSA-65 only (the default): one key, discovery lists ML-DSA-65.
    const t0 = await codeFlow(b, client, API);
    expect(algOf(t0.access_token)).toBe("ML-DSA-65");
    expect((await discovery(b)).id_token_signing_alg_values_supported).toEqual(["ML-DSA-65"]);

    // 1b. A single other value switches too. Left to Better Auth 1.8.0-beta.13 alone, the live ML-DSA-65 key (not in
    // keyPairConfigs) would keep signing; src/signing.ts mints the signer's key first. Back to ML-DSA-65 afterwards.
    const solo = asEnv("ML-DSA-87");
    expect(algOf((await codeFlow(solo, client, API)).access_token)).toBe("ML-DSA-87");
    expect(algOf((await codeFlow(asEnv("ML-DSA-65"), client, API)).access_token)).toBe("ML-DSA-65");

    // 2. Publish ML-DSA-87 as well, keep signing ML-DSA-65.
    const s2 = asEnv("ML-DSA-65,ML-DSA-87");
    const keys2 = (await jwksOf(s2)).keys;
    expect(keys2.map((k) => k.alg).sort()).toEqual(["ML-DSA-65", "ML-DSA-87"]);
    expect((await discovery(s2)).id_token_signing_alg_values_supported).toEqual(["ML-DSA-65", "ML-DSA-87"]);
    const t2 = await codeFlow(s2, client, API);
    expect(algOf(t2.access_token)).toBe("ML-DSA-65");
    expect(algOf(t2.id_token)).toBe("ML-DSA-65");

    // Per-client pin (oauthClient.idTokenSignedResponseAlg): this client's ID tokens move first, access tokens stay ML-DSA-65.
    (env.DB as unknown as DatabaseSync).prepare("update oauthClient set idTokenSignedResponseAlg = 'ML-DSA-87'").run();
    const tp = await codeFlow(s2, client, API);
    expect(algOf(tp.access_token)).toBe("ML-DSA-65");
    expect(algOf(tp.id_token)).toBe("ML-DSA-87");
    expect(decodeJwt(tp.id_token).at_hash).toBe(shakeHash(tp.access_token));
    (env.DB as unknown as DatabaseSync).prepare("update oauthClient set idTokenSignedResponseAlg = null").run();

    // 3. Switch: ML-DSA-87 signs, ML-DSA-65 stays published.
    const s3 = asEnv("ML-DSA-87,ML-DSA-65");
    const t3 = await codeFlow(s3, client, API);
    expect(algOf(t3.access_token)).toBe("ML-DSA-87");
    expect(algOf(t3.id_token)).toBe("ML-DSA-87");
    const jwks3 = createLocalJWKSet(await jwksOf(s3));
    for (const t of [t0.access_token, t2.access_token, t3.access_token]) await jwtVerify(t, jwks3, { issuer: ORIGIN, audience: API, algorithms: ["ML-DSA-65", "ML-DSA-87"] });
    expect((await s3.fetch("/api/auth/oauth2/userinfo", { headers: { authorization: `Bearer ${t0.access_token}` } })).status).toBe(200);
    expect((await discovery(s3)).id_token_signing_alg_values_supported).toEqual(["ML-DSA-87", "ML-DSA-65"]);

    // 4. Switch back: the same ML-DSA-65 key signs again, no new key.
    const s4 = asEnv("ML-DSA-65,ML-DSA-87");
    const t4 = await codeFlow(s4, client, API);
    expect(algOf(t4.access_token)).toBe("ML-DSA-65");
    expect(((await jwksOf(s4)).keys)).toHaveLength(2);
    expect(decodeProtectedHeader(t4.access_token).kid).toBe(decodeProtectedHeader(t0.access_token).kid);
  });
});
