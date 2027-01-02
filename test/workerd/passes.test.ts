// SPDX-License-Identifier: MIT
// Passes on the real runtime: blind RSA through workerd's own RSA-RAW, and the daily quota on real D1.
import { env } from "cloudflare:workers";
import { describe, it, expect } from "vitest";
import { publicVerif, TokenChallenge } from "@cloudflare/privacypass-ts";
import { activeKeys, issue, PassError } from "../../src/passes/issuer";
import { b64u, blindSign, loadPrivateKey, unb64u } from "../../src/passes/rsa";

const challenge = () => TokenChallenge.deserialize(new publicVerif.Origin(publicVerif.BlindRSAMode.PSS, ["app.test"]).createTokenChallenge("stem.example.com", new Uint8Array(0)).serialize());

async function user(id: string) {
  const now = new Date().toISOString();
  await env.DB.prepare('insert into "user" ("id", "name", "email", "emailVerified", "createdAt", "updatedAt") values (?1, ?1, ?2, 1, ?3, ?3)').bind(id, `${id}@example.com`, now).run();
  return id;
}

/** What an app page does for one pass: blind a request for the published key. */
async function request(tokenKey: Uint8Array) {
  const client = new publicVerif.Client(publicVerif.BlindRSAMode.PSS);
  return { client, req: await client.createTokenRequest(challenge(), tokenKey) };
}

describe("passes on workerd", () => {
  it("signs with RSA-RAW and the token verifies", async () => {
    // The runtime has the algorithm Node lacks, so the native path is the one in use.
    const pair = await publicVerif.Issuer.generateKey(publicVerif.BlindRSAMode.PSS, { modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1) });
    const sk = await loadPrivateKey(new Uint8Array((await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer));
    expect(sk.raw).toBeDefined();
    const { client, req } = await request(await publicVerif.getPublicKeyBytes(pair.publicKey));
    const mine = await blindSign(sk, req.blindedMsg);
    expect(b64u(mine)).toBe(b64u((await new publicVerif.Issuer(publicVerif.BlindRSAMode.PSS, "stem.example.com", pair.privateKey, pair.publicKey).issue(req)).blindSig));
    void client;

    // End to end with stem's own keys, stored in the real D1.
    const id = await user("u-issue");
    const on = { ...env, PASSES_PER_DAY: "50" };
    const [key] = await activeKeys(on);
    const one = await request(key.tokenKey);
    const out = await issue(on, id, key.idB64, [one.req.serialize()]);
    expect(out.responses).toHaveLength(1);
    const token = await one.client.finalize(one.client.deserializeTokenResponse(out.responses[0]));
    const pk = await crypto.subtle.importKey("spki", publicVerif.convertRSASSAPSSToEnc(key.tokenKey), { name: "RSA-PSS", hash: "SHA-384" }, true, ["verify"]);
    expect(await new publicVerif.Origin(publicVerif.BlindRSAMode.PSS, ["app.test"]).verify(token, pk)).toBe(true);
    expect(unb64u(b64u(key.tokenKey))).toEqual(key.tokenKey);
  });

  // Proves that the quota's single SQL statement can't overdraw it when requests overlap. It doesn't prove D1 runs them in parallel.
  it("doesn't overdraw the daily quota under concurrent requests", async () => {
    const id = await user("u-race");
    const capped = { ...env, PASSES_PER_DAY: "5" };
    const [key] = await activeKeys(capped);
    const results = await Promise.allSettled(
      await Promise.all(Array.from({ length: 8 }, async () => (await request(key.tokenKey)).req.serialize())).then((reqs) => reqs.map((r) => issue(capped, id, key.idB64, [r]))),
    );
    const ok = results.filter((r) => r.status === "fulfilled");
    const refused = results.filter((r): r is PromiseRejectedResult => r.status === "rejected");
    expect(ok).toHaveLength(5);
    expect(refused).toHaveLength(3);
    for (const r of refused) expect(r.reason).toMatchObject({ status: 429, code: "quota_used" });
    const row = await env.DB.prepare('select "used" from "passQuota" where "userId" = ?').bind(id).first<{ used: number }>();
    expect(row?.used).toBe(5);
    expect(PassError).toBeDefined();
  });
});
