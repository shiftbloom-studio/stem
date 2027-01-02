// stem takes and makes post-quantum signatures only: no classical algorithm in what it publishes, old Ed25519 keys are
// gone, and PQ_PASSKEYS_ONLY turns P-256 passkeys off. The mandate side is in mandates.test.ts.
import { describe, it, expect, beforeAll } from "vitest";
import { SignJWT, decodeJwt, decodeProtectedHeader, exportJWK, generateKeyPair } from "jose";
import { signIn, op, ORIGIN } from "./support";
import { makeEnv, browser, SoftPasskey, db, rows, OPS } from "./operator-support";
import { clientCredentials, form, jwksOf, CALLBACK } from "./signing-support";
import { createAuth } from "../src/auth";
import { publishSigningKeys } from "../src/signing";

const CLASSICAL = /EdDSA|Ed25519|ES256|ES384|ES512|RS256|PS256|private_key_jwt/;

describe("what stem publishes", () => {
  // One stem for all of them: Better Auth seeds its API resources once per process, and the client needs them.
  const env = makeEnv();
  const b = browser(env);
  let client: { client_id: string; client_secret: string };
  beforeAll(async () => {
    const rc = await op(b, "/clients", { app: "demo", name: "Demo", uri: "https://app.test", redirect_uris: [CALLBACK], skip_consent: true });
    expect(rc.status).toBe(201);
    client = (await rc.json()) as typeof client;
  });

  it("names no classical algorithm in discovery", async () => {
    for (const path of ["/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"]) {
      const res = await b.fetch(path);
      expect(res.headers.get("content-type")).toContain("application/json");
      const text = await res.text();
      expect(text).not.toMatch(CLASSICAL);
      const meta = JSON.parse(text) as Record<string, string[]>;
      for (const e of ["token", "introspection", "revocation"]) expect(meta[`${e}_endpoint_auth_methods_supported`]).toEqual(["client_secret_basic", "client_secret_post"]);
      expect(meta.dpop_signing_alg_values_supported).toEqual(["ML-DSA-65", "ML-DSA-44", "ML-DSA-87"]);
      expect(meta.id_token_signing_alg_values_supported ?? ["ML-DSA-65"]).toEqual(["ML-DSA-65"]);
    }
    // Better Auth's own copies of the document aren't served.
    for (const path of ["/api/auth/.well-known/openid-configuration", "/api/auth/.well-known/oauth-authorization-server"]) expect((await b.fetch(path)).status).toBe(404);
  });

  it("deletes Ed25519 keys an older version left, and refuses tokens signed with them", async () => {
    const token = await clientCredentials(b, client);
    const old = await generateKeyPair("EdDSA", { extractable: true });
    const pub = JSON.stringify(await exportJWK(old.publicKey));
    const at = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();
    const ins = db(env).prepare(`insert into "jwks" ("id", "publicKey", "privateKey", "createdAt", "expiresAt", "alg", "crv") values (?, ?, 'sealed', ?, ?, ?, ?)`);
    ins.run("ed", pub, at(-3), at(87), "EdDSA", "Ed25519");
    ins.run("ed-before-1-8", pub, at(-95), null, null, null); // Better Auth 1.7 wrote no algorithm
    const ids = () => rows<{ id: string }>(env, `select "id" from "jwks"`).map((r) => r.id);
    expect(ids()).toHaveLength(3);
    // The daily cron and the first request of a new isolate run this.
    await publishSigningKeys(createAuth(env), env);
    expect(ids()).toEqual([decodeProtectedHeader(token).kid]);
    expect((await jwksOf(b)).keys.map((k) => k.alg)).toEqual(["ML-DSA-65"]);

    const api = (t: string) => b.fetch("/api/v1/orgs", { headers: { authorization: `Bearer ${t}` } });
    expect((await api(token)).status).toBe(200);
    // Even with the old key back in the table, its algorithm isn't on the list.
    ins.run("ed", pub, at(-3), at(87), "EdDSA", "Ed25519");
    const forged = await new SignJWT(decodeJwt(token)).setProtectedHeader({ alg: "EdDSA", typ: "at+jwt", kid: "ed" }).sign(old.privateKey);
    expect((await api(forged)).status).toBe(401);
  });

  it("refuses a client assertion: apps prove themselves with their secret", async () => {
    const r = await form(b, "/api/auth/oauth2/token", client, { grant_type: "client_credentials", scope: "directory", resource: `${ORIGIN}/api/v1`, client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", client_assertion: "a.b.c" });
    expect(r.status).toBe(400);
    expect(await r.json()).toMatchObject({ error: "invalid_client" });
  });
});

describe("passkeys", () => {
  const offered = async (extra: object) => {
    const b = browser(makeEnv(extra));
    await signIn(b, "ada@example.com");
    const r = await b.fetch("/api/auth/passkey/generate-register-options");
    expect(r.status).toBe(200);
    return ((await r.json()) as { pubKeyCredParams: { alg: number }[] }).pubKeyCredParams.map((p) => p.alg);
  };

  it("offers ML-DSA first and P-256 after it, never Ed25519 or RSA; with PQ_PASSKEYS_ONLY ML-DSA alone", async () => {
    expect(await offered({})).toEqual([-48, -49, -50, -7]);
    for (const off of ["", "false", "yes"]) expect(await offered({ PQ_PASSKEYS_ONLY: off })).toEqual([-48, -49, -50, -7]);
    expect(await offered({ PQ_PASSKEYS_ONLY: "true" })).toEqual([-48, -49, -50]);
  });

  it("with PQ_PASSKEYS_ONLY a P-256 passkey no longer signs in, an ML-DSA one does", async () => {
    const env = makeEnv();
    const user = await signIn(browser(env), "ada@example.com");
    const p256 = new SoftPasskey(env, user.id), mlDsa = new SoftPasskey(env, user.id, "ML-DSA-44");
    await p256.signIn(browser(env));
    await mlDsa.signIn(browser(env));
    const strict = { ...env, PQ_PASSKEYS_ONLY: "true" };
    const b = browser(strict);
    const refused = await p256.attempt(b);
    expect(refused.status).toBe(403);
    expect(await refused.json()).toMatchObject({ code: "PASSKEY_NOT_ACCEPTED" });
    expect(await (await b.fetch("/api/auth/get-session")).json()).toBeNull();
    await mlDsa.signIn(b);
    // Off again: nothing was deleted, the old passkey works as before.
    await p256.signIn(browser(env));
  });

  it("keeps the last accepted passkey while others are left, on the account page too", async () => {
    const env = makeEnv();
    const user = await signIn(browser(env), OPS);
    const p256 = new SoftPasskey(env, user.id), mlDsa = new SoftPasskey(env, user.id, "ML-DSA-44");
    const idOf = (k: SoftPasskey) => rows<{ id: string }>(env, `select "id" from "passkey" where "credentialID" = ?`, k.id)[0].id;
    const ids = { p256: idOf(p256), mlDsa: idOf(mlDsa) };
    const b = browser({ ...env, PQ_PASSKEYS_ONLY: "true" });
    await mlDsa.signIn(b);
    const remove = (id: string) => b.json("/api/auth/passkey/delete-passkey", { id });
    const refused = await remove(ids.mlDsa);
    expect(refused.status).toBe(403);
    expect(await refused.json()).toMatchObject({ code: "LAST_ACCEPTED_PASSKEY" });
    expect((await remove(ids.p256)).status).toBe(200);
    expect((await remove(ids.mlDsa)).status).toBe(200);
    expect(rows(env, `select 1 from "passkey"`)).toHaveLength(0);
  });
});
