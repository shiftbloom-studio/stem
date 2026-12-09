// Helpers shared by the ML-DSA-65 tests (signing.test.ts, signing-staged.test.ts).
import { expect } from "vitest";
import { createHash, randomBytes } from "node:crypto";
import type { JSONWebKeySet } from "jose";
import { Browser, makeEnv, op, signIn, ORIGIN } from "./support";

export const API = "https://shared.test/api";
export const CALLBACK = "https://app.test/auth/callback";
export const LOGOUT = "https://app.test/";

export const jwksOf = async (b: Browser) => (await (await b.fetch("/api/auth/jwks")).json()) as JSONWebKeySet;
export const discovery = async (b: Browser) => (await (await b.fetch("/.well-known/openid-configuration")).json()) as { id_token_signing_alg_values_supported: string[] };
export const basic = (c: { client_id: string; client_secret: string }) => "Basic " + btoa(`${c.client_id}:${c.client_secret}`);
export const form = (b: Browser, path: string, c: { client_id: string; client_secret: string }, body: Record<string, string>) =>
  b.fetch(path, { method: "POST", headers: { authorization: basic(c), "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(body) });

export type Tokens = { access_token: string; id_token: string; refresh_token?: string };
export async function codeFlow(b: Browser, c: { client_id: string; client_secret: string }, resource?: string): Promise<Tokens> {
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
export const clientCredentials = async (b: Browser, c: { client_id: string; client_secret: string }) =>
  ((await (await form(b, "/api/auth/oauth2/token", c, { grant_type: "client_credentials", scope: "directory", resource: `${ORIGIN}/api/v1` })).json()) as { access_token: string }).access_token;

/** at_hash for ML-DSA-65: SHAKE256 of the access token, 64 bytes, left half. */
export const shakeHash = (t: string) => createHash("shake256", { outputLength: 64 }).update(t, "ascii").digest().subarray(0, 32).toString("base64url");

export async function setup(alg: string) {
  const env = makeEnv({ SIGNING_ALG: alg });
  const b = new Browser(env);
  const rc = await op(b, "/clients", { app: "demo", name: "Demo", uri: "https://app.test", redirect_uris: [CALLBACK], post_logout_redirect_uris: [LOGOUT], resources: [API], skip_consent: true });
  expect(rc.status).toBe(201);
  const client = (await rc.json()) as { client_id: string; client_secret: string };
  await signIn(b, "ada@example.com");
  return { env, b, client };
}
