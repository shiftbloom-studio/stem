// SPDX-License-Identifier: MIT
// Helpers for the operator tests: a software passkey, a signed-in operator, and requests with exact headers.
import { expect } from "vitest";
import type { DatabaseSync } from "node:sqlite";
import { createHash, randomBytes, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import app from "../src/index";
import type { Env } from "../src/env";
import { Browser, makeEnv as baseEnv, signIn, ctx, pending, ORIGIN } from "./support";

export const OPS = "ops@example.com";
export const DAY = 24 * 3600 * 1000;
export const b64u = (b: Buffer | Uint8Array) => Buffer.from(b).toString("base64url");

let nextIp = 10;
export const makeEnv = (extra: Partial<Env> = {}) => baseEnv({ OPERATORS: " Ops@Example.com , other@example.com ", ...extra });
export const browser = (env: Env) => new Browser(env, `198.51.100.${nextIp++}`);
export const db = (env: Env) => env.DB as unknown as DatabaseSync;
export const rows = <T>(env: Env, q: string, ...p: unknown[]) => db(env).prepare(q).all(...(p as never[])) as T[];

/** A software passkey, P-256 or ML-DSA-44, stored the way the passkey plugin stores it, so the real WebAuthn check runs. */
export class SoftPasskey {
  id = b64u(randomBytes(16));
  private key: KeyObject;
  private counter = 0;
  constructor(env: Env, userId: string, private alg: "ES256" | "ML-DSA-44" = "ES256") {
    const { privateKey, publicKey } = alg === "ES256" ? generateKeyPairSync("ec", { namedCurve: "P-256" }) : generateKeyPairSync("ml-dsa-44");
    this.key = privateKey;
    const jwk = publicKey.export({ format: "jwk" }) as { x?: string; y?: string; pub?: string };
    // ML-DSA-44: {1: 7 (AKP), 3: -48, -1: pub (1312 bytes)}
    const cose = alg === "ML-DSA-44" ? Buffer.concat([Buffer.from([0xa3, 0x01, 0x07, 0x03, 0x38, 0x2f, 0x20, 0x59, 0x05, 0x20]), Buffer.from(jwk.pub!, "base64url")]) : Buffer.concat([Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]), Buffer.from(jwk.x!, "base64url"), Buffer.from([0x22, 0x58, 0x20]), Buffer.from(jwk.y!, "base64url")]);
    db(env).prepare(`insert into "passkey" ("id", "name", "publicKey", "userId", "credentialID", "counter", "deviceType", "backedUp", "transports", "createdAt") values (?, ?, ?, ?, ?, 0, 'singleDevice', 0, 'internal', ?)`)
      .run(crypto.randomUUID(), "Test key", cose.toString("base64"), userId, this.id, new Date().toISOString());
  }
  async signIn(b: Browser) {
    const r = await this.attempt(b);
    expect(r.status).toBe(200);
    return r;
  }
  /** One sign-in, whatever stem answers. */
  async attempt(b: Browser) {
    const opts = await b.fetch("/api/auth/passkey/generate-authenticate-options");
    const { challenge } = (await opts.json()) as { challenge: string };
    const clientData = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin: ORIGIN, crossOrigin: false }));
    const count = Buffer.alloc(4); count.writeUInt32BE(++this.counter);
    const authData = Buffer.concat([createHash("sha256").update(new URL(ORIGIN).hostname).digest(), Buffer.from([0x01 | 0x04]), count]);
    const signature = sign(this.alg === "ES256" ? "sha256" : null, Buffer.concat([authData, createHash("sha256").update(clientData).digest()]), this.key);
    return b.json("/api/auth/passkey/verify-authentication", {
      response: { id: this.id, rawId: this.id, type: "public-key", clientExtensionResults: {}, response: { clientDataJSON: b64u(clientData), authenticatorData: b64u(authData), signature: b64u(signature) } },
    });
  }
}

/** The operator with a passkey, signed in with a fresh passkey sign-in. */
export async function freshOperator(env: Env, email = OPS) {
  const b = browser(env);
  const user = await signIn(b, email);
  const key = new SoftPasskey(env, user.id);
  await key.signIn(b);
  return { b, user, key };
}

/** A request with exact headers, for the CSRF cases the Browser helper can't make (it always sends a same-origin Origin). */
export async function raw(b: Browser, path: string, init: { method?: string; headers?: Record<string, string>; body?: URLSearchParams } = {}) {
  const headers = new Headers(init.headers);
  headers.set("cf-connecting-ip", b.ip);
  if (init.body) headers.set("content-type", "application/x-www-form-urlencoded");
  headers.set("cookie", [...b.cookies].map(([k, v]) => `${k}=${v}`).join("; "));
  const res = await (app.fetch as (r: Request, e: Env, c: unknown) => Promise<Response>)(new Request(new URL(path, ORIGIN), { method: init.method, headers, body: init.body, redirect: "manual" }), (b as unknown as { env: Env }).env, ctx);
  await Promise.all(pending.splice(0));
  return res;
}

export const tokenOf = (html: string) => /name="_csrf" value="([^"]+)"/.exec(html)![1];
export const form = (csrf: string | null) => new URLSearchParams(csrf === null ? {} : { _csrf: csrf });
export const age = (env: Env, minutes: number) => db(env).prepare(`update "session" set "createdAt" = ?`).run(new Date(Date.now() - minutes * 60_000).toISOString());
