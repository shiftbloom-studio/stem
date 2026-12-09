// SPDX-License-Identifier: MIT
// Which algorithm signs stem's tokens (SIGNING_ALG), configured through Better Auth's own jwt plugin options.
//   ""  or "EdDSA"        EdDSA (Ed25519). The default.
//   "ML-DSA-65"           ML-DSA-65 (FIPS 204). Needs the webcrypto_modern_algorithms compatibility flag on Workers.
//   "EdDSA,ML-DSA-65"     signs with the first, publishes a key for the others too (staged rollout, docs/signing.md).
// The first entry is `jwks.keyPairConfig` (the signer); the rest are `jwks.keyPairConfigs` (published and advertised).
import type { JWKOptions } from "better-auth/plugins/jwt";
import { createJwk } from "better-auth/plugins/jwt";
import type { Env } from "./env";

export const SIGNING_ALGS = ["EdDSA", "ML-DSA-65"] as const;
export type SigningAlg = (typeof SIGNING_ALGS)[number];

const KEY: Record<SigningAlg, JWKOptions> = {
  EdDSA: { alg: "EdDSA", crv: "Ed25519" },
  "ML-DSA-65": { alg: "ML-DSA-65" },
};

/** New signing key every 90 days; old keys stay in the JWKS for 30 more days, longer than any signed token lives. */
export const ROTATION_INTERVAL = 60 * 60 * 24 * 90;
export const GRACE_PERIOD = 60 * 60 * 24 * 30;

/** The algorithms of SIGNING_ALG, signer first. Throws on anything unknown so a typo fails loudly. */
export function signingAlgs(env: Pick<Env, "SIGNING_ALG">): SigningAlg[] {
  const list = (env.SIGNING_ALG || "").split(",").map((s) => s.trim()).filter(Boolean);
  if (!list.length) return ["EdDSA"];
  for (const a of list) if (!(SIGNING_ALGS as readonly string[]).includes(a)) throw new Error(`SIGNING_ALG: unsupported "${a}" (use ${SIGNING_ALGS.join(", ")})`);
  return [...new Set(list)] as SigningAlg[];
}

/** The `jwks` option of Better Auth's jwt plugin. */
export function jwksOptions(env: Pick<Env, "SIGNING_ALG">) {
  const [signer, ...others] = signingAlgs(env);
  return {
    keyPairConfig: KEY[signer],
    ...(others.length ? { keyPairConfigs: others.map((a) => KEY[a]) } : {}),
    rotationInterval: ROTATION_INTERVAL,
    gracePeriod: GRACE_PERIOD,
  };
}

type Row = { alg?: string | null; publicKey?: string; createdAt: Date | string | number; expiresAt?: Date | string | number | null };
type Ctx = { context: { adapter: { findMany(q: { model: string }): Promise<Row[]>; create(q: { model: string; data: Record<string, unknown> }): Promise<unknown> } } };

/** How long before a key expires its successor is published. Verifiers that cache the JWKS for a day see it in time. */
export const PREPUBLISH = 60 * 60 * 24 * 7;

const ms = (d: Date | string | number) => new Date(d).getTime();
/** Rows written before the alg column existed have none; read it from the public key like Better Auth does. */
function algOf(r: Row): string | undefined {
  if (r.alg) return r.alg;
  try {
    const k = JSON.parse(r.publicKey || "{}") as { kty?: string; crv?: string; alg?: string };
    return k.kty === "AKP" ? k.alg : k.kty === "OKP" && k.crv === "Ed25519" ? "EdDSA" : undefined;
  } catch { return undefined; }
}

/** Keeps the JWKS ahead of the signer. For every algorithm of SIGNING_ALG:
 *  1. No live key: create one with Better Auth's own createJwk. Better Auth mints a key only for the algorithm that
 *     signs, so "publish ML-DSA-65 while EdDSA still signs" would publish nothing, and when the signer has no live key
 *     it keeps signing with the newest live key of another algorithm unless that one is in keyPairConfigs.
 *  2. The signer expires within PREPUBLISH and has no successor: create the successor now. Better Auth signs with the
 *     newest live key of the algorithm by createdAt, and createJwk stamps createdAt = now, so a plain createJwk would
 *     sign at once. The successor is written through createJwk's official `adapter.createJwk` hook with a createdAt just
 *     before the signer's, so it is published now and takes over when the signer expires. Returns what was created. */
export async function publishSigningKeys(auth: { $context: Promise<unknown> }, env: Pick<Env, "SIGNING_ALG">): Promise<string[]> {
  const algs = signingAlgs(env);
  const ctx = { context: await auth.$context } as unknown as Ctx;
  const rows = await ctx.context.adapter.findMany({ model: "jwks" });
  const now = Date.now();
  const live = (r: Row) => !r.expiresAt || ms(r.expiresAt) > now;
  const made: string[] = [];
  const base = jwksOptions(env);
  for (const alg of algs) {
    const keys = rows.filter((r) => algOf(r) === alg && live(r)).sort((x, y) => ms(y.createdAt) - ms(x.createdAt));
    const cfg = { ...base, keyPairConfig: KEY[alg] };
    if (!keys.length) {
      await createJwk(ctx as never, { jwks: cfg } as never);
      made.push(alg);
      continue;
    }
    const signer = keys[0];
    if (!signer.expiresAt || ms(signer.expiresAt) - now > PREPUBLISH * 1000) continue;
    if (keys.some((r) => r.expiresAt && signer.expiresAt && ms(r.expiresAt) > ms(signer.expiresAt))) continue;
    const oldest = keys[keys.length - 1];
    await createJwk(ctx as never, {
      jwks: cfg,
      adapter: {
        createJwk: async (webKey: Record<string, unknown>) =>
          ctx.context.adapter.create({ model: "jwks", data: { ...webKey, createdAt: new Date(ms(oldest.createdAt) - 1000), expiresAt: new Date(ms(signer.expiresAt!) + (cfg.rotationInterval ?? 0) * 1000) } }),
      },
    } as never);
    made.push(`${alg} (next)`);
  }
  return made;
}
