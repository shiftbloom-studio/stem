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

type Row = { alg?: string | null; expiresAt?: Date | string | number | null };
type Ctx = { context: { adapter: { findMany(q: { model: string }): Promise<Row[]> } } };

/** Makes sure every algorithm of SIGNING_ALG has a live key in the JWKS, the signer first. Two gaps in Better Auth
 * 1.8.0-beta.13 make this necessary:
 *  - It mints a key only for the algorithm that signs, so "publish ML-DSA-65 while EdDSA still signs" publishes nothing.
 *  - When the signer has no live key, it keeps signing with the newest live key of another algorithm unless that
 *    algorithm is in keyPairConfigs. Switching SIGNING_ALG to a single other value would silently not switch.
 * Uses Better Auth's own createJwk, so keys are stored and encrypted like any other.
 * The newest key of the signing algorithm signs at once; there is no "published but not yet signing" state. */
export async function publishSigningKeys(auth: { $context: Promise<unknown> }, env: Pick<Env, "SIGNING_ALG">): Promise<SigningAlg[]> {
  const algs = signingAlgs(env);
  const ctx = { context: await auth.$context } as unknown as Ctx;
  const rows = await ctx.context.adapter.findMany({ model: "jwks" });
  const now = Date.now();
  const live = (r: Row) => !r.expiresAt || new Date(r.expiresAt).getTime() > now;
  const made: SigningAlg[] = [];
  const options = { jwks: jwksOptions(env) };
  for (const alg of algs) {
    if (rows.some((r) => r.alg === alg && live(r))) continue;
    await createJwk(ctx as never, { ...options, jwks: { ...options.jwks, keyPairConfig: KEY[alg] } } as never);
    made.push(alg);
  }
  return made;
}
