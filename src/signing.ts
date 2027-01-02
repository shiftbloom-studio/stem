// SPDX-License-Identifier: MIT
// Which algorithm signs stem's tokens (SIGNING_ALG), configured through Better Auth's own jwt plugin options.
// Post-quantum only (FIPS 204). Both need the webcrypto_modern_algorithms compatibility flag on Workers.
//   ""  or "ML-DSA-65"      ML-DSA-65. The default.
//   "ML-DSA-87"             ML-DSA-87, larger tokens.
//   "ML-DSA-65,ML-DSA-87"   signs with the first, publishes a key for the others too (staged rollout, docs/signing.md).
// The first entry is `jwks.keyPairConfig` (the signer); the rest are `jwks.keyPairConfigs` (published and advertised).
import type { JWKOptions } from "better-auth/plugins/jwt";
import { createJwk } from "better-auth/plugins/jwt";
import type { Env } from "./env";

/** Swappable in tests (to make key creation fail). */
export const deps = { createJwk };

export const SIGNING_ALGS = ["ML-DSA-65", "ML-DSA-87"] as const;
export type SigningAlg = (typeof SIGNING_ALGS)[number];

const KEY: Record<SigningAlg, JWKOptions> = {
  "ML-DSA-65": { alg: "ML-DSA-65" },
  "ML-DSA-87": { alg: "ML-DSA-87" },
};

/** New signing key every 90 days; old keys stay in the JWKS for 30 more days, longer than any signed token lives. */
export const ROTATION_INTERVAL = 60 * 60 * 24 * 90;
export const GRACE_PERIOD = 60 * 60 * 24 * 30;

/** The algorithms of SIGNING_ALG, signer first. Throws on anything unknown so a typo fails loudly. */
export function signingAlgs(env: Pick<Env, "SIGNING_ALG">): SigningAlg[] {
  const list = (env.SIGNING_ALG || "").split(",").map((s) => s.trim()).filter(Boolean);
  if (!list.length) return ["ML-DSA-65"];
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

type Row = { id?: string; alg?: string | null; publicKey?: string; createdAt: Date | string | number; expiresAt?: Date | string | number | null };
type Ctx = { context: { adapter: { findMany(q: { model: string }): Promise<Row[]>; create(q: { model: string; data: Record<string, unknown> }): Promise<unknown>; delete(q: { model: string; where: { field: string; value: unknown }[] }): Promise<unknown> } } };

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

/** A key from before stem was post-quantum only (Ed25519). Nothing accepts its signatures any more. */
const retired = (r: Row) => { const a = algOf(r); return !!a && !(SIGNING_ALGS as readonly string[]).includes(a); };

/** Keeps the JWKS ahead of the signer, and deletes retired keys from it. For every algorithm of SIGNING_ALG:
 *  1. No live key: create one with Better Auth's own createJwk. Better Auth mints a key only for the algorithm that
 *     signs, so "publish ML-DSA-87 while ML-DSA-65 still signs" would publish nothing, and when the signer has no live key
 *     it keeps signing with the newest live key of another algorithm unless that one is in keyPairConfigs.
 *  2. The signer expires within PREPUBLISH and has no successor: create the successor now. Better Auth signs with the
 *     newest live key of the algorithm by createdAt, and createJwk stamps createdAt = now, so a plain createJwk would
 *     sign at once. The successor is written through createJwk's official `adapter.createJwk` hook with a createdAt just
 *     before the signer's, so it is published now and takes over when the signer expires. Returns what was created. */
export async function publishSigningKeys(auth: { $context: Promise<unknown> }, env: Pick<Env, "SIGNING_ALG">): Promise<string[]> {
  const algs = signingAlgs(env);
  const ctx = { context: await auth.$context } as unknown as Ctx;
  const rows = await ctx.context.adapter.findMany({ model: "jwks" });
  for (const r of rows) if (retired(r) && r.id) await ctx.context.adapter.delete({ model: "jwks", where: [{ field: "id", value: r.id }] });
  const now = Date.now();
  const live = (r: Row) => !r.expiresAt || ms(r.expiresAt) > now;
  const made: string[] = [];
  const base = jwksOptions(env);
  for (const alg of algs) {
    const keys = rows.filter((r) => algOf(r) === alg && live(r)).sort((x, y) => ms(y.createdAt) - ms(x.createdAt));
    const cfg = { ...base, keyPairConfig: KEY[alg] };
    if (!keys.length) {
      await deps.createJwk(ctx as never, { jwks: cfg } as never);
      made.push(alg);
      continue;
    }
    const signer = keys[0];
    if (!signer.expiresAt || ms(signer.expiresAt) - now > PREPUBLISH * 1000) continue;
    if (keys.some((r) => r.expiresAt && signer.expiresAt && ms(r.expiresAt) > ms(signer.expiresAt))) continue;
    const oldest = keys[keys.length - 1];
    await deps.createJwk(ctx as never, {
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

/** The published keys, for checking a signature only: read from the table as it is, so this never creates a key.
 * A retired key still verifies for GRACE_PERIOD, as long as the JWKS lists it. */
export async function verificationKeys(auth: { $context: Promise<unknown> }, now = Date.now()): Promise<{ keys: Record<string, unknown>[] }> {
  const ctx = (await auth.$context) as unknown as Ctx["context"];
  const rows = await ctx.adapter.findMany({ model: "jwks" });
  const keys: Record<string, unknown>[] = [];
  for (const r of rows) {
    if (retired(r) || (r.expiresAt && ms(r.expiresAt) + GRACE_PERIOD * 1000 <= now)) continue;
    try {
      keys.push({ ...(JSON.parse(r.publicKey || "") as Record<string, unknown>), kid: r.id, alg: algOf(r) });
    } catch { /* a row without a readable public key verifies nothing */ }
  }
  return { keys };
}

/** Thrown when the configured signer's key can't be ensured. Requests that could sign answer 503 instead. */
export class SigningUnavailable extends Error {}

const ENSURE_TTL = 60_000;
/** Signer public keys this isolate has imported once: proof that the runtime can use the algorithm. An ML-DSA-65 key
 * made while the flag was on stays in the table after the flag goes off; without this check the guard would pass and
 * the signer would fail with a bare 500. */
const usable = new Set<string>();
/** Tests only: forget which signer keys this isolate has imported. */
export const resetSignerImports = () => usable.clear();
const ensured = new WeakMap<object, { alg: string; until: number }>();

/** The guard in front of every path that ends in Better Auth's signer. Makes sure the keys of SIGNING_ALG exist
 * (publishSigningKeys) and remembers it per isolate for 60 s, or until the signer's key expires if that is sooner,
 * so it is not a table scan per request. If it can't, it throws SigningUnavailable after one log line: Better Auth's
 * own fallback would otherwise sign with the newest live key of another algorithm while discovery says otherwise.
 * Only the settled result is remembered, never the promise: on Workers a promise belongs to the request that made
 * it, and when that request is cancelled it never settles, which would stall every later request of the isolate.
 * Requests that arrive while the check runs do their own. */
export async function ensureSigningKeys(auth: { $context: Promise<unknown> }, env: Pick<Env, "SIGNING_ALG" | "DB">): Promise<void> {
  const alg = env.SIGNING_ALG || "";
  const memo = ensured.get(env.DB);
  if (memo && memo.alg === alg && Date.now() < memo.until) return;
  try {
    await publishSigningKeys(auth, env);
    const ctx = (await auth.$context) as unknown as Ctx["context"];
    const now = Date.now();
    const rows = await ctx.adapter.findMany({ model: "jwks" });
    let until = now + ENSURE_TTL;
    const algs = signingAlgs(env);
    for (const a of algs) {
      const live = rows.filter((r) => algOf(r) === a && (!r.expiresAt || ms(r.expiresAt) > now));
      if (!live.length) throw new Error(`no live ${a} key after publishing`);
      const signer = live.sort((x, y) => ms(y.createdAt) - ms(x.createdAt))[0];
      if (signer.expiresAt) until = Math.min(until, ms(signer.expiresAt));
      if (a === algs[0] && signer.publicKey && !usable.has(signer.publicKey)) {
        await crypto.subtle.importKey("jwk", JSON.parse(signer.publicKey) as JsonWebKey, { name: a }, false, ["verify"]);
        usable.add(signer.publicKey);
      }
    }
    ensured.set(env.DB, { alg, until });
  } catch (e) {
    ensured.delete(env.DB);
    const flag = (e as { name?: string })?.name === "NotSupportedError";
    const msg = flag ? `SIGNING_ALG=${alg} needs the webcrypto_modern_algorithms compatibility flag` : `signing keys unavailable for SIGNING_ALG=${alg}`;
    console.error(`[stem] ${msg}`, flag ? "" : e);
    throw new SigningUnavailable(msg, { cause: e });
  }
}
