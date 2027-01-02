// SPDX-License-Identifier: MIT
// Which passkeys stem takes, by the signature algorithm of their key. ML-DSA (FIPS 204) always; P-256 (ES256) next to
// it for devices that can't make ML-DSA passkeys yet. PQ_PASSKEYS_ONLY="true" turns P-256 off: no new ones, and the
// existing ones no longer sign in or confirm anything. Turn it on only once every operator has signed in with an
// ML-DSA passkey (docs/signing.md, "Passkeys"). Ed25519 and RSA passkeys are never taken.
import { decodeCredentialPublicKey } from "@simplewebauthn/server/helpers";
import type { BetterAuthPlugin } from "better-auth";
import { createAuthMiddleware, APIError, getSessionFromCtx } from "better-auth/api";
import type { Env } from "./env";

/** COSE algorithm ids: ML-DSA-44, ML-DSA-65, ML-DSA-87. The order is the preference the browser sees. */
const ML_DSA_IDS = [-48, -49, -50] as const;
const ES256_ID = -7;

export const pqPasskeysOnly = (env: Pick<Env, "PQ_PASSKEYS_ONLY">) => env.PQ_PASSKEYS_ONLY === "true";

/** What registration offers, in order, and what a stored passkey may be. */
export const passkeyAlgs = (env: Pick<Env, "PQ_PASSKEYS_ONLY">): number[] => (pqPasskeysOnly(env) ? [...ML_DSA_IDS] : [...ML_DSA_IDS, ES256_ID]);

/** The COSE algorithm id of a stored passkey key (base64, as Better Auth writes it), or null if it can't be read. */
export function coseAlgOf(stored: string): number | null {
  try {
    const alg = (decodeCredentialPublicKey(Uint8Array.from(atob(stored), (c) => c.charCodeAt(0))) as unknown as Map<number, unknown>).get(3);
    return typeof alg === "number" ? alg : null;
  } catch {
    return null;
  }
}

export function passkeyAccepted(env: Pick<Env, "PQ_PASSKEYS_ONLY">, stored: string): boolean {
  const alg = coseAlgOf(stored);
  return alg !== null && passkeyAlgs(env).includes(alg);
}

export const PASSKEY_NOT_ACCEPTED = "PASSKEY_NOT_ACCEPTED";
export const PASSKEY_NOT_ACCEPTED_MESSAGE = "stem no longer takes this kind of passkey. Use another one, or sign in with a code by email.";

export const LAST_ACCEPTED_PASSKEY = "LAST_ACCEPTED_PASSKEY";
const LAST_ACCEPTED_PASSKEY_MESSAGE = "This is your last passkey that stem still takes. Remove the older ones first, or add another one.";

/**
 * Refuses a sign-in with a passkey stem doesn't take, before the passkey plugin looks at it. And keeps people from
 * removing their last accepted passkey while others are left: those don't sign in, but an account that has a passkey
 * may need a passkey sign-in to add one (src/operator/passkeys.ts), so they would lock themselves out.
 */
export const passkeyAlgorithms = (env: Env) =>
  ({
    id: "stem-passkey-algorithms",
    hooks: {
      before: [
        {
          matcher: (ctx) => ctx.path === "/passkey/verify-authentication",
          handler: createAuthMiddleware(async (ctx) => {
            const id = (ctx.body as { response?: { id?: unknown } } | undefined)?.response?.id;
            if (typeof id !== "string") return;
            const pk = await ctx.context.adapter.findOne<{ publicKey: string }>({ model: "passkey", where: [{ field: "credentialID", value: id }] });
            // An unknown passkey is the plugin's own answer.
            if (pk && !passkeyAccepted(env, pk.publicKey)) throw new APIError("FORBIDDEN", { code: PASSKEY_NOT_ACCEPTED, message: PASSKEY_NOT_ACCEPTED_MESSAGE });
          }),
        },
        {
          matcher: (ctx) => ctx.path === "/passkey/delete-passkey",
          handler: createAuthMiddleware(async (ctx) => {
            const s = await getSessionFromCtx(ctx);
            const id = (ctx.body as { id?: unknown } | undefined)?.id;
            // Signed-out requests and unknown ids are the endpoint's own answer.
            if (!s || typeof id !== "string") return;
            const all = await ctx.context.adapter.findMany<{ id: string; publicKey: string }>({ model: "passkey", where: [{ field: "userId", value: s.user.id }] });
            const gone = all.find((k) => k.id === id), rest = all.filter((k) => k.id !== id);
            if (gone && rest.length && passkeyAccepted(env, gone.publicKey) && !rest.some((k) => passkeyAccepted(env, k.publicKey)))
              throw new APIError("FORBIDDEN", { code: LAST_ACCEPTED_PASSKEY, message: LAST_ACCEPTED_PASSKEY_MESSAGE });
          }),
        },
      ],
    },
  }) satisfies BetterAuthPlugin;
