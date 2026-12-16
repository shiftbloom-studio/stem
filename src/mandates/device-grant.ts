// SPDX-License-Identifier: MIT
// The agent's side of the mandate flow, in OAuth terms (docs/mandates.md, "Handing a mandate to an agent"):
// the device authorization grant of RFC 8628 with a DPoP proof (RFC 9449) of the agent's key on every request.
// The device authorization endpoint is in ./plugin.ts (`/mandates/device`); the token step is the handler below,
// registered for the device code grant type on the real `/oauth2/token` through the OAuth provider's extension
// interface. It returns the mandate root itself, not an ordinary access token: nothing is written to the OAuth tables.
import { APIError } from "better-auth/api";
import { verifyDpopProof, createDpopReplayStore } from "better-auth/oauth2";
import { calculateJwkThumbprint, decodeJwt, type JWK } from "jose";
import type { Env } from "../env";

export const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
/** The one public client agents use. Built in: an agent's identity is its key, not a client id. */
export const AGENT_CLIENT = "stem-agent";
/** Algorithms an agent key may have: post-quantum first. ML-DSA needs WebCrypto support (on Workers the
 * webcrypto_modern_algorithms flag); without it the proof fails to verify, it never passes. */
export const AGENT_ALGS = ["ML-DSA-65", "ML-DSA-44", "ML-DSA-87", "EdDSA", "ES256"] as const;
/** Seconds between two polls of the token endpoint. */
export const POLL_INTERVAL_S = 5;
/** How long after the first delivery the same key may fetch the root again (a lost answer, a retry). */
export const REDELIVERY_MS = 60_000;
/** How old a DPoP proof may be. */
export const PROOF_MAX_AGE_S = 300;
/** Largest DPoP header taken: an ML-DSA-87 key and signature are about 10 KB in base64url. */
export const MAX_PROOF_BYTES = 16_384;

/** An OAuth error body (RFC 6749 section 5.2), with stem's own code where the agent should show a sentence. */
export function oauthError(error: string, description: string, stemCode?: string, status: "BAD_REQUEST" | "UNAUTHORIZED" = "BAD_REQUEST"): never {
  throw new APIError(status, { error, error_description: description, ...(stemCode ? { stem_code: stemCode } : {}) });
}

/** Only the public members of an agent key, for the core's `cnf.jwk`. Anything else is refused. */
export function publicAgentJwk(jwk: JWK): JWK {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519" && typeof jwk.x === "string") return { kty: "OKP", crv: "Ed25519", x: jwk.x };
  if (jwk.kty === "EC" && jwk.crv === "P-256" && typeof jwk.x === "string" && typeof jwk.y === "string") return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
  if (jwk.kty === "AKP" && typeof jwk.alg === "string" && jwk.alg.startsWith("ML-DSA-") && typeof jwk.pub === "string") return { kty: "AKP", alg: jwk.alg, pub: jwk.pub };
  return oauthError("invalid_dpop_proof", "the agent key must be ML-DSA-44/65/87, Ed25519 or P-256");
}

/** The algorithm name of an agent key, for the confirmation page and the person's list. */
export const agentAlg = (jwk: JWK | null | undefined) =>
  !jwk ? null : jwk.kty === "AKP" ? String(jwk.alg) : jwk.kty === "OKP" ? "EdDSA" : jwk.kty === "EC" ? "ES256" : null;

type Ctx = { headers?: Headers; context: unknown };

/** Checks the DPoP proof of an agent request to `path` (under /api/auth). Returns the agent's public key and its
 * RFC 7638 thumbprint. The proof's `jti` goes into Better Auth's replay store, so a proof works once. */
export async function agentProof(env: Env, ctx: Ctx, path: string, expectedJkt?: string) {
  const proofJwt = ctx.headers?.get("dpop");
  if (!proofJwt) return oauthError("invalid_dpop_proof", "send a DPoP proof of the agent key in the DPoP header");
  if (proofJwt.length > MAX_PROOF_BYTES) return oauthError("invalid_dpop_proof", "the DPoP proof is too large");
  const proof = await verifyDpopProof({
    proofJwt,
    method: "POST",
    url: `${new URL(env.STEM_URL).origin}/api/auth${path}`,
    signingAlgorithms: AGENT_ALGS,
    proofMaxAgeSeconds: PROOF_MAX_AGE_S,
    expectedJkt,
    replayStore: createDpopReplayStore(ctx.context as never),
  }).catch((e) => oauthError("invalid_dpop_proof", (e as Error).message || "the DPoP proof doesn't verify"));
  const jwk = publicAgentJwk(proof.jwk);
  return { jwk, thumbprint: await calculateJwkThumbprint(jwk) };
}

export const sha256b64u = async (s: string) => {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
  let out = "";
  for (const x of d) out += String.fromCharCode(x);
  return btoa(out).replace(/\+/g, "-").replace(/\//g, "_").replaceAll("=", "");
};

/** 256 random bits, base64url (43 characters). Stored only as its SHA-256. */
export function newDeviceCode() {
  let s = "";
  for (const x of crypto.getRandomValues(new Uint8Array(32))) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replaceAll("=", "");
}

type Db = {
  findOne<T>(q: { model: string; where: { field: string; value: unknown }[] }): Promise<T | null>;
  update<T>(q: { model: string; where: { field: string; value: unknown }[]; update: Record<string, unknown> }): Promise<T | null>;
};
type Row = { id: string; agentThumbprint: string; status: string; token?: string | null; mandateId?: string | null; expiresAt: Date; lastPolledAt?: Date | null; draftId?: string | null };

/** The token response: the root, typed Mandate. */
function rootOf(token: string, mandateId: string | null | undefined, now: number) {
  const root = decodeJwt(token);
  return {
    access_token: token,
    token_type: "Mandate",
    expires_in: Math.max(0, (root.exp as number) - Math.floor(now / 1000)),
    authorization_details: root.authorization_details,
    mandate_id: mandateId || root.jti,
  } as never;
}

/** The token step (RFC 8628 section 3.4/3.5) for `grant_type=urn:ietf:params:oauth:grant-type:device_code`. */
export const deviceTokenGrant = (env: Env) => async (input: { ctx: { body?: unknown; headers?: Headers; context: { adapter: unknown } } }) => {
  const { ctx } = input;
  const body = (ctx.body || {}) as Record<string, unknown>;
  if (body.client_id !== AGENT_CLIENT) return oauthError("invalid_client", `client_id must be ${AGENT_CLIENT}`, undefined, "UNAUTHORIZED");
  const code = typeof body.device_code === "string" && body.device_code.length <= 128 ? body.device_code : null;
  if (!code) return oauthError("invalid_request", "device_code is required");
  const db = ctx.context.adapter as Db;
  const row = await db.findOne<Row>({ model: "mandateRequest", where: [{ field: "deviceCodeHash", value: await sha256b64u(code) }] });
  if (!row) return oauthError("invalid_grant", "stem doesn't know this device_code");
  // Proven by the key that asked, on every poll: a device_code alone is worth nothing.
  await agentProof(env, ctx, "/oauth2/token", row.agentThumbprint);
  const now = Date.now();
  // The root is handed out once. A second poll within a minute gets it again, in case the answer never reached the
  // agent (a dropped connection); after that the code is spent. `lastPolledAt` holds the time of the first delivery.
  if (row.status === "delivered") {
    const first = row.lastPolledAt ? new Date(row.lastPolledAt).getTime() : 0;
    if (row.token && now - first < REDELIVERY_MS && new Date(row.expiresAt).getTime() > now) return rootOf(row.token, row.mandateId, now);
    if (row.token) await db.update({ model: "mandateRequest", where: [{ field: "id", value: row.id }], update: { token: null } });
    return oauthError("expired_token", "This code was used already. Ask again with the same mandate ID if you need a new one.");
  }
  if (row.status === "approved" && row.token && new Date(row.expiresAt).getTime() > now) {
    await db.update({ model: "mandateRequest", where: [{ field: "id", value: row.id }], update: { status: "delivered", lastPolledAt: new Date(now) } });
    return rootOf(row.token, row.mandateId, now);
  }
  if (new Date(row.expiresAt).getTime() <= now || row.status === "replaced") return oauthError("expired_token", "The person didn't answer in time. Ask again with the same mandate ID.");
  if (row.status === "denied") return oauthError("access_denied", "The person said no.");
  // Waiting. Polling faster than the interval (with a second of slack for timers) costs the agent a slow_down.
  const last = row.lastPolledAt ? new Date(row.lastPolledAt).getTime() : 0;
  await db.update({ model: "mandateRequest", where: [{ field: "id", value: row.id }], update: { lastPolledAt: new Date(now) } });
  if (now - last < (POLL_INTERVAL_S - 1) * 1000) return oauthError("slow_down", `Poll at most every ${POLL_INTERVAL_S} seconds.`);
  return oauthError("authorization_pending", "The person hasn't confirmed yet.");
};

/** The OAuth provider extension: the grant handler and what discovery says about it. */
export const mandateExtension = (env: Env) => ({
  name: "stem-mandates",
  grants: { [DEVICE_GRANT]: deviceTokenGrant(env) as never },
  metadata: () => ({
    device_authorization_endpoint: `${new URL(env.STEM_URL).origin}/api/auth/mandates/device`,
    authorization_details_types_supported: ["stem_mandate"],
  }),
});
