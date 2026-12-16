// SPDX-License-Identifier: MIT
// mandates(): a power of attorney the person's passkey signs. An agent asks for exact rights, the
// person reads them on stem's approval page and signs with a passkey (the WebAuthn challenge is the
// hash of the mandate), stem checks that signature and countersigns. See docs/mandates.md.
import type { BetterAuthPlugin } from "better-auth";
import { createAuthEndpoint, sessionMiddleware, APIError } from "better-auth/api";
import { signJWT } from "better-auth/plugins/jwt";
import { verifyAuthenticationResponse } from "@simplewebauthn/server";
import { decodeCredentialPublicKey } from "@simplewebauthn/server/helpers";
import { jwtVerify, EmbeddedJWK, calculateJwkThumbprint, decodeProtectedHeader, type JWK } from "jose";
import type { Env } from "../env";
import { pairwiseSecret } from "../sealed";
import { signingAlgs } from "../signing";
import { MANDATE_TYP, ML_DSA, MandateError, parseRights, rootChallenge, verifyHumanProof, b64u, type Right, type Budget, type HumanProof } from "./verify";
import { query } from "../db";
import { audit, type AuditEntry } from "../operator/audit";
import { keyWords } from "./words";
import { AGENT_CLIENT, POLL_INTERVAL_S, agentAlg, agentProof, newDeviceCode, oauthError, sha256b64u } from "./device-grant";

export const REQUEST_TYP = "mandate-request+jwt";
/** How long a person has to approve a request. */
export const REQUEST_TTL_S = 600;
export const MAX_TTL_S = 60 * 60 * 24 * 30;
export const MAX_DEPTH = 4;
/** How long a mandate the person wrote waits for an agent to ask for it. */
export const DRAFT_TTL_S = 24 * 3600;
/** Device flows one mandate may see in its life before it closes. */
export const MAX_FLOWS = 10;
/** Per person: mandates not handed over yet, created in a day, active at once. */
export const MAX_OPEN = 10;
export const MAX_PER_DAY = 20;
export const MAX_ACTIVE = 50;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ";

/** What an app accepts in a mandate, from MANDATE_APPS: {"https://drop.example.com": {"name": "drop",
 * "actions": {"upload": "Upload files", ...}}}. Requests for anything else are refused. */
export type MandateApps = Record<string, { name: string; actions: Record<string, string> }>;
export function mandateApps(env: Env): MandateApps {
  if (!env.MANDATE_APPS) return {};
  try {
    const raw = JSON.parse(env.MANDATE_APPS) as Record<string, { name?: unknown; actions?: unknown }>;
    const out: MandateApps = {};
    for (const [origin, v] of Object.entries(raw || {})) {
      let o: string;
      try { o = new URL(origin).origin; } catch { continue; }
      if (!v || typeof v.name !== "string" || !v.actions || typeof v.actions !== "object") continue;
      const actions: Record<string, string> = {};
      for (const [a, label] of Object.entries(v.actions as Record<string, unknown>)) if (typeof label === "string") actions[a] = label;
      out[o] = { name: v.name, actions };
    }
    return out;
  } catch {
    console.error("[stem] MANDATE_APPS is not valid JSON");
    return {};
  }
}

export const mandatesEnabled = (env: Env) => !!env.MANDATE && Object.keys(mandateApps(env)).length > 0;

type Where = { field: string; value: unknown; operator?: "lt" | "gt" | "in" | "ne" };
type Db = {
  create<T>(q: { model: string; data: Record<string, unknown>; forceAllowId?: boolean }): Promise<T>;
  findOne<T>(q: { model: string; where: Where[] }): Promise<T | null>;
  findMany<T>(q: { model: string; where?: Where[]; limit?: number; sortBy?: { field: string; direction: "asc" | "desc" } }): Promise<T[]>;
  update<T>(q: { model: string; where: { field: string; value: unknown }[]; update: Record<string, unknown> }): Promise<T | null>;
  updateMany(q: { model: string; where: Where[]; update: Record<string, unknown> }): Promise<unknown>;
  deleteMany(q: { model: string; where: Where[] }): Promise<unknown>;
};

export type RequestTerms = { rights: Right[]; purpose: string; ttl: number; del_max_depth: number; budget: Budget };
export type RequestRow = {
  id: string;
  userCode: string;
  agentJwk: string;
  agentThumbprint: string;
  terms: string;
  /** `replaced`: the same agent key asked again for the same mandate, and the newer request counts.
   * `delivered`: the device grant handed the root out (src/mandates/device-grant.ts). */
  status: "pending" | "approved" | "delivered" | "denied" | "replaced";
  userId?: string | null;
  core?: string | null;
  token?: string | null;
  mandateId?: string | null;
  createdAt: Date;
  expiresAt: Date;
  /** Set for requests of the device flow: the mandate the person wrote (mandateDraft.id). */
  draftId?: string | null;
  /** The draft id while this request waits for the person; null once answered. Unique: one pending request per mandate. */
  pendingFor?: string | null;
  deviceCodeHash?: string | null;
  country?: string | null;
  lastPolledAt?: Date | null;
};
export type MandateRow = {
  id: string; userId: string; purpose: string; rights: string; agentThumbprint: string; passkeyId: string; status: string; createdAt: Date; expiresAt: Date; revokedAt?: Date | null;
  name?: string | null; agentJwk?: string | null; budget?: string | null; assignedAt?: Date | null; assignCountry?: string | null; renewsId?: string | null;
};
export type DraftStatus = "open" | "assigned" | "lapsed" | "locked" | "discarded";
/** A mandate the person wrote, before (and after) an agent got it. Its id becomes the root's jti. */
export type DraftRow = { id: string; userId: string; name: string; terms: string; status: DraftStatus; assignBy: Date; flowCount: number; renewsId?: string | null; createdAt: Date };
type PasskeyRow = { id: string; userId: string; credentialID: string; publicKey: string; counter: number; transports?: string | null; name?: string | null };

const bad = (message: string, code = "INVALID_REQUEST") => new APIError("BAD_REQUEST", { code, message });
const str = (v: unknown, max = 200) => (typeof v === "string" && v.length > 0 && v.length <= max ? v : null);
const nat = (v: unknown) => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null);

/** Eight letters from CODE_ALPHABET without modulo bias: bytes at or above the largest multiple of its
 * length are thrown away. */
function userCode() {
  const n = CODE_ALPHABET.length;
  const limit = 256 - (256 % n);
  let c = "";
  while (c.length < 8) for (const x of crypto.getRandomValues(new Uint8Array(16))) if (x < limit && c.length < 8) c += CODE_ALPHABET[x % n];
  return `${c.slice(0, 4)}-${c.slice(4)}`;
}

/** Checks what an agent asks for against MANDATE_APPS. */
export function parseTerms(apps: MandateApps, p: Record<string, unknown>): RequestTerms {
  let rights: Right[];
  try {
    rights = parseRights(p.authorization_details);
  } catch (e) {
    throw bad((e as Error).message);
  }
  for (const r of rights)
    for (const l of r.locations) {
      const app = apps[l];
      if (!app) throw bad(`${l} doesn't take mandates`, "UNKNOWN_APP");
      for (const a of r.actions) if (!app.actions[a]) throw bad(`${app.name} has no action "${a}"`, "UNKNOWN_ACTION");
    }
  const purpose = str(p.purpose);
  if (!purpose) throw bad("purpose is required (up to 200 characters): the person reads it before signing");
  const ttl = p.ttl === undefined ? 86400 : nat(p.ttl);
  if (ttl === null || ttl < 60 || ttl > MAX_TTL_S) throw bad(`ttl must be between 60 and ${MAX_TTL_S} seconds`);
  const depth = p.del_max_depth === undefined ? 0 : nat(p.del_max_depth);
  if (depth === null || depth > MAX_DEPTH) throw bad(`del_max_depth must be between 0 and ${MAX_DEPTH}`);
  const budget: Budget = {};
  const b = (p.budget || {}) as Record<string, unknown>;
  if (typeof b !== "object") throw bad("budget must be an object");
  for (const k of Object.keys(b)) if (k !== "bytes" && k !== "calls") throw bad(`unknown budget field ${k}`);
  if (b.bytes !== undefined) { const v = nat(b.bytes); if (v === null) throw bad("budget.bytes must be a whole number"); budget.bytes = v; }
  if (b.calls !== undefined) { const v = nat(b.calls); if (v === null) throw bad("budget.calls must be a whole number"); budget.calls = v; }
  return { rights, purpose, ttl, del_max_depth: depth, budget };
}

/** Hosts of pairwise (sealed) clients' redirect URIs. */
async function pairwiseHosts(db: Db): Promise<Set<string>> {
  const clients = await db.findMany<{ redirectUris?: unknown }>({ model: "oauthClient", where: [{ field: "subjectType", value: "pairwise" }], limit: 500 });
  const hosts = new Set<string>();
  for (const c of clients) {
    const raw = c.redirectUris;
    let list: unknown = raw;
    if (typeof raw === "string") { try { list = JSON.parse(raw); } catch { list = raw.split(","); } }
    for (const u of Array.isArray(list) ? list : []) { try { hosts.add(new URL(String(u).trim()).host); } catch { /* not a URL */ } }
  }
  return hosts;
}

/** A passkey whose key stem can't put into a mandate: an unknown key type, or ML-DSA on a runtime without it. */
export class UnsupportedPasskey extends Error {}
const UNSUPPORTED = "This passkey can't sign mandates yet. Use another passkey.";

/** COSE algorithm ids of ML-DSA (COSE label 3 of an AKP key). */
const COSE_ML_DSA: Record<number, (typeof ML_DSA)[number]> = { [-48]: "ML-DSA-44", [-49]: "ML-DSA-65", [-50]: "ML-DSA-87" };

/** COSE public key (as Better Auth stores it, base64) → JWK, for the human proof inside the token. */
export function coseToJwk(stored: string): JWK {
  // COSE_Key (RFC 9052): 1 kty, 3 alg, -1 crv or n or pub, -2 x or e, -3 y. kty 2 = EC2, 1 = OKP, 3 = RSA, 7 = AKP (ML-DSA).
  let key: Map<number, unknown>;
  try {
    key = decodeCredentialPublicKey(Uint8Array.from(atob(stored), (c) => c.charCodeAt(0))) as unknown as Map<number, unknown>;
  } catch {
    throw new UnsupportedPasskey("passkey key is not a COSE key");
  }
  const bytes = (k: number) => {
    const v = key.get(k);
    if (!(v instanceof Uint8Array)) throw new UnsupportedPasskey(`passkey key lacks COSE label ${k}`);
    return b64u(v);
  };
  const kty = key.get(1), crv = key.get(-1), alg = key.get(3);
  // The alg label must match the key type: registration (SimpleWebAuthn) refuses keys without a numeric alg, so every
  // stored key has one. An RSA key with PS256 (-37) would otherwise be offered and then fail as a wrong signature.
  if (kty === 2 && crv === 1 && alg === -7) return { kty: "EC", crv: "P-256", x: bytes(-2), y: bytes(-3) };
  if (kty === 1 && crv === 6 && alg === -8) return { kty: "OKP", crv: "Ed25519", x: bytes(-2) };
  if (kty === 3 && alg === -257) return { kty: "RSA", n: bytes(-1), e: bytes(-2) };
  if (kty === 7 && typeof alg === "number" && COSE_ML_DSA[alg]) return { kty: "AKP", alg: COSE_ML_DSA[alg], pub: bytes(-1) };
  throw new UnsupportedPasskey("unsupported passkey key type");
}

/** ML-DSA parameter sets this isolate has imported a passkey key for. Only a successful import counts; failures are
 * not remembered, so one malformed key can't mark an algorithm unusable for the others. */
const mlDsaSupported = new Set<string>();
/** Tests only: forget what this isolate learned about ML-DSA support. */
export const resetMlDsaSupport = () => mlDsaSupported.clear();

/** The passkey's key as a JWK, if this runtime can verify it: ML-DSA needs WebCrypto support (on Workers the
 * webcrypto_modern_algorithms flag). Any import error means not supported. Throws UnsupportedPasskey otherwise. */
async function mandateKey(stored: string): Promise<JWK> {
  const jwk = coseToJwk(stored);
  if (jwk.kty !== "AKP") return jwk;
  const alg = jwk.alg as string;
  if (!mlDsaSupported.has(alg)) {
    const ok = await crypto.subtle.importKey("jwk", jwk as JsonWebKey, { name: alg }, false, ["verify"]).then(() => true, () => false);
    if (!ok) throw new UnsupportedPasskey(`this runtime can't verify ${alg} passkeys`);
    mlDsaSupported.add(alg);
  }
  return jwk;
}

export const mandateObject = (env: Env, id: string) => env.MANDATE!.get(env.MANDATE!.idFromName(id));

/** Account deletion: stop every active mandate of the person in its object before the rows cascade away. */
export async function stopMandatesOf(env: Env, userId: string) {
  if (!env.MANDATE) return;
  const rows = await query<{ id: string }>(env.DB, `select "id" from "mandate" where "userId" = ?1 and "status" = 'active'`, userId);
  for (const r of rows) await mandateObject(env, r.id).revoke();
}

/** For "Download my data": the person's mandates, written and handed over, with their terms and times. No trails
 * (those live in each mandate's object), no tokens and no key material: only the public thumbprint of the agent's key. */
export async function exportMandates(env: Env, userId: string): Promise<Record<string, unknown>> {
  try {
    const now = Date.now();
    const given = await query<MandateRow>(env.DB, `select * from "mandate" where "userId" = ?1 order by "createdAt"`, userId);
    const written = await query<DraftRow>(env.DB, `select * from "mandateDraft" where "userId" = ?1 and "status" != 'assigned' order by "createdAt"`, userId);
    const terms = (s: string) => { try { return JSON.parse(s) as RequestTerms; } catch { return null; } };
    return {
      mandates: given.map((m) => {
        const expired = new Date(m.expiresAt).getTime() < now;
        let alg: string | null = null;
        try { alg = m.agentJwk ? agentAlg(JSON.parse(m.agentJwk) as JWK) : null; } catch { alg = null; }
        return {
          id: m.id, name: m.name ?? null, purpose: m.purpose,
          // As last recorded here: an agent stopped from the dashboard shows as revoked; a lapsed one as expired.
          state: m.status === "active" && expired ? "expired" : m.status,
          rights: JSON.parse(m.rights) as Right[], budget: m.budget ? (JSON.parse(m.budget) as Budget) : null,
          created_at: iso(m.createdAt), assigned_at: iso(m.assignedAt), expires_at: iso(m.expiresAt), stopped_at: iso(m.revokedAt),
          agent_key_thumbprint: m.agentThumbprint, agent_key_alg: alg, assigned_from_country: m.assignCountry ?? null, passkey_id: m.passkeyId,
        };
      }),
      mandates_not_handed_over: written.map((d) => {
        const t = terms(d.terms);
        return {
          id: d.id, name: d.name, purpose: t?.purpose ?? null, state: draftState(d, now), rights: t?.rights ?? [],
          lifetime_seconds: t?.ttl ?? null, helper_levels: t?.del_max_depth ?? null, budget: t?.budget ?? null,
          created_at: iso(d.createdAt), hand_over_by: iso(d.assignBy),
        };
      }),
    };
  } catch {
    // Before the migration that added mandates the tables don't exist yet.
    return {};
  }
}

export const mandates = (env: Env) =>
  ({
    id: "stem-mandates",
    schema: {
      mandateRequest: {
        fields: {
          userCode: { type: "string", required: true },
          agentJwk: { type: "string", required: true },
          agentThumbprint: { type: "string", required: true },
          terms: { type: "string", required: true },
          status: { type: "string", required: true },
          userId: { type: "string", required: false, references: { model: "user", field: "id", onDelete: "cascade" } },
          core: { type: "string", required: false },
          token: { type: "string", required: false },
          mandateId: { type: "string", required: false },
          createdAt: { type: "date", required: true },
          expiresAt: { type: "date", required: true, index: true },
          draftId: { type: "string", required: false, index: true },
          pendingFor: { type: "string", required: false, unique: true },
          deviceCodeHash: { type: "string", required: false, unique: true },
          country: { type: "string", required: false },
          lastPolledAt: { type: "date", required: false },
        },
      },
      mandateDraft: {
        fields: {
          userId: { type: "string", required: true, references: { model: "user", field: "id", onDelete: "cascade" }, index: true },
          name: { type: "string", required: true },
          terms: { type: "string", required: true },
          status: { type: "string", required: true },
          assignBy: { type: "date", required: true },
          flowCount: { type: "number", required: true },
          renewsId: { type: "string", required: false },
          createdAt: { type: "date", required: true },
        },
      },
      mandate: {
        fields: {
          userId: { type: "string", required: true, references: { model: "user", field: "id", onDelete: "cascade" }, index: true },
          purpose: { type: "string", required: true },
          rights: { type: "string", required: true },
          agentThumbprint: { type: "string", required: true },
          passkeyId: { type: "string", required: true },
          status: { type: "string", required: true },
          createdAt: { type: "date", required: true },
          expiresAt: { type: "date", required: true },
          revokedAt: { type: "date", required: false },
          name: { type: "string", required: false },
          agentJwk: { type: "string", required: false },
          budget: { type: "string", required: false },
          assignedAt: { type: "date", required: false },
          assignCountry: { type: "string", required: false },
          renewsId: { type: "string", required: false },
        },
      },
    },
    endpoints: {
      /** An agent asks for a mandate. No session: the request is a JWT signed by the agent's own key. */
      requestMandate: createAuthEndpoint("/mandates/request", { method: "POST" }, async (ctx) => {
        if (!mandatesEnabled(env)) throw new APIError("NOT_FOUND", { message: "mandates are not enabled here" });
        const jwt = str((ctx.body as { request?: unknown })?.request, 16_384);
        if (!jwt) throw bad("send {request: <JWT signed by the agent key, with the public key in the jwk header>}");
        let header;
        try { header = decodeProtectedHeader(jwt); } catch { throw bad("request is not a JWT"); }
        if (header.typ !== REQUEST_TYP) throw bad(`request typ must be ${REQUEST_TYP}`);
        const { payload, protectedHeader } = await jwtVerify(jwt, EmbeddedJWK, { typ: REQUEST_TYP, algorithms: ["EdDSA", "ES256"], maxTokenAge: 300, clockTolerance: 30 }).catch((e) => {
          throw bad(`request signature: ${(e as Error).message}`);
        });
        // Only the public members of the key are kept and signed into the mandate, whatever else the header carried.
        const sentJwk = protectedHeader.jwk as JWK;
        const agentJwk: JWK | null =
          sentJwk.kty === "OKP" && sentJwk.crv === "Ed25519" && typeof sentJwk.x === "string" ? { kty: "OKP", crv: "Ed25519", x: sentJwk.x }
          : sentJwk.kty === "EC" && sentJwk.crv === "P-256" && typeof sentJwk.x === "string" && typeof sentJwk.y === "string" ? { kty: "EC", crv: "P-256", x: sentJwk.x, y: sentJwk.y }
          : null;
        if (!agentJwk) throw bad("the agent key must be Ed25519 or P-256");
        const terms = parseTerms(mandateApps(env), payload as Record<string, unknown>);
        const db = ctx.context.adapter as unknown as Db;
        // A mandate names the person by stem's shared user id. Sealed apps (src/sealed.ts) must never see it.
        if (pairwiseSecret(env)) {
          const sealedHosts = await pairwiseHosts(db);
          for (const r of terms.rights)
            for (const l of r.locations) if (sealedHosts.has(new URL(l).host)) throw bad(`${l} is a sealed app and doesn't take mandates`, "SEALED_APP");
        }
        const now = new Date();
        // Old requests go when new ones come; approved ones keep their token only until they expire.
        await db.deleteMany({ model: "mandateRequest", where: [{ field: "expiresAt", operator: "lt", value: now }] });
        const row = await db.create<RequestRow>({
          model: "mandateRequest",
          data: {
            userCode: userCode(),
            agentJwk: JSON.stringify(agentJwk),
            agentThumbprint: await calculateJwkThumbprint(agentJwk),
            terms: JSON.stringify(terms),
            status: "pending",
            createdAt: now,
            expiresAt: new Date(now.getTime() + REQUEST_TTL_S * 1000),
          },
        });
        const origin = new URL(env.STEM_URL).origin;
        return ctx.json({ request_id: row.id, user_code: row.userCode, approve_url: `${origin}/mandates/approve?request=${encodeURIComponent(row.id)}`, expires_in: REQUEST_TTL_S, interval: 3 });
      }),

      /** The agent picks up its mandate once the person signed. The token is bound to the agent's key,
       * so the request id alone is worth nothing to anyone else. */
      collectMandate: createAuthEndpoint("/mandates/collect", { method: "POST" }, async (ctx) => {
        const id = str((ctx.body as { request_id?: unknown })?.request_id, 64);
        if (!id) throw bad("request_id is required");
        const row = await (ctx.context.adapter as unknown as Db).findOne<RequestRow>({ model: "mandateRequest", where: [{ field: "id", value: id }] });
        // A mandate the person wrote is collected only through the device grant, where the agent's key proves itself.
        // Its request id is shown on the owner's pages, so by itself it must never hand out the root.
        if (!row || row.draftId || new Date(row.expiresAt).getTime() < Date.now()) return ctx.json({ status: "expired" });
        if (row.status === "approved" && row.token) return ctx.json({ status: "approved", mandate: row.token });
        return ctx.json({ status: row.status === "denied" ? "denied" : "pending" });
      }),

      /** The approval page asks for the exact mandate to sign: its hash becomes the WebAuthn challenge. */
      prepareMandate: createAuthEndpoint("/mandates/prepare", { method: "POST", use: [sessionMiddleware] }, async (ctx) => {
        const db = ctx.context.adapter as unknown as Db;
        const user = ctx.context.session.user;
        const row = await pendingRequest(db, (ctx.body as { request_id?: unknown })?.request_id, user.id);
        // A request of the device flow: the mandate must be this person's and still waiting for its agent.
        if (row.draftId) await liveDraft(db, row.draftId, user.id);
        const passkeys = await db.findMany<PasskeyRow>({ model: "passkey", where: [{ field: "userId", value: user.id }], limit: 50 });
        if (!passkeys.length) throw bad("Add a passkey to your account first. A mandate is signed with one.", "NO_PASSKEY");
        // Offer only passkeys whose signature can go into a mandate here.
        const usable = (await Promise.all(passkeys.map((p) => mandateKey(p.publicKey).then(() => p, () => null)))).filter((p): p is PasskeyRow => !!p);
        if (!usable.length) throw bad("Your passkeys can't sign mandates yet. Add another passkey, for example on another device.", "UNSUPPORTED_PASSKEY");
        const terms = JSON.parse(row.terms) as RequestTerms;
        const now = Math.floor(Date.now() / 1000);
        const origin = new URL(env.STEM_URL).origin;
        const core: Record<string, unknown> = {
          iss: origin,
          sub: user.id,
          aud: [...new Set(terms.rights.flatMap((r) => r.locations))],
          // The mandate ID the person handed over, for the device flow; a new one for the agent-first flow.
          jti: row.draftId || crypto.randomUUID(),
          iat: now,
          exp: now + terms.ttl,
          cnf: { jwk: JSON.parse(row.agentJwk) },
          authorization_details: terms.rights,
          del_depth: 0,
          del_max_depth: terms.del_max_depth,
          purpose: terms.purpose,
        };
        if (Object.keys(terms.budget).length) core.budget = terms.budget;
        await db.update({ model: "mandateRequest", where: [{ field: "id", value: row.id }], update: { userId: user.id, core: JSON.stringify(core) } });
        return ctx.json({
          mandate: core,
          publicKey: {
            challenge: await rootChallenge(core),
            rpId: new URL(env.STEM_URL).hostname,
            allowCredentials: usable.map((p) => ({ id: p.credentialID, type: "public-key", transports: p.transports ? p.transports.split(",") : undefined })),
            userVerification: "required",
            timeout: 120_000,
          },
        });
      }),

      /** The person signed: check the passkey signed exactly this mandate, then countersign it. */
      approveMandate: createAuthEndpoint("/mandates/approve", { method: "POST", use: [sessionMiddleware] }, async (ctx) => {
        const db = ctx.context.adapter as unknown as Db;
        const user = ctx.context.session.user;
        const body = ctx.body as { request_id?: unknown; response?: { id?: unknown; response?: Record<string, unknown> } };
        const row = await pendingRequest(db, body?.request_id, user.id);
        if (!row.core || row.userId !== user.id) throw bad("Prepare the mandate first.", "NOT_PREPARED");
        const core = JSON.parse(row.core) as Record<string, unknown> & { jti: string; exp: number; budget?: Budget };
        const resp = body.response;
        const credentialId = str(resp?.id, 1024);
        if (!credentialId || !resp?.response) throw bad("response is the passkey assertion");
        const pk = await db.findOne<PasskeyRow>({ model: "passkey", where: [{ field: "credentialID", value: credentialId }] });
        if (!pk || pk.userId !== user.id) throw bad("That passkey isn't on your account.", "PASSKEY_NOT_FOUND");
        const jwk = await mandateKey(pk.publicKey).catch((e) => {
          if (e instanceof UnsupportedPasskey) throw bad(UNSUPPORTED, "UNSUPPORTED_PASSKEY");
          throw e;
        });
        const challenge = await rootChallenge(core);
        const origin = new URL(env.STEM_URL).origin;
        const rpId = new URL(env.STEM_URL).hostname;
        const v = await verifyAuthenticationResponse({
          response: resp as never,
          expectedChallenge: challenge,
          expectedOrigin: origin,
          expectedRPID: rpId,
          credential: { id: pk.credentialID, publicKey: Uint8Array.from(atob(pk.publicKey), (c) => c.charCodeAt(0)), counter: pk.counter, transports: pk.transports ? (pk.transports.split(",") as never) : undefined },
          requireUserVerification: true,
        }).catch(() => ({ verified: false as const, authenticationInfo: undefined }));
        if (!v.verified || !v.authenticationInfo) throw bad("The passkey didn't sign this mandate.", "SIGNATURE_INVALID");
        await db.update({ model: "passkey", where: [{ field: "id", value: pk.id }], update: { counter: v.authenticationInfo.newCounter } });
        const a = resp.response as { authenticatorData: string; clientDataJSON: string; signature: string };
        const hp: HumanProof = { id: credentialId, jwk, authenticatorData: a.authenticatorData, clientDataJSON: a.clientDataJSON, signature: a.signature };
        // The same check every app runs. If stem's own verifier refuses, nobody gets a token.
        await verifyHumanProof(hp, challenge, origin, rpId).catch((e) => {
          if (e instanceof MandateError && e.code === "unsupported_passkey") throw bad(UNSUPPORTED, "UNSUPPORTED_PASSKEY");
          throw bad(`The passkey proof doesn't verify: ${(e as Error).message}`, "SIGNATURE_INVALID");
        });
        const jwtPlugin = ctx.context.getPlugin("jwt") as { options?: unknown } | null;
        const token = await signJWT(ctx as never, { options: jwtPlugin?.options as never, payload: { ...core, hp } as never, header: { typ: MANDATE_TYP } as never });
        // Fail closed: a root signed with anything but the configured signer never leaves stem.
        const signedWith = decodeProtectedHeader(token).alg;
        if (signedWith !== signingAlgs(env)[0]) {
          console.error(`[stem] mandate root signed with ${signedWith}, SIGNING_ALG says ${signingAlgs(env)[0]}`);
          throw new APIError("SERVICE_UNAVAILABLE", { message: "Token signing is not available right now." });
        }
        const terms = JSON.parse(row.terms) as RequestTerms;
        if (!row.draftId) {
          // The agent-first flow, as before.
          await db.create({
            model: "mandate",
            data: { id: core.jti, userId: user.id, purpose: terms.purpose, rights: JSON.stringify(terms.rights), agentThumbprint: row.agentThumbprint, passkeyId: pk.id, status: "active", createdAt: new Date(), expiresAt: new Date(core.exp * 1000) },
            forceAllowId: true,
          });
          await mandateObject(env, core.jti).open(core.exp, core.budget || {});
          await db.update({ model: "mandateRequest", where: [{ field: "id", value: row.id }], update: { status: "approved", token, mandateId: core.jti } });
          return ctx.json({ approved: true, mandate_id: core.jti });
        }
        // The device flow: one mandate, one agent, once. Three guards, any of which throws the signed token away.
        const draft = await liveDraft(db, row.draftId, user.id);
        if (core.jti !== draft.id) throw bad("Prepare the mandate first.", "NOT_PREPARED");
        const taken = () => new APIError("CONFLICT", { code: "ALREADY_ASSIGNED", message: "This mandate already belongs to an agent." });
        // Only a lost race answers ALREADY_ASSIGNED. Any other failure leaves nothing taken and says to try again.
        const failed = (step: string, e: unknown) => {
          console.error(`[stem] handing a mandate over failed at ${step}`, e);
          return new APIError("SERVICE_UNAVAILABLE", { code: "TRY_AGAIN", message: "Something went wrong on our side and nothing was handed over. Confirm again in a moment." });
        };
        const putBack = () => query(env.DB, `update "mandateDraft" set "status" = 'open' where "id" = ?1 and "status" = 'assigned'`, draft.id).catch((e) => console.error("[stem] could not put a mandate back to open", e));
        // (1) open → assigned, as one conditional statement.
        const won = await query<{ id: string }>(env.DB, `update "mandateDraft" set "status" = 'assigned' where "id" = ?1 and "status" = 'open' returning "id"`, draft.id).catch(async (e) => { throw failed("take", e); });
        if (!won.length) throw taken();
        // (2) the mandate ID is the primary key of the mandate row.
        const at = new Date();
        try {
          await db.create({
            model: "mandate",
            data: {
              id: core.jti, userId: user.id, purpose: terms.purpose, rights: JSON.stringify(terms.rights), agentThumbprint: row.agentThumbprint, passkeyId: pk.id, status: "active", createdAt: at, expiresAt: new Date(core.exp * 1000),
              name: draft.name, agentJwk: row.agentJwk, budget: JSON.stringify(terms.budget || {}), assignedAt: at, assignCountry: row.country ?? null,
            },
            forceAllowId: true,
          });
        } catch (e) {
          // A row with this ID is the sign of a mandate that was handed over already; anything else is an outage.
          if (/unique|primary key|constraint/i.test(String((e as Error)?.message ?? e))) throw taken();
          await putBack();
          throw failed("mandate row", e);
        }
        // (3) the object opens once.
        const opened = await mandateObject(env, core.jti).open(core.exp, core.budget || {}).catch(async (e) => {
          await query(env.DB, `delete from "mandate" where "id" = ?1`, core.jti).catch(() => {});
          await putBack();
          throw failed("object", e);
        });
        if (!opened) throw taken();
        const delivered = { status: "approved", token, mandateId: core.jti, pendingFor: null };
        await db.update({ model: "mandateRequest", where: [{ field: "id", value: row.id }], update: delivered }).catch(() => db.update({ model: "mandateRequest", where: [{ field: "id", value: row.id }], update: delivered })).catch(async (e) => {
          // The object is open and cannot be opened again, so this ID is spent: stop it, and say so.
          await mandateObject(env, core.jti).revoke().catch(() => {});
          await db.update({ model: "mandate", where: [{ field: "id", value: core.jti }], update: { status: "revoked", revokedAt: new Date() } }).catch(() => {});
          await query(env.DB, `update "mandateDraft" set "status" = 'discarded' where "id" = ?1`, draft.id).catch(() => {});
          throw failed("delivery", e);
        });
        await mandateAudit(env, ctx.headers, { actor: user.id, action: "mandate.assign", targetId: core.jti, summary: "Handed a mandate to an agent", detail: { thumbprint: row.agentThumbprint, alg: agentAlg(JSON.parse(row.agentJwk)), passkey: pk.id } });
        return ctx.json({ approved: true, mandate_id: core.jti });
      }),

      denyMandate: createAuthEndpoint("/mandates/deny", { method: "POST", use: [sessionMiddleware] }, async (ctx) => {
        const db = ctx.context.adapter as unknown as Db;
        const row = await pendingRequest(db, (ctx.body as { request_id?: unknown })?.request_id, ctx.context.session.user.id);
        await db.update({ model: "mandateRequest", where: [{ field: "id", value: row.id }], update: { status: "denied", userId: ctx.context.session.user.id, ...(row.draftId ? { pendingFor: null } : {}) } });
        if (row.draftId) await mandateAudit(env, ctx.headers, { actor: ctx.context.session.user.id, action: "mandate.refuse", targetId: row.draftId, summary: "Refused an agent", detail: { thumbprint: row.agentThumbprint } });
        return ctx.json({ denied: true });
      }),

      /** "Your agents" on the account page: every mandate with its live state, and the ones not handed over yet. */
      listMandates: createAuthEndpoint("/mandates/list", { method: "GET", use: [sessionMiddleware] }, async (ctx) => {
        ctx.setHeader("cache-control", "no-store");
        const db = ctx.context.adapter as unknown as Db;
        const userId = ctx.context.session.user.id;
        const rows = await db.findMany<MandateRow>({ model: "mandate", where: [{ field: "userId", value: userId }], limit: 100, sortBy: { field: "createdAt", direction: "desc" } });
        const drafts = await db.findMany<DraftRow>({ model: "mandateDraft", where: [{ field: "userId", value: userId }, { field: "status", operator: "in", value: ["open", "lapsed", "locked"] }], limit: 100, sortBy: { field: "createdAt", direction: "desc" } });
        const apps = mandateApps(env);
        const passkeys = new Map((await db.findMany<PasskeyRow>({ model: "passkey", where: [{ field: "userId", value: userId }], limit: 50 })).map((p) => [p.id, p]));
        const out: (Record<string, unknown> & { created_at: string })[] = await Promise.all(
          rows.map(async (m) => {
            const v = await mandateView(env, m, apps, passkeys.get(m.passkeyId) || null);
            return {
              id: m.id, kind: "mandate" as const, name: v.name, purpose: m.purpose, status: v.state, state: v.state,
              created_at: v.created_at, expires_at: v.expires_at, assign_by: null, remaining: v.remaining, calls: v.calls, rights: v.rights,
              words: v.agent.words, budget: v.budget, algs: { agent: v.agent.alg, passkey: v.passkey.alg }, asking: null,
            };
          }),
        );
        const now = Date.now();
        for (const d of drafts) {
          const v = await draftView(db, d, apps, now);
          out.push({
            id: d.id, kind: "draft", name: d.name, purpose: v.purpose, status: v.state, state: v.state,
            created_at: v.created_at, expires_at: v.assign_by, assign_by: v.assign_by, remaining: null, calls: null, rights: v.rights,
            words: v.asking?.words ?? null, budget: v.terms.budget, algs: null, asking: v.asking,
          });
        }
        out.sort((a, b) => b.created_at.localeCompare(a.created_at));
        return ctx.json(out);
      }),

      /** The person writes the terms; stem keeps them under a new mandate ID until one agent asks for them. Nothing is signed. */
      createMandate: createAuthEndpoint("/mandates/create", { method: "POST", use: [sessionMiddleware] }, async (ctx) => {
        if (!mandatesEnabled(env)) throw new APIError("NOT_FOUND", { message: "mandates are not enabled here" });
        const db = ctx.context.adapter as unknown as Db;
        const userId = ctx.context.session.user.id;
        const body = (ctx.body || {}) as { name?: unknown; terms?: unknown };
        const name = typeof body.name === "string" ? body.name.trim() : "";
        if (!name || name.length > 80) throw bad("Give the mandate a name of up to 80 characters. Only you see it.", "NAME_REQUIRED");
        if (!body.terms || typeof body.terms !== "object" || Array.isArray(body.terms)) throw bad("terms is required");
        const terms = parseTerms(mandateApps(env), body.terms as Record<string, unknown>);
        await refuseSealed(env, db, terms);
        const now = Date.now();
        const mine = await db.findMany<DraftRow>({ model: "mandateDraft", where: [{ field: "userId", value: userId }], limit: 1000 });
        if (mine.filter((d) => d.status === "open" && new Date(d.assignBy).getTime() > now).length >= MAX_OPEN)
          throw bad(`You have ${MAX_OPEN} mandates that no agent has asked for yet. Throw one away first.`, "TOO_MANY_OPEN");
        if (mine.filter((d) => new Date(d.createdAt).getTime() > now - 86_400_000).length >= MAX_PER_DAY) throw bad(`You made ${MAX_PER_DAY} mandates today. Try again tomorrow.`, "TOO_MANY_TODAY");
        const active = await db.findMany<MandateRow>({ model: "mandate", where: [{ field: "userId", value: userId }, { field: "status", value: "active" }], limit: 1000 });
        if (active.filter((m) => new Date(m.expiresAt).getTime() > now).length >= MAX_ACTIVE) throw bad(`You have ${MAX_ACTIVE} active agents. Stop one first.`, "TOO_MANY_ACTIVE");
        const id = crypto.randomUUID();
        const assignBy = new Date(now + DRAFT_TTL_S * 1000);
        await db.create({ model: "mandateDraft", data: { id, userId, name, terms: JSON.stringify(terms), status: "open", assignBy, flowCount: 0, createdAt: new Date(now) }, forceAllowId: true });
        await mandateAudit(env, ctx.headers, { actor: userId, action: "mandate.create", targetId: id, summary: "Wrote a mandate" });
        return ctx.json({ mandate_id: id, assign_by: assignBy.toISOString() });
      }),

      /** Throws a mandate that no agent got away. Its ID stops working at once; a waiting request dies with it. */
      discardMandate: createAuthEndpoint("/mandates/discard", { method: "POST", use: [sessionMiddleware] }, async (ctx) => {
        const db = ctx.context.adapter as unknown as Db;
        const userId = ctx.context.session.user.id;
        const d = await ownDraft(db, (ctx.body as { id?: unknown })?.id, userId);
        if (d.status === "assigned") throw bad("This mandate belongs to an agent. Stop it instead.", "ALREADY_ASSIGNED");
        if (d.status !== "discarded") {
          await query(env.DB, `update "mandateDraft" set "status" = 'discarded' where "id" = ?1 and "status" <> 'assigned'`, d.id);
          await db.updateMany({ model: "mandateRequest", where: [{ field: "pendingFor", value: d.id }], update: { status: "denied", pendingFor: null } });
          await mandateAudit(env, ctx.headers, { actor: userId, action: "mandate.discard", targetId: d.id, summary: "Threw a mandate away" });
        }
        return ctx.json({ discarded: true });
      }),

      /** The ID page's state: waiting, an agent asking (who, when, from where), or what became of it. */
      draftMandate: createAuthEndpoint("/mandates/draft", { method: "GET", use: [sessionMiddleware] }, async (ctx) => {
        ctx.setHeader("cache-control", "no-store");
        const db = ctx.context.adapter as unknown as Db;
        const d = await ownDraft(db, (ctx.query as { id?: unknown } | undefined)?.id, ctx.context.session.user.id);
        return ctx.json(await draftView(db, d, mandateApps(env)));
      }),

      /** One mandate in full: a draft's view, or an assigned mandate with its agent, passkey, budget and live state. */
      mandateDetail: createAuthEndpoint("/mandates/detail", { method: "GET", use: [sessionMiddleware] }, async (ctx) => {
        ctx.setHeader("cache-control", "no-store");
        const db = ctx.context.adapter as unknown as Db;
        const userId = ctx.context.session.user.id;
        const id = str((ctx.query as { id?: unknown } | undefined)?.id, 64);
        if (!id) throw bad("id is required");
        const m = await db.findOne<MandateRow>({ model: "mandate", where: [{ field: "id", value: id }] });
        if (m && m.userId === userId) {
          const pk = await db.findOne<PasskeyRow>({ model: "passkey", where: [{ field: "id", value: m.passkeyId }] });
          return ctx.json({ kind: "mandate", ...(await mandateView(env, m, mandateApps(env), pk && pk.userId === userId ? pk : null)) });
        }
        const d = await ownDraft(db, id, userId);
        return ctx.json({ kind: "draft", ...(await draftView(db, d, mandateApps(env))) });
      }),

      /**
       * The device authorization request (RFC 8628 section 3.1) of an agent that was given a mandate ID. No session: the
       * agent proves its key with a DPoP proof (RFC 9449; stem's profile, the RFC defines DPoP only for the token
       * request) and names the mandate in `authorization_details`. The terms come from the person, never the agent.
       */
      deviceMandate: createAuthEndpoint("/mandates/device", { method: "POST", metadata: { allowedMediaTypes: ["application/x-www-form-urlencoded", "application/json"] } }, async (ctx) => {
        if (!mandatesEnabled(env)) throw new APIError("NOT_FOUND", { message: "mandates are not enabled here" });
        ctx.setHeader("cache-control", "no-store");
        const body = (ctx.body || {}) as Record<string, unknown>;
        if (body.client_id !== AGENT_CLIENT) oauthError("invalid_client", `client_id must be ${AGENT_CLIENT}`, undefined, "UNAUTHORIZED");
        // The proof first: a bad one changes nothing and uses none of the mandate's flows.
        const agent = await agentProof(env, ctx, "/mandates/device");
        const id = mandateIdOf(body.authorization_details);
        const unknown = () => oauthError("invalid_authorization_details", "stem has no mandate with this ID. Check it with the person who gave it to you.", "MANDATE_UNKNOWN");
        if (!id) return unknown();
        const db = ctx.context.adapter as unknown as Db;
        const draft = await db.findOne<DraftRow>({ model: "mandateDraft", where: [{ field: "id", value: id }] });
        if (!draft) return unknown();
        refuseClosed(draft);
        const now = Date.now();
        // A request that ran out holds no slot.
        const mine = await db.findMany<RequestRow>({ model: "mandateRequest", where: [{ field: "pendingFor", value: id }], limit: 5 });
        for (const r of mine) if (new Date(r.expiresAt).getTime() <= now) await db.update({ model: "mandateRequest", where: [{ field: "id", value: r.id }], update: { pendingFor: null } });
        const live = mine.find((r) => new Date(r.expiresAt).getTime() > now);
        if (live && live.agentThumbprint !== agent.thumbprint)
          oauthError("access_denied", "Another agent is waiting for this mandate's confirmation. The person can dismiss it on their account page.", "MANDATE_BUSY");
        // One flow of the mandate's ten, taken in one conditional statement.
        const took = await query<{ flowCount: number }>(env.DB, `update "mandateDraft" set "flowCount" = "flowCount" + 1 where "id" = ?1 and "status" = 'open' and "flowCount" < ?2 returning "flowCount"`, id, MAX_FLOWS);
        if (!took.length) {
          const again = await db.findOne<DraftRow>({ model: "mandateDraft", where: [{ field: "id", value: id }] });
          if (again) refuseClosed(again);
          const locked = await query<{ id: string }>(env.DB, `update "mandateDraft" set "status" = 'locked' where "id" = ?1 and "status" = 'open' returning "id"`, id);
          if (locked.length) await mandateAudit(env, ctx.headers, { actor: "system", action: "mandate.lock", targetId: id, summary: `Closed a mandate after ${MAX_FLOWS} requests without a confirmation` });
          return oauthError("access_denied", "Too many agents asked for this mandate. Ask the person for a new one.", "MANDATE_LOCKED");
        }
        // The same key asking again replaces its own request: the first device code stops working.
        if (live) await db.update({ model: "mandateRequest", where: [{ field: "id", value: live.id }], update: { status: "replaced", pendingFor: null } });
        const deviceCode = newDeviceCode();
        const country = /^[A-Z]{2}$/.test(ctx.headers?.get("cf-ipcountry") || "") ? ctx.headers!.get("cf-ipcountry")! : null;
        const row = await db
          .create<RequestRow>({
            model: "mandateRequest",
            data: {
              userCode: userCode(),
              agentJwk: JSON.stringify(agent.jwk),
              agentThumbprint: agent.thumbprint,
              terms: draft.terms,
              status: "pending",
              userId: draft.userId,
              draftId: id,
              pendingFor: id,
              deviceCodeHash: await sha256b64u(deviceCode),
              country,
              createdAt: new Date(now),
              expiresAt: new Date(now + REQUEST_TTL_S * 1000),
            },
          })
          .catch(async () => {
            // Another key took the slot in between: give the flow back.
            await query(env.DB, `update "mandateDraft" set "flowCount" = "flowCount" - 1 where "id" = ?1 and "flowCount" > 0`, id);
            return oauthError("access_denied", "Another agent is waiting for this mandate's confirmation. The person can dismiss it on their account page.", "MANDATE_BUSY");
          });
        await mandateAudit(env, ctx.headers, { actor: "system", action: "mandate.ask", targetId: id, summary: "An agent asked for a mandate", detail: { thumbprint: agent.thumbprint, alg: agentAlg(agent.jwk) } });
        const origin = new URL(env.STEM_URL).origin;
        return ctx.json({
          device_code: deviceCode,
          user_code: row.userCode,
          verification_uri: `${origin}/mandates/confirm`,
          verification_uri_complete: `${origin}/mandates/confirm?user_code=${encodeURIComponent(row.userCode)}`,
          expires_in: REQUEST_TTL_S,
          interval: POLL_INTERVAL_S,
          key_words: keyWords(agent.thumbprint).join(" "),
        });
      }),

      /** The stop button. Every token in the tree fails on its next call. */
      revokeMandate: createAuthEndpoint("/mandates/revoke", { method: "POST", use: [sessionMiddleware] }, async (ctx) => {
        const db = ctx.context.adapter as unknown as Db;
        const m = await ownMandate(db, (ctx.body as { id?: unknown })?.id, ctx.context.session.user.id);
        if (env.MANDATE) await mandateObject(env, m.id).revoke();
        await db.update({ model: "mandate", where: [{ field: "id", value: m.id }], update: { status: "revoked", revokedAt: new Date() } });
        return ctx.json({ revoked: true });
      }),

      mandateTrail: createAuthEndpoint("/mandates/trail", { method: "GET", use: [sessionMiddleware] }, async (ctx) => {
        ctx.setHeader("cache-control", "no-store");
        const db = ctx.context.adapter as unknown as Db;
        const m = await ownMandate(db, (ctx.query as { id?: unknown } | undefined)?.id, ctx.context.session.user.id);
        return ctx.json(env.MANDATE ? await mandateObject(env, m.id).trail(100) : []);
      }),
    },
    rateLimit: [
      { pathMatcher: (p: string) => p === "/mandates/request", window: 60, max: 10 },
      { pathMatcher: (p: string) => p === "/mandates/collect", window: 60, max: 40 },
      { pathMatcher: (p: string) => p === "/mandates/device", window: 60, max: 10 },
      { pathMatcher: (p: string) => p === "/mandates/create" || p === "/mandates/discard", window: 60, max: 20 },
    ],
  }) satisfies BetterAuthPlugin;

/** An audit row about a mandate (src/operator/audit.ts). Never a device code, a proof or a token. */
async function mandateAudit(env: Env, headers: Headers | undefined, e: Omit<AuditEntry, "targetType">) {
  await audit({ env, req: { header: (n) => headers?.get(n) ?? undefined } }, { ...e, targetType: "mandate" }).catch((err) => console.error("[stem] mandate audit failed", err));
}

/** A mandate names the person by stem's shared user id. Sealed apps (src/sealed.ts) must never see it. */
async function refuseSealed(env: Env, db: Db, terms: RequestTerms) {
  if (!pairwiseSecret(env)) return;
  const sealedHosts = await pairwiseHosts(db);
  for (const r of terms.rights)
    for (const l of r.locations) if (sealedHosts.has(new URL(l).host)) throw bad(`${l} is a sealed app and doesn't take mandates`, "SEALED_APP");
}

/** The mandate ID in `authorization_details=[{"type":"stem_mandate","identifier":"<id>"}]`: exactly one entry, those two
 * fields only, a UUID. Anything else is null. Terms never come from the agent. */
export function mandateIdOf(raw: unknown): string | null {
  let v = raw;
  if (typeof v === "string") {
    if (v.length > 512) return null;
    try { v = JSON.parse(v); } catch { return null; }
  }
  if (!Array.isArray(v) || v.length !== 1) return null;
  const e = v[0] as Record<string, unknown>;
  if (!e || typeof e !== "object" || Object.keys(e).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).join(",") !== "identifier,type" || e.type !== "stem_mandate") return null;
  return typeof e.identifier === "string" && UUID.test(e.identifier) ? e.identifier : null;
}

/** What stays of a mandate once its waiting time ran out, by the clock, whether or not the daily cleanup has marked it. */
const draftState = (d: DraftRow, now = Date.now()): DraftStatus => (d.status === "open" && new Date(d.assignBy).getTime() <= now ? "lapsed" : d.status);

/** Refuses a device request for a mandate that can't be handed over any more. */
function refuseClosed(d: DraftRow) {
  const s = draftState(d);
  if (s === "assigned") oauthError("access_denied", "This mandate already belongs to another agent. Ask the person for a new one.", "MANDATE_ASSIGNED");
  if (s === "locked") oauthError("access_denied", "Too many agents asked for this mandate. Ask the person for a new one.", "MANDATE_LOCKED");
  if (s !== "open") oauthError("access_denied", "This mandate was never handed over in time, or was thrown away. Ask the person for a new one.", "MANDATE_ENDED");
}

async function ownDraft(db: Db, rawId: unknown, userId: string) {
  const id = str(rawId, 64);
  if (!id) throw bad("id is required");
  const d = await db.findOne<DraftRow>({ model: "mandateDraft", where: [{ field: "id", value: id }] });
  if (!d || d.userId !== userId) throw new APIError("NOT_FOUND", { message: "No such mandate." });
  return d;
}

/** The person's own mandate, still waiting for its agent: for prepare and approve. */
async function liveDraft(db: Db, id: string, userId: string) {
  const d = await db.findOne<DraftRow>({ model: "mandateDraft", where: [{ field: "id", value: id }] });
  if (!d || d.userId !== userId) throw new APIError("NOT_FOUND", { code: "REQUEST_EXPIRED", message: "This request has expired. Ask the agent for a new link." });
  const s = draftState(d);
  if (s === "assigned") throw new APIError("CONFLICT", { code: "ALREADY_ASSIGNED", message: "This mandate already belongs to an agent." });
  if (s !== "open") throw bad("This mandate was thrown away or wasn't handed over in time. Make a new one.", "MANDATE_ENDED");
  return d;
}

const withApps = (rights: Right[], apps: MandateApps) => rights.map((r) => ({ ...r, apps: r.locations.map((l) => apps[l]?.name || new URL(l).host) }));
const iso = (d: Date | string | null | undefined) => (d ? new Date(d).toISOString() : null);

/** Who asks for a mandate, for the person: never the IP, never text the agent chose. */
export function askingOf(r: RequestRow) {
  return {
    request_id: r.id,
    user_code: r.userCode,
    words: keyWords(r.agentThumbprint),
    thumbprint: r.agentThumbprint,
    alg: agentAlg(JSON.parse(r.agentJwk)),
    at: new Date(r.createdAt).toISOString(),
    country: r.country ?? null,
    expires_at: new Date(r.expiresAt).toISOString(),
  };
}

/** The state of a mandate that may not have an agent yet (contract: GET /mandates/draft). */
export async function draftView(db: Db, d: DraftRow, apps: MandateApps, now = Date.now()) {
  const terms = JSON.parse(d.terms) as RequestTerms;
  let state: DraftStatus | "asking" = draftState(d, now);
  let asking: ReturnType<typeof askingOf> | null = null;
  if (state === "open") {
    const r = (await db.findMany<RequestRow>({ model: "mandateRequest", where: [{ field: "pendingFor", value: d.id }], limit: 5 })).find((x) => x.status === "pending" && new Date(x.expiresAt).getTime() > now);
    if (r) { state = "asking"; asking = askingOf(r); }
  }
  return {
    id: d.id,
    name: d.name,
    state,
    purpose: terms.purpose,
    terms,
    rights: withApps(terms.rights, apps),
    created_at: new Date(d.createdAt).toISOString(),
    assign_by: new Date(d.assignBy).toISOString(),
    flows_used: d.flowCount,
    flows_left: Math.max(0, MAX_FLOWS - d.flowCount),
    asking,
    mandate_id: d.status === "assigned" ? d.id : null,
  };
}

/** An assigned mandate with its live state (contract: GET /mandates/detail). */
async function mandateView(env: Env, m: MandateRow, apps: MandateApps, pk: PasskeyRow | null) {
  const rights = JSON.parse(m.rights) as Right[];
  const expired = new Date(m.expiresAt).getTime() < Date.now();
  const live = env.MANDATE && m.status === "active" && !expired ? await mandateObject(env, m.id).status().catch(() => null) : null;
  const jwk = m.agentJwk ? (JSON.parse(m.agentJwk) as JWK) : null;
  let passkeyAlg: string | null = null;
  try { passkeyAlg = pk ? agentAlg(coseToJwk(pk.publicKey)) ?? (coseToJwk(pk.publicKey).kty === "RSA" ? "RS256" : null) : null; } catch { passkeyAlg = null; }
  return {
    id: m.id,
    name: m.name ?? null,
    purpose: m.purpose,
    state: live?.status || (m.status === "active" && expired ? "expired" : m.status),
    rights: withApps(rights, apps),
    created_at: new Date(m.createdAt).toISOString(),
    assigned_at: iso(m.assignedAt),
    expires_at: new Date(m.expiresAt).toISOString(),
    revoked_at: iso(m.revokedAt),
    budget: m.budget ? (JSON.parse(m.budget) as Budget) : null,
    remaining: live?.remaining || null,
    calls: live?.calls ?? null,
    agent: { thumbprint: m.agentThumbprint, words: keyWords(m.agentThumbprint), alg: agentAlg(jwk), country: m.assignCountry ?? null },
    passkey: { id: m.passkeyId, name: pk?.name ?? null, alg: passkeyAlg },
  };
}

async function pendingRequest(db: Db, rawId: unknown, userId: string) {
  const id = str(rawId, 64);
  if (!id) throw bad("request_id is required");
  const row = await db.findOne<RequestRow>({ model: "mandateRequest", where: [{ field: "id", value: id }] });
  if (!row || new Date(row.expiresAt).getTime() < Date.now()) throw new APIError("NOT_FOUND", { code: "REQUEST_EXPIRED", message: "This request has expired. Ask the agent for a new link." });
  if (row.status !== "pending") throw bad("This request was already answered.", "ALREADY_ANSWERED");
  // Once someone opened it, it's theirs: nobody else can sign it in between.
  if (row.userId && row.userId !== userId) throw new APIError("NOT_FOUND", { code: "REQUEST_EXPIRED", message: "This request has expired. Ask the agent for a new link." });
  return row;
}

async function ownMandate(db: Db, rawId: unknown, userId: string) {
  const id = str(rawId, 64);
  if (!id) throw bad("id is required");
  const m = await db.findOne<MandateRow>({ model: "mandate", where: [{ field: "id", value: id }] });
  if (!m || m.userId !== userId) throw new APIError("NOT_FOUND", { message: "No such mandate." });
  return m;
}
