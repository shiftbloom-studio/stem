// SPDX-License-Identifier: MIT
// Envelope encryption for shared secrets (src/secrets/plugin.ts).
//
// Every secret gets its own random data key (AES-256-GCM). The data key encrypts the value; the key
// encryption key from the SECRETS_KEK secret encrypts (wraps) the data key. D1 only ever holds both
// ciphertexts, so a copy of the database alone opens nothing. Both encryptions name the secret's id as
// additional data: a ciphertext moved to another row doesn't decrypt.
//
// Rotation: put the new key in SECRETS_KEK and the old one in SECRETS_KEK_PREVIOUS. Values still wrapped
// with the old key open with it and are wrapped again with the new key on their next reveal.
import type { Env } from "../env";
import { b64u, unb64u as fromB64u } from "../passes/rsa";

const unb64u = (s: string) => new Uint8Array(fromB64u(s));

const VERSION = "v1";
const enc = new TextEncoder();
const dec = new TextDecoder();

type Kek = { id: string; key: CryptoKey };
export type Keyring = { current: Kek; byId: Map<string, CryptoKey> };

/** 32 bytes, as base64 or base64url (`openssl rand -base64 32`). Anything else is ignored. */
export function parseKek(raw: string | undefined): Uint8Array<ArrayBuffer> | null {
  // 32 bytes are 43 characters, plus one "=" of padding in plain base64.
  let s = (raw || "").trim();
  if (s.length === 44 && s.endsWith("=")) s = s.slice(0, 43);
  if (!/^[A-Za-z0-9+/_-]{43}$/.test(s)) return null;
  s = s.replace(/\+/g, "-").replace(/\//g, "_");
  const bytes = unb64u(s);
  return bytes.length === 32 ? bytes : null;
}

async function kek(raw: Uint8Array<ArrayBuffer>): Promise<Kek> {
  // The id names the key without revealing it: the first 8 bytes of a hash with a fixed label.
  const id = b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array([...enc.encode("stem-secrets-kek-id:"), ...raw]))).slice(0, 8));
  return { id, key: await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]) };
}

const rings = new Map<string, Promise<Keyring | null>>();
/** The key encryption keys from SECRETS_KEK (and SECRETS_KEK_PREVIOUS). Null means shared secrets are off. */
export function keyring(env: Pick<Env, "SECRETS_KEK" | "SECRETS_KEK_PREVIOUS">): Promise<Keyring | null> {
  const cacheKey = `${env.SECRETS_KEK || ""}|${env.SECRETS_KEK_PREVIOUS || ""}`;
  let ring = rings.get(cacheKey);
  if (!ring) {
    ring = (async () => {
      const current = parseKek(env.SECRETS_KEK);
      if (!current) return null;
      const c = await kek(current);
      const byId = new Map([[c.id, c.key]]);
      const prev = parseKek(env.SECRETS_KEK_PREVIOUS);
      if (prev) { const p = await kek(prev); byId.set(p.id, p.key); }
      return { current: c, byId };
    })();
    rings.set(cacheKey, ring);
  }
  return ring;
}

export const secretsEnabled = (env: Pick<Env, "SECRETS_KEK">) => !!parseKek(env.SECRETS_KEK);

const utf8 = (s: string) => new Uint8Array(enc.encode(s));
const aadValue = (id: string) => utf8(`stem-secret:${VERSION}:${id}`);
const aadKey = (id: string) => utf8(`stem-secret-key:${VERSION}:${id}`);

async function gcm(mode: "encrypt" | "decrypt", key: CryptoKey, iv: Uint8Array<ArrayBuffer>, aad: Uint8Array<ArrayBuffer>, data: Uint8Array<ArrayBuffer>) {
  return new Uint8Array(await crypto.subtle[mode]({ name: "AES-GCM", iv, additionalData: aad }, key, data));
}
const iv = () => crypto.getRandomValues(new Uint8Array(12));

async function wrap(ring: Keyring, id: string, dek: Uint8Array<ArrayBuffer>) {
  const i = iv();
  return `${ring.current.id}.${b64u(i)}.${b64u(await gcm("encrypt", ring.current.key, i, aadKey(id), dek))}`;
}

/** Encrypts a value for the secret `id`: `v1.<kek id>.<iv>.<wrapped data key>.<iv>.<ciphertext>`. */
export async function seal(ring: Keyring, id: string, value: string): Promise<string> {
  const dek = crypto.getRandomValues(new Uint8Array(32));
  try {
    const key = await crypto.subtle.importKey("raw", dek, "AES-GCM", false, ["encrypt"]);
    const i = iv();
    const ct = await gcm("encrypt", key, i, aadValue(id), utf8(value));
    return `${VERSION}.${await wrap(ring, id, dek)}.${b64u(i)}.${b64u(ct)}`;
  } finally {
    dek.fill(0);
  }
}

export class SealedError extends Error {}

/** Decrypts a sealed value. `resealed` is set when it was wrapped with SECRETS_KEK_PREVIOUS: store it. */
export async function open(ring: Keyring, id: string, sealed: string): Promise<{ value: string; resealed: string | null }> {
  const parts = sealed.split(".");
  if (parts.length !== 6 || parts[0] !== VERSION) throw new SealedError("unknown format");
  const [, kid, wrapIv, wrapped, valueIv, ct] = parts;
  const kekKey = ring.byId.get(kid);
  if (!kekKey) throw new SealedError("sealed with a key stem doesn't have");
  let dek: Uint8Array<ArrayBuffer> | null = null;
  try {
    dek = await gcm("decrypt", kekKey, unb64u(wrapIv), aadKey(id), unb64u(wrapped));
    const key = await crypto.subtle.importKey("raw", dek, "AES-GCM", false, ["decrypt"]);
    const value = dec.decode(await gcm("decrypt", key, unb64u(valueIv), aadValue(id), unb64u(ct)));
    const resealed = kid === ring.current.id ? null : `${VERSION}.${await wrap(ring, id, dek)}.${valueIv}.${ct}`;
    return { value, resealed };
  } catch (e) {
    if (e instanceof SealedError) throw e;
    // WebCrypto says only "operation failed"; never pass anything about the value along.
    throw new SealedError("doesn't decrypt");
  } finally {
    dek?.fill(0);
  }
}
