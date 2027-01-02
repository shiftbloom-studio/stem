// SPDX-License-Identifier: MIT
// What a browser sends to finish a passkey registration: a P-256 software authenticator with "none" attestation.
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";

// Just enough CBOR for an attestation object: maps, text, bytes and small integers.
function cbor(v: unknown): Buffer {
  const head = (major: number, n: number) => {
    if (n < 24) return Buffer.from([(major << 5) | n]);
    if (n < 256) return Buffer.from([(major << 5) | 24, n]);
    return Buffer.from([(major << 5) | 25, n >> 8, n & 255]);
  };
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === "string") { const b = Buffer.from(v); return Buffer.concat([head(3, b.length), b]); }
  if (v instanceof Uint8Array) { const b = Buffer.from(v); return Buffer.concat([head(2, b.length), b]); }
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)])]);
  throw new Error("cbor: unsupported");
}

/** `how`: what the browser says about the authenticator. By default a passkey on the device itself. */
export function registration(opts: { challenge: string; rp: { id: string } }, origin: string, how: { aaguid?: string; transports?: string[]; attachment?: string } = {}) {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" });
  const cose = cbor(new Map<number, unknown>([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x!, "base64url")], [-3, Buffer.from(jwk.y!, "base64url")]]));
  const credId = randomBytes(16);
  const authData = Buffer.concat([
    createHash("sha256").update(opts.rp.id).digest(),
    Buffer.from([0x45]), // user present, user verified, attested credential data
    Buffer.alloc(4),
    how.aaguid ? Buffer.from(how.aaguid.replaceAll("-", ""), "hex") : Buffer.alloc(16),
    Buffer.from([0, credId.length]),
    credId,
    cose,
  ]);
  const attestationObject = cbor(new Map<string, unknown>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]));
  const clientDataJSON = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: opts.challenge, origin, crossOrigin: false }));
  const id = credId.toString("base64url");
  return { id, rawId: id, type: "public-key", clientExtensionResults: {}, authenticatorAttachment: how.attachment ?? "platform", response: { clientDataJSON: clientDataJSON.toString("base64url"), attestationObject: attestationObject.toString("base64url"), transports: how.transports ?? ["internal"] } };
}
