// Shared secrets end to end: a stem-wide team admin shares an API token, the recipient reveals it with a
// passkey (simulated in Node, P-256, the same bytes a real authenticator sends), limits, revocation, the
// trail, the cleanup, and the envelope encryption on its own.
import { describe, it, expect } from "vitest";
import type { DatabaseSync } from "node:sqlite";
import { createHash, randomBytes, generateKeyPairSync, sign as nodeSign, type KeyObject } from "node:crypto";
import type { Env } from "../src/env";
import { Browser, makeEnv as baseEnv, op, signIn, sent, ORIGIN, OPERATOR } from "./support";
import { keyring, seal, open, parseKek, SealedError } from "../src/suite/secrets/crypto";
import { cleanupSecrets, grantStatus, hasOpenSecrets } from "../src/suite/secrets/plugin";
import { cleanup } from "../src/cleanup";
import { createAuth } from "../src/auth";

const RP = new URL(ORIGIN).hostname;
const KEK = randomBytes(32).toString("base64");
const TOKEN = "cf_tok_" + randomBytes(24).toString("hex");
const b64u = (b: Uint8Array | Buffer) => Buffer.from(b).toString("base64url");

const makeEnv = (extra: Partial<Env> = {}) => baseEnv({ SECRETS_KEK: KEK, ...extra });
const db = (env: Env) => env.DB as unknown as DatabaseSync;
const rows = <T>(env: Env, q: string, ...p: unknown[]) => db(env).prepare(q).all(...(p as never[])) as T[];

class Passkey {
  id = b64u(randomBytes(16));
  counter = 0;
  key: KeyObject;
  cose: Buffer;
  constructor(public uv = true) {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.key = privateKey;
    const jwk = publicKey.export({ format: "jwk" });
    this.cose = Buffer.concat([Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]), Buffer.from(jwk.x!, "base64url"), Buffer.from([0x22, 0x58, 0x20]), Buffer.from(jwk.y!, "base64url")]);
  }
  enrol(env: Env, userId: string) {
    db(env).prepare(`insert into passkey (id, name, publicKey, userId, credentialID, counter, deviceType, backedUp, transports, createdAt) values (?, ?, ?, ?, ?, 0, 'singleDevice', 0, 'internal', ?)`)
      .run(crypto.randomUUID(), "Test key", this.cose.toString("base64"), userId, this.id, new Date().toISOString());
    return this;
  }
  assert(challenge: string) {
    this.counter++;
    const authData = Buffer.concat([createHash("sha256").update(RP).digest(), Buffer.from([this.uv ? 0x05 : 0x01]), Buffer.from([0, 0, 0, this.counter])]);
    const clientData = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin: ORIGIN, crossOrigin: false }));
    const sig = nodeSign("sha256", Buffer.concat([authData, createHash("sha256").update(clientData).digest()]), this.key);
    return { id: this.id, rawId: this.id, type: "public-key", clientExtensionResults: {}, response: { authenticatorData: b64u(authData), clientDataJSON: b64u(clientData), signature: b64u(sig) } };
  }
}

/** An owner of a stem-wide team (the sharer) and a fresh environment. */
async function setup(extra: Partial<Env> = {}) {
  const env = makeEnv(extra);
  const admin = new Browser(env, "203.0.113.10");
  expect((await op(admin, "/orgs", { stem_wide: true, name: "Studio", slug: "studio", owner_email: "admin@example.com" })).status).toBe(201);
  const adminUser = await signIn(admin, "admin@example.com");
  return { env, admin, adminUser };
}

async function share(b: Browser, body: Record<string, unknown>) {
  const r = await b.json("/api/auth/stem/secrets/share", { name: "Cloudflare token", value: TOKEN, emails: ["alex@example.com"], ...body });
  return { status: r.status, body: (await r.json()) as { id: string; recipients: number; code?: string } };
}

type Received = { id: string; name: string; status: string; reveals_left: number | null };
const received = async (b: Browser) => (await (await b.fetch("/api/auth/stem/secrets")).json()) as Received[];

async function reveal(b: Browser, pk: Passkey, id: string) {
  const prep = await b.json("/api/auth/stem/secrets/prepare", { id });
  if (prep.status !== 200) return { status: prep.status, body: (await prep.json()) as Record<string, unknown> };
  const { publicKey } = (await prep.json()) as { publicKey: { challenge: string } };
  const r = await b.json("/api/auth/stem/secrets/reveal", { id, response: pk.assert(publicKey.challenge) });
  return { status: r.status, body: (await r.json()) as Record<string, unknown> };
}

describe("shared secrets", () => {
  it("are off without SECRETS_KEK", async () => {
    const env = baseEnv();
    const b = new Browser(env);
    await signIn(b, "someone@example.com");
    expect((await b.fetch("/api/auth/stem/secrets")).status).toBe(404);
    expect((await b.json("/api/auth/stem/secrets/share", { name: "x", value: "y", emails: ["a@example.com"] })).status).toBe(404);
    expect(await (await b.fetch("/account")).text()).not.toContain("Shared with you");
    expect((await b.fetch("/account/secrets")).status).toBe(404);
  });

  it("only owners and admins of a stem-wide team can share", async () => {
    const env = makeEnv();
    const b = new Browser(env);
    await signIn(b, "member@example.com");
    const r = await share(b, {});
    expect(r.status).toBe(403);
    expect(r.body.code).toBe("NOT_A_SHARER");
    const shared = (await (await b.fetch("/api/auth/stem/secrets/shared")).json()) as { can_share: boolean };
    expect(shared.can_share).toBe(false);
  });

  it("stores only ciphertext, emails without the value, and reveals with a passkey", async () => {
    const { env, admin } = await setup();
    const r = await share(admin, { note: "R2 uploads bucket", max_reveals: 2 });
    expect(r.status).toBe(200);
    expect(r.body.recipients).toBe(1);

    // At rest: no plaintext anywhere in the row; an email went out, without the token.
    const [row] = rows<{ sealed: string; name: string }>(env, `select * from "sharedSecret"`);
    expect(row.sealed.startsWith("v1.")).toBe(true);
    expect(row.sealed).not.toContain(TOKEN);
    const mail = sent.filter((m) => m.to === "alex@example.com").at(-1)!;
    expect(mail.text).toContain("Cloudflare token");
    expect(mail.text).not.toContain(TOKEN);

    // The recipient sees it listed, never the value, and needs a passkey to reveal.
    const alex = new Browser(env, "203.0.113.20");
    const user = await signIn(alex, "alex@example.com");
    const [item] = await received(alex);
    expect(item).toMatchObject({ name: "Cloudflare token", status: "active", reveals_left: 2 });
    expect(JSON.stringify(item)).not.toContain(TOKEN);
    const noKey = await alex.json("/api/auth/stem/secrets/prepare", { id: item.id });
    expect(((await noKey.json()) as { code: string }).code).toBe("NO_PASSKEY");

    // PQ_PASSKEYS_ONLY: a P-256 passkey confirms nothing any more, not even a challenge it was given before.
    const pk = new Passkey().enrol(env, user.id);
    const strict = new Browser({ ...env, PQ_PASSKEYS_ONLY: "true" }, "203.0.113.20");
    strict.cookies = alex.cookies;
    expect((await reveal(strict, pk, item.id)).body).toMatchObject({ code: "NO_PASSKEY" });
    const open = (await (await alex.json("/api/auth/stem/secrets/prepare", { id: item.id })).json()) as { publicKey: { challenge: string } };
    const late = await strict.json("/api/auth/stem/secrets/reveal", { id: item.id, response: pk.assert(open.publicKey.challenge) });
    expect(late.status).toBe(400);
    expect(await late.json()).toMatchObject({ code: "PASSKEY_NOT_ACCEPTED" });

    const first = await reveal(alex, pk, item.id);
    expect(first.status).toBe(200);
    expect(first.body.value).toBe(TOKEN);

    // The sharer can't read the value back, but sees the reveal in the list and the trail.
    const sharedRes = await admin.fetch("/api/auth/stem/secrets/shared");
    const sharedText = await sharedRes.text();
    expect(sharedText).not.toContain(TOKEN);
    const shared = JSON.parse(sharedText) as { secrets: { id: string; recipients: { email: string; reveals: number }[] }[] };
    expect(shared.secrets[0].recipients).toEqual([expect.objectContaining({ email: "alex@example.com", reveals: 1 })]);
    const trail = (await (await admin.fetch(`/api/auth/stem/secrets/trail?id=${shared.secrets[0].id}`)).json()) as { action: string; actor: string; network: string }[];
    expect(trail.map((e) => e.action)).toEqual(["revealed", "shared"]);
    expect(trail[0]).toMatchObject({ actor: "alex@example.com", network: "203.0.113.0/24" });
    // The data export lists the secret and the reveal, never the value.
    const exported = await (await alex.fetch("/api/auth/stem/export")).text();
    expect(exported).toContain("secrets_shared_with_you");
    expect(exported).toContain("Cloudflare token");
    expect(exported).not.toContain(TOKEN);
    // Somebody else's trail is not found.
    expect((await alex.fetch(`/api/auth/stem/secrets/trail?id=${shared.secrets[0].id}`)).status).toBe(404);
  });

  it("refuses replayed challenges, foreign passkeys and assertions without user verification", async () => {
    const { env, admin } = await setup();
    await share(admin, {});
    const alex = new Browser(env, "203.0.113.21");
    const user = await signIn(alex, "alex@example.com");
    const pk = new Passkey().enrol(env, user.id);
    const [item] = await received(alex);

    // Someone else's grant id is simply not found.
    expect((await admin.json("/api/auth/stem/secrets/prepare", { id: item.id })).status).toBe(404);

    const prep = (await (await alex.json("/api/auth/stem/secrets/prepare", { id: item.id })).json()) as { publicKey: { challenge: string } };
    const noUv = new Passkey(false).enrol(env, user.id);
    const bad = await alex.json("/api/auth/stem/secrets/reveal", { id: item.id, response: noUv.assert(prep.publicKey.challenge) });
    expect(bad.status).toBe(400);
    // The challenge is spent even by a failed attempt.
    const replay = await alex.json("/api/auth/stem/secrets/reveal", { id: item.id, response: pk.assert(prep.publicKey.challenge) });
    expect(((await replay.json()) as { code: string }).code).toBe("CHALLENGE_EXPIRED");

    // A passkey that isn't on the account doesn't count.
    const prep2 = (await (await alex.json("/api/auth/stem/secrets/prepare", { id: item.id })).json()) as { publicKey: { challenge: string } };
    const foreign = new Passkey();
    const r = await alex.json("/api/auth/stem/secrets/reveal", { id: item.id, response: foreign.assert(prep2.publicKey.challenge) });
    expect(((await r.json()) as { code: string }).code).toBe("PASSKEY_NOT_FOUND");

    // A signature over some other challenge doesn't either.
    await alex.json("/api/auth/stem/secrets/prepare", { id: item.id });
    const wrong = await alex.json("/api/auth/stem/secrets/reveal", { id: item.id, response: pk.assert(b64u(randomBytes(32))) });
    expect(((await wrong.json()) as { code: string }).code).toBe("SIGNATURE_INVALID");
    expect(rows<{ reveals: number }>(env, `select "reveals" from "secretGrant"`)[0].reveals).toBe(0);
  });

  it("one-time secrets reveal once, then the ciphertext is gone", async () => {
    const { env, admin } = await setup();
    await share(admin, { max_reveals: 1 });
    const alex = new Browser(env, "203.0.113.22");
    const user = await signIn(alex, "alex@example.com");
    const pk = new Passkey().enrol(env, user.id);
    const [item] = await received(alex);
    expect((await reveal(alex, pk, item.id)).body.value).toBe(TOKEN);
    const again = await reveal(alex, pk, item.id);
    expect(again.status).toBe(410);
    expect(again.body.code).toBe("SECRET_USED");
    expect((await received(alex))[0].status).toBe("used");
    expect(rows<{ sealed: string | null }>(env, `select "sealed" from "sharedSecret"`)[0].sealed).toBeNull();
  });

  it("takes a secret back from one person or from everyone", async () => {
    const { env, admin } = await setup();
    const { body } = await share(admin, { emails: ["alex@example.com", "kim@example.com"] });
    const alex = new Browser(env, "203.0.113.23");
    const kim = new Browser(env, "203.0.113.24");
    const mu = await signIn(alex, "alex@example.com");
    const ku = await signIn(kim, "kim@example.com");
    const mpk = new Passkey().enrol(env, mu.id);
    const kpk = new Passkey().enrol(env, ku.id);

    expect((await admin.json("/api/auth/stem/secrets/revoke", { id: body.id, user_id: mu.id })).status).toBe(200);
    const [m] = await received(alex);
    expect(m.status).toBe("revoked");
    expect((await reveal(alex, mpk, m.id)).status).toBe(410);
    const [k] = await received(kim);
    expect((await reveal(kim, kpk, k.id)).body.value).toBe(TOKEN);

    // Only the sharer can take it back.
    expect((await kim.json("/api/auth/stem/secrets/revoke", { id: body.id })).status).toBe(404);
    expect((await admin.json("/api/auth/stem/secrets/revoke", { id: body.id })).status).toBe(200);
    expect(rows<{ sealed: string | null; revokedAt: number | null }>(env, `select "sealed", "revokedAt" from "sharedSecret"`)[0]).toMatchObject({ sealed: null, revokedAt: expect.any(Number) });
    expect((await received(kim))[0].status).toBe("revoked");
  });

  it("shares with everyone in a team the sharer admins, and nobody else's team", async () => {
    const { env, admin } = await setup();
    const studio = rows<{ id: string }>(env, `select "id" from "organization" where "slug" = 'studio'`)[0].id;
    const put = await admin.fetch(`/api/v1/operator/orgs/${studio}/members`, { method: "PUT", body: JSON.stringify({ email: "kim@example.com", role: "member" }), headers: { authorization: `Bearer ${OPERATOR}`, "content-type": "application/json" } });
    expect(put.status).toBe(201);
    const r = await share(admin, { emails: [], team_id: studio });
    expect(r.body.recipients).toBe(2); // the admin and kim
    // A team id the sharer doesn't administer.
    expect((await op(admin, "/orgs", { stem_wide: true, name: "Other", slug: "other", owner_email: "else@example.com" })).status).toBe(201);
    const other = rows<{ id: string }>(env, `select "id" from "organization" where "slug" = 'other'`)[0].id;
    expect((await share(admin, { emails: [], team_id: other })).body.code).toBe("INVALID_TEAM");
  });

  it("checks what is shared", async () => {
    const { admin } = await setup();
    expect((await share(admin, { emails: ["not-an-email"] })).body.code).toBe("INVALID_EMAIL");
    expect((await share(admin, { emails: [] })).body.code).toBe("NO_RECIPIENTS");
    expect((await share(admin, { value: "" })).status).toBe(400);
    expect((await share(admin, { value: "x".repeat(8193) })).status).toBe(400);
    expect((await share(admin, { expires_in_days: 0 })).status).toBe(400);
    expect((await share(admin, { max_reveals: 0 })).status).toBe(400);
    expect((await share(admin, { emails: Array.from({ length: 51 }, (_, i) => `p${i}@example.com`) })).body.code).toBe("TOO_MANY_RECIPIENTS");
  });

  it("cleanup shreds expired secrets, keeps accounts that a secret waits for, and drops old rows", async () => {
    const { env, admin } = await setup();
    await share(admin, { expires_in_days: 1 });
    const alexId = rows<{ id: string }>(env, `select "id" from "user" where "email" = 'alex@example.com'`)[0].id;
    // An unconfirmed account made for the share survives the 30-day account cleanup while the secret waits.
    const later = Date.now() + 31 * 86400_000;
    const adapter = (await createAuth(env).$context).adapter;
    expect(await hasOpenSecrets(env, alexId)).toBe(true);
    await cleanup(adapter as never, later, (id) => hasOpenSecrets(env, id, Date.now()));
    expect(rows(env, `select 1 from "user" where "id" = ?`, alexId)).toHaveLength(1);

    expect(await cleanupSecrets(env, Date.now() + 2 * 86400_000)).toMatchObject({ secretsShredded: 1, secretsDeleted: 0 });
    expect(rows<{ sealed: string | null }>(env, `select "sealed" from "sharedSecret"`)[0].sealed).toBeNull();
    expect(await hasOpenSecrets(env, alexId)).toBe(false);
    expect(await cleanupSecrets(env, Date.now() + 100 * 86400_000)).toMatchObject({ secretsDeleted: 1 });
    expect(rows(env, `select 1 from "secretGrant"`)).toHaveLength(0);
    expect(rows(env, `select 1 from "secretEvent"`)).toHaveLength(0);
  });

  it("cleanup shreds a secret once every recipient deleted their account", async () => {
    const { env, admin } = await setup();
    await share(admin, { expires_in_days: null });
    expect(await cleanupSecrets(env)).toMatchObject({ secretsShredded: 0 });
    db(env).prepare(`delete from "user" where "email" = 'alex@example.com'`).run();
    expect(await cleanupSecrets(env)).toMatchObject({ secretsShredded: 0 });
    expect(await cleanupSecrets(env, Date.now() + 120_000)).toMatchObject({ secretsShredded: 1 });
    expect(rows<{ sealed: string | null }>(env, `select "sealed" from "sharedSecret"`)[0].sealed).toBeNull();
  });

  it("shows the sections on the account page and in the privacy policy", async () => {
    const { admin } = await setup({ LEGAL: JSON.stringify({ name: "A", street: "B 1", city: "1 C", country: { en: "Germany", de: "Deutschland" }, email: "a@example.com", authority: "D" }) });
    const page = await (await admin.fetch("/account/secrets")).text();
    expect(page).toContain("Shared with you");
    expect(await (await admin.fetch("/account")).text()).toContain('href="/account/secrets"');
    expect(page).toContain('id="share-form"');
    expect(await (await admin.fetch("/privacy")).text()).toContain("Shared secrets");
    expect(await (await admin.fetch("/datenschutz")).text()).toContain("Geteilte Geheimnisse");
  });
});

describe("envelope encryption", () => {
  it("binds the ciphertext to its secret id and opens with the previous key while rotating", async () => {
    const ring = (await keyring({ SECRETS_KEK: KEK }))!;
    const sealed = await seal(ring, "a", "hello");
    expect((await open(ring, "a", sealed)).value).toBe("hello");
    await expect(open(ring, "b", sealed)).rejects.toBeInstanceOf(SealedError);

    const next = randomBytes(32).toString("base64url");
    const rotated = (await keyring({ SECRETS_KEK: next, SECRETS_KEK_PREVIOUS: KEK }))!;
    const opened = await open(rotated, "a", sealed);
    expect(opened.value).toBe("hello");
    expect(opened.resealed).not.toBeNull();
    const onlyNew = (await keyring({ SECRETS_KEK: next }))!;
    expect((await open(onlyNew, "a", opened.resealed!)).value).toBe("hello");
    await expect(open(onlyNew, "a", sealed)).rejects.toBeInstanceOf(SealedError);
  });

  it("takes only 32-byte keys", () => {
    expect(parseKek(randomBytes(32).toString("base64"))).not.toBeNull();
    expect(parseKek(randomBytes(32).toString("base64url"))).not.toBeNull();
    expect(parseKek(randomBytes(16).toString("base64"))).toBeNull();
    expect(parseKek("x".repeat(43) + "=")).not.toBeNull();
    expect(parseKek(undefined)).toBeNull();
  });

  it("orders statuses: revoked, expired, used, active", () => {
    const s = { sealed: "v1", maxReveals: 1, expiresAt: Date.now() + 1000, revokedAt: null };
    expect(grantStatus(s, { reveals: 0, revokedAt: null })).toBe("active");
    expect(grantStatus(s, { reveals: 1, revokedAt: null })).toBe("used");
    expect(grantStatus({ ...s, expiresAt: Date.now() - 1 }, { reveals: 1, revokedAt: null })).toBe("expired");
    expect(grantStatus(s, { reveals: 1, revokedAt: 1 })).toBe("revoked");
  });
});
