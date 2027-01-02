// SPDX-License-Identifier: MIT
// Once an account has a passkey, its passkeys change only from a passkey sign-in. Resets, the one way around it: recovery.test.ts.
import { describe, it, expect } from "vitest";
import { signIn } from "./support";
import { OPS, makeEnv, browser, db, rows, SoftPasskey } from "./operator-support";
import { PASSKEY_SIGN_IN_NEEDED } from "../src/operator/passkeys";

const OPTIONS = "/api/auth/passkey/generate-register-options";
const VERIFY = "/api/auth/passkey/verify-registration";
const DELETE = "/api/auth/passkey/delete-passkey";
const DELETE_ACCOUNT = "/api/auth/delete-user";
const accounts = (env: ReturnType<typeof makeEnv>, email: string) => rows<{ n: number }>(env, `select count(*) as n from "user" where "email" = ?`, email)[0].n;
const rowId = (env: ReturnType<typeof makeEnv>, key: SoftPasskey) => rows<{ id: string }>(env, `select "id" from "passkey" where "credentialID" = ?`, key.id)[0].id;
const count = (env: ReturnType<typeof makeEnv>, userId: string) => rows<{ n: number }>(env, `select count(*) as n from "passkey" where "userId" = ?`, userId)[0].n;
/** A later sign-in for the same address: outside the one-minute wait between two codes. */
const later = (env: ReturnType<typeof makeEnv>) => db(env).prepare(`update emailLimit set lastSend = ?`).run(new Date(Date.now() - 61_000).toISOString());

describe("who may change passkeys", () => {
  it("lets an operator without a passkey add the first one after the email code", async () => {
    const env = makeEnv();
    const b = browser(env);
    await signIn(b, OPS);
    expect((await b.fetch(OPTIONS)).status).toBe(200);
  });

  it("refuses adding and removing from an email-code session once a passkey exists", async () => {
    const env = makeEnv();
    const b = browser(env);
    const user = await signIn(b, OPS);
    const key = new SoftPasskey(env, user.id);

    const add = await b.fetch(OPTIONS);
    expect(add.status).toBe(403);
    expect(((await add.json()) as { code?: string }).code).toBe(PASSKEY_SIGN_IN_NEEDED);
    const finish = await b.json(VERIFY, { response: { id: "x", rawId: "x", type: "public-key", response: {} } });
    expect(finish.status).toBe(403);
    expect(((await finish.json()) as { code?: string }).code).toBe(PASSKEY_SIGN_IN_NEEDED);
    const remove = await b.json(DELETE, { id: rowId(env, key) });
    expect(remove.status).toBe(403);
    expect(((await remove.json()) as { code?: string }).code).toBe(PASSKEY_SIGN_IN_NEEDED);
    expect(count(env, user.id)).toBe(1);
    // Deleting the account would take its passkeys along, so it is refused the same way.
    const gone = await b.json(DELETE_ACCOUNT, {});
    expect(gone.status).toBe(403);
    expect(((await gone.json()) as { code?: string; message?: string })).toMatchObject({ code: PASSKEY_SIGN_IN_NEEDED, message: "Sign in with one of your passkeys to delete this account." });
    expect(accounts(env, OPS)).toBe(1);
    expect(count(env, user.id)).toBe(1);

    // A new email code is a new session, and still not a passkey sign-in.
    later(env);
    const again = browser(env);
    await signIn(again, OPS);
    expect((await again.fetch(OPTIONS)).status).toBe(403);
    expect((await again.json(DELETE, { id: rowId(env, key) })).status).toBe(403);
    expect((await again.json(DELETE_ACCOUNT, {})).status).toBe(403);
    expect(accounts(env, OPS)).toBe(1);
    expect(count(env, user.id)).toBe(1);
  });

  it("allows both after a passkey sign-in", async () => {
    const env = makeEnv();
    const b = browser(env);
    const user = await signIn(b, OPS);
    const key = new SoftPasskey(env, user.id);
    const spare = new SoftPasskey(env, user.id);
    await key.signIn(b);
    expect((await b.fetch(OPTIONS)).status).toBe(200);
    expect((await b.json(DELETE, { id: rowId(env, spare) })).status).toBe(200);
    expect(count(env, user.id)).toBe(1);
  });

  it("lets an operator delete the account from a passkey sign-in, or while it has no passkey", async () => {
    const env = makeEnv();
    const b = browser(env);
    const user = await signIn(b, OPS);
    const key = new SoftPasskey(env, user.id);
    await key.signIn(b);
    expect((await b.json(DELETE_ACCOUNT, {})).status).toBe(200);
    expect(accounts(env, OPS)).toBe(0);

    const env2 = makeEnv();
    const b2 = browser(env2);
    await signIn(b2, OPS);
    expect((await b2.json(DELETE_ACCOUNT, {})).status).toBe(200);
    expect(accounts(env2, OPS)).toBe(0);
  });

  it("holds the same for accounts that are not operators, except that they can always delete their account", async () => {
    const env = makeEnv();
    const b = browser(env);
    const user = await signIn(b, "pat@example.test");
    expect((await b.fetch(OPTIONS)).status).toBe(200);
    const key = new SoftPasskey(env, user.id);
    const spare = new SoftPasskey(env, user.id);
    for (const r of [await b.fetch(OPTIONS), await b.json(DELETE, { id: rowId(env, spare) })]) {
      expect(r.status).toBe(403);
      expect(((await r.json()) as { code?: string }).code).toBe(PASSKEY_SIGN_IN_NEEDED);
    }
    expect(count(env, user.id)).toBe(2);
    await key.signIn(b);
    expect((await b.fetch(OPTIONS)).status).toBe(200);
    expect((await b.json(DELETE, { id: rowId(env, spare) })).status).toBe(200);
    later(env);
    await signIn(b, "pat@example.test");
    expect((await b.json(DELETE_ACCOUNT, {})).status).toBe(200);
    expect(accounts(env, "pat@example.test")).toBe(0);
  });

  it("applies to nobody when OPERATORS is empty", async () => {
    const env = makeEnv({ OPERATORS: "" });
    const b = browser(env);
    const user = await signIn(b, OPS);
    new SoftPasskey(env, user.id);
    expect((await b.fetch(OPTIONS)).status).toBe(200);
  });

  it("answers signed-out requests as before", async () => {
    const env = makeEnv();
    expect((await browser(env).fetch(OPTIONS)).status).toBe(401);
  });
});
