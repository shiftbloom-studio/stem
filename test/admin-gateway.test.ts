// SPDX-License-Identifier: MIT
// The admin gateway (src/operator/gateway.ts): a call runs only with an access token stem issued to the admin app for
// a session that is, right now, an operator's fresh passkey sign-in. Everything here uses the real code flow.
import { describe, it, expect } from "vitest";
import { decodeJwt, decodeProtectedHeader } from "jose";
import { adminCall } from "../src/operator/gateway";
import { adminAudience } from "../src/operator/operators";
import type { Env } from "../src/env";
import { ctx, op, signIn, login, ORIGIN, type Browser, type Client } from "./support";
import { makeEnv as baseEnv, browser, freshOperator, rows, age } from "./operator-support";

const CALLBACK = "https://canopy.test/callback";
const APP = { app: "canopy" };
// One stem for the whole file: Better Auth seeds token resources once per process, not per database.
const env = baseEnv({ ADMIN_APP: "canopy" });
const register = async (env: Env, body: Record<string, unknown> = {}) => {
  const r = await op(browser(env), "/clients", { app: "canopy", name: "canopy", redirect_uris: [CALLBACK], skip_consent: true, admin: true, ...body });
  return { status: r.status, client: (await r.json()) as Client & { error?: string } };
};
/** The access token the suite would hold after the person in `b` signed in to it. */
const tokenFor = async (env: Env, b: Browser, client: Client, resource = adminAudience(env)) => (await login(b, client, CALLBACK, "openid", resource)).accessToken;
const call = (env: Env, token: unknown, method: string, args: unknown[] = [], props: unknown = APP, ray?: string) => adminCall(env, ctx as never, props, token, method, args, { ray });
// One operator sign-in too: codes per address are limited.
let signedIn: ReturnType<typeof freshOperator> | undefined;
const operator = () => (signedIn ??= freshOperator(env));
const SIGN_IN = { granted: false, reason: "sign_in_required" };

describe("admin gateway", () => {
  it("runs an operator's calls and records them under the operator", async () => {
    const { client } = await register(env);
    const { b, user } = await operator();
    const token = await tokenFor(env, b, client);
    expect(decodeJwt(token)).toMatchObject({ aud: expect.arrayContaining([adminAudience(env)]), sub: user.id, auth_method: "passkey", iss: ORIGIN });
    expect(decodeProtectedHeader(token)).toMatchObject({ alg: "ML-DSA-65", typ: "at+jwt" });

    expect(await call(env, token, "settings")).toMatchObject({ granted: true, value: { roles: expect.arrayContaining(["owner"]) } });
    const made = await call(env, token, "createOrg", [{ stem_wide: true, name: "Crew", slug: "crew" }], APP, "ray-123");
    expect(made).toMatchObject({ granted: true, value: { ok: true } });
    const audit = rows<{ actor: string; action: string; requestId: string | null }>(env, `select "actor", "action", "requestId" from "auditLog" where "actor" = ? order by "at"`, user.id);
    expect(audit.map((r) => r.action)).toEqual(expect.arrayContaining(["operator.enter", "org.create"]));
    expect(audit.find((r) => r.action === "org.create")!.requestId).toBe("ray-123");

    // The Admin's own refusals come back as its value, and names that aren't methods run nothing.
    expect(await call(env, token, "deletePerson", [user.id])).toEqual({ granted: true, value: { ok: false, error: "own_account", detail: undefined } });
    for (const name of ["constructor", "__proto__", "toString", "nope", ""]) expect(await call(env, token, name)).toEqual({ granted: false, reason: "unknown_method" });
  });

  it("takes the token only through the admin app's binding, and only while the gateway is on", async () => {
    const { client } = await register(env);
    const { b } = await operator();
    const token = await tokenFor(env, b, client);
    expect(await call(env, token, "overview", [], { app: "other-app" })).toEqual({ granted: false, reason: "wrong_app" });
    expect(await call(env, token, "overview", [], {})).toEqual({ granted: false, reason: "wrong_app" });
    expect(await call({ ...env, ADMIN_APP: undefined }, token, "overview")).toEqual({ granted: false, reason: "off" });
    expect(await call({ ...env, ADMIN_APP: "other-app" }, token, "overview", [], { app: "other-app" })).toEqual(SIGN_IN);
    expect(await call({ ...env, OPERATORS: "" }, token, "overview")).toEqual({ granted: false, reason: "off" });
  });

  it("gives the admin audience to no other client", async () => {
    // Another app can't ask for it, and a client of the admin app registered without it can't get such a token.
    expect(await register(env, { app: "other-app" })).toMatchObject({ status: 400, client: { error: "invalid_target" } });
    expect(await register(env, { admin: false, resources: [adminAudience(env)] })).toMatchObject({ status: 400, client: { error: "invalid_target" } });
    const plain = (await register(env, { admin: false })).client;
    const { b } = await operator();
    await expect(tokenFor(env, b, plain)).rejects.toThrow();
    // A token for another API is not a token for this one.
    const { client } = await register(env, { resources: ["https://shared.test/api"] });
    expect(await call(env, await tokenFor(env, b, client, "https://shared.test/api"), "overview")).toEqual(SIGN_IN);
    for (const junk of [undefined, "", "x.y.z", 7, {}]) expect(await call(env, junk, "overview")).toEqual(SIGN_IN);
    // Without ADMIN_APP nobody can be registered for it.
    expect(await register({ ...env, ADMIN_APP: undefined })).toMatchObject({ status: 400, client: { error: "invalid_target" } });
  });

  it("asks stem's operator rule on every call, with the session as it is now", async () => {
    const { client } = await register(env);

    // An operator who signed in with an email code, and someone who is not an operator.
    const code = browser(env);
    await signIn(code, "other@example.com");
    expect(await call(env, await tokenFor(env, code, client), "overview")).toEqual(SIGN_IN);
    const guest = browser(env);
    await signIn(guest, "guest@example.com");
    expect(await call(env, await tokenFor(env, guest, client), "overview")).toEqual({ granted: false, reason: "not_operator" });

    const { b } = await operator();
    const token = await tokenFor(env, b, client);
    expect(await call(env, token, "overview")).toMatchObject({ granted: true });
    // The client is switched off.
    rows(env, `update "oauthClient" set "disabled" = 1 where "clientId" = ? returning "clientId"`, client.client_id);
    expect(await call(env, token, "overview")).toEqual(SIGN_IN);
    rows(env, `update "oauthClient" set "disabled" = 0 where "clientId" = ? returning "clientId"`, client.client_id);
    expect(await call(env, token, "overview")).toMatchObject({ granted: true });
    // The passkey sign-in got older than 15 minutes: the token is still valid, the right is gone.
    age(env, 16);
    expect(await call(env, token, "overview")).toEqual(SIGN_IN);
    age(env, 0);
    expect(await call(env, token, "overview")).toMatchObject({ granted: true });
    // The operator signs out: the same token stops working at once.
    expect((await b.json("/api/auth/sign-out", {})).status).toBe(200);
    expect(await call(env, token, "overview")).toEqual(SIGN_IN);
  });
});
