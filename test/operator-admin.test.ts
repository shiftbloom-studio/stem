// SPDX-License-Identifier: MIT
// The operator's Admin (src/operator/admin.ts): it exists only for an operator the rule accepted, it refuses input the
// pages never send, and every change it makes leaves its own audit row.
import { describe, it, expect } from "vitest";
import { createAuth } from "../src/auth";
import { createAdmin } from "../src/operator/admin";
import { checkOperator, type Operator } from "../src/operator/operators";
import type { Env } from "../src/env";
import { ctx, signIn, type Browser } from "./support";
import { makeEnv, browser, freshOperator, rows, age, SoftPasskey } from "./operator-support";

/** What the gate does with a request's session: ask stem's rule. */
async function check(env: Env, b: Browser) {
  const auth = createAuth(env, ctx as never);
  const s = await auth.api.getSession({ headers: new Headers({ cookie: [...b.cookies].map(([k, v]) => `${k}=${v}`).join("; ") }) });
  return checkOperator(env, (await auth.$context).adapter as never, s!);
}
const audited = (env: Env) => rows<{ actor: string; action: string; targetId: string }>(env, `select "actor", "action", "targetId" from "auditLog" where "action" <> 'operator.enter' order by "at"`);

describe("who gets an Admin", () => {
  it("only an operator with a passkey sign-in from the last 15 minutes", async () => {
    const env = makeEnv();
    const { b, user } = await freshOperator(env);
    const ok = await check(env, b);
    expect(ok).toMatchObject({ ok: true, operator: { userId: user.id } });

    // An email code is not enough, for an operator too.
    const code = browser(env);
    await signIn(code, "other@example.com");
    expect(await check(env, code)).toEqual({ ok: false, reason: "needs_passkey", usedPasskey: false });

    // Someone who isn't listed.
    const guest = browser(env);
    await signIn(guest, "guest@example.com");
    expect(await check(env, guest)).toEqual({ ok: false, reason: "not_operator" });

    // A passkey sign-in that got old.
    age(env, 16);
    expect(await check(env, b)).toEqual({ ok: false, reason: "needs_passkey", usedPasskey: true });
  });

  it("refuses an operator object the rule didn't return", async () => {
    const env = makeEnv();
    const { b } = await freshOperator(env);
    const ok = await check(env, b);
    if (!ok.ok) throw new Error("expected an operator");
    const copy: Operator = { ...ok.operator };
    expect(() => createAdmin(env, ctx as never, copy)).toThrow(/checkOperator/);
    expect(() => createAdmin(env, ctx as never, ok.operator)).not.toThrow();
  });
});

describe("changes through the Admin", () => {
  it("leave one audit row each, with the operator as actor", async () => {
    const env = makeEnv();
    const { b, user } = await freshOperator(env);
    const ok = await check(env, b);
    if (!ok.ok) throw new Error("expected an operator");
    const admin = createAdmin(env, ctx as never, ok.operator, "ray-1");

    const made = await admin.createOrg({ stem_wide: true, name: "Crew", slug: "crew", owner_email: "owner@example.com" });
    if (!made.ok) throw new Error(made.error);
    expect((await admin.addMember(made.orgId, "new@example.com", "member")).ok).toBe(true);
    expect(audited(env)).toEqual([
      { actor: user.id, action: "org.create", targetId: made.orgId },
      { actor: user.id, action: "org.member.add", targetId: made.orgId },
    ]);
    expect(rows<{ requestId: string }>(env, `select "requestId" from "auditLog" where "action" = 'org.create'`)[0].requestId).toBe("ray-1");
  });

  it("check their own input and leave nothing behind when they refuse", async () => {
    const env = makeEnv();
    const { b, user } = await freshOperator(env);
    const ok = await check(env, b);
    if (!ok.ok) throw new Error("expected an operator");
    const admin = createAdmin(env, ctx as never, ok.operator);
    const made = await admin.createOrg({ stem_wide: true, name: "Crew", slug: "crew" });
    if (!made.ok) throw new Error(made.error);
    const guest = await signIn(browser(env), "guest@example.com");
    const before = audited(env).length;

    expect(await admin.invite(made.orgId, "x@example.com", "owner", 7)).toMatchObject({ ok: false, error: "invalid_role" });
    expect(await admin.invite(made.orgId, "x@example.com", "member", 99)).toMatchObject({ ok: false, error: "invalid_days" });
    expect(await admin.addMember(made.orgId, "not an address", "member")).toMatchObject({ ok: false, error: "invalid_email" });
    expect(await admin.addMember(made.orgId, "x@example.com", "emperor")).toMatchObject({ ok: false, error: "invalid_role" });
    expect(await admin.setRole(made.orgId, "' or 1=1 --", "member")).toMatchObject({ ok: false, error: "not_found" });
    // The operator's own account and their only passkey are out of reach here.
    expect(await admin.deletePerson(user.id, "ops@example.com")).toMatchObject({ ok: false, error: "own_account" });
    const own = await admin.personDetail(user.id);
    expect(await admin.removePasskey(user.id, own!.passkeys[0].id)).toMatchObject({ ok: false, error: "own_last_passkey" });
    // A sort that isn't one of the known ones never reaches the query.
    expect((await admin.orgList({ sort: `o."name"; drop table "user"` as never, dir: "asc", page: 1 })).rows).toHaveLength(1);

    // Deleting someone needs their address typed out, here too.
    expect(await admin.deletePerson(guest.id, "someone-else@example.com")).toMatchObject({ ok: false, error: "confirmation_mismatch" });
    expect(await admin.deletePerson(guest.id, undefined as never)).toMatchObject({ ok: false, error: "confirmation_mismatch" });
    expect(rows(env, `select 1 from "user" where "id" = ?`, guest.id)).toHaveLength(1);

    expect(audited(env)).toHaveLength(before);
    expect(rows(env, `select 1 from "passkey" where "userId" = ?`, user.id)).toHaveLength(1);
    expect(rows(env, `select 1 from "user" where "id" = ?`, user.id)).toHaveLength(1);
  });

  it("keep the operator's last passkey that still signs in, whatever else is stored", async () => {
    const env = makeEnv();
    const { user } = await freshOperator(env); // adds a P-256 passkey
    const strict = { ...env, PQ_PASSKEYS_ONLY: "true" };
    const b = browser(strict);
    await new SoftPasskey(env, user.id, "ML-DSA-44").signIn(b);
    const ok = await check(strict, b);
    if (!ok.ok) throw new Error("expected an operator");
    const admin = createAdmin(strict, ctx as never, ok.operator);
    const keys = (await admin.personDetail(user.id))!.passkeys;
    const mlDsa = keys.find((k) => k.usable)!, p256 = keys.find((k) => !k.usable)!;
    expect(keys).toHaveLength(2);
    expect(await admin.removePasskey(user.id, mlDsa.id)).toMatchObject({ ok: false, error: "own_last_passkey" });
    expect(await admin.removePasskey(user.id, p256.id)).toEqual({ ok: true });
  });
});
