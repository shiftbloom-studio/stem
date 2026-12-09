// SPDX-License-Identifier: MIT
// Adding a passkey needs a fresh session (Better Auth's freshAge, 15 minutes). When it is refused, the person gets a
// one-step way back: the step-up sign-in, which always offers the email code, and then the Security page of the account.
import { describe, it, expect } from "vitest";
import { Browser, makeEnv, signIn, ORIGIN } from "./support";
import { SoftPasskey, age, db } from "./operator-support";
import { isNotFresh, NOT_FRESH_CODE } from "../src/client/signin-helpers";
import { CONFIRM_TO_ADD_PASSKEY, safeNext, stepUpReason } from "../src/util";
import { wantsStepUp } from "../src/strength";

const OPTIONS = "/api/auth/passkey/generate-register-options";
const STEP_UP = CONFIRM_TO_ADD_PASSKEY;

describe("adding a passkey with an old session", () => {
  it("is refused with SESSION_NOT_FRESH after 15 minutes, and allowed again after a new sign-in", async () => {
    const env = makeEnv();
    const b = new Browser(env);
    await signIn(b, "pat@example.test");

    expect((await b.fetch(OPTIONS)).status).toBe(200);
    age(env, 14);
    expect((await b.fetch(OPTIONS)).status).toBe(200);

    age(env, 16);
    const refused = await b.fetch(OPTIONS);
    expect(refused.status).toBe(403);
    const body = (await refused.json()) as { code?: string };
    expect(body.code).toBe(NOT_FRESH_CODE);
    expect(isNotFresh(body)).toBe(true);
    // The status alone says nothing: the bot check answers 403 without a code.
    expect(isNotFresh({ status: 403 })).toBe(false);
    expect(isNotFresh(null)).toBe(false);

    // The email code is enough to confirm: it makes a new session, and adding works again. (In life the first
    // code went out more than 15 minutes ago; the per-address wait between two codes is 60 seconds.)
    db(env).prepare(`update emailLimit set lastSend = ?`).run(new Date(Date.now() - 16 * 60_000).toISOString());
    await signIn(b, "pat@example.test");
    expect((await b.fetch(OPTIONS)).status).toBe(200);
  });
});

describe("the step-up sign-in for adding a passkey", () => {
  it("brings the person back to the Security page and names the reason", () => {
    const u = new URL(STEP_UP, ORIGIN);
    expect(u.origin).toBe(ORIGIN);
    expect(u.pathname).toBe("/sign-in");
    // Same step-up mechanism the operator dashboard and apps use.
    expect(wantsStepUp(u.searchParams)).toBe(true);
    expect(safeNext(u.searchParams.get("next"))).toBe("/account/security");
    expect(u.searchParams.get("next")).toBe("/account/security");
    expect(stepUpReason(u.searchParams)).toBe("add-passkey");
  });

  it("only knows the reasons on its list, and a return address is never taken from it", () => {
    for (const v of ["", "ADD-PASSKEY", "add-passkey ", "https://evil.example", "//evil.example", "operator"]) expect(stepUpReason(new URLSearchParams({ why: v }))).toBeNull();
    expect(stepUpReason(new URLSearchParams())).toBeNull();
    // The return address is `next`, and it must be a same-origin path.
    for (const bad of ["https://evil.example/account", "//evil.example", "/\\evil.example", "/\t/evil.example", "evil", "/" + "a".repeat(600)]) expect(safeNext(bad)).toBe("/account");
    expect(safeNext("/account")).toBe("/account");
  });

  it("offers the email code to a person with no passkey, and the passkey too to one who has it", async () => {
    const env = makeEnv();
    const b = new Browser(env);
    const user = await signIn(b, "pat@example.test");

    const none = await (await b.fetch(STEP_UP)).text();
    expect(none).toContain("You signed in a while ago. Confirm it's you to add a passkey.");
    expect(none).toContain('data-adding="passkey"');
    expect(none).toContain('id="email-form"');
    expect(none).toContain('value="pat@example.test"');
    expect(none).toContain("Email me a code");
    expect(none).not.toContain('id="passkey-btn"');

    new SoftPasskey(env, user.id);
    const some = await (await b.fetch(STEP_UP)).text();
    expect(some).toContain('id="passkey-btn"');
    expect(some).toContain('id="email-form"');
    expect(some).toContain("Email me a code");
    expect(some).toContain("data-step-up");
  });

  it("ignores the reason for people who are signed out, and sends signed-in people on without prompt=login", async () => {
    const env = makeEnv();
    const out = await (await new Browser(env).fetch(STEP_UP)).text();
    expect(out).not.toContain("data-adding");
    expect(out).toContain("Welcome back");

    const b = new Browser(env);
    await signIn(b, "pat@example.test");
    const r = await b.fetch("/sign-in?why=add-passkey&next=%2Faccount");
    expect(r.status).toBe(302);
    expect(r.headers.get("location")).toBe("/account");
    // A reason that isn't on the list changes nothing.
    const other = await (await b.fetch("/sign-in?prompt=login&why=whatever&next=%2Faccount")).text();
    expect(other).not.toContain("data-adding");
    expect(other).not.toContain("add a passkey. ");
  });

  it("is on the Security page and the sign-in offer, hidden, as a link to that step-up, without inline script", async () => {
    const env = makeEnv();
    const b = new Browser(env);
    await signIn(b, "pat@example.test");
    for (const html of [await (await b.fetch("/account/security")).text(), await (await b.fetch(STEP_UP)).text()]) {
      const box = /<div class="stack" id="confirm-needed"[^>]*>[\s\S]*?<\/div>/.exec(html)?.[0] ?? "";
      expect(box).toContain("hidden");
      expect(box).toContain('tabindex="-1"');
      expect(box).toContain('role="alert"');
      expect(box).toContain(`href="${STEP_UP.replace(/&/g, "&amp;")}"`);
      expect(box).toContain("Confirm it's you</a>");
      expect(html).not.toMatch(/<script(?![^>]*\ssrc=)/i);
      expect(html).not.toMatch(/\son[a-z]+=/i);
    }
  });
});
