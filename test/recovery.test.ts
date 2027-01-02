// SPDX-License-Identifier: MIT
// Passkey resets end to end: asking at /recover-me, deciding under /operator, the ten minutes, and every way it must not work.
import { describe, it, expect } from "vitest";
import { ORIGIN, sent, signIn, type Browser } from "./support";
import { OPS, DAY, age, browser, db, form, freshOperator, makeEnv, raw, rows, SoftPasskey, tokenOf } from "./operator-support";
import type { Env } from "../src/env";
import { PASSKEY_SIGN_IN_NEEDED } from "../src/operator/passkeys";
import { createAdmin } from "../src/operator/admin";
import { cleanupResets, RESET_DAYS } from "../src/cleanup";
import { CODE_TRIES, REQUESTS_PER_DAY, resetCode, WINDOW_MS } from "../src/recovery/reset";

const PAT = "pat@example.test";
const OTHER = "other@example.com";
const REASON = "My phone broke and my passkeys were only on it.";
const OPTIONS = "/api/auth/passkey/generate-register-options";
const DELETE = "/api/auth/passkey/delete-passkey";

type Row = { id: string; status: string; sessionId: string | null; decidedBy: string | null; expiresAt: number };
const requests = (env: Env) => rows<Row>(env, `select * from "passkeyReset" order by "createdAt"`);
const audits = (env: Env) => rows<{ action: string }>(env, `select "action" from "auditLog" where "action" like 'person.reset.%' order by "at", rowid`).map((r) => r.action.slice("person.reset.".length));
const mailsTo = (to: string) => sent.filter((m) => m.to === to).map((m) => m.text);
const shift = (env: Env, ms: number) => db(env).prepare(`update "passkeyReset" set "createdAt" = "createdAt" - ?1, "expiresAt" = "expiresAt" - ?1`).run(ms);

/** A new code for an address that just got one: outside the one-minute wait. */
async function codeSignIn(env: Env, email: string, b = browser(env)) {
  db(env).prepare(`update "emailLimit" set "lastSend" = ?`).run(new Date(Date.now() - 61_000).toISOString());
  return { b, user: await signIn(b, email) };
}
const post = async (b: Browser, path: string, fields: Record<string, string>, from = path) => {
  const csrf = tokenOf(await (await b.fetch(from)).text());
  return b.fetch(path, { method: "POST", body: new URLSearchParams({ _csrf: csrf, ...fields }) });
};
const ask = (b: Browser, reason = REASON) => post(b, "/recover-me", { reason });
/** Presses Start with the code the operator sees, or with another one. */
const start = async (env: Env, b: Browser, code?: string) => post(b, "/recover-me/start", { code: code ?? (await resetCode(env, requests(env).at(-1)!.id)) }, "/recover-me");
const wrongCode = async (env: Env) => ((BigInt(await resetCode(env, requests(env).at(-1)!.id)) + 1n) % 100_000_000n).toString().padStart(8, "0");
const decide = (b: Browser, id: string, verb: "approve" | "deny", fields: Record<string, string>) => post(b, `/operator/resets/${id}/${verb}`, fields, `/operator/resets/${id}`);

/** Someone with a passkey they can't use, signed in with a code. */
async function locked(env: Env, email = PAT) {
  const { b, user } = await codeSignIn(env, email);
  return { b, user, key: new SoftPasskey(env, user.id) };
}
async function requested(env: Env) {
  const who = await locked(env);
  expect((await ask(who.b)).status).toBe(303);
  return { ...who, id: requests(env)[0].id };
}
async function approved(env: Env) {
  const who = await requested(env);
  const op = await freshOperator(env);
  expect((await decide(op.b, who.id, "approve", { confirmed: "1" })).status).toBe(303);
  expect(requests(env)[0].status).toBe("approved");
  return { ...who, op };
}
const mayChange = async (b: Browser) => (await b.fetch(OPTIONS)).status === 200;

describe("a passkey reset, the whole way", () => {
  it("asks, gets approved, starts once, changes passkeys in that browser and closes after ten minutes", async () => {
    const env = makeEnv();
    const before = sent.length;
    const { b, user, key } = await locked(env);
    expect(await mayChange(b)).toBe(false);
    expect(await (await b.fetch("/account/security")).text()).toContain("Lost them all?");

    const r = await ask(b);
    expect([r.status, r.headers.get("location")]).toEqual([303, "/recover-me"]);
    expect(await (await b.fetch("/recover-me")).text()).toContain("Your request is in");
    const { id } = requests(env)[0];
    // Every operator gets the link, the person gets a notice, and nobody's mail carries the reason.
    for (const to of [OPS, OTHER]) expect(mailsTo(to).at(-1)).toContain(`${ORIGIN}/operator/resets/${id}`);
    expect(mailsTo(PAT).at(-1)).toContain("asked to reset the passkeys");
    expect(sent.slice(before).some((m) => m.text.includes("phone broke"))).toBe(false);
    expect(await mayChange(b)).toBe(false);

    const op = await freshOperator(env);
    expect(await (await op.b.fetch("/operator")).text()).toContain("1 request waiting");
    expect(await (await op.b.fetch("/operator/people")).text()).toContain(`/operator/resets/${id}`);
    const detail = await (await op.b.fetch(`/operator/resets/${id}`)).text();
    expect(detail).toContain(REASON);
    expect((await decide(op.b, id, "approve", { confirmed: "1" })).headers.get("location")).toBe(`/operator/resets/${id}`);
    expect(mailsTo(PAT).at(-1)).toContain(`${ORIGIN}/recover-me`);
    // The operator reads the code from the page. No mail has it, and neither does the database.
    const code = await resetCode(env, id);
    const shown = `${code.slice(0, 4)} ${code.slice(4)}`;
    expect(detail).not.toContain(shown);
    expect(await (await op.b.fetch(`/operator/resets/${id}`)).text()).toContain(shown);
    expect(sent.slice(before).some((m) => m.text.includes(code) || m.text.includes(shown))).toBe(false);
    expect(JSON.stringify(requests(env))).not.toContain(code);

    // The sign-in from before the approval can't start it.
    expect(await (await b.fetch("/recover-me")).text()).toContain("Get a new code");
    expect(await mayChange(b)).toBe(false);

    const mine = (await codeSignIn(env, PAT)).b;
    const second = (await codeSignIn(env, PAT)).b;
    expect(await mayChange(mine)).toBe(false);
    expect((await start(env, mine, shown)).headers.get("location")).toBe("/account/security");
    expect(await (await mine.fetch("/account/security")).text()).toContain("Your passkey reset is running until");
    expect(await mayChange(mine)).toBe(true);
    // Only there, and only once.
    expect(await mayChange(second)).toBe(false);
    expect(await (await second.fetch("/recover-me")).text()).toContain("Ask for a reset");
    const rowId = rows<{ id: string }>(env, `select "id" from "passkey" where "credentialID" = ?`, key.id)[0].id;
    new SoftPasskey(env, user.id);
    expect((await mine.json(DELETE, { id: rowId })).status).toBe(200);

    shift(env, WINDOW_MS);
    expect(await mayChange(mine)).toBe(false);
    expect((await mine.fetch("/recover-me")).status).toBe(200);
    expect(audits(env)).toEqual(["request", "approve", "start"]);
  });
});

describe("asking", () => {
  it("explains itself to people who aren't signed in, and asks for a code", async () => {
    const env = makeEnv();
    const r = await browser(env).fetch("/recover-me");
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(await r.text()).toContain("/sign-in?prompt=login&amp;why=recover&amp;next=%2Frecover-me");
    const page = await (await browser(env).fetch("/sign-in?prompt=login&why=recover&next=%2Frecover-me")).text();
    expect(page).toContain("Email me a code");
    expect(page).not.toContain("passkey-btn");
    expect((await browser(env).fetch("/recover-me", { method: "POST", body: new URLSearchParams({ reason: REASON }) })).headers.get("location")).toBe("/recover-me");
    expect(requests(env)).toHaveLength(0);
  });

  it("has nothing for people without passkeys or with a passkey sign-in", async () => {
    const env = makeEnv();
    const { b, user } = await codeSignIn(env, PAT);
    expect(await (await b.fetch("/recover-me")).text()).toContain("Your account has no passkeys");
    await new SoftPasskey(env, user.id).signIn(b);
    expect(await (await b.fetch("/recover-me")).text()).toContain("You signed in with a passkey");
  });

  it("refuses a form from elsewhere, and a reason that is too short or too long", async () => {
    const env = makeEnv();
    const { b } = await locked(env);
    const csrf = tokenOf(await (await b.fetch("/recover-me")).text());
    const body = () => { const f = form(csrf); f.set("reason", REASON); return f; };
    expect((await raw(b, "/recover-me", { method: "POST", headers: { origin: "https://evil.test" }, body: body() })).status).toBe(403);
    expect((await b.fetch("/recover-me", { method: "POST", body: new URLSearchParams({ reason: REASON }) })).status).toBe(403);
    expect((await ask(b, "help")).status).toBe(422);
    const long = await ask(b, "<b>" + "x".repeat(600));
    expect(long.status).toBe(422);
    expect(await long.text()).toContain("&lt;b&gt;xxx");
    expect(requests(env)).toHaveLength(0);
  });

  it("keeps one open request per account and limits how many go out in a day", async () => {
    const env = makeEnv();
    const { b } = await locked(env);
    const csrf = tokenOf(await (await b.fetch("/recover-me")).text());
    const send = () => b.fetch("/recover-me", { method: "POST", body: new URLSearchParams({ _csrf: csrf, reason: REASON }) });
    const mails = mailsTo(OPS).length;
    await Promise.all([send(), send()]);
    await send();
    expect(requests(env)).toHaveLength(1);
    expect(mailsTo(OPS).length).toBe(mails + 1);
    for (let i = 1; i < REQUESTS_PER_DAY; i++) {
      db(env).prepare(`update "passkeyReset" set "status" = 'denied'`).run();
      expect((await send()).status).toBe(303);
    }
    db(env).prepare(`update "passkeyReset" set "status" = 'denied'`).run();
    expect((await send()).status).toBe(429);
    expect(requests(env)).toHaveLength(REQUESTS_PER_DAY);
  });

  it("lapses after a week, and then makes room for a new one", async () => {
    const env = makeEnv();
    const { b, id } = await requested(env);
    const op = await freshOperator(env);
    shift(env, 7 * DAY);
    expect((await op.b.fetch(`/operator/resets/${id}`).then((r) => r.text()))).toContain("Lapsed");
    expect(await createAdmin(env, undefined, await operatorOf(env, op.b)).approveReset(id, true)).toMatchObject({ ok: false, error: "not_open" });
    expect((await ask(b)).status).toBe(303);
    expect(requests(env).map((r) => r.status)).toEqual(["expired", "pending"]);
  });

  it("doesn't exist without operators", async () => {
    const env = makeEnv({ OPERATORS: "" });
    const { b } = await locked(env);
    expect((await b.fetch("/recover-me")).status).toBe(404);
    expect((await b.fetch("/recover-me", { method: "POST", body: new URLSearchParams({ reason: REASON }) })).status).toBe(404);
    expect(await (await b.fetch("/sign-in")).text()).not.toContain("/recover-me");
    expect(await mayChange(b)).toBe(true);
  });
});

/** The Operator behind a browser's session, as the gate would make it. */
async function operatorOf(env: Env, b: Browser) {
  const { checkOperator } = await import("../src/operator/operators");
  const { createAuth } = await import("../src/auth");
  const auth = createAuth(env);
  const headers = new Headers({ cookie: [...b.cookies].map(([k, v]) => `${k}=${v}`).join("; ") });
  const check = await checkOperator(env, (await auth.$context).adapter as never, (await auth.api.getSession({ headers }))!);
  if (!check.ok) throw new Error(check.reason);
  return check.operator;
}

describe("deciding", () => {
  it("needs a fresh passkey sign-in of an operator, the form's token and the tick", async () => {
    const env = makeEnv();
    const { id } = await requested(env);
    const approve = `/operator/resets/${id}/approve`;
    const yes = (csrf = "") => ({ method: "POST", body: new URLSearchParams({ _csrf: csrf, confirmed: "1" }) });

    expect((await browser(env).fetch(approve, yes())).status).toBe(302);
    const stranger = browser(env);
    const s = await signIn(stranger, "sam@example.test");
    await new SoftPasskey(env, s.id).signIn(stranger);
    expect((await stranger.fetch(approve, yes())).status).toBe(404);
    const byCode = browser(env);
    const o = await signIn(byCode, OPS);
    const key = new SoftPasskey(env, o.id);
    expect((await byCode.fetch(approve, yes())).status).toBe(403);

    await key.signIn(byCode);
    expect((await byCode.fetch(approve, yes())).status).toBe(403);
    expect((await decide(byCode, id, "approve", {})).status).toBe(422);
    const csrf = tokenOf(await (await byCode.fetch(`/operator/resets/${id}`)).text());
    age(env, 16);
    expect((await byCode.fetch(approve, yes(csrf))).status).toBe(403);
    expect(requests(env)[0]).toMatchObject({ status: "pending", decidedBy: null });
  });

  it("is never up to the person it is about", async () => {
    const env = makeEnv();
    const { b, user, key } = await locked(env, OPS);
    await ask(b);
    const { id } = requests(env)[0];
    expect(mailsTo(OPS).at(-1)).toContain("asked to reset the passkeys");
    // The sign-in cancels it. Open it again, to see that the rule doesn't depend on that.
    await key.signIn(b);
    expect(requests(env)[0].status).toBe("cancelled");
    db(env).prepare(`update "passkeyReset" set "status" = 'pending', "expiresAt" = ?`).run(Date.now() + DAY);
    expect(await (await b.fetch(`/operator/resets/${id}`)).text()).toContain("Someone else decides");
    const csrf = tokenOf(await (await b.fetch("/operator/people")).text());
    for (const verb of ["approve", "deny"]) expect((await b.fetch(`/operator/resets/${id}/${verb}`, { method: "POST", body: new URLSearchParams({ _csrf: csrf, confirmed: "1" }) })).status).toBe(303);
    expect(requests(env)[0].status).toBe("pending");

    const other = await freshOperator(env, OTHER);
    await decide(other.b, id, "approve", { confirmed: "1" });
    expect(requests(env)[0]).toMatchObject({ status: "approved", decidedBy: other.user.id });
    expect(requests(env)[0].decidedBy).not.toBe(user.id);
  });

  it("tells the only operator that someone else is needed", async () => {
    const env = makeEnv({ OPERATORS: OPS });
    const { b } = await locked(env, OPS);
    expect(await (await b.fetch("/recover-me")).text()).toContain("needs a second operator");
  });

  it("declines, and ends all sessions when asked to", async () => {
    const env = makeEnv();
    const { b, id, user } = await requested(env);
    const op = await freshOperator(env);
    expect((await decide(op.b, id, "deny", { sessions: "end" })).status).toBe(303);
    expect(requests(env)[0].status).toBe("denied");
    expect(rows(env, `select 1 from "session" where "userId" = ?`, user.id)).toHaveLength(0);
    expect(mailsTo(PAT).at(-1)).toContain("All sessions of your account were ended");
    expect(await (await b.fetch("/recover-me")).text()).toContain("Continue with a code by email");
    // A decided request stays decided.
    expect(await createAdmin(env, undefined, await operatorOf(env, op.b)).approveReset(id, true)).toMatchObject({ ok: false, error: "not_open" });
    const again = (await codeSignIn(env, PAT)).b;
    expect(await (await again.fetch("/recover-me")).text()).toContain("Your last request was declined");
  });
});

describe("taking an approval back", () => {
  it("works before the start and while the window is open, and not after that", async () => {
    for (const started of [false, true]) {
      const env = makeEnv();
      const { id, op, user } = await approved(env);
      const { b } = await codeSignIn(env, PAT);
      if (started) await start(env, b);
      expect(await mayChange(b)).toBe(started);
      expect(await (await op.b.fetch(`/operator/resets/${id}`)).text()).toContain("Take back the approval");
      expect((await decide(op.b, id, "deny", { sessions: "keep" })).status).toBe(303);
      expect(requests(env)[0].status).toBe("denied");
      expect(mailsTo(PAT).at(-1)).toContain("took back the approval");
      expect(await mayChange(b)).toBe(false);
      if (!started) await start(env, b).catch(() => null);
      expect(await mayChange(b)).toBe(false);
      expect(audits(env)).toEqual(["request", "approve", ...(started ? ["start"] : []), "take_back"]);
      expect(rows(env, `select 1 from "session" where "userId" = ?`, user.id).length).toBeGreaterThan(0);
    }
    const env = makeEnv();
    const { id, op } = await approved(env);
    await start(env, (await codeSignIn(env, PAT)).b);
    shift(env, WINDOW_MS);
    expect(await (await op.b.fetch(`/operator/resets/${id}`)).text()).not.toContain("Take back the approval");
    expect(await createAdmin(env, undefined, await operatorOf(env, op.b)).denyReset(id, false)).toMatchObject({ ok: false, error: "not_open" });
  });

  it("is, like the code, nothing for the person it is about", async () => {
    const env = makeEnv();
    const { b, key } = await locked(env, OPS);
    await ask(b);
    const { id } = requests(env)[0];
    const other = await freshOperator(env, OTHER);
    await decide(other.b, id, "approve", { confirmed: "1" });
    await key.signIn(b);
    db(env).prepare(`update "passkeyReset" set "status" = 'approved', "expiresAt" = ?`).run(Date.now() + DAY);
    const code = await resetCode(env, id);
    const page = await (await b.fetch(`/operator/resets/${id}`)).text();
    expect(page).not.toContain(code.slice(4));
    expect(page).not.toContain("Take back the approval");
    const mine = createAdmin(env, undefined, await operatorOf(env, b));
    expect(await mine.resetDetail(id)).toMatchObject({ own: true, code: null });
    expect(await mine.denyReset(id, false)).toMatchObject({ ok: false, error: "own_account" });
  });
});

describe("the ten minutes", () => {
  it("can't be started twice, from an old sign-in, or after a day", async () => {
    const env = makeEnv();
    await approved(env);
    const { b } = await codeSignIn(env, PAT);
    const csrf = tokenOf(await (await b.fetch("/recover-me")).text());
    const code = await resetCode(env, requests(env)[0].id);
    const go = (who: Browser) => who.fetch("/recover-me/start", { method: "POST", body: new URLSearchParams({ _csrf: csrf, code }) });

    // Too long ago for a start, though after the approval.
    const at = (ms: number) => db(env).prepare(`update "passkeyReset" set "decidedAt" = "decidedAt" - ?`).run(ms);
    at(30 * 60_000);
    age(env, 6);
    expect((await go(b)).headers.get("location")).toBe("/recover-me");
    expect(await mayChange(b)).toBe(false);

    age(env, 0);
    shift(env, DAY);
    expect((await go(b)).headers.get("location")).toBe("/recover-me");
    shift(env, -DAY);
    expect((await go(b)).headers.get("location")).toBe("/account/security");
    const { expiresAt } = requests(env)[0];
    await go(b);
    expect(requests(env)[0]).toMatchObject({ status: "used", expiresAt });
    // The window belongs to the session, not to the cookie's next sign-in.
    await codeSignIn(env, PAT, b);
    expect(await mayChange(b)).toBe(false);
  });

  it("ends the request when someone signs in with a passkey of the account first", async () => {
    const env = makeEnv();
    const { b, key } = await approved(env);
    await key.signIn(b);
    expect(requests(env)[0].status).toBe("cancelled");
    const { b: later } = await codeSignIn(env, PAT);
    expect(await (await later.fetch("/recover-me")).text()).toContain("Ask for a reset");
    expect(await mayChange(later)).toBe(false);
    expect(audits(env)).toEqual(["request", "approve", "cancel"]);
  });

  it("doesn't let an operator's account be deleted", async () => {
    const env = makeEnv();
    const { b } = await locked(env, OPS);
    await ask(b);
    const other = await freshOperator(env, OTHER);
    await decide(other.b, requests(env)[0].id, "approve", { confirmed: "1" });
    const { b: again, user } = await codeSignIn(env, OPS);
    await start(env, again);
    expect(await mayChange(again)).toBe(true);
    const remove = async () => { const r = await again.json("/api/auth/delete-user", {}); return [r.status, ((await r.json()) as { code: string }).code]; };
    expect(await remove()).toEqual([403, PASSKEY_SIGN_IN_NEEDED]);
    // Also not once every passkey is gone.
    for (const k of rows<{ id: string }>(env, `select "id" from "passkey" where "userId" = ?`, user.id)) expect((await again.json(DELETE, { id: k.id })).status).toBe(200);
    expect(await remove()).toEqual([403, PASSKEY_SIGN_IN_NEEDED]);
  });

  it("needs the reset code, so reading the mailbox isn't enough, and ends after five wrong ones", async () => {
    const env = makeEnv();
    await approved(env);
    const { b: reader } = await codeSignIn(env, PAT);
    // What can't be a code isn't a try.
    for (const code of ["", "123456", "abcdefgh"]) expect((await start(env, reader, code)).status).toBe(422);
    const wrong = await wrongCode(env);
    const r = await start(env, reader, wrong);
    expect([r.status, await r.text()]).toEqual([422, expect.stringContaining(`You have ${CODE_TRIES - 1} more tries.`)]);
    // Guesses at once count one by one.
    const csrf = tokenOf(await (await reader.fetch("/recover-me")).text());
    await Promise.all(Array.from({ length: 10 }, () => reader.fetch("/recover-me/start", { method: "POST", body: new URLSearchParams({ _csrf: csrf, code: wrong }) })));
    expect(rows(env, `select "status", "tries" from "passkeyReset"`)).toEqual([{ status: "blocked", tries: CODE_TRIES }]);
    // The right one comes too late.
    await reader.fetch("/recover-me/start", { method: "POST", body: new URLSearchParams({ _csrf: csrf, code: await resetCode(env, requests(env)[0].id) }) });
    expect(await mayChange(reader)).toBe(false);
    expect(await (await reader.fetch("/recover-me")).text()).toContain("The reset code was wrong 5 times");
    expect(audits(env)).toEqual(["request", "approve", "block"]);
  });

  it("closes when someone signs in with a passkey of the account", async () => {
    const env = makeEnv();
    const { key } = await approved(env);
    const { b: stranger } = await codeSignIn(env, PAT);
    await start(env, stranger);
    expect(await mayChange(stranger)).toBe(true);
    await key.signIn(browser(env));
    expect(await mayChange(stranger)).toBe(false);
    const rowId = rows<{ id: string }>(env, `select "id" from "passkey" where "credentialID" = ?`, key.id)[0].id;
    expect((await stranger.json(DELETE, { id: rowId })).status).toBe(403);
    expect(audits(env)).toEqual(["request", "approve", "start", "close"]);
  });
});

describe("what stays", () => {
  it("is in the person's export, goes with the account, and is deleted 30 days after it ended", async () => {
    const env = makeEnv();
    const { b, user } = await requested(env);
    const data = (await (await b.fetch("/api/auth/stem/export")).json()) as { passkey_resets: Record<string, unknown>[] };
    expect(data.passkey_resets).toEqual([expect.objectContaining({ reason: REASON, status: "pending", decided_at: null })]);
    const end = requests(env)[0].expiresAt;
    expect(await cleanupResets(env, end + RESET_DAYS * DAY - 1)).toEqual({ passkeyResets: 0 });
    expect(await cleanupResets(env, end + RESET_DAYS * DAY + 1)).toEqual({ passkeyResets: 1 });
    expect((await ask(b)).status).toBe(303);
    db(env).prepare(`delete from "user" where "id" = ?`).run(user.id);
    expect(requests(env)).toHaveLength(0);
  });
});
