// SPDX-License-Identifier: MIT
// The operator step-up page asks for the passkey itself: what it renders for the script, what stays for people without
// one, and that the passkey sign-in it starts really replaces an older session and satisfies the gate (while an email
// code still doesn't).
import { describe, it, expect } from "vitest";
import { makeEnv as baseEnv, signIn } from "./support";
import { OPS, makeEnv, browser, db, rows, SoftPasskey, freshOperator } from "./operator-support";
import { stepUpPage } from "../src/suite/operator/pages";

const SESSION = /session_token/;
const sessionCookie = (b: { cookies: Map<string, string> }) => [...b.cookies].find(([k]) => SESSION.test(k) && !/dont_remember/.test(k))?.[1];
const attr = (html: string, id: string, name: string) => new RegExp(`<[a-z]+ [^>]*id="${id}"[^>]*>`).exec(html)?.[0].match(new RegExp(`\\s${name}="([^"]*)"`))?.[1];

describe("the step-up page for a person with a passkey", () => {
  const html = stepUpPage(baseEnv(), { hasPasskey: true, next: "/operator/apps?x=1", usedPasskey: false });

  it("renders the link the script upgrades, with the address to go to and the way out", () => {
    const full = "/sign-in?prompt=login&amp;next=%2Foperator%2Fapps%3Fx%3D1";
    // Without a script this is today's link to the step-up sign-in.
    expect(html).toContain(`<a class="btn" id="stepup-link" href="${full}" data-next="/operator/apps?x=1" data-busy="Waiting for your passkey…">Confirm with your passkey</a>`);
    // The bundle runs on this page (it decides by data-page), and nothing is inline.
    expect(html).toContain('data-page="operator"');
    expect(html).toContain('<script src="/assets/app.js" defer></script>');
    expect(html).not.toMatch(/<script(?![^>]*\ssrc=)/i);
    expect(html).not.toMatch(/\son[a-z]+=/i);
    // The message is focusable and announced; it and the quiet link to the full page are hidden until the script needs them.
    expect(html).toMatch(/<p class="err" id="stepup-msg" role="alert" tabindex="-1" hidden><\/p>/);
    expect(html).toContain(`<p class="small stepup-other" id="stepup-other" hidden>Passkey on another device, or the prompt won't start? <a href="${full}">Use the full sign-in page</a>.</p>`);
    expect(html).toContain("#stepup-msg:focus-visible");
    // The email code still can't open the dashboard, and the page says so.
    expect(html).toContain("A code by email will not open the dashboard");
    expect(html).not.toContain("add a passkey");
  });

  it("adds the clearance check only when Turnstile is set up", () => {
    expect(html).not.toContain("cf-turnstile");
    const on = stepUpPage(baseEnv({ TURNSTILE_SITE_KEY: "site", TURNSTILE_SECRET: "secret" }), { hasPasskey: true, next: "/operator", usedPasskey: true });
    expect(on).toContain('class="cf-turnstile" data-sitekey="site" data-action="clearance"');
    expect(on).toContain("older than 15 minutes");
  });

  it("refuses a hostile next: only a same-origin path survives, anything else becomes /operator", () => {
    for (const bad of ["https://evil.example/operator", "//evil.example", "/\\evil.example", "/\t/evil.example", "/\n/evil.example", "javascript:alert(1)", "evil", "", "/" + "a".repeat(600)]) {
      const page = stepUpPage(baseEnv(), { hasPasskey: true, next: bad, usedPasskey: false });
      expect(attr(page, "stepup-link", "data-next"), JSON.stringify(bad)).toBe("/operator");
      expect(attr(page, "stepup-link", "href")).toBe("/sign-in?prompt=login&amp;next=%2Foperator");
      expect(page).not.toContain("evil");
    }
  });

  it("escapes a next that tries to leave the attribute", () => {
    const page = stepUpPage(baseEnv(), { hasPasskey: true, next: `/operator?q="><img src=x onerror=alert(1)>`, usedPasskey: false });
    expect(page).not.toContain("<img");
    expect(attr(page, "stepup-link", "data-next")).toBe("/operator?q=&quot;&gt;&lt;img src=x onerror=alert(1)&gt;");
  });
});

describe("the step-up page for a person without a passkey", () => {
  it("keeps the way to add one, and loads no script", () => {
    const page = stepUpPage(baseEnv(), { hasPasskey: false, next: "/operator", usedPasskey: false });
    expect(page).toContain('href="/account/security"');
    expect(page).toContain("This account has no passkey yet.");
    expect(page).toContain("A code by email will not open the dashboard");
    expect(page).not.toContain("stepup-link");
    expect(page).not.toContain("/assets/app.js");
  });
});

describe("through the gate", () => {
  it("serves it with a validated next to a person whose sign-in is an email code, and writes nothing", async () => {
    const env = makeEnv();
    const b = browser(env);
    const user = await signIn(b, OPS);
    new SoftPasskey(env, user.id);
    const r = await b.fetch(`/operator/deeper?filter=a%22%3E%3Cb%3E`);
    const page = await r.text();
    expect(r.status).toBe(403);
    expect(attr(page, "stepup-link", "data-next")).toBe("/operator/deeper?filter=a%22%3E%3Cb%3E");
    expect(page).not.toContain("<b>");
    expect(page).toContain('data-page="operator"');
    // A POST can't carry a return address in: it comes back to the dashboard start.
    const post = await b.fetch("/operator/deeper?x=1", { method: "POST", body: new URLSearchParams({ a: "b" }) });
    expect(attr(await post.text(), "stepup-link", "data-next")).toBe("/operator");
  });
});

describe("the passkey sign-in the page starts", () => {
  it("replaces an email-code session, carries auth_method=passkey, and opens the dashboard", async () => {
    const env = makeEnv();
    const b = browser(env);
    const user = await signIn(b, OPS);
    const key = new SoftPasskey(env, user.id);
    const older = sessionCookie(b);
    expect((await b.fetch("/operator")).status).toBe(403);
    const [code] = rows<{ id: string; authMethod: string }>(env, `select "id", "authMethod" from "session" where "userId" = ?`, user.id);
    expect(code.authMethod).toBe("email_code");

    await key.signIn(b);

    // A new session, not the old one upgraded: another cookie, another row, the method on it, made just now.
    expect(sessionCookie(b)).toBeTruthy();
    expect(sessionCookie(b)).not.toBe(older);
    const all = rows<{ id: string; authMethod: string; createdAt: string }>(env, `select "id", "authMethod", "createdAt" from "session" where "userId" = ?`, user.id);
    const fresh = all.filter((s) => s.id !== code.id);
    expect(fresh).toHaveLength(1);
    expect(fresh[0].authMethod).toBe("passkey");
    expect(Date.now() - new Date(fresh[0].createdAt).getTime()).toBeLessThan(60_000);

    const ok = await b.fetch("/operator/apps");
    expect(ok.status).toBe(200);
    expect(await ok.text()).not.toContain("stepup-link");
    expect(rows(env, `select 1 from "auditLog" where "action" = 'operator.enter' and "actor" = ?`, user.id)).toHaveLength(1);

    // The old email-code session, if it still exists, does not get in by being the same person's.
    const other = browser(env);
    other.cookies.set([...b.cookies.keys()].find((n) => SESSION.test(n) && !/dont_remember/.test(n))!, older!);
    expect((await other.fetch("/operator")).status).not.toBe(200);
  });

  it("also works from a session that is older than 15 minutes", async () => {
    const env = makeEnv();
    const b = browser(env);
    const user = await signIn(b, OPS);
    const key = new SoftPasskey(env, user.id);
    db(env).prepare(`update "session" set "createdAt" = ?`).run(new Date(Date.now() - 40 * 60_000).toISOString());
    expect((await b.fetch("/operator")).status).toBe(403);
    await key.signIn(b);
    expect((await b.fetch("/operator")).status).toBe(200);
  });

  it("is not what an email-code sign-in gives: that still gets the step-up page", async () => {
    const env = makeEnv();
    const { b, user } = await freshOperator(env);
    expect((await b.fetch("/operator")).status).toBe(200);
    // The per-address wait between two codes is a minute; pretend it is over.
    db(env).prepare(`update emailLimit set lastSend = ?`).run(new Date(Date.now() - 16 * 60_000).toISOString());
    await signIn(b, OPS);
    const r = await b.fetch("/operator");
    const page = await r.text();
    expect(r.status).toBe(403);
    expect(page).toContain("not an email code");
    expect(attr(page, "stepup-link", "data-next")).toBe("/operator");
    expect(rows<{ authMethod: string }>(env, `select "authMethod" from "session" where "userId" = ? order by "createdAt" desc`, user.id)[0].authMethod).toBe("email_code");
  });
});
