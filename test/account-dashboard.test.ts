// SPDX-License-Identifier: MIT
// The account dashboard: one render test per area (one h1, the navigation marks the current area, text from outside is
// escaped), the routes (signed out, unknown area, which areas exist), the "New mandate" form's own checks and strict
// defaults, and the agents pages against a stand-in for the mandate endpoints that speaks the contract.
import { describe, it, expect, beforeAll } from "vitest";
import { randomBytes } from "node:crypto";
import { Hono } from "hono";
import { Browser, makeEnv as baseEnv, signIn, ctx, pending, ORIGIN } from "./support";
import { accountRoutes } from "../src/dashboard/routes";
import type { Sender } from "../src/dashboard/agents-routes";
import type { Reply } from "../src/dashboard/mandate-client";
import { entry, draft, detail, mandates, agentCommand } from "../src/dashboard/mandate-client";
import { shown, left } from "../src/dashboard/agent-state";
import { appDefs, check, defaults, formSummary, readForm, fromMandate, plainTerms, PRESETS, MB } from "../src/dashboard/agent-form";
import { mandateApps } from "../src/mandates/plugin";
import { overviewPage } from "../src/ui/account/overview";
import { securityPage } from "../src/ui/account/security";
import { teamsPage } from "../src/suite/ui/account/teams";
import { appsPage } from "../src/ui/account/apps";
import { dataPage } from "../src/ui/account/data";
import { secretsPage } from "../src/suite/ui/account/secrets";
import { agentsPage, idPage, endedPage, detailPage, stopPage } from "../src/ui/account/agents";
import { newMandatePage } from "../src/ui/account/agents-form";
import { operatorPage } from "../src/suite/ui/operator/kit";
import { stepUpPage } from "../src/suite/operator/pages";
import type { Env } from "../src/env";
import type { Ui } from "../src/ui/pages";

const EVIL = `<img src=x onerror="alert(1)">`;
const ui = (extra: Partial<Ui> = {}): Ui => ({ legal: false, turnstileSiteKey: null, origin: "https://stem.test", mandates: true, secrets: true, ...extra });
const base = (extra: Partial<Ui> = {}) => ({ ui: ui(extra), email: "pat@example.test", name: "Pat Example", csrf: "token-abc" });
const count = (html: string, re: RegExp) => html.match(re)?.length ?? 0;
const h1s = (html: string) => count(html, /<h1[ >]/g);
const current = (html: string) => [...html.matchAll(/<a href="([^"]+)" aria-current="page">/g)].map((m) => m[1]);
/** No element in the output came from EVIL: it only appears with its angle bracket escaped. */
const escaped = (html: string) => { expect(html).not.toContain("<img src=x"); expect(html).toContain("&lt;img src=x"); };

const DROP = "https://drop.test";
const APPS = JSON.stringify({ [DROP]: { name: "drop", actions: { upload: "Upload files", list: "See the files it uploaded", delete: "Delete the files it uploaded" } } });
const apps = mandateApps({ MANDATE: {} as never, MANDATE_APPS: APPS } as unknown as Env);
const defs = appDefs(apps);
const ID1 = "7b0e6c1e-4c1d-4f0a-9a57-2f6f0f3f9d11", ID2 = "11111111-2222-4333-8444-555555555555", ID3 = "99999999-2222-4333-8444-555555555555";
const NOW = Date.parse("2026-12-09T14:00:00Z");
const iso = (ms: number) => new Date(ms).toISOString();
const right = { type: "stem_mandate", locations: [DROP], actions: ["upload"], path_prefix: "screens/", max_bytes: 10 * MB, apps: ["drop"] };
const asking = { request_id: "req-1", user_code: "BCDF-GHJK", words: ["maple", "otter", "quartz", "nine"], thumbprint: "3fK9a2QxAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", alg: "ML-DSA-65", at: iso(NOW - 60_000), country: "DE", expires_at: iso(NOW + 540_000) };
const terms = { rights: [right], purpose: "Publish tonight's screenshots", ttl: 3600, del_max_depth: 0, budget: { bytes: 100 * MB, calls: 100 } };

describe("the areas render", () => {
  const areas: [string, string, string][] = [
    ["overview", "/account", overviewPage(base(), { operator: true, counts: { passkeys: 0, teams: 1, apps: 2, agents: 3 }, needs: [{ name: EVIL, words: "maple · otter · quartz · nine", href: "/mandates/confirm?request=r" }] })],
    ["security", "/account/security", securityPage(base(), { passkeys: [{ id: "p1", name: EVIL, createdAt: new Date(), backedUp: true, credentialID: "c1" }], sessions: [{ id: "s1", userAgent: EVIL, ipAddress: EVIL, createdAt: new Date(), current: false }], access: { allowed: true } })],
    ["teams", "/account/teams", teamsPage(base(), { teams: [{ id: "t1", name: EVIL, role: "owner", primary: false, stem_wide: true }] })],
    ["secrets", "/account/secrets", secretsPage(base())],
    ["apps", "/account/apps", appsPage(base(), { apps: [{ client_id: "c1", name: EVIL, last_used: null }] })],
    ["agents", "/account/agents", agentsPage(base(), { entries: [entry({ id: ID1, kind: "draft", name: EVIL, purpose: EVIL, state: "open", assign_by: iso(NOW + 3600_000), expires_at: iso(NOW + 3600_000), created_at: iso(NOW), rights: [right] })], apps, now: NOW })],
    ["data", "/account/data", dataPage(base())],
  ];
  for (const [key, href, html] of areas) {
    it(`${key}: one h1, the navigation marks it, nothing from outside is markup`, () => {
      expect(h1s(html)).toBe(1);
      expect(current(html)).toEqual([href]);
      expect(html).toContain('<nav class="op-nav" aria-label="Your account">');
      expect(html).toContain('id="live"');
      expect(html).not.toMatch(/<script(?![^>]*src=)/);
      // No inline event handlers (the escaped text of EVIL is not markup).
      expect(html.replace(/&lt;img[^]*?&gt;/g, "")).not.toMatch(/\son(click|error|load|change|submit|input)=/);
      if (html.includes("&lt;img")) escaped(html);
    });
  }
  it("the name and address of the person are escaped too", () => {
    const html = overviewPage({ ...base(), name: EVIL, email: `${EVIL}@example.test` }, { operator: false, counts: { passkeys: 1, teams: 0, apps: 0, agents: null }, needs: [] });
    escaped(html);
    expect(h1s(html)).toBe(1);
  });
  it("only operators are offered the operator dashboard", () => {
    const c = { passkeys: 1, teams: 0, apps: 0, agents: null };
    expect(overviewPage(base(), { operator: true, counts: c, needs: [] })).toContain('href="/operator"');
    expect(overviewPage(base(), { operator: false, counts: c, needs: [] })).not.toContain('href="/operator"');
  });
  it("a count of zero is marked so it can step back, and the side bar shows the person's first letter", () => {
    const html = overviewPage(base(), { operator: false, counts: { passkeys: 1, teams: 0, apps: 0, agents: null }, needs: [] });
    expect(html).toContain('<a class="stat" href="/account/security">');
    expect(html).toContain('<a class="stat zero" href="/account/teams">');
    expect(html).toContain('<div class="me"><i class="av" aria-hidden="true">P</i><b>Pat Example</b><span>pat@example.test</span></div>');
    // Without a name the letter comes from the address, and a letter from outside is text, not markup.
    expect(overviewPage({ ...base(), name: "" }, { operator: false, counts: { passkeys: 1, teams: 0, apps: 0, agents: null }, needs: [] })).toContain('<div class="me"><i class="av" aria-hidden="true">p</i><span>pat@example.test</span></div>');
    expect(overviewPage({ ...base(), name: EVIL }, { operator: false, counts: { passkeys: 1, teams: 0, apps: 0, agents: null }, needs: [] })).toContain('<i class="av" aria-hidden="true">&lt;</i>');
  });
  it("Secrets and Agents leave the navigation where the deployment doesn't have them", () => {
    const html = dataPage(base({ mandates: false, secrets: false }));
    expect(html).not.toContain("/account/secrets");
    expect(html).not.toContain("/account/agents");
    expect(html).toContain("/account/apps");
  });
  it("the download sentence promises only what the export holds", () => {
    const on = dataPage(base({ mandates: true, secrets: false }));
    expect(on).toContain("your agents' mandates (what each may do, until when, its state and the thumbprint of its key; not the requests they made)");
    expect(on).not.toContain("trails");
    expect(dataPage(base({ mandates: false, secrets: false }))).not.toContain("mandates");
  });
  it("deleting the account is asked for by email, and there is no button for it", () => {
    const html = dataPage(base({ contact: "help@example.test" }));
    expect(html).toContain('href="mailto:help@example.test?subject=Delete%20my%20stem%20account"');
    expect(html).not.toContain("delete-account");
    expect(dataPage(base())).toContain("contact the operator from the address you sign in with");
  });
  it("every area leaves out the blanket JavaScript notice and names what needs a script", () => {
    expect(securityPage(base(), { passkeys: [], sessions: [], access: { allowed: true } })).not.toContain("This page needs JavaScript for passkeys");
    expect(securityPage(base(), { passkeys: [], sessions: [], access: { allowed: true } })).toContain("<noscript>");
  });
  it("what can only be done with a script ships hidden", () => {
    const html = securityPage(base(), { passkeys: [{ id: "p1", name: "Key", createdAt: new Date(), backedUp: false, credentialID: "c1" }], sessions: [], access: { allowed: true } });
    expect(html).toMatch(/<button[^>]*data-act="remove-passkey"[^>]* hidden>/);
    expect(html).toMatch(/id="add-passkey"[^>]* hidden>/);
    expect(html).toContain('id="confirm-needed"');
  });
});

describe("the routes", () => {
  let env: Env;
  let b: Browser;
  beforeAll(async () => {
    env = baseEnv({ SECRETS_KEK: randomBytes(32).toString("base64") });
    b = new Browser(env, "198.51.100.40");
    await signIn(b, "dash@example.test");
  });

  it("send a signed-out visitor to sign in and back to the same area", async () => {
    const anon = new Browser(env, "198.51.100.41");
    for (const path of ["/account", "/account/security", "/account/data"]) {
      const r = await anon.fetch(path);
      expect(r.status).toBe(302);
      expect(r.headers.get("location")).toBe(`/sign-in?next=${encodeURIComponent(path)}`);
    }
  });

  it("answer every area that exists with one h1, never cached, no referrer", async () => {
    for (const [path, mark] of [["/account", "/account"], ["/account/security", "/account/security"], ["/account/teams", "/account/teams"], ["/account/secrets", "/account/secrets"], ["/account/apps", "/account/apps"], ["/account/data", "/account/data"]]) {
      const r = await b.fetch(path);
      const html = await r.text();
      expect(r.status, path).toBe(200);
      expect(h1s(html), path).toBe(1);
      expect(current(html), path).toEqual([mark]);
      expect(r.headers.get("cache-control")).toBe("no-store");
      expect(r.headers.get("referrer-policy")).toBe("no-referrer");
      expect(r.headers.get("content-security-policy")).toContain("default-src 'none'");
    }
  });

  it("show the signed-in person's own passkeys and sessions on Security", async () => {
    const html = await (await b.fetch("/account/security")).text();
    expect(html).toContain("Chrome on macOS (this one)");
    expect(html).toContain("No passkeys yet");
  });

  it("know no other area", async () => {
    for (const path of ["/account/nope", "/account/security/extra", "/account/agents", "/account/agents/new", "/account/agents/" + ID1]) expect((await b.fetch(path)).status, path).toBe(404);
  });

  it("don't have Secrets or Agents where the deployment doesn't", async () => {
    const plain = new Browser(baseEnv(), "198.51.100.42");
    await signIn(plain, "plain@example.test");
    expect((await plain.fetch("/account/secrets")).status).toBe(404);
    expect((await plain.fetch("/account/agents")).status).toBe(404);
    expect((await plain.fetch("/account/agents/new", { method: "POST", body: new URLSearchParams({ name: "x" }) })).status).toBe(404);
  });
});

describe("the operator pages with the moved kit", () => {
  it("still render their shell: one h1, the operator navigation, the account link", () => {
    const html = operatorPage({ title: "Overview", nav: "apps", email: "ops@example.com", legal: false, body: `<h1>Apps</h1>` });
    expect(h1s(html)).toBe(1);
    expect(html).toContain('<span class="where">Operator</span><nav class="op-nav" aria-label="Operator">');
    expect(current(html)).toEqual(["/operator/apps"]);
    expect(html).toContain('<a href="/account">Account</a>');
    expect(html).toContain("<title>Overview · operator · stem.</title>");
    expect(html).toContain('data-page="operator"');
    expect(html).not.toContain("This page needs JavaScript");
  });
  it("say on the step-up page that an email code will not open the dashboard", () => {
    const env = baseEnv();
    const withKey = stepUpPage(env, { hasPasskey: true, next: "/operator", usedPasskey: false });
    expect(withKey).toContain("A code by email will not open the dashboard");
    expect(withKey).toContain("Confirm with your passkey");
    const without = stepUpPage(env, { hasPasskey: false, next: "/operator", usedPasskey: false });
    expect(without).toContain("A code by email will not open the dashboard");
    expect(without).toContain('href="/account/security"');
  });
});

describe("the New mandate form", () => {
  const html = (v = defaults(defs), errors: { field: string; message: string }[] = []) => newMandatePage(base(), { apps: defs, values: v, errors, summary: formSummary(defs, v, apps), hasPasskey: true });

  it("starts strict: nothing ticked, one hour, no helpers, a budget, More options closed", () => {
    const page = html();
    expect(h1s(page)).toBe(1);
    expect(page).not.toMatch(/type="checkbox"[^>]*\bchecked\b/);
    expect(page).toMatch(/<option value="3600" selected>1 hour<\/option>/);
    expect(page).toMatch(/<option value="0" selected>It may not hand rights on<\/option>/);
    expect(page).toMatch(/<option value="104857600" selected>100 MB<\/option>/);
    expect(page).toMatch(/<option value="100" selected>100 requests<\/option>/);
    expect(page).toMatch(/<details class="more">/);
    expect(page).not.toMatch(/<details class="more" open>/);
    // Longer than 7 days, more helper levels and "no cap" are under More options, and only there.
    const [before, more] = page.split('<details class="more">');
    for (const tail of ['value="1209600"', 'value="2592000"', 'value="4"', 'name="nocap"']) { expect(before).not.toContain(tail); expect(more).toContain(tail); }
    expect(page).toContain("Choose what the agent may do. Until you do, it may do nothing.");
    // The summary and the button sit next to the choices that feed them, in the column that stays in view.
    const side = page.split('class="stackv new-side"')[1];
    expect(side).toContain('id="summary"');
    expect(side).toContain("Create the mandate");
  });

  it("offers the three starting points and marks the one in use", () => {
    const page = html(defaults(defs, "day"));
    for (const p of Object.values(PRESETS)) expect(page).toContain(p.title.replace("'", "&#39;"));
    expect(page).toMatch(/href="\/account\/agents\/new\?preset=day" aria-current="true"/);
    expect(page).toMatch(/<option value="86400" selected>1 day<\/option>/);
    expect(page).toMatch(/<option value="1" selected>One level of helpers<\/option>/);
  });

  it("warns about a long lifetime once it is 7 days or more", () => {
    expect(html(defaults(defs, "standing"))).toContain("That's a long time to trust a program you can't see");
    expect(html()).not.toContain("Keep it?");
  });

  it("says in plain words what the choices amount to", () => {
    const v = defaults(defs);
    v.apps[0] = { actions: ["upload"], prefix: "screens/", max: String(10 * MB) };
    expect(formSummary(defs, v, apps)).toBe("For 1 hour after you confirm: at drop it may upload files, only names starting with screens/, up to 10 MB each. In all, 100 MB and 100 requests, shared by everything it starts. It can't hand these rights on.");
    v.apps[0].actions = ["upload", "delete"];
    v.helpers = "1"; v.nocap = true;
    expect(formSummary(defs, v, apps)).toContain("upload files and delete the files it uploaded");
    expect(formSummary(defs, v, apps)).toContain("There is no cap");
    expect(formSummary(defs, v, apps)).toContain("up to 1 level down");
  });

  it("gives a message for each thing that is missing, and keeps what was typed", () => {
    const v = readForm(defs, { name: "", purpose: EVIL.repeat(20), preset: "quick" });
    const { errors, payload } = check(defs, v);
    expect(payload).toBeNull();
    expect(errors.map((e) => e.field)).toEqual(["name", "purpose", "a0_act"]);
    const page = html(v, errors);
    expect(page).toContain("Give the mandate a name");
    expect(page).toContain("Choose at least one thing the agent may do. Nothing is allowed until you do.");
    expect(page).toContain("Use at most 200 characters for the purpose.");
    expect(page).toContain('href="#f-a0_act"');
    expect(page).toContain("data-error-summary");
    expect(page).toContain('id="f-a0_act"');
    expect(page).not.toContain("<img");
  });

  it("builds exactly the terms the server takes from a good form", () => {
    const v = readForm(defs, { name: " Screenshot bot ", purpose: "Publish tonight's screenshots", a0_act: ["upload", "list"], a0_prefix: " screens/ ", a0_max: String(10 * MB), preset: "quick" });
    const { errors, payload } = check(defs, v);
    expect(errors).toEqual([]);
    expect(payload).toEqual({
      name: "Screenshot bot",
      terms: { authorization_details: [{ type: "stem_mandate", locations: [DROP], actions: ["upload", "list"], path_prefix: "screens/", max_bytes: 10 * MB }], purpose: "Publish tonight's screenshots", ttl: 3600, del_max_depth: 0, budget: { bytes: 100 * MB, calls: 100 } },
    });
  });

  it("takes the long choices from More options, and no budget when there is no cap", () => {
    const v = readForm(defs, { name: "n", purpose: "p", a0_act: "upload", ttl_long: "2592000", helpers_more: "3", nocap: "1" });
    const { payload, errors } = check(defs, v);
    expect(errors).toEqual([]);
    expect(payload!.terms).toMatchObject({ ttl: 2592000, del_max_depth: 3, budget: {} });
    expect(payload!.terms.authorization_details[0]).not.toHaveProperty("path_prefix");
  });

  it("refuses values that aren't in the lists", () => {
    const v = readForm(defs, { name: "n", purpose: "p", a0_act: "upload", ttl: "99", helpers: "9", bytes: "1", calls: "2" });
    expect(check(defs, v).errors.map((e) => e.field)).toEqual(["ttl", "helpers", "bytes", "calls"]);
  });

  it("can start from an existing mandate", () => {
    const d = detail({ kind: "mandate", id: ID2, name: "Old", purpose: "Old purpose", state: "revoked", rights: [right], del_max_depth: 1, created_at: iso(NOW), assigned_at: iso(NOW), expires_at: iso(NOW + 86400_000), budget: { bytes: GBish(), calls: 1000 } });
    const v = fromMandate(defs, d);
    expect(v).toMatchObject({ name: "Old", purpose: "Old purpose", ttl: "86400", helpers: "1", calls: "1000" });
    expect(v.apps[0]).toEqual({ actions: ["upload"], prefix: "screens/", max: String(10 * MB) });
  });
});
function GBish() { return 1024 * MB; }

describe("states in words", () => {
  const T = NOW + 40 * 60_000;
  it("show a glyph and a word for every state, never colour alone", () => {
    const table: [string, number | null, string, string][] = [
      ["open", null, "◌", "Not handed over yet"],
      ["asking", null, "◐", "An agent is asking"],
      ["active", NOW + 5 * 3600_000, "●", "Active"],
      ["active", T, "◐", "Ends in 40 min"],
      ["active", NOW - 1, "○", "Expired"],
      ["expired", null, "○", "Expired"],
      ["revoked", null, "○", "Stopped"],
      ["lapsed", null, "○", "Never handed over"],
      ["locked", null, "✕", "Closed: too many requests"],
    ];
    for (const [state, until, glyph, word] of table) expect(shown(state, until, NOW), `${state} ${until}`).toMatchObject({ glyph, word });
  });
  it("count what is left", () => {
    expect(left(NOW + 40 * 60_000, NOW)).toBe("40 min");
    expect(left(NOW + 86_280_000, NOW)).toBe("23 h 58 min");
    expect(left(NOW + 5000, NOW)).toBe("5 s");
    expect(left(NOW - 5000, NOW)).toBe("0 s");
    expect(left(NOW + 3 * 86400_000, NOW)).toBe("3 days");
  });
  it("write the terms for people", () => {
    expect(plainTerms({ ttl: 86400, depth: 2, budget: { calls: 1000 }, rights: [{ locations: [DROP], actions: ["list"] }] }, apps)).toBe("For 1 day after you confirm: at drop it may see the files it uploaded. In all, 1,000 requests, shared by everything it starts. It may hand narrower copies to helpers, up to 2 levels down. They never get more than this.");
  });
});

describe("the agents pages", () => {
  const b = base();
  const draftA = entry({ id: ID1, kind: "draft", name: "Night run", purpose: "Nightly", state: "open", created_at: iso(NOW), assign_by: iso(NOW + 23 * 3600_000), expires_at: iso(NOW + 23 * 3600_000), rights: [right], words: null });
  const askingA = entry({ id: ID2, kind: "draft", name: "Receipt filer", purpose: "Files receipts", state: "asking", created_at: iso(NOW), assign_by: iso(NOW + 3600_000), expires_at: iso(NOW + 3600_000), rights: [right], asking });
  const active = entry({ id: ID3, kind: "mandate", name: "Screenshot bot", purpose: "Shots", state: "active", created_at: iso(NOW), expires_at: iso(NOW + 86400_000), rights: [right], calls: 214, budget: { bytes: 100 * MB, calls: 1000 }, remaining: { bytes: 62 * MB, calls: 786 } });
  const stopped = entry({ id: "aaaaaaaa-2222-4333-8444-555555555555", kind: "mandate", name: "Old import", purpose: "Import", state: "revoked", created_at: iso(NOW), expires_at: iso(NOW - 86400_000), rights: [right], calls: 0 });
  const lapsed = entry({ id: "bbbbbbbb-2222-4333-8444-555555555555", kind: "draft", name: "Draft 2", purpose: "x", state: "lapsed", created_at: iso(NOW - 3 * 86400_000), assign_by: iso(NOW - 2 * 86400_000), expires_at: iso(NOW - 2 * 86400_000), rights: [right] });

  it("list what needs you, what waits, and the agents with a state in words", () => {
    const html = agentsPage(b, { entries: [askingA, draftA, active, stopped, lapsed], apps, now: NOW });
    expect(h1s(html)).toBe(1);
    expect(html).toMatch(/<h2 id="needs-h">[^<]+ is asking<\/h2>/);
    // The side bar says it too, in words for a screen reader.
    expect(html).toContain('<span class="vh"> 1 request waiting</span>');
    expect(html).toContain('aria-label="maple, otter, quartz, nine"');
    expect(html).toContain("Answer within 9 min");
    expect(html).toContain('href="/mandates/confirm?request=req-1"');
    expect(html).toContain("Not handed over yet");
    expect(html).toContain("ID ends in 23 h");
    expect(html).toContain("<caption");
    for (const w of ["Active", "Stopped", "Never handed over"]) expect(html).toContain(w);
    expect(html).toContain("214 requests · 38 MB");
    expect(html).toContain("never used");
    // Cards on narrow screens: every cell carries its label.
    expect(count(html, /<td data-label="Used"/g)).toBe(3);
    expect(html).toMatch(/data-confirm="stop-/);
    expect(html).toMatch(/<template id="throw-/);
  });
  it("say so when there are no agents", () => {
    const html = agentsPage(b, { entries: [], apps, now: NOW });
    expect(html).toContain("No agents yet");
    expect(html).toContain('href="/account/agents/new"');
    // One way to start, not two.
    expect(count(html, /href="\/account\/agents\/new"/g)).toBe(1);
  });
  it("hand over the ID with the command, a copy button, and a line that says when an agent asks", () => {
    const d = draft({ id: ID1, name: "Night run", state: "open", purpose: "Nightly", terms, rights: [right], created_at: iso(NOW), assign_by: iso(NOW + 23 * 3600_000 + 58 * 60_000), flows_used: 0, flows_left: 10, asking: null, mandate_id: null });
    const html = idPage(b, { d, apps, now: NOW });
    expect(h1s(html)).toBe(1);
    expect(html).toContain(`<code id="mandate-id">${ID1}</code>`);
    expect(html).toContain(`node tools/mandate-agent.mjs assign --stem https://stem.test --mandate ${ID1} --out agent.json`);
    expect(agentCommand("https://stem.test", ID1)).toContain("--mandate " + ID1);
    expect(html).toMatch(/data-copy="mandate-id" hidden>Copy ID</);
    expect(html).toMatch(/data-copy="agent-command" hidden>Copy this command</);
    expect(html).toContain("ID ends in 23 h 58 min");
    expect(html).toContain("No agent has asked yet.");
    expect(html).toContain('id="ask-status" aria-live="polite"');
    expect(html).toContain('<meta http-equiv="refresh" content="5">');
    expect(html).toContain('data-draft="' + ID1 + '"');
    expect(html).toContain("Give this ID only to your agent: whoever has it can ask, only you can say yes.");
    expect(html).toContain("For 1 hour after you confirm");
  });
  it("show who asks, with the words and a way to answer, when an agent is asking", () => {
    const d = draft({ id: ID2, name: "Receipt filer", state: "asking", purpose: "x", terms, rights: [right], created_at: iso(NOW), assign_by: iso(NOW + 3600_000), flows_used: 1, flows_left: 9, asking, mandate_id: null });
    const html = idPage(b, { d, apps, now: NOW });
    expect(html).toContain("An agent is asking now:");
    expect(html).toContain('aria-label="maple, otter, quartz, nine"');
    expect(html).toContain("from Germany");
    expect(html).toContain("Review and confirm");
    expect(html).toContain(`action="/account/agents/${ID2}/not-mine"`);
    expect(html).toContain('name="_csrf" value="token-abc"');
  });
  it("end a mandate that never got an agent with what happened and a way on", () => {
    const d = draft({ id: ID1, name: "Draft 2", state: "locked", purpose: "x", terms, rights: [right], created_at: iso(NOW), assign_by: iso(NOW), flows_used: 10, flows_left: 0, asking: null, mandate_id: null });
    const html = endedPage(b, { d, apps, now: NOW });
    expect(h1s(html)).toBe(1);
    expect(html).toContain("Closed: ten agents asked and none was confirmed");
    expect(html).toContain(`/account/agents/new?from=${ID1}`);
    expect(endedPage(b, { d: { ...d, state: "lapsed" }, apps, now: NOW })).toContain("No agent was confirmed in time");
  });
  it("show an assigned mandate with its terms, budget, key, helpers and trail", () => {
    const m = detail({ kind: "mandate", id: ID3, name: "Screenshot bot", purpose: "Publish tonight's screenshots", state: "active", rights: [right], del_max_depth: 1, created_at: iso(NOW - 3600_000), assigned_at: iso(NOW - 600_000), expires_at: iso(NOW + 38 * 60_000), revoked_at: null, budget: { bytes: 100 * MB, calls: 100 }, remaining: { bytes: 62 * MB, calls: 79 }, calls: 21, agent: { thumbprint: "3fK9a2QxAAAA", words: ["maple", "otter", "quartz", "nine"], alg: "ML-DSA-65", country: "DE" }, passkey: { id: "p", name: EVIL, alg: "ES256" } });
    if (m.kind !== "mandate") throw new Error("kind");
    const trail = [{ seq: 2, at: NOW - 1000, holder: "kitekitekite", depth: 1, location: DROP, action: "upload", path: `screens/${EVIL}`, bytes: 1_200_000, outcome: "allowed", hash: "h2" }, { seq: 1, at: NOW - 2000, holder: "agentagent", depth: 0, location: DROP, action: "upload", path: "screens/b.png", bytes: 10, outcome: "over_budget", hash: "h1" }];
    const html = detailPage(b, { m, trail, apps, now: NOW });
    expect(h1s(html)).toBe(1);
    expect(html).toContain("Ends in 38 min");
    expect(html).toContain("38 MB of 100 MB used");
    expect(html).toContain("21 of 100 used");
    expect(html).toContain("maple · otter · quartz · nine");
    expect(html).toContain("ML-DSA-65");
    expect(html).toContain("Helpers stem has seen");
    expect(html).toContain("Refused: over budget");
    expect(html).toContain(`href="/account/agents/${ID3}/trail.json" download`);
    expect(html).toContain("Stop");
    escaped(html);
    // A stopped one has no stop button.
    expect(detailPage(b, { m: { ...m, state: "revoked", revoked_at: iso(NOW) }, trail: [], apps, now: NOW })).not.toContain("data-confirm=");
    // The server may leave the helper levels out of an assigned mandate's answer; the page then says nothing about them.
    expect(html).toContain("up to 1 level down");
    expect(detailPage(b, { m: { ...m, del_max_depth: null }, trail: [], apps, now: NOW })).not.toContain("Helpers</dt>");
  });
  it("ask twice before stopping or throwing away, as a page that also works in a dialog", () => {
    const stop = stopPage(b, { m: { id: ID3, kind: "mandate", name: "Screenshot bot", purpose: "x", calls: 214 } });
    expect(h1s(stop)).toBe(1);
    expect(stop).toContain("Stop “Screenshot bot”?");
    expect(stop).toContain("They made 214 requests so far.");
    expect(stop).toContain("Keep it");
    expect(stop).toContain(`action="/account/agents/${ID3}/stop"`);
    const throwIt = stopPage(b, { m: { id: ID1, kind: "draft", name: "Night run", purpose: "x", calls: null } });
    expect(throwIt).toContain("Throw “Night run” away?");
    expect(throwIt).toContain("Nothing was allowed.");
  });
});

describe("the mandate client", () => {
  it("reads the contract's answers", () => {
    const e = entry({ id: ID1, kind: "mandate", name: null, purpose: "p", status: "active", state: "active", created_at: "a", expires_at: "b", assign_by: null, remaining: { calls: 3 }, calls: 3, rights: [right], words: null, budget: null, algs: { agent: "EdDSA", passkey: "ES256" }, asking: null });
    expect(e).toMatchObject({ id: ID1, kind: "mandate", state: "active", name: null, remaining: { calls: 3 }, algs: { agent: "EdDSA", passkey: "ES256" } });
    // Before the server sends `state`, `status` still says it.
    expect(entry({ id: "x", status: "revoked" }).state).toBe("revoked");
    expect(draft({ id: "x", state: "asking", asking }).asking?.words).toEqual(["maple", "otter", "quartz", "nine"]);
    expect(draft({ id: "x", state: "open", asking: null }).asking).toBeNull();
    expect(detail({ kind: "draft", id: "x", state: "open" }).kind).toBe("draft");
    expect(entry(null).id).toBe("");
  });
  it("sends what the server wants and reads its refusals", async () => {
    const seen: { method: string; path: string; o?: unknown }[] = [];
    const reply = (r: Reply) => async (method: "GET" | "POST", path: string, o?: unknown) => { seen.push({ method, path, o }); return r; };
    const ok = mandates(reply({ status: 200, body: { mandate_id: ID1, assign_by: "t" } }));
    expect(await ok.create("n", { authorization_details: [], purpose: "p", ttl: 60, del_max_depth: 0, budget: {} })).toEqual({ ok: true, value: { id: ID1, assign_by: "t" } });
    expect(seen[0]).toMatchObject({ method: "POST", path: "/mandates/create", o: { body: { name: "n", terms: { purpose: "p", ttl: 60 } } } });
    await ok.draft(ID1);
    expect(seen[1]).toMatchObject({ method: "GET", path: "/mandates/draft", o: { query: { id: ID1 } } });
    const no = await mandates(reply({ status: 400, body: { code: "TOO_MANY_OPEN", message: "You have 10 mandates waiting." } })).create("n", { authorization_details: [], purpose: "p", ttl: 60, del_max_depth: 0, budget: {} });
    expect(no).toEqual({ ok: false, status: 400, code: "TOO_MANY_OPEN", message: "You have 10 mandates waiting." });
    const down = await mandates(async () => { throw new Error("x"); }).list();
    expect(down).toMatchObject({ ok: false, code: "UNREACHABLE" });
  });
});

// ---------- the agents area against a stand-in for the mandate endpoints ----------

describe("the agents area, end to end with a stand-in server", () => {
  const env = baseEnv({ MANDATE: {} as never, MANDATE_APPS: APPS });
  let cookie = "";
  let csrf = "";
  const calls: { method: string; path: string; body?: unknown; query?: Record<string, string> }[] = [];
  const rows = new Map<string, Record<string, unknown>>();
  const stopped = new Set<string>();
  const send: Sender = () => async (method, path, o): Promise<Reply> => {
    calls.push({ method, path, body: o?.body, query: o?.query });
    const id = (o?.body as { id?: string } | undefined)?.id || o?.query?.id || "";
    const row = rows.get(id);
    switch (`${method} ${path}`) {
      case "POST /mandates/create": {
        const body = o!.body as { name: string; terms: { purpose: string } };
        if (body.name === "TOO MANY") return { status: 400, body: { code: "TOO_MANY_OPEN", message: "You already have 10 mandates waiting for an agent. Throw one away first." } };
        rows.set(ID1, { id: ID1, kind: "draft", name: body.name, purpose: body.terms.purpose, state: "open", terms, rights: [right], created_at: iso(Date.now()), assign_by: iso(Date.now() + 86400_000), flows_used: 0, flows_left: 10, asking: null, mandate_id: null });
        return { status: 200, body: { mandate_id: ID1, assign_by: iso(Date.now() + 86400_000) } };
      }
      case "GET /mandates/detail": return row ? { status: 200, body: row } : { status: 404, body: { message: "No such mandate." } };
      case "GET /mandates/draft": return row ? { status: 200, body: row } : { status: 404, body: { message: "No such mandate." } };
      case "GET /mandates/list": return { status: 200, body: [...rows.values()].map((r) => ({ ...r, status: r.state, expires_at: r.assign_by })) };
      case "POST /mandates/discard": if (!row) return { status: 404, body: {} }; rows.delete(id); return { status: 200, body: { discarded: true } };
      case "POST /mandates/revoke": if (!row) return { status: 404, body: {} }; stopped.add(id); row.state = "revoked"; return { status: 200, body: { revoked: true } };
      case "GET /mandates/trail": return row ? { status: 200, body: [{ seq: 1, at: NOW, holder: "h", depth: 0, location: DROP, action: "upload", path: "screens/a.png", bytes: 10, outcome: "allowed", hash: "x" }] } : { status: 404, body: {} };
      case "POST /mandates/deny": if (row) { row.state = "open"; row.asking = null; } return { status: 200, body: { denied: true } };
    }
    return { status: 404, body: {} };
  };
  const dash = new Hono();
  dash.route("/account", accountRoutes(send));
  const call = async (path: string, init: { method?: string; body?: URLSearchParams; headers?: Record<string, string> } = {}) => {
    const headers = new Headers({ cookie, "cf-connecting-ip": "198.51.100.50", origin: ORIGIN, ...init.headers });
    if (init.body) headers.set("content-type", "application/x-www-form-urlencoded");
    const res = await dash.fetch(new Request(new URL(path, ORIGIN), { method: init.method, headers, body: init.body, redirect: "manual" }), env, ctx as never);
    await Promise.all(pending.splice(0));
    return res;
  };
  const post = (path: string, fields: Record<string, string | string[]> = {}, token = csrf) => {
    const body = new URLSearchParams();
    if (token) body.set("_csrf", token);
    for (const [k, v] of Object.entries(fields)) for (const x of ([] as string[]).concat(v)) body.append(k, x);
    return call(path, { method: "POST", body });
  };

  beforeAll(async () => {
    const browser = new Browser(env, "198.51.100.50");
    await signIn(browser, "agents@example.test");
    cookie = [...browser.cookies].map(([k, v]) => `${k}=${v}`).join("; ");
    csrf = /name="_csrf" value="([^"]+)"/.exec(await (await call("/account/agents/new")).text())![1];
  });

  it("shows the empty list and the form with its strict defaults", async () => {
    const list = await (await call("/account/agents")).text();
    expect(list).toContain("No agents yet");
    const page = await call("/account/agents/new");
    const html = await page.text();
    expect(page.status).toBe(200);
    expect(h1s(html)).toBe(1);
    expect(html).not.toMatch(/type="checkbox"[^>]*\bchecked\b/);
    expect(html).toContain("You can write the terms now.");
  });

  it("refuses a form without the form check, and says what is missing in a form that has it", async () => {
    expect((await post("/account/agents/new", { name: "x" }, "")).status).toBe(403);
    expect((await post("/account/agents/new", { name: "x" }, "wrong")).status).toBe(403);
    const before = calls.length;
    const r = await post("/account/agents/new", { name: "Receipts", purpose: "", preset: "quick" });
    const html = await r.text();
    expect(r.status).toBe(422);
    expect(h1s(html)).toBe(1);
    expect(html).toContain("Say what the agent is for.");
    expect(html).toContain("Choose at least one thing the agent may do.");
    expect(html).toContain('value="Receipts"');
    expect(calls.length, "nothing was sent to the server").toBe(before);
  });

  it("creates a mandate and lands on the page with its ID", async () => {
    const r = await post("/account/agents/new", { name: "Night run", purpose: "Publish tonight's screenshots", a0_act: ["upload", "list"], a0_prefix: "screens/", a0_max: String(10 * MB), preset: "quick", ttl: "3600", helpers: "0", bytes: String(100 * MB), calls: "100" });
    expect(r.status).toBe(303);
    expect(r.headers.get("location")).toBe(`/account/agents/${ID1}`);
    const sent = calls.find((c) => c.path === "/mandates/create")!;
    expect(sent.body).toEqual({ name: "Night run", terms: { authorization_details: [{ type: "stem_mandate", locations: [DROP], actions: ["upload", "list"], path_prefix: "screens/", max_bytes: 10 * MB }], purpose: "Publish tonight's screenshots", ttl: 3600, del_max_depth: 0, budget: { bytes: 100 * MB, calls: 100 } } });
    const page = await (await call(`/account/agents/${ID1}`)).text();
    expect(page).toContain(`<code id="mandate-id">${ID1}</code>`);
    expect(page).toContain(`--mandate ${ID1}`);
  });

  it("shows the server's own words when it refuses a create", async () => {
    const r = await post("/account/agents/new", { name: "TOO MANY", purpose: "p", a0_act: "upload" });
    const html = await r.text();
    expect(r.status).toBe(422);
    expect(html).toContain("You already have 10 mandates waiting for an agent. Throw one away first.");
    expect(html).toContain('value="TOO MANY"');
  });

  it("lists it under Not handed over yet, and shows the Overview a waiting agent", async () => {
    const list = await (await call("/account/agents")).text();
    expect(list).toContain("Not handed over yet");
    expect(list).toContain("Night run");
    rows.get(ID1)!.state = "asking";
    rows.get(ID1)!.asking = asking;
    const overview = await (await call("/account")).text();
    expect(overview).toContain("is asking</h2>");
    expect(overview).toContain('href="/mandates/confirm?request=req-1"');
    rows.get(ID1)!.state = "open";
    rows.get(ID1)!.asking = null;
  });

  it("answers the live summary as text", async () => {
    const r = await call("/account/agents/new/summary?a0_act=upload&ttl=86400&helpers=0");
    expect(r.headers.get("content-type")).toContain("text/plain");
    expect(await r.text()).toContain("For 1 day after you confirm: at drop it may upload files, up to 10 MB each.");
  });

  it("refuses an agent, then asks before throwing the mandate away, and throws it away", async () => {
    rows.get(ID1)!.state = "asking";
    rows.get(ID1)!.asking = asking;
    const no = await post(`/account/agents/${ID1}/not-mine`);
    expect(no.status).toBe(303);
    expect(calls.some((c) => c.path === "/mandates/deny" && (c.body as { request_id: string }).request_id === "req-1")).toBe(true);
    const confirm = await call(`/account/agents/${ID1}/stop`);
    const html = await confirm.text();
    expect(confirm.status).toBe(200);
    expect(html).toContain("Throw “Night run” away?");
    expect((await post(`/account/agents/${ID1}/stop`, {}, "")).status).toBe(403);
    expect(rows.has(ID1)).toBe(true);
    const gone = await post(`/account/agents/${ID1}/stop`);
    expect(gone.status).toBe(303);
    expect(gone.headers.get("location")).toBe("/account/agents");
    expect(rows.has(ID1)).toBe(false);
    expect((await call(`/account/agents/${ID1}`)).status).toBe(404);
  });

  it("stops an assigned mandate, and downloads its trail", async () => {
    rows.set(ID3, { kind: "mandate", id: ID3, name: "Screenshot bot", purpose: "p", state: "active", rights: [right], del_max_depth: 0, created_at: iso(Date.now()), assigned_at: iso(Date.now()), expires_at: iso(Date.now() + 3600_000), revoked_at: null, budget: null, remaining: null, calls: 3, agent: null, passkey: null });
    const page = await (await call(`/account/agents/${ID3}`)).text();
    expect(page).toContain("Screenshot bot");
    expect(page).toContain("screens/a.png");
    const t = await call(`/account/agents/${ID3}/trail.json`);
    expect(t.headers.get("content-disposition")).toContain("attachment");
    expect(((await t.json()) as { trail: unknown[] }).trail).toHaveLength(1);
    const r = await post(`/account/agents/${ID3}/stop`);
    expect(r.status).toBe(303);
    expect(stopped.has(ID3)).toBe(true);
    // Already stopped: nothing left to confirm.
    expect((await call(`/account/agents/${ID3}/stop`)).status).toBe(303);
  });

  it("answers 404 for an id that isn't one or isn't the person's", async () => {
    for (const path of ["/account/agents/not-an-id", `/account/agents/${ID2}`, `/account/agents/${ID2}/stop`, `/account/agents/${ID2}/trail.json`]) expect((await call(path)).status, path).toBe(404);
    expect((await post(`/account/agents/${ID2}/stop`)).status).toBe(404);
  });
});
