// SPDX-License-Identifier: MIT
// validateEnv: one case per rule, a clean deploy, the features list and memoisation.
import { describe, it, expect } from "vitest";
import { randomBytes } from "node:crypto";
import { validateEnv } from "../src/config";
// The Worker as it is deployed: its entry adds the suite, which checks its own variables (SECRETS_KEK).
import "../src/index";
import type { Env } from "../src/env";

const LEGAL = JSON.stringify({ name: "Jane Doe", street: "Example St 1", city: "12345 Town", country: { en: "Germany", de: "Deutschland" }, email: "jane@example.test", authority: "Authority" });
const APPS = JSON.stringify({ "https://drop.example.test": { name: "drop", actions: { upload: "Upload files" } } });
const KEK = randomBytes(32).toString("base64");
const SECRET = "s".repeat(32);

const base = (extra: Record<string, unknown> = {}): Env =>
  ({
    DB: {},
    ASSETS: {},
    EMAIL: {},
    EMAIL_FROM: "stem <login@stem.test>",
    STEM_URL: "https://stem.test",
    BETTER_AUTH_SECRET: SECRET,
    ...extra,
  }) as unknown as Env;

const names = (l: { name: string }[]) => l.map((i) => i.name);

describe("validateEnv: a good deploy", () => {
  it("is ok without errors or warnings", () => {
    const v = validateEnv(base());
    expect(v).toMatchObject({ ok: true, errors: [], warnings: [] });
  });
  it("treats empty strings like unset (the deploy template renders empty variables)", () => {
    const empty = Object.fromEntries(["OPERATOR_TOKEN", "ORG_ROLES", "RESOURCES", "TURNSTILE_SITE_KEY", "MANDATE_APPS", "PASS_ORIGINS", "PASSES_PER_DAY", "SEALED_APPS", "NOTIFY_NEW_PASSKEY", "PQ_PASSKEYS_ONLY", "LEGAL"].map((k) => [k, ""]));
    expect(validateEnv(base(empty))).toMatchObject({ ok: true, errors: [], warnings: [] });
  });
  it("accepts every option set correctly", () => {
    const v = validateEnv(base({
      OPERATOR_TOKEN: "o".repeat(32), TURNSTILE_SITE_KEY: "site", TURNSTILE_SECRET: "secret", RESOURCES: "https://api.example.test/v1, https://b.example.test",
      PASS_ORIGINS: "https://convert.example.test,http://localhost:5173", PASSES_PER_DAY: "10", LEGAL, MANDATE: {}, MANDATE_APPS: APPS, ORG_ROLES: "Dispatcher, pilot,admin",
      SEALED_APPS: "drop,leaf", PAIRWISE_SECRET: SECRET, SECRETS_KEK: KEK, SECRETS_KEK_PREVIOUS: KEK, NOTIFY_NEW_PASSKEY: "true", PQ_PASSKEYS_ONLY: "true",
      POSTHOG_KEY: "phc_abcdefghijkl", POSTHOG_HOST: "https://eu.i.posthog.com/",
    }));
    expect(v).toMatchObject({ ok: true, errors: [], warnings: [] });
    expect(Object.values(v.features).every(Boolean)).toBe(true);
  });
  it("allows http for localhost", () => expect(validateEnv(base({ STEM_URL: "http://localhost:8787" })).errors).toEqual([]));
});

// Everything else is a warning: ok stays true and the feature stays off (or at its default).
describe("validateEnv: tolerated misconfiguration", () => {
  const cases: [string, Record<string, unknown>, string, string | null][] = [
    ["STEM_URL with a path", { STEM_URL: "https://stem.test/app" }, "STEM_URL", null],
    ["STEM_URL with a trailing slash", { STEM_URL: "https://stem.test/" }, "STEM_URL", null],
    ["OPERATOR_TOKEN too short", { OPERATOR_TOKEN: "short" }, "OPERATOR_TOKEN", "operatorApi"],
    ["only TURNSTILE_SITE_KEY", { TURNSTILE_SITE_KEY: "site" }, "TURNSTILE_SITE_KEY", "turnstile"],
    ["only TURNSTILE_SECRET", { TURNSTILE_SECRET: "secret" }, "TURNSTILE_SITE_KEY", "turnstile"],
    ["RESOURCES relative", { RESOURCES: "https://ok.test,/api" }, "RESOURCES", null],
    ["RESOURCES not http", { RESOURCES: "ftp://ok.test" }, "RESOURCES", null],
    ["PASS_ORIGINS not a URL", { PASS_ORIGINS: "convert.example.test" }, "PASS_ORIGINS", null],
    ["PASSES_PER_DAY text", { PASSES_PER_DAY: "many" }, "PASSES_PER_DAY", null],
    ["PASSES_PER_DAY fraction", { PASSES_PER_DAY: "1.5" }, "PASSES_PER_DAY", null],
    ["PASSES_PER_DAY negative", { PASSES_PER_DAY: "-1" }, "PASSES_PER_DAY", null],
    ["PASSES_PER_DAY too big", { PASSES_PER_DAY: "1001" }, "PASSES_PER_DAY", null],
    ["LEGAL not JSON", { LEGAL: "{nope" }, "LEGAL", "legal"],
    ["LEGAL incomplete", { LEGAL: JSON.stringify({ name: "Jane" }) }, "LEGAL", "legal"],
    ["MANDATE_APPS not JSON", { MANDATE_APPS: "{nope" }, "MANDATE_APPS", "mandates"],
    ["MANDATE_APPS without a usable app", { MANDATE_APPS: JSON.stringify({ "https://x.test": { name: 1 } }) }, "MANDATE_APPS", "mandates"],
    ["ORG_ROLES invalid role", { ORG_ROLES: "pilot,Not A Role" }, "ORG_ROLES", null],
    ["ORG_ROLES too short a role", { ORG_ROLES: "x" }, "ORG_ROLES", null],
    ["SEALED_APPS without PAIRWISE_SECRET", { SEALED_APPS: "drop" }, "SEALED_APPS", "sealedApps"],
    ["SEALED_APPS with a short PAIRWISE_SECRET", { SEALED_APPS: "drop", PAIRWISE_SECRET: "short" }, "PAIRWISE_SECRET", "sealedApps"],
    ["PAIRWISE_SECRET too short", { PAIRWISE_SECRET: "short" }, "PAIRWISE_SECRET", "sealedApps"],
    ["SECRETS_KEK not 32 bytes", { SECRETS_KEK: "c2hvcnQ=" }, "SECRETS_KEK", "secrets"],
    ["SECRETS_KEK_PREVIOUS not 32 bytes", { SECRETS_KEK: KEK, SECRETS_KEK_PREVIOUS: "nope" }, "SECRETS_KEK_PREVIOUS", null],
    ["NOTIFY_NEW_PASSKEY yes", { NOTIFY_NEW_PASSKEY: "yes" }, "NOTIFY_NEW_PASSKEY", "passkeyNotice"],
    ["NOTIFY_NEW_PASSKEY True", { NOTIFY_NEW_PASSKEY: "True" }, "NOTIFY_NEW_PASSKEY", "passkeyNotice"],
    ["PQ_PASSKEYS_ONLY yes", { PQ_PASSKEYS_ONLY: "yes" }, "PQ_PASSKEYS_ONLY", null],
    ["POSTHOG_HOST not https", { POSTHOG_HOST: "http://ph.example.test" }, "POSTHOG_HOST", "analytics"],
  ];
  it.each(cases)("%s", (_label, extra, name, feature) => {
    const v = validateEnv(base(extra));
    expect(v.ok).toBe(true);
    expect(v.errors).toEqual([]);
    const w = v.warnings.filter((i) => i.name === name);
    expect(w.length).toBeGreaterThan(0);
    for (const i of w) expect(Object.keys(i).sort()).toEqual(["name", "rule"]);
    if (feature) expect(v.features[feature as keyof typeof v.features]).toBe(false);
  });
  it("PASSES_PER_DAY unset or out of range leaves passes off", () => {
    for (const v of [undefined, "", "0", "5000"]) expect(validateEnv(base({ PASSES_PER_DAY: v })).features.passes).toBe(false);
    expect(validateEnv(base({ PASSES_PER_DAY: "50" })).features.passes).toBe(true);
  });
  it("a path on STEM_URL is a warning that names the audience", () => {
    expect(validateEnv(base({ STEM_URL: "https://stem.test/app" })).warnings[0].rule).toContain("directory audience");
  });
});

describe("validateEnv: errors", () => {
  const cases: [string, Record<string, unknown>, string][] = [
    ["STEM_URL missing", { STEM_URL: undefined }, "STEM_URL"],
    ["STEM_URL not a URL", { STEM_URL: "stem.test" }, "STEM_URL"],
    ["STEM_URL http on a real host", { STEM_URL: "http://stem.test" }, "STEM_URL"],
    ["BETTER_AUTH_SECRET missing", { BETTER_AUTH_SECRET: undefined }, "BETTER_AUTH_SECRET"],
    ["BETTER_AUTH_SECRET too short", { BETTER_AUTH_SECRET: "s".repeat(31) }, "BETTER_AUTH_SECRET"],
    ["EMAIL binding without EMAIL_FROM", { EMAIL_FROM: undefined }, "EMAIL"],
    ["EMAIL_FROM without binding", { EMAIL: undefined }, "EMAIL"],
  ];
  it.each(cases)("%s", (_label, extra, name) => {
    const v = validateEnv(base(extra));
    expect(v.ok).toBe(false);
    expect(names(v.errors)).toContain(name);
  });
  it("lets NOTIFY_NEW_PASSKEY be false", () => expect(validateEnv(base({ NOTIFY_NEW_PASSKEY: "false" })).ok).toBe(true));
  it("never puts a value into a message", () => {
    const bad = { STEM_URL: "http://secret-host.test", BETTER_AUTH_SECRET: "tiny-secret-value", LEGAL: "{leak-me", SECRETS_KEK: "leak-kek", PAIRWISE_SECRET: "leak-pw" };
    const text = JSON.stringify(validateEnv(base(bad)));
    for (const v of Object.values(bad)) expect(text).not.toContain(v);
  });
});

describe("validateEnv: warnings", () => {
  const cases: [string, Record<string, unknown>, string][] = [
    ["EMAIL half set on localhost", { STEM_URL: "http://localhost:8787", EMAIL: undefined }, "EMAIL"],
    ["DEV_LOG_EMAIL away from localhost", { DEV_LOG_EMAIL: "true" }, "DEV_LOG_EMAIL"],
    ["http PASS_ORIGINS on a real host", { PASS_ORIGINS: "http://app.example.test" }, "PASS_ORIGINS"],
    ["MANDATE_APPS without the binding", { MANDATE_APPS: APPS }, "MANDATE_APPS"],
    ["SECRETS_KEK_PREVIOUS without SECRETS_KEK", { SECRETS_KEK_PREVIOUS: KEK }, "SECRETS_KEK_PREVIOUS"],
    ["POSTHOG_KEY malformed", { POSTHOG_KEY: "oops" }, "POSTHOG_KEY"],
  ];
  it.each(cases)("%s", (_label, extra, name) => {
    const v = validateEnv(base(extra));
    expect(v.ok).toBe(true);
    expect(names(v.warnings)).toContain(name);
  });
});

describe("validateEnv: features and memo", () => {
  it("lists what is on", () => {
    expect(validateEnv(base()).features).toEqual({ mandates: false, passes: false, legal: false, turnstile: false, operatorApi: false, email: true, sealedApps: false, secrets: false, analytics: false, passkeyNotice: false });
    const f = validateEnv(base({ PASSES_PER_DAY: "50", OPERATOR_TOKEN: "o".repeat(32), SECRETS_KEK: KEK, LEGAL, NOTIFY_NEW_PASSKEY: "true" })).features;
    expect(f).toMatchObject({ passes: true, operatorApi: true, secrets: true, legal: true, passkeyNotice: true });
  });
  it("answers from the memo for the same env object", () => {
    const env = base();
    const a = validateEnv(env);
    (env as { STEM_URL: string }).STEM_URL = "nonsense";
    expect(validateEnv(env)).toBe(a);
    expect(validateEnv(base({ STEM_URL: "nonsense" })).ok).toBe(false);
  });
});
