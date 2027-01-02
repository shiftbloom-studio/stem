// SPDX-License-Identifier: MIT
// Checks the deployment's variables once. Three things are fatal and make src/index.ts answer 503: STEM_URL,
// BETTER_AUTH_SECRET and a half-set email pair. Anything else is a warning and leaves its feature off or at
// its default, as before. Messages name the variable and the rule, never a value.
import type { Env } from "./env";
import { isLocal } from "./email";
import { parseLegal } from "./util";
import { perDay } from "./passes/issuer";
import { roleNames } from "./roles";
import { mandateApps } from "./mandates/plugin";
import { isSealedApp, pairwiseSecret, sealedEnabled } from "./sealed";
import { adminApp } from "./operator/operators";
import { extensionFeatures, extensionWarnings } from "./extensions";
import { passkeyNoticeEnabled } from "./passkey-notice";
import { phKey } from "./posthog";

export type Issue = { name: string; rule: string };
export type Features = Record<"mandates" | "passes" | "legal" | "turnstile" | "operatorApi" | "email" | "sealedApps" | "secrets" | "analytics" | "passkeyNotice", boolean>;
export type Validation = { ok: boolean; errors: Issue[]; warnings: Issue[]; features: Features };

const MIN_SECRET = 32;
const list = (raw?: string) => (raw || "").split(",").map((s) => s.trim()).filter(Boolean);
const url = (raw: string): URL | null => {
  try { return new URL(raw); } catch { return null; }
};
const web = (u: URL | null) => !!u && (u.protocol === "https:" || u.protocol === "http:");

function check(env: Env): Validation {
  const errors: Issue[] = [];
  const warnings: Issue[] = [];
  const err = (name: string, rule: string) => errors.push({ name, rule });
  const warn = (name: string, rule: string) => warnings.push({ name, rule });
  const set = (v?: string) => !!(v && v.trim());

  // STEM_URL is the issuer and every link in a mail: an origin, https unless this is local development.
  const base = url(env.STEM_URL || "");
  if (!base) err("STEM_URL", "must be an absolute URL");
  else {
    if (base.protocol !== "https:" && !(base.protocol === "http:" && isLocal(env))) err("STEM_URL", "must be https (http only for localhost)");
    if (env.STEM_URL !== base.origin) warn("STEM_URL", "a bare origin is expected (no path, no trailing slash): a path breaks the directory audience");
  }
  if ((env.BETTER_AUTH_SECRET || "").length < MIN_SECRET) err("BETTER_AUTH_SECRET", `must be at least ${MIN_SECRET} characters`);
  if (set(env.OPERATOR_TOKEN) && env.OPERATOR_TOKEN!.length < MIN_SECRET) warn("OPERATOR_TOKEN", `must be unset or at least ${MIN_SECRET} characters`);

  const mail = !!env.EMAIL && set(env.EMAIL_FROM);
  if (!!env.EMAIL !== set(env.EMAIL_FROM)) (isLocal(env) ? warn : err)("EMAIL", "the EMAIL binding and EMAIL_FROM go together: set both or neither");
  if (env.DEV_LOG_EMAIL === "true" && !isLocal(env)) warn("DEV_LOG_EMAIL", "is ignored unless STEM_URL is localhost");

  if (set(env.TURNSTILE_SITE_KEY) !== set(env.TURNSTILE_SECRET)) warn("TURNSTILE_SITE_KEY", "TURNSTILE_SITE_KEY and TURNSTILE_SECRET go together: set both or neither");

  if (list(env.RESOURCES).some((r) => !web(url(r)))) warn("RESOURCES", "every entry must be an absolute http(s) URL");
  const origins = list(env.PASS_ORIGINS).map((o) => url(o));
  if (origins.some((u) => !web(u))) warn("PASS_ORIGINS", "every entry must be an absolute http(s) origin");
  else if (origins.some((u) => u!.protocol !== "https:" && u!.hostname !== "localhost")) warn("PASS_ORIGINS", "http origins other than localhost are ignored");
  const n = Number(env.PASSES_PER_DAY);
  if (set(env.PASSES_PER_DAY) && !(Number.isInteger(n) && n >= 0 && n <= 1000)) warn("PASSES_PER_DAY", "must be an integer from 0 to 1000");

  if (set(env.LEGAL) && !parseLegal(env.LEGAL)) warn("LEGAL", "must be JSON with name, street, city, country (en, de), email and authority");
  if (set(env.MANDATE_APPS)) {
    const apps = mandateApps(env);
    if (!Object.keys(apps).length) warn("MANDATE_APPS", "must be JSON with at least one app: {origin: {name, actions}}");
    else if (!env.MANDATE) warn("MANDATE_APPS", "is set but the MANDATE binding is missing, so mandates are off");
  }
  // roleNames drops what it can't use; an entry it returns unchanged is valid (built-in roles included).
  if (list(env.ORG_ROLES).some((r) => !roleNames(r).includes(r.toLowerCase()))) warn("ORG_ROLES", "every role must be 2-32 characters: a-z, 0-9, _ or -, starting with a letter");

  if (set(env.PAIRWISE_SECRET) && !pairwiseSecret(env)) warn("PAIRWISE_SECRET", `must be at least ${MIN_SECRET} characters`);
  else if (list(env.SEALED_APPS).length && !pairwiseSecret(env)) warn("SEALED_APPS", "needs PAIRWISE_SECRET (at least 32 characters)");
  // The suite checks its own variables (SECRETS_KEK and its previous value, src/suite/index.ts).
  warnings.push(...extensionWarnings(env));
  if (set(env.ADMIN_APP)) {
    if (!adminApp(env)) warn("ADMIN_APP", "must be an app id: lowercase letters, digits and dashes, 2 to 40 characters, starting with a letter");
    else if (!list(env.OPERATORS).length) warn("ADMIN_APP", "needs OPERATORS: without operators nobody can use the admin gateway");
    else if (isSealedApp(env, adminApp(env)!)) warn("ADMIN_APP", "names a sealed app, which can't get a client for the admin gateway");
  }
  if (set(env.NOTIFY_NEW_PASSKEY) && !["true", "false"].includes(env.NOTIFY_NEW_PASSKEY!)) warn("NOTIFY_NEW_PASSKEY", 'must be "true", "false" or unset');

  if (set(env.PQ_PASSKEYS_ONLY) && !["true", "false"].includes(env.PQ_PASSKEYS_ONLY!)) warn("PQ_PASSKEYS_ONLY", 'must be "true", "false" or unset');

  // Everything below only switches its feature off or leaves the default; none of it keeps sign-in from working.
  if (set(env.POSTHOG_KEY) && !phKey(env)) warn("POSTHOG_KEY", 'must be the project token ("phc_...")');
  if (set(env.POSTHOG_HOST) && !/^https:\/\/[a-z0-9.-]+\/*$/i.test(env.POSTHOG_HOST!.trim())) warn("POSTHOG_HOST", "must be an https origin, e.g. https://eu.i.posthog.com");

  const features: Features = {
    mandates: !!env.MANDATE && Object.keys(mandateApps(env)).length > 0,
    passes: perDay(env) > 0,
    legal: !!parseLegal(env.LEGAL),
    turnstile: set(env.TURNSTILE_SITE_KEY) && set(env.TURNSTILE_SECRET),
    operatorApi: set(env.OPERATOR_TOKEN) && env.OPERATOR_TOKEN!.length >= MIN_SECRET,
    email: mail,
    sealedApps: sealedEnabled(env),
    secrets: extensionFeatures(env).secrets,
    analytics: !!phKey(env),
    passkeyNotice: passkeyNoticeEnabled(env),
  };
  return { ok: errors.length === 0, errors, warnings, features };
}

const memo = new WeakMap<object, Validation>();

/** Same answer for the same env object, so the check runs once per isolate, not once per request. */
export function validateEnv(env: Env): Validation {
  let v = memo.get(env);
  if (!v) memo.set(env, (v = check(env)));
  return v;
}
