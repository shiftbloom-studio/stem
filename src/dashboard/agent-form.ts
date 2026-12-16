// SPDX-License-Identifier: MIT
// The "New mandate" form: its choices, strict defaults, the presets, what the person typed turned into the terms the
// server takes, the checks that give plain messages, and the terms in plain words. The server (parseTerms) stays the
// only real validator; these checks only say what is wrong before the call, in the form's own words.
import type { MandateApps } from "../mandates/plugin";
import type { Detail, NewTerms, Right } from "./mandate-client";

export const KB = 1024, MB = 1024 * KB, GB = 1024 * MB;
const H = 3600, D = 86400;

export type PresetKey = "quick" | "day" | "standing";
export const PRESETS: Record<PresetKey, { title: string; text: string; ttl: number; helpers: number; bytes: number; calls: number }> = {
  quick: { title: "One quick job", text: "1 hour, no helpers, 100 MB and 100 requests", ttl: H, helpers: 0, bytes: 100 * MB, calls: 100 },
  day: { title: "Today's helper", text: "1 day, one level of helpers, 1 GB and 1,000 requests", ttl: D, helpers: 1, bytes: GB, calls: 1000 },
  standing: { title: "Standing helper", text: "7 days, one level of helpers, 5 GB and 10,000 requests", ttl: 7 * D, helpers: 1, bytes: 5 * GB, calls: 10000 },
};

type Options = readonly (readonly [number, string])[];
export const LIFETIMES: Options = [[900, "15 minutes"], [H, "1 hour"], [6 * H, "6 hours"], [D, "1 day"], [3 * D, "3 days"], [7 * D, "7 days"]];
export const LONG_LIFETIMES: Options = [[14 * D, "14 days"], [30 * D, "30 days"]];
export const HELPERS: Options = [[0, "It may not hand rights on"], [1, "One level of helpers"]];
export const MORE_HELPERS: Options = [[2, "Two levels of helpers"], [3, "Three levels of helpers"], [4, "Four levels of helpers"]];
export const TOTAL_BYTES: Options = [[10 * MB, "10 MB"], [100 * MB, "100 MB"], [GB, "1 GB"], [5 * GB, "5 GB"]];
export const TOTAL_CALLS: Options = [[10, "10 requests"], [100, "100 requests"], [1000, "1,000 requests"], [10000, "10,000 requests"]];
export const FILE_SIZES: Options = [[100 * KB, "100 KB"], [MB, "1 MB"], [10 * MB, "10 MB"], [100 * MB, "100 MB"], [0, "The app's own limit"]];

export type AppDef = { origin: string; name: string; actions: { key: string; label: string }[] };
export const appDefs = (apps: MandateApps): AppDef[] => Object.entries(apps).map(([origin, a]) => ({ origin, name: a.name, actions: Object.entries(a.actions).map(([key, label]) => ({ key, label })) }));

export type AppValues = { actions: string[]; prefix: string; max: string };
export type FormValues = { name: string; purpose: string; preset: PresetKey; apps: AppValues[]; ttl: string; ttl_long: string; helpers: string; helpers_more: string; bytes: string; calls: string; nocap: boolean };
export type FieldError = { field: string; message: string };

/** Strict defaults: nothing the agent may do is preselected, no helpers, one hour, a budget. */
export function defaults(apps: AppDef[], preset: PresetKey = "quick"): FormValues {
  const p = PRESETS[preset];
  return { name: "", purpose: "", preset, apps: apps.map(() => ({ actions: [], prefix: "", max: String(10 * MB) })), ttl: String(p.ttl), ttl_long: "", helpers: String(p.helpers), helpers_more: "", bytes: String(p.bytes), calls: String(p.calls), nocap: false };
}

export const isPreset = (v: unknown): v is PresetKey => typeof v === "string" && Object.prototype.hasOwnProperty.call(PRESETS, v);

type Body = Record<string, unknown>;
const one = (v: unknown) => (typeof v === "string" ? v : Array.isArray(v) && typeof v[0] === "string" ? v[0] : "");
const many = (v: unknown) => (Array.isArray(v) ? v : v === undefined ? [] : [v]).filter((x): x is string => typeof x === "string");

/** What a posted form (or a summary request's query) holds, over the strict defaults of its preset. */
export function readForm(apps: AppDef[], b: Body): FormValues {
  const preset = isPreset(one(b.preset)) ? (one(b.preset) as PresetKey) : "quick";
  const d = defaults(apps, preset);
  return {
    name: one(b.name).trim().slice(0, 200), purpose: one(b.purpose).trim().slice(0, 400), preset,
    apps: apps.map((_, i) => ({ actions: many(b[`a${i}_act`]), prefix: one(b[`a${i}_prefix`]).trim(), max: b[`a${i}_max`] === undefined ? d.apps[i].max : one(b[`a${i}_max`]) })),
    ttl: one(b.ttl) || d.ttl, ttl_long: one(b.ttl_long), helpers: one(b.helpers) || d.helpers, helpers_more: one(b.helpers_more), bytes: one(b.bytes) || d.bytes, calls: one(b.calls) || d.calls, nocap: one(b.nocap) === "1",
  };
}

const nearest = (options: Options, v: number) => (options.find(([n]) => n >= v) ?? options[options.length - 1])[0];

/** "New mandate with the same terms": the form filled from an existing mandate. */
export function fromMandate(apps: AppDef[], m: Detail): FormValues {
  const v = defaults(apps);
  v.name = m.name || "";
  v.purpose = m.purpose;
  let ttl = 0, depth = 0, budget: { bytes?: number; calls?: number } = {}, rights: Right[] = m.rights;
  if (m.kind === "draft") {
    if (m.terms) { ttl = m.terms.ttl; depth = m.terms.del_max_depth; budget = m.terms.budget; if (m.terms.rights.length) rights = m.terms.rights; }
  } else {
    ttl = Math.round((Date.parse(m.expires_at) - Date.parse(m.assigned_at || m.created_at)) / 1000);
    depth = m.del_max_depth ?? 0;
    budget = m.budget || {};
  }
  if (ttl > 0) { if (ttl > 7 * D) v.ttl_long = String(nearest(LONG_LIFETIMES, ttl)); else v.ttl = String(nearest(LIFETIMES, ttl)); }
  if (depth > 1) v.helpers_more = String(Math.min(depth, 4)); else if (depth >= 0) v.helpers = String(depth);
  v.nocap = budget.bytes === undefined && budget.calls === undefined;
  if (budget.bytes !== undefined) v.bytes = String(nearest(TOTAL_BYTES, budget.bytes));
  if (budget.calls !== undefined) v.calls = String(nearest(TOTAL_CALLS, budget.calls));
  apps.forEach((a, i) => {
    const mine = rights.filter((x) => x.locations.includes(a.origin));
    const cap = mine.find((x) => x.max_bytes !== undefined)?.max_bytes;
    v.apps[i] = { actions: [...new Set(mine.flatMap((x) => x.actions))], prefix: mine.find((x) => x.path_prefix !== undefined)?.path_prefix || "", max: cap === undefined ? "0" : String(nearest(FILE_SIZES.filter(([n]) => n > 0), cap)) };
  });
  return v;
}

const nat = (s: string) => (/^\d{1,12}$/.test(s) ? Number(s) : Number.NaN);
const listed = (options: Options, s: string) => options.some(([n]) => String(n) === s);

/** The lifetime in seconds: the long choice under "More options" wins when it is set. */
export const lifetimeOf = (v: FormValues) => nat(v.ttl_long || v.ttl);
export const helperLevels = (v: FormValues) => nat(v.helpers_more || v.helpers);

/** The checks, with a message for each field. Every app that has an action ticked becomes one right. */
export function check(apps: AppDef[], v: FormValues): { errors: FieldError[]; payload: { name: string; terms: NewTerms } | null } {
  const errors: FieldError[] = [];
  if (!v.name) errors.push({ field: "name", message: "Give the mandate a name, so you can find it again. Only you see it." });
  else if (v.name.length > 80) errors.push({ field: "name", message: "Use at most 80 characters for the name." });
  if (!v.purpose) errors.push({ field: "purpose", message: "Say what the agent is for. Apps show this text." });
  else if (v.purpose.length > 200) errors.push({ field: "purpose", message: "Use at most 200 characters for the purpose." });
  const rights: Right[] = [];
  apps.forEach((a, i) => {
    const mine = v.apps[i];
    const acts = a.actions.map((x) => x.key).filter((k) => mine.actions.includes(k));
    if (!acts.length) return;
    if (mine.prefix.length > 200) errors.push({ field: `a${i}_prefix`, message: "Use at most 200 characters for the start of the names." });
    const max = nat(mine.max);
    if (!listed(FILE_SIZES, mine.max)) errors.push({ field: `a${i}_max`, message: "Pick one of the sizes in the list." });
    const r: Right = { type: "stem_mandate", locations: [a.origin], actions: acts };
    if (mine.prefix) r.path_prefix = mine.prefix;
    if (max > 0) r.max_bytes = max;
    rights.push(r);
  });
  if (!rights.length) errors.push({ field: apps.length ? "a0_act" : "name", message: apps.length ? "Choose at least one thing the agent may do. Nothing is allowed until you do." : "No app takes mandates here yet." });
  if (!(listed(LIFETIMES, v.ttl_long ? "" : v.ttl) || listed(LONG_LIFETIMES, v.ttl_long))) errors.push({ field: "ttl", message: "Pick how long the mandate lasts from the list." });
  if (!(listed(HELPERS, v.helpers_more ? "" : v.helpers) || listed(MORE_HELPERS, v.helpers_more))) errors.push({ field: "helpers", message: "Pick one of the helper choices." });
  if (!v.nocap) {
    if (!listed(TOTAL_BYTES, v.bytes)) errors.push({ field: "bytes", message: "Pick one of the sizes for the total." });
    if (!listed(TOTAL_CALLS, v.calls)) errors.push({ field: "calls", message: "Pick one of the numbers of requests." });
  }
  if (errors.length) return { errors, payload: null };
  const budget = v.nocap ? {} : { bytes: nat(v.bytes), calls: nat(v.calls) };
  return { errors, payload: { name: v.name, terms: { authorization_details: rights, purpose: v.purpose, ttl: lifetimeOf(v), del_max_depth: helperLevels(v), budget } } };
}

// ---------- words ----------

const count = new Intl.NumberFormat("en-US");
export function size(n: number): string {
  if (n >= GB) return `${Math.round((n / GB) * 10) / 10} GB`;
  if (n >= MB) return `${Math.round((n / MB) * 10) / 10} MB`;
  if (n >= KB) return `${Math.round(n / KB)} KB`;
  return `${n} bytes`;
}
export function span(s: number): string {
  if (s % D === 0) return s === D ? "1 day" : `${s / D} days`;
  if (s % H === 0) return s === H ? "1 hour" : `${s / H} hours`;
  return s >= 60 ? `${Math.round(s / 60)} minutes` : `${s} seconds`;
}
const lower = (s: string) => (s ? s[0].toLowerCase() + s.slice(1) : s);
const andList = (xs: string[]) => (xs.length < 2 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`);

/** What one right lets an agent do, in a line: `drop: Upload files, See the files it uploaded · only names starting with screens/ · 10 MB each`. */
export function rightWords(r: Right, apps: MandateApps): string {
  const where = r.locations.map((l, i) => apps[l]?.name || r.apps?.[i] || l).join(", ");
  const what = r.actions.map((a) => r.locations.map((l) => apps[l]?.actions[a]).find(Boolean) || a).join(", ");
  return [`${where}: ${what}`, r.path_prefix !== undefined ? `only names starting with ${r.path_prefix}` : "", r.max_bytes !== undefined ? `${size(r.max_bytes)} each` : ""].filter(Boolean).join(" · ");
}

export type Plain = { ttl: number; depth: number; budget: { bytes?: number; calls?: number }; rights: Right[] };
/** The terms as plain sentences, for the form's summary and the ID page. `lead` replaces "For 1 hour after you confirm". */
export function plainTerms(p: Plain, apps: MandateApps, lead = `For ${span(p.ttl)} after you confirm`): string {
  if (!p.rights.length) return "Choose what the agent may do. Until you do, it may do nothing.";
  const doing = p.rights.map((r) => {
    const where = r.locations.map((l, i) => apps[l]?.name || r.apps?.[i] || l).join(", ");
    const acts = andList(r.actions.map((a) => lower(r.locations.map((l) => apps[l]?.actions[a]).find(Boolean) || a)));
    return `at ${where} it may ${acts}${r.path_prefix ? `, only names starting with ${r.path_prefix}` : ""}${r.max_bytes ? `, up to ${size(r.max_bytes)} each` : ""}`;
  });
  const b = p.budget;
  const total = [b.bytes !== undefined ? size(b.bytes) : "", b.calls !== undefined ? `${count.format(b.calls)} requests` : ""].filter(Boolean);
  return [
    `${lead}: ${doing.join("; ")}.`,
    total.length ? `In all, ${total.join(" and ")}, shared by everything it starts.` : "There is no cap on how much it does in all.",
    p.depth ? `It may hand narrower copies to helpers, up to ${p.depth} level${p.depth > 1 ? "s" : ""} down. They never get more than this.` : "It can't hand these rights on.",
  ].join(" ");
}

/** The form's current choices as the summary sentences. */
export function formSummary(apps: AppDef[], v: FormValues, known: MandateApps): string {
  const rights: Right[] = [];
  apps.forEach((a, i) => {
    const acts = a.actions.map((x) => x.key).filter((k) => v.apps[i].actions.includes(k));
    if (!acts.length) return;
    const r: Right = { locations: [a.origin], actions: acts };
    if (v.apps[i].prefix) r.path_prefix = v.apps[i].prefix;
    const max = nat(v.apps[i].max);
    if (max > 0) r.max_bytes = max;
    rights.push(r);
  });
  const ttl = lifetimeOf(v), depth = helperLevels(v);
  return plainTerms({ ttl: Number.isFinite(ttl) ? ttl : H, depth: Number.isFinite(depth) ? depth : 0, budget: v.nocap ? {} : { bytes: nat(v.bytes) || undefined, calls: nat(v.calls) || undefined }, rights }, known);
}
