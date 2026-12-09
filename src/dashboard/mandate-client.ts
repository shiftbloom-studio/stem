// SPDX-License-Identifier: MIT
// The one place the account dashboard learns what stem's mandate endpoints look like: their paths, the body of a
// create, and what every answer means. The server pages and the browser script both go through it, each with its own
// way to send a request (`Send`). When an endpoint's shape changes, this file is the fix. The contract is
// section 8 of the dashboard design and the file mandate-assign-contract.md written next to the server code.
// No imports from the server: this file is bundled into /assets/app.js too.

export type Right = { type?: string; locations: string[]; actions: string[]; path_prefix?: string; max_bytes?: number; apps?: string[] };
export type Budget = { bytes?: number; calls?: number };
/** What the person writes in the create form, as the server takes it (`authorization_details`, not `rights`). */
export type NewTerms = { authorization_details: Right[]; purpose: string; ttl: number; del_max_depth: number; budget: Budget };
export type Terms = { rights: Right[]; purpose: string; ttl: number; del_max_depth: number; budget: Budget };

/** The words of a mandate's life. `assigned` only comes from `draft`, and means: ask `detail`. */
export type State = "open" | "asking" | "active" | "expired" | "revoked" | "lapsed" | "locked" | "discarded" | "assigned";

/** An agent asking for a mandate: who (four words, key, country) and until when the person can answer. */
export type Ask = { request_id: string; user_code: string; words: string[]; thumbprint: string; alg: string | null; at: string; country: string | null; expires_at: string };

export type Entry = {
  id: string;
  kind: "mandate" | "draft";
  name: string | null;
  purpose: string;
  state: State;
  created_at: string;
  /** For a mandate that has not been handed over, the time its ID stops working. */
  expires_at: string;
  assign_by: string | null;
  remaining: Budget | null;
  calls: number | null;
  rights: Right[];
  words: string[] | null;
  budget: Budget | null;
  algs: { agent: string | null; passkey: string | null } | null;
  asking: Ask | null;
};

export type Draft = { kind: "draft"; id: string; name: string | null; state: State; purpose: string; terms: Terms | null; rights: Right[]; created_at: string; assign_by: string; flows_used: number; flows_left: number; asking: Ask | null; mandate_id: string | null };
export type Assigned = {
  kind: "mandate";
  id: string;
  name: string | null;
  purpose: string;
  state: State;
  rights: Right[];
  /** How many levels of helpers it may start. The server leaves it out of this answer today, so it can be missing. */
  del_max_depth: number | null;
  created_at: string;
  assigned_at: string | null;
  expires_at: string;
  revoked_at: string | null;
  budget: Budget | null;
  remaining: Budget | null;
  calls: number | null;
  agent: { thumbprint: string; words: string[] | null; alg: string | null; country: string | null } | null;
  passkey: { id: string; name: string | null; alg: string | null } | null;
};
export type Detail = Draft | Assigned;
export type Step = { seq: number; at: number; holder: string | null; depth: number; location: string | null; action: string; path: string | null; bytes: number; outcome: string; hash: string | null };

export type Reply = { status: number; body: unknown };
export type Send = (method: "GET" | "POST", path: string, o?: { query?: Record<string, string>; body?: unknown }) => Promise<Reply>;
export type Result<T> = { ok: true; value: T } | { ok: false; status: number; code: string; message: string };

/** The paths, relative to /api/auth. */
export const PATH = { create: "/mandates/create", discard: "/mandates/discard", deny: "/mandates/deny", draft: "/mandates/draft", detail: "/mandates/detail", list: "/mandates/list", revoke: "/mandates/revoke", trail: "/mandates/trail" } as const;

/** Where the person answers an agent's request (stem's confirmation page, a different page and builder). */
export const confirmHref = (a: Pick<Ask, "request_id" | "user_code">) => `/mandates/confirm?request=${encodeURIComponent(a.request_id)}`;

/** The command the person gives the agent next to the ID. */
export const agentCommand = (issuer: string, id: string) => `node tools/mandate-agent.mjs assign --stem ${issuer} --mandate ${id} --out agent.json`;

// ---------- reading answers ----------

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {});
const text = (v: unknown, fallback = ""): string => (typeof v === "string" ? v : fallback);
const textOrNull = (v: unknown): string | null => (typeof v === "string" && v ? v : null);
const num = (v: unknown, fallback = 0): number => (typeof v === "number" && Number.isFinite(v) ? v : fallback);
const numOrNull = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const strings = (v: unknown): string[] => list(v).filter((x): x is string => typeof x === "string");

const budget = (v: unknown): Budget | null => {
  if (!v || typeof v !== "object") return null;
  const o = obj(v), b: Budget = {};
  if (numOrNull(o.bytes) !== null) b.bytes = o.bytes as number;
  if (numOrNull(o.calls) !== null) b.calls = o.calls as number;
  return b;
};
const right = (v: unknown): Right => {
  const o = obj(v), r: Right = { locations: strings(o.locations), actions: strings(o.actions) };
  if (typeof o.type === "string") r.type = o.type;
  if (typeof o.path_prefix === "string") r.path_prefix = o.path_prefix;
  if (numOrNull(o.max_bytes) !== null) r.max_bytes = o.max_bytes as number;
  if (Array.isArray(o.apps)) r.apps = strings(o.apps);
  return r;
};
const ask = (v: unknown): Ask | null => {
  if (!v || typeof v !== "object") return null;
  const o = obj(v);
  return { request_id: text(o.request_id), user_code: text(o.user_code), words: strings(o.words), thumbprint: text(o.thumbprint), alg: textOrNull(o.alg), at: text(o.at), country: textOrNull(o.country), expires_at: text(o.expires_at) };
};
const terms = (v: unknown): Terms | null => {
  if (!v || typeof v !== "object") return null;
  const o = obj(v);
  return { rights: list(o.rights).map(right), purpose: text(o.purpose), ttl: num(o.ttl), del_max_depth: num(o.del_max_depth), budget: budget(o.budget) || {} };
};

export const entry = (v: unknown): Entry => {
  const o = obj(v), a = obj(o.algs);
  return {
    id: text(o.id), kind: o.kind === "draft" ? "draft" : "mandate", name: textOrNull(o.name), purpose: text(o.purpose), state: text(o.state, text(o.status)) as State,
    created_at: text(o.created_at), expires_at: text(o.expires_at), assign_by: textOrNull(o.assign_by), remaining: budget(o.remaining), calls: numOrNull(o.calls),
    rights: list(o.rights).map(right), words: Array.isArray(o.words) ? strings(o.words) : null, budget: budget(o.budget),
    algs: o.algs && typeof o.algs === "object" ? { agent: textOrNull(a.agent), passkey: textOrNull(a.passkey) } : null, asking: ask(o.asking),
  };
};
export const draft = (v: unknown): Draft => {
  const o = obj(v);
  return { kind: "draft", id: text(o.id), name: textOrNull(o.name), state: text(o.state) as State, purpose: text(o.purpose), terms: terms(o.terms), rights: list(o.rights).map(right), created_at: text(o.created_at), assign_by: text(o.assign_by), flows_used: num(o.flows_used), flows_left: num(o.flows_left), asking: ask(o.asking), mandate_id: textOrNull(o.mandate_id) };
};
export const detail = (v: unknown): Detail => {
  const o = obj(v);
  if (o.kind !== "mandate") return draft(v);
  const g = obj(o.agent), p = obj(o.passkey);
  return {
    kind: "mandate", id: text(o.id), name: textOrNull(o.name), purpose: text(o.purpose), state: text(o.state) as State, rights: list(o.rights).map(right), del_max_depth: numOrNull(o.del_max_depth),
    created_at: text(o.created_at), assigned_at: textOrNull(o.assigned_at), expires_at: text(o.expires_at), revoked_at: textOrNull(o.revoked_at), budget: budget(o.budget), remaining: budget(o.remaining), calls: numOrNull(o.calls),
    agent: o.agent && typeof o.agent === "object" ? { thumbprint: text(g.thumbprint), words: Array.isArray(g.words) ? strings(g.words) : null, alg: textOrNull(g.alg), country: textOrNull(g.country) } : null,
    passkey: o.passkey && typeof o.passkey === "object" ? { id: text(p.id), name: textOrNull(p.name), alg: textOrNull(p.alg) } : null,
  };
};
export const step = (v: unknown): Step => {
  const o = obj(v);
  return { seq: num(o.seq), at: num(o.at), holder: textOrNull(o.holder), depth: num(o.depth), location: textOrNull(o.location), action: text(o.action), path: textOrNull(o.path), bytes: num(o.bytes), outcome: text(o.outcome), hash: textOrNull(o.hash) };
};

// ---------- calling ----------

const refusal = (r: Reply): { ok: false; status: number; code: string; message: string } => {
  const o = obj(r.body);
  return { ok: false, status: r.status, code: text(o.code, text(o.error)), message: text(o.message, text(o.error_description, "That didn't work. Try again.")) };
};
async function call<T>(send: Send, method: "GET" | "POST", path: string, read: (body: unknown) => T, o?: { query?: Record<string, string>; body?: unknown }): Promise<Result<T>> {
  let r: Reply;
  try { r = await send(method, path, o); } catch { return { ok: false, status: 0, code: "UNREACHABLE", message: "stem couldn't be reached. Try again in a moment." }; }
  return r.status >= 200 && r.status < 300 ? { ok: true, value: read(r.body) } : refusal(r);
}

/** The calls the dashboard makes. `send` carries the session: a cookie on the server, the page's own fetch in the browser. */
export const mandates = (send: Send) => ({
  create: (name: string, t: NewTerms) => call(send, "POST", PATH.create, (b) => ({ id: text(obj(b).mandate_id), assign_by: text(obj(b).assign_by) }), { body: { name, terms: t } }),
  discard: (id: string) => call(send, "POST", PATH.discard, () => true, { body: { id } }),
  revoke: (id: string) => call(send, "POST", PATH.revoke, () => true, { body: { id } }),
  /** "Not my agent": refuses the pending request and frees the mandate for another ask. */
  deny: (requestId: string) => call(send, "POST", PATH.deny, () => true, { body: { request_id: requestId } }),
  draft: (id: string) => call(send, "GET", PATH.draft, draft, { query: { id } }),
  detail: (id: string) => call(send, "GET", PATH.detail, detail, { query: { id } }),
  list: () => call(send, "GET", PATH.list, (b) => list(b).map(entry)),
  trail: (id: string) => call(send, "GET", PATH.trail, (b) => list(b).map(step), { query: { id } }),
  /** The trail as the server sent it, for the download. */
  trailRaw: (id: string) => call(send, "GET", PATH.trail, (b) => b, { query: { id } }),
});
