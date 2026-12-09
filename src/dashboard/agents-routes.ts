// SPDX-License-Identifier: MIT
// /account/agents: the list, creating a mandate, the page that hands its ID to an agent, the detail with its trail, and
// stopping or throwing away. Pages are rendered here from the answers of stem's mandate endpoints, which are called
// in-process through src/dashboard/mandate-client.ts (the only file that knows their shapes). Forms are plain POSTs
// with the account dashboard's form check and a per-session limit.
import { Hono } from "hono";
import { createAuth } from "../auth";
import { checkCsrfFor, setFlash, ACCOUNT_CSRF } from "../operator/gate";
import { mutationLimit } from "../operator/limit";
import { mandateApps, mandatesEnabled } from "../mandates/plugin";
import { messagePage } from "../ui/pages";
import { agentsPage, idPage, endedPage, detailPage, stopPage } from "../ui/account/agents";
import { newMandatePage } from "../ui/account/agents-form";
import type { Needs } from "../ui/account/overview";
import { mandates, confirmHref, type Send, type Result } from "./mandate-client";
import { appDefs, check, defaults, formSummary, fromMandate, isPreset, readForm, type FieldError } from "./agent-form";
import { dead } from "./agent-state";
import { baseOf, database, html, type AccountApp, type C } from "./common";

const ID = /^[0-9a-f-]{36}$/i;

/** How the pages reach the mandate endpoints. Tests hand in their own. */
export type Sender = (c: C) => Send;

/** Sends a request to stem's own endpoints, as the signed-in person, without leaving the Worker. */
export const sendAs: Sender = (c) => async (method, path, o) => {
  const origin = new URL(c.env.STEM_URL).origin;
  const url = new URL(`/api/auth${path}`, origin);
  for (const [k, v] of Object.entries(o?.query || {})) url.searchParams.set(k, v);
  const headers = new Headers({ origin, accept: "application/json" });
  for (const h of ["cookie", "user-agent", "cf-connecting-ip", "x-forwarded-for", "cf-ipcountry"]) { const v = c.req.header(h); if (v) headers.set(h, v); }
  if (method === "POST") headers.set("content-type", "application/json");
  const res = await createAuth(c.env, c.executionCtx as never).handler(new Request(url, { method, headers, body: method === "POST" ? JSON.stringify(o?.body ?? {}) : undefined }));
  return { status: res.status, body: await res.json().catch(() => null) };
};
const api = (c: C, send: Sender = sendAs) => mandates(send(c));

const failed = (r: Extract<Result<unknown>, { ok: false }>) => r.message;

/** What the Overview shows about agents: how many are active, and which are waiting for the person. Never throws. */
export async function agentSummary(c: C, send: Sender = sendAs): Promise<{ active: number; needs: Needs[] }> {
  const r = await api(c, send).list().catch(() => null);
  if (!r || !r.ok) return { active: 0, needs: [] };
  const now = Date.now();
  return {
    active: r.value.filter((e) => e.kind === "mandate" && e.state === "active" && Date.parse(e.expires_at) > now).length,
    needs: r.value.filter((e) => e.state === "asking" && e.asking).map((e) => ({ name: e.name || e.purpose, words: e.asking!.words.join(" · "), href: confirmHref(e.asking!) })),
  };
}

export function agentRoutes(send: Sender = sendAs) {
  const app = new Hono<AccountApp>();
  const api = (c: C) => mandates(send(c));

  // No MANDATE binding or no MANDATE_APPS: the area doesn't exist. Forms are checked before any handler runs.
  app.use("*", async (c, next) => {
    if (!mandatesEnabled(c.env)) return c.notFound();
    if (c.req.method === "POST") {
      const me = c.get("me");
      if (c.env.API_RL && !(await c.env.API_RL.limit({ key: c.req.header("cf-connecting-ip") || "unknown" })).success) return c.text("Too many requests. Wait a minute, then try again.", 429);
      if (!(await checkCsrfFor(c, me.sessionId, ACCOUNT_CSRF))) return c.html(messagePage((await baseOf(c)).ui, "Request refused", "That form didn't come from this page. Go back to your agents and try again.", "forbidden"), 403);
      const wait = await mutationLimit(c.env, me.sessionId, Date.now(), "acct");
      if (wait) {
        c.header("retry-after", String(wait));
        return c.html(messagePage((await baseOf(c)).ui, "Slow down", `That was a lot of changes in a minute. Try again in ${wait} seconds.`, "too many requests"), 429);
      }
    }
    await next();
  });

  const idOf = (c: C) => { const id = c.req.param("id") || ""; return ID.test(id) ? id : null; };
  const known = (c: C) => appDefs(mandateApps(c.env));

  // ---------- the list ----------
  app.get("/", async (c) => {
    const base = await baseOf(c);
    const r = await api(c).list();
    if (!r.ok && r.status === 404) return c.notFound();
    return html(c, agentsPage(r.ok ? base : { ...base, flash: { kind: "err", text: `We couldn't load your agents. ${failed(r)}` } }, { entries: r.ok ? r.value : [], apps: mandateApps(c.env), now: Date.now() }));
  });

  // ---------- create ----------
  const form = async (c: C, o: { values: ReturnType<typeof defaults>; errors?: FieldError[]; status?: 200 | 422; fromName?: string | null }) => {
    const base = await baseOf(c);
    const apps = known(c);
    const pk = await (await database(c)).findMany<{ id: string }>({ model: "passkey", where: [{ field: "userId", value: c.get("me").userId }], limit: 1 });
    return html(c, newMandatePage(base, { apps, values: o.values, errors: o.errors || [], summary: formSummary(apps, o.values, mandateApps(c.env)), hasPasskey: pk.length > 0, fromName: o.fromName }), o.status || 200);
  };

  app.get("/new", async (c) => {
    const apps = known(c);
    const from = c.req.query("from") || "";
    if (ID.test(from)) {
      const d = await api(c).detail(from);
      if (d.ok) return form(c, { values: fromMandate(apps, d.value), fromName: d.value.name || d.value.purpose });
    }
    const p = c.req.query("preset");
    return form(c, { values: defaults(apps, isPreset(p) ? p : "quick") });
  });

  // The summary in plain words, for the form's script. Text only; nothing is stored.
  app.get("/new/summary", (c) => {
    const apps = known(c);
    const text = formSummary(apps, readForm(apps, c.req.queries()), mandateApps(c.env));
    return c.text(text, 200, { "cache-control": "no-store" });
  });

  app.post("/new", async (c) => {
    const apps = known(c);
    const values = readForm(apps, await c.req.parseBody({ all: true }));
    const { errors, payload } = check(apps, values);
    if (!payload) return form(c, { values, errors, status: 422 });
    const r = await api(c).create(payload.name, payload.terms);
    if (!r.ok) {
      const field = r.code === "NAME_REQUIRED" ? "name" : "form";
      return form(c, { values, errors: [{ field, message: failed(r) }], status: 422 });
    }
    return c.redirect(`/account/agents/${encodeURIComponent(r.value.id)}`, 303);
  });

  // ---------- one mandate ----------
  const gone = (c: C) => c.notFound();

  app.get("/:id", async (c) => {
    const id = idOf(c);
    if (!id) return gone(c);
    const r = await api(c).detail(id);
    if (!r.ok) return r.status === 404 ? gone(c) : html(c, agentsPage({ ...(await baseOf(c)), flash: { kind: "err", text: `We couldn't load that mandate. ${failed(r)}` } }, { entries: [], apps: mandateApps(c.env), now: Date.now() }));
    const base = await baseOf(c), apps = mandateApps(c.env), now = Date.now(), m = r.value;
    if (m.kind === "draft") {
      if (m.state === "discarded") return gone(c);
      return html(c, dead(m.state) ? endedPage(base, { d: m, apps, now }) : idPage(base, { d: m, apps, now }));
    }
    const trail = await api(c).trail(id);
    return html(c, detailPage(base, { m, trail: trail.ok ? trail.value : [], apps, now }));
  });

  app.get("/:id/stop", async (c) => {
    const id = idOf(c);
    if (!id) return gone(c);
    const r = await api(c).detail(id);
    if (!r.ok) return gone(c);
    const m = r.value;
    // Already over: nothing to confirm.
    if ((m.kind === "mandate" && m.state !== "active") || (m.kind === "draft" && m.state === "discarded")) return c.redirect(`/account/agents/${encodeURIComponent(id)}`, 303);
    return html(c, stopPage(await baseOf(c), { m: { id, kind: m.kind, name: m.name, purpose: m.purpose, calls: m.kind === "mandate" ? m.calls : null } }));
  });

  app.post("/:id/stop", async (c) => {
    const id = idOf(c);
    if (!id) return gone(c);
    const r = await api(c).detail(id);
    if (!r.ok) return gone(c);
    const m = r.value, name = m.name || m.purpose;
    const done = m.kind === "draft" ? await api(c).discard(id) : await api(c).revoke(id);
    if (!done.ok) { setFlash(c, "err", `That didn't work. ${failed(done)}`); return c.redirect(`/account/agents/${encodeURIComponent(id)}`, 303); }
    setFlash(c, "ok", m.kind === "draft" ? `Thrown away. The ID of “${name}” no longer works.` : `Stopped “${name}”. It and its helpers are refused from their next request.`);
    return c.redirect("/account/agents", 303);
  });

  // "Not my agent", from the ID page: the pending request is refused and the mandate waits for the next ask.
  app.post("/:id/not-mine", async (c) => {
    const id = idOf(c);
    if (!id) return gone(c);
    const r = await api(c).draft(id);
    if (!r.ok) return gone(c);
    const back = `/account/agents/${encodeURIComponent(id)}`;
    if (r.value.state !== "asking" || !r.value.asking) return c.redirect(back, 303);
    const done = await api(c).deny(r.value.asking.request_id);
    setFlash(c, done.ok ? "ok" : "err", done.ok ? "Refused. That agent got nothing. If you didn't expect it, someone else has the ID: throw this mandate away and make a new one." : `That didn't work. ${failed(done)}`);
    return c.redirect(back, 303);
  });

  app.get("/:id/trail.json", async (c) => {
    const id = idOf(c);
    if (!id) return gone(c);
    const r = await api(c).trailRaw(id);
    if (!r.ok) return gone(c);
    return new Response(JSON.stringify({ mandate_id: id, exported_at: new Date().toISOString(), trail: r.value }, null, 2), {
      headers: { "content-type": "application/json; charset=utf-8", "content-disposition": `attachment; filename="agent-${id.slice(0, 8)}-trail.json"`, "cache-control": "no-store" },
    });
  });

  return app;
}
