// SPDX-License-Identifier: MIT
// stem: passwordless sign-in, organizations and OpenID Connect for shiftbloom studio apps.
import { Hono } from "hono";
import { oauthProviderOpenIdConfigMetadata, oauthProviderAuthServerMetadata } from "@better-auth/oauth-provider";
import type { Env } from "./env";
import { ownMetadata, createAuth, type Exec } from "./auth";
import { APIError } from "better-auth/api";
import { validateEnv, type Validation } from "./config";
import { ensureSigningKeys, SigningUnavailable } from "./signing";
import { apiRoutes } from "./api";
import { handleFonts } from "./assets";
import { faviconSvg } from "./bloom";
import { robotsTxt, parseLegal, safeNext, stepUpReason } from "./util";
import { landingPage, signInPage, consentPage, invitePage, messagePage, type Ui, type StepUp } from "./ui/pages";
import { wantsStepUp } from "./strength";
import { legalPage, LEGAL_PATHS } from "./ui/legal";
import { cleanup, cleanupMandates, cleanupOperator, cleanupResets } from "./cleanup";
import { createGateway } from "./gateway";
import { Mandate } from "./mandates/object";
import { MandateGatewayBase, authorize } from "./mandates/authorize";
import { AdminGatewayBase } from "./operator/gateway";
import { approvePage, answeredPage, codeEntryPage } from "./mandates/page";
import { askingOf, mandateApps, mandatesEnabled, type DraftRow, type RequestRow, type RequestTerms } from "./mandates/plugin";
import { passRoutes, directory, passOrigins, DIRECTORY_PATH } from "./passes/routes";
import { cleanupPasses, passesEnabled } from "./passes/issuer";
import { sealedEnabled } from "./sealed";
import { passkeyNoticeEnabled } from "./passkey-notice";
import { phCapture, phException, phKey } from "./posthog";
import { accountRoutes } from "./dashboard/routes";
import { uiOf } from "./dashboard/ui";
import { audit } from "./operator/audit";
import { hasPasskey } from "./operator/passkeys";
import { writeDailyStats } from "./operator/stats";
import { recoveryRoutes } from "./recovery/routes";
import { recoveryOn } from "./recovery/reset";
import { extend, extensionCleanup, extensionFeatures, keepAccount, mountExtensions } from "./extensions";
import { suite } from "./suite";

// The suite is added here and nowhere else (src/extensions.ts). It has to happen before the app below is built.
extend(suite);

const TURNSTILE = "https://challenges.cloudflare.com";
// stem has no inline scripts. The per-response nonce is for Cloudflare's JavaScript Detections: the edge
// copies the nonce from this header onto the small inline script it injects. Without it the browser blocks
// that script, the bot score drops, and Super Bot Fight Mode challenges sign-in calls.
const csp = (nonce: string) => [
  "default-src 'none'",
  `script-src 'self' 'nonce-${nonce}' ${TURNSTILE}`,
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  `frame-src ${TURNSTILE}`,
  "form-action 'self'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
].join("; ");

const cspNonce = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))));

/** Paths that count toward the per-IP sign-in limit, on top of Better Auth's own per-endpoint limits. */
const SIGN_IN_PATHS = /^\/api\/auth\/(email-otp\/|sign-in\/|passkey\/(generate-authenticate|verify-authentication))/;

type App = { Bindings: Env };
const app = new Hono<App>();

const ui = uiOf;

// Shown when the deployment is misconfigured and after unhandled errors. Needs nothing from env: with a broken
// STEM_URL even the normal pages can't be built.
const STATIC_UI: Ui = { legal: false, turnstileSiteKey: null, origin: "" };
const html = (body: string, status = 200, cache = "no-store") =>
  new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": cache } });

const unavailable = (title: string, text: string, label: string, status: 500 | 503) => html(messagePage(STATIC_UI, title, text, label), status);

// Security headers on everything.
app.use("*", async (c, next) => {
  await next();
  // Responses from fetch, the cache or the assets binding have immutable headers.
  c.res = new Response(c.res.body, c.res);
  const h = c.res.headers;
  h.set("strict-transport-security", "max-age=63072000; includeSubDomains; preload");
  h.set("x-content-type-options", "nosniff");
  h.set("x-frame-options", "DENY");
  if (!h.has("referrer-policy")) h.set("referrer-policy", "strict-origin-when-cross-origin");
  h.set("cross-origin-opener-policy", "same-origin");
  h.set("permissions-policy", "publickey-credentials-get=(self), publickey-credentials-create=(self), camera=(), microphone=(), geolocation=()");
  if ((h.get("content-type") || "").startsWith("text/html")) h.set("content-security-policy", csp(cspNonce()));
  const p = new URL(c.req.url).pathname;
  if (!(p === "/" || p === "/robots.txt" || p === "/favicon.svg" || p.startsWith("/assets/") || LEGAL_PATHS[p])) h.set("x-robots-tag", "noindex, nofollow");
});

// Misconfiguration guard (src/config.ts): with a wrong variable nothing works reliably, so say so plainly.
// Answers carry no detail; the variable names and rules go to the log once per isolate.
let reported = false;
function report(v: Validation) {
  if (reported) return;
  reported = true;
  if (!v.ok) console.error("[stem] misconfigured", JSON.stringify({ errors: v.errors, warnings: v.warnings }));
  else if (v.warnings.length) console.warn("[stem] config warnings", JSON.stringify({ warnings: v.warnings }));
}
app.use("*", async (c, next) => {
  const v = validateEnv(c.env);
  report(v);
  if (v.ok) return next();
  const p = c.req.path;
  // Static answers that need no configuration still work: robots, the icon and the font proxy for the page below.
  if (p === "/robots.txt" || p === "/favicon.svg" || p === "/favicon.ico" || p.startsWith("/assets/")) return next();
  if (p === "/health") return c.json({ ok: false }, 503);
  if (p.startsWith("/api/") || p.startsWith("/.well-known/")) return c.json({ error: "misconfigured" }, 503);
  return unavailable("Temporarily unavailable", "stem isn't set up correctly right now. Please try again later.", "unavailable", 503);
});

app.get("/robots.txt", () => new Response(robotsTxt(), { headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=3600" } }));
app.get("/favicon.svg", () => new Response(faviconSvg(), { headers: { "content-type": "image/svg+xml", "cache-control": "public, max-age=604800" } }));
app.get("/favicon.ico", () => new Response(faviconSvg(), { headers: { "content-type": "image/svg+xml", "cache-control": "public, max-age=604800" } }));
app.get("/health", (c) => c.json({ ok: true }));
app.get("/assets/app.js", (c) => c.env.ASSETS.fetch(c.req.raw));
app.get("/assets/*", async (c) => (await handleFonts(c.req.raw, c.executionCtx as never)) || c.notFound());

// OpenID Connect discovery lives at the issuer root.
app.get("/.well-known/openid-configuration", async (c) => ownMetadata(await oauthProviderOpenIdConfigMetadata(createAuth(c.env, c.executionCtx as never))(c.req.raw)));
app.get("/.well-known/oauth-authorization-server", async (c) => ownMetadata(await oauthProviderAuthServerMetadata(createAuth(c.env, c.executionCtx as never))(c.req.raw)));

app.on(["GET", "POST"], "/api/auth/*", async (c) => {
  const path = new URL(c.req.url).pathname;
  if (c.req.method === "POST" && SIGN_IN_PATHS.test(path) && c.env.AUTH_RL) {
    const { success } = await c.env.AUTH_RL.limit({ key: c.req.header("cf-connecting-ip") || "unknown" });
    if (!success) return c.json({ code: "RATE_LIMITED", message: "Too many attempts. Wait a minute, then try again." }, 429);
  }
  // One guard for everything Better Auth serves, the mandate routes and token endpoints included: every SIGNING_ALG entry
  // has its key before anything can sign. If not, nothing reaches Better Auth, whose fallback would sign with another
  // algorithm (src/signing.ts).
  const auth = createAuth(c.env, c.executionCtx as never);
  try {
    await ensureSigningKeys(auth, c.env);
  } catch (e) {
    if (!(e instanceof SigningUnavailable)) throw e;
    return c.json({ error: "temporarily_unavailable", error_description: "Token signing is not available right now." }, 503, { "cache-control": "no-store", "retry-after": "60" });
  }
  const res = await auth.handler(c.req.raw);
  if (!res.headers.has("cache-control")) {
    const r = new Response(res.body, res);
    r.headers.set("cache-control", "no-store");
    return r;
  }
  return res;
});

app.route("/api/v1", apiRoutes());

// Passes (src/passes): the issuer directory for apps, and issuing for browsers on app pages.
app.get(DIRECTORY_PATH, (c) => (passesEnabled(c.env) ? directory(c.env) : c.notFound()));
app.route("/api/passes", passRoutes());
/** Back to the app page that sent someone to sign in for passes. Only origins in PASS_ORIGINS. */
app.get("/passes/back", (c) => {
  if (!passesEnabled(c.env)) return c.notFound();
  const to = c.req.query("to") || "";
  try {
    const u = new URL(to);
    if (u.origin !== new URL(c.env.STEM_URL).origin && passOrigins(c.env).has(u.origin)) return c.redirect(u.toString(), 302);
  } catch {}
  return c.redirect("/account", 302);
});

for (const [path, kind] of Object.entries(LEGAL_PATHS)) {
  app.get(path, (c) => {
    const legal = parseLegal(c.env.LEGAL);
    if (!legal) return html(messagePage(ui(c.env), "Not here", "This page doesn't exist."), 404);
    return html(legalPage(kind, legal, { turnstile: !!ui(c.env).turnstileSiteKey, sealed: sealedEnabled(c.env), passkeyNotice: passkeyNoticeEnabled(c.env), secrets: extensionFeatures(c.env).secrets, analytics: !!phKey(c.env), passes: passesEnabled(c.env), recovery: recoveryOn(c.env) }), 200, "public, max-age=3600");
  });
}

app.get("/", (c) => html(landingPage(ui(c.env)), 200, "public, max-age=300"));

async function session(env: Env, req: Request, exec: Exec) {
  try {
    return await createAuth(env, exec).api.getSession({ headers: req.headers });
  } catch (e) {
    // No or invalid session: Better Auth returns null, or throws a 4xx APIError (e.g. the session was deleted
    // while refreshing). Anything else is an outage (D1, adapter) and must not look like "signed out".
    if (e instanceof APIError && e.statusCode < 500) return null;
    throw e;
  }
}

app.get("/sign-in", async (c) => {
  const url = new URL(c.req.url);
  // A signed-in person is sent on, unless this is a request that needs the page itself: an app's
  // authorization request, or a request for a fresh sign-in (prompt=login, max_age, a passkey acr_values).
  const again = wantsStepUp(url.searchParams);
  const oauth = again || (url.searchParams.has("client_id") && url.searchParams.has("sig"));
  if (!oauth && (await session(c.env, c.req.raw, c.executionCtx as never))) return c.redirect(safeNext(url.searchParams.get("next")), 302);
  let clientName: string | null = null;
  const clientId = url.searchParams.get("client_id");
  if (clientId) {
    const ctx = await createAuth(c.env, c.executionCtx as never).$context;
    const client = await ctx.adapter.findOne<{ name?: string }>({ model: "oauthClient", where: [{ field: "clientId", value: clientId }] });
    clientName = client?.name || null;
  }
  // An app, or stem's own operator dashboard, asked the person to sign in again (prompt=login, max_age or a passkey acr_values).
  // If they're signed in here and have a passkey, offer it first. The email code stays as fallback.
  let stepUp: StepUp | null = null;
  const view = ui(c.env);
  const reason = stepUpReason(url.searchParams);
  // A passkey reset starts with a code by email, for signed-in and signed-out people alike (src/recovery/routes.ts).
  const recovering = reason === "recover" && recoveryOn(c.env);
  if (again) {
    const s = await session(c.env, c.req.raw, c.executionCtx as never);
    if (s) {
      const ctx = await createAuth(c.env, c.executionCtx as never).$context;
      const pk = await hasPasskey(ctx.adapter as never, s.user.id);
      // Changing passkeys needs a recent sign-in. That page is for everyone, also without a passkey. Where operators
      // approve resets, an account with a passkey needs one of them (src/operator/passkeys.ts), and the page says so.
      if (reason === "add-passkey") stepUp = { email: s.user.email, reason, passkey: pk };
      else if (pk || recovering) stepUp = { email: s.user.email };
    }
  }
  const res = html(signInPage(view, clientName, stepUp, recovering));
  res.headers.set("referrer-policy", "no-referrer");
  return res;
});

// The account dashboard: Overview, Security, Teams, Secrets, Apps, Agents, Your data (src/dashboard/routes.ts).
app.route("/account", accountRoutes());

// Passkey resets (src/recovery): asking for one, and starting it once an operator approved it.
app.route("/recover-me", recoveryRoutes());

// What the suite adds (src/suite/index.ts): the operator dashboard at /operator, behind its own gate.
mountExtensions(app);

app.get("/consent", async (c) => {
  const url = new URL(c.req.url);
  if (!(await session(c.env, c.req.raw, c.executionCtx as never))) return c.redirect("/sign-in", 302);
  const clientId = url.searchParams.get("client_id");
  const ctx = await createAuth(c.env, c.executionCtx as never).$context;
  const client = clientId ? await ctx.adapter.findOne<{ name?: string; uri?: string | null; disabled?: boolean }>({ model: "oauthClient", where: [{ field: "clientId", value: clientId }] }) : null;
  if (!client || client.disabled) return html(messagePage(ui(c.env), "Unknown app", "We don't know the app that sent you here.", "error"), 400);
  let uri: string | null = null;
  try { if (client.uri && /^https:\/\//.test(client.uri)) uri = new URL(client.uri).toString(); } catch {}
  const scopes = (url.searchParams.get("scope") || "").split(" ").filter(Boolean);
  const res = html(consentPage(ui(c.env), { name: client.name || "An app", uri }, scopes));
  res.headers.set("referrer-policy", "no-referrer");
  return res;
});

app.get("/invite/:id", async (c) => {
  const id = c.req.param("id");
  const ctx = await createAuth(c.env, c.executionCtx as never).$context;
  const inv = /^[0-9a-f-]{36}$/i.test(id)
    ? await ctx.adapter.findOne<{ id: string; organizationId: string; email: string; status: string; expiresAt: Date; inviterId: string }>({ model: "invitation", where: [{ field: "id", value: id }] })
    : null;
  const live = inv && inv.status === "pending" && new Date(inv.expiresAt).getTime() > Date.now();
  if (!inv || !live) return html(invitePage(ui(c.env), null), 404);
  const [org, inviter] = await Promise.all([
    ctx.adapter.findOne<{ name: string }>({ model: "organization", where: [{ field: "id", value: inv.organizationId }] }),
    ctx.adapter.findOne<{ name: string }>({ model: "user", where: [{ field: "id", value: inv.inviterId }] }),
  ]);
  if (!org) return html(invitePage(ui(c.env), null), 404);
  const res = html(invitePage(ui(c.env), { id: inv.id, orgName: org.name, email: inv.email, inviter: inviter?.name || null }));
  res.headers.set("referrer-policy", "no-referrer");
  return res;
});

/** Where to go after accepting an invitation: the app's redirect, checked when the invitation was created. */
app.get("/invite/:id/continue", async (c) => {
  const ctx = await createAuth(c.env, c.executionCtx as never).$context;
  const s = await session(c.env, c.req.raw, c.executionCtx as never);
  if (!s) return c.redirect("/sign-in", 302);
  const inv = await ctx.adapter.findOne<{ email: string; status: string; redirectTo?: string | null }>({ model: "invitation", where: [{ field: "id", value: c.req.param("id") }] });
  if (inv && inv.status === "accepted" && inv.email.toLowerCase() === s.user.email.toLowerCase() && inv.redirectTo) return c.redirect(inv.redirectTo, 302);
  return c.redirect("/account", 302);
});

// ---------- mandates (docs/mandates.md) ----------

app.get("/mandates/approve", async (c) => {
  const url = new URL(c.req.url);
  if (!mandatesEnabled(c.env)) return html(messagePage(ui(c.env), "Not here", "This page doesn't exist."), 404);
  const s = await session(c.env, c.req.raw, c.executionCtx as never);
  if (!s) return c.redirect(`/sign-in?next=${encodeURIComponent(url.pathname + url.search)}`, 302);
  const ctx = await createAuth(c.env, c.executionCtx as never).$context;
  const id = url.searchParams.get("request") || "";
  const row = /^[0-9a-f-]{36}$/i.test(id) ? await ctx.adapter.findOne<RequestRow>({ model: "mandateRequest", where: [{ field: "id", value: id }] }) : null;
  const open = row && row.status === "pending" && new Date(row.expiresAt).getTime() > Date.now() && (!row.userId || row.userId === s.user.id);
  const pk = await ctx.adapter.findOne<{ id: string }>({ model: "passkey", where: [{ field: "userId", value: s.user.id }] });
  const res = html(approvePage(ui(c.env), open ? { id: row.id, userCode: row.userCode, terms: JSON.parse(row.terms) as RequestTerms, expiresAt: row.expiresAt } : null, mandateApps(c.env), !!pk), open ? 200 : 404);
  res.headers.set("referrer-policy", "no-referrer");
  return res;
});

app.get("/mandates/done", (c) => html(answeredPage(ui(c.env))));

/** The confirmation page of the device flow (docs/mandates.md): who asks, next to the person's own terms. Only the
 * mandate's owner sees it; everyone else, and every code that is unknown, answered or expired, gets the same 404. */
app.get("/mandates/confirm", async (c) => {
  const url = new URL(c.req.url);
  if (!mandatesEnabled(c.env)) return html(messagePage(ui(c.env), "Not here", "This page doesn't exist."), 404);
  const s = await session(c.env, c.req.raw, c.executionCtx as never);
  if (!s) return c.redirect(`/sign-in?next=${encodeURIComponent(url.pathname + url.search)}`, 302);
  const ctx = await createAuth(c.env, c.executionCtx as never).$context;
  const raw = (url.searchParams.get("user_code") || "").toUpperCase().replace(/[^A-Z]/g, "");
  const id = url.searchParams.get("request") || "";
  const noStore = (res: Response) => { res.headers.set("referrer-policy", "no-referrer"); res.headers.set("cache-control", "no-store"); return res; };
  if (!raw && !id) return noStore(html(codeEntryPage(ui(c.env))));
  const code = raw.length === 8 ? `${raw.slice(0, 4)}-${raw.slice(4)}` : "";
  const rows = /^[0-9a-f-]{36}$/i.test(id)
    ? await ctx.adapter.findMany<RequestRow>({ model: "mandateRequest", where: [{ field: "id", value: id }], limit: 1 })
    : code ? await ctx.adapter.findMany<RequestRow>({ model: "mandateRequest", where: [{ field: "userCode", value: code }], limit: 10 }) : [];
  const now = Date.now();
  const row = rows.find((r) => r.draftId && r.status === "pending" && r.userId === s.user.id && new Date(r.expiresAt).getTime() > now);
  const draft = row ? await ctx.adapter.findOne<DraftRow>({ model: "mandateDraft", where: [{ field: "id", value: row.draftId! }] }) : null;
  const open = !!(row && draft && draft.userId === s.user.id && draft.status === "open" && new Date(draft.assignBy).getTime() > now);
  const pk = await ctx.adapter.findOne<{ id: string }>({ model: "passkey", where: [{ field: "userId", value: s.user.id }] });
  if (!open) return noStore(html(approvePage(ui(c.env), null, mandateApps(c.env), !!pk), 404));
  const a = askingOf(row!);
  return noStore(html(approvePage(ui(c.env), { id: row!.id, userCode: row!.userCode, terms: JSON.parse(row!.terms) as RequestTerms, expiresAt: row!.expiresAt }, mandateApps(c.env), !!pk, { name: draft!.name, words: a.words, thumbprint: a.thumbprint, alg: a.alg, at: new Date(a.at), country: a.country })));
});

const AUTHORIZE_BODY_MAX = 128 * 1024;

/** The body as text, or null once it is longer than `max` bytes. Stops reading at the limit instead of buffering it all. */
async function readCapped(req: Request, max: number): Promise<string | null> {
  if (Number(req.headers.get("content-length") || 0) > max) return null;
  if (!req.body) return "";
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) { await reader.cancel().catch(() => {}); return null; }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const ch of chunks) { all.set(ch, at); at += ch.byteLength; }
  return new TextDecoder().decode(all);
}

/** For apps that can't reach stem through a service binding. Same answer as MandateGateway.authorize. */
app.post("/api/mandates/authorize", async (c) => {
  if (c.env.API_RL) {
    const { success } = await c.env.API_RL.limit({ key: c.req.header("cf-connecting-ip") || "unknown" });
    if (!success) return c.json({ allowed: false, reason: "rate_limited", message: "Too many requests." }, 429);
  }
  // A full chain with its proof stays under 64 KB (docs/mandates.md, "Signature algorithm and size"); twice that is the most this route reads.
  const raw = await readCapped(c.req.raw, AUTHORIZE_BODY_MAX);
  if (raw === null) return c.json({ allowed: false, reason: "invalid_request", message: "The request is too large." }, 413);
  let body: unknown = null;
  try { body = JSON.parse(raw); } catch { /* answered as invalid_request below */ }
  const r = await authorize(c.env, body as never);
  return c.json(r, r.allowed ? 200 : r.reason === "invalid_request" ? 400 : 403);
});

/** The route without ids, for error reports: /invite/<id> becomes /invite/:id. */
const routeOf = (p: string) => p.replace(/\/[0-9a-f-]{36}(?=\/|$)/gi, "/:id").replace(/\/[A-Za-z0-9_-]{20,}(?=\/|$)/g, "/:id").slice(0, 120);

app.notFound((c) => html(messagePage(ui(c.env), "Not here", "This page doesn't exist. Maybe the link is old or has a typo."), 404));
app.onError((e, c) => {
  // No env here: this must work even when env is what broke.
  console.error("[stem] unhandled", JSON.stringify({ err: e instanceof Error ? e.stack || e.message : String(e), path: routeOf(c.req.path), ray: c.req.header("cf-ray") || null }));
  void phException(c.env, c.executionCtx as never, e, { path: routeOf(c.req.path) });
  return c.req.path.startsWith("/api/") ? c.json({ error: "server_error" }, 500) : unavailable("Something broke", "That's on us. Try again in a moment.", "error", 500);
});

/** Daily: delete expired sessions, codes, counters, tokens and invitations (see src/cleanup.ts). */
async function scheduled(_event: ScheduledController, env: Env, ctx: ExecutionContext) {
  ctx.waitUntil(
    (async () => {
      await ensureSigningKeys(createAuth(env, ctx), env).catch((e) => console.error("[stem] cron: signing keys", e));
      const db = (await createAuth(env, ctx).$context).adapter;
      // Daily totals first: they count rows the cleanup deletes.
      await writeDailyStats(env).catch((e) => console.error("[stem] daily stats failed", e));
      const counts = { ...(await cleanup(db as never, Date.now(), (id) => keepAccount(env, id))), ...(await cleanupPasses(env)), ...(await extensionCleanup(env)), ...(await cleanupOperator(env)), ...(await cleanupResets(env)), ...(await cleanupMandates(env, db as never)) };
      console.log("[stem] cleanup", JSON.stringify(counts));
      const done = Object.entries(counts).filter(([, n]) => n > 0).map(([k, n]) => `${n} ${k}`);
      await audit({ env, req: { header: () => undefined } }, { actor: "cron", action: "cleanup.run", targetType: "system", targetId: "-", summary: `Cleanup: ${done.join(", ") || "nothing to delete"}`, detail: counts });
      await phCapture(env, null, "cleanup_ran", counts);
    })().catch((e) => {
      console.error("[stem] cleanup failed", e);
      return phException(env, null, e, { job: "cleanup" });
    }),
  );
}

export default { fetch: app.fetch, scheduled } satisfies ExportedHandler<Env>;

/** Named entrypoint for app Workers on the same account (service binding with entrypoint "AppGateway"). */
export class AppGateway extends createGateway(app.fetch) {}

/** Mandates: the Durable Object class (binding MANDATE) and the entrypoint apps bind to (entrypoint "MandateGateway"). */
export { Mandate };
export class MandateGateway extends MandateGatewayBase {}

/** The operator's actions for the Worker named in ADMIN_APP (service binding with entrypoint "AdminGateway", docs/admin-gateway.md). */
export class AdminGateway extends AdminGatewayBase {}
