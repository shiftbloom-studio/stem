// SPDX-License-Identifier: MIT
// /recover-me: where someone who lost every passkey asks for a reset, and starts it once an operator approved it.
// Everything but the explanation needs a sign-in, so nobody can ask for an account whose mailbox they can't read, and
// nothing here tells whether an address has an account. Every POST passes the form check in src/forms.ts.
import { Hono, type Context } from "hono";
import { APIError } from "better-auth/api";
import type { Env } from "../env";
import { createAuth } from "../auth";
import { uiOf } from "../dashboard/ui";
import { ACCOUNT_CSRF, checkCsrfFor, csrfToken } from "../forms";
import { passkeyAccess } from "../operator/passkeys";
import { resetRequestedMail, resetWaitingMail, sendMail, type Mail } from "../email";
import { strengthClaims } from "../strength";
import { stamp } from "../ui/account/shell";
import { messagePage } from "../ui/pages";
import { canStart, CODE_DIGITS, CODE_TRIES, decidersFor, latestReset, REASON_MAX, REASON_MIN, recoveryOn, requestReset, REQUESTS_PER_DAY, startReset, type Reset } from "./reset";
import { formPage, introPage, nobodyPage, notNeededPage, signInAgainPage, startPage, waitingPage } from "./page";

type App = { Bindings: Env };
type C = Context<App>;

/** The signed-in person with how and when they signed in, or null. */
async function signedIn(c: C) {
  const auth = createAuth(c.env, c.executionCtx as never);
  const s = await auth.api.getSession({ headers: c.req.raw.headers }).catch((e) => {
    // A missing or broken session is "signed out". Anything else is an outage and must not look like that.
    if (e instanceof APIError && e.statusCode < 500) return null;
    throw e;
  });
  if (!s) return null;
  const db = (await auth.$context).adapter as never;
  return { db, email: s.user.email, userId: s.user.id, sessionId: s.session.id, createdAt: new Date(s.session.createdAt).getTime(), method: (await strengthClaims(db, s.session.id)).auth_method };
}
type Me = NonNullable<Awaited<ReturnType<typeof signedIn>>>;

const ray = (c: C) => c.req.header("cf-ray");

/** Mail goes out after the answer. A failing one is logged and doesn't undo the request: operators also see it on the dashboard. */
function send(c: C, mails: Mail[]) {
  for (const m of mails) c.executionCtx.waitUntil(sendMail(c.env, m).catch((e) => console.error("[mail] passkey reset mail failed", e)));
}

/** How the last request ended, where the person should know before asking again. */
const lastNote = (r: Reset): string | null =>
  r.status === "denied" ? `Your last request was declined on ${stamp(r.decidedAt!)}.`
  : r.status === "blocked" ? `The reset code was wrong ${CODE_TRIES} times, so your last approval ended. You can ask again.`
  : null;

/** What the person sees, from where their request stands. */
async function view(c: C, me: Me, form: { reason?: string; error?: string; codeError?: string; status?: 422 | 429 } = {}) {
  const ui = uiOf(c.env);
  const access = await passkeyAccess(c.env, me.db, me);
  if (access.until) return c.redirect("/account/security", 303);
  if (access.allowed) return c.html(notNeededPage(ui, me.method === "passkey" ? "has_access" : "no_passkeys"));
  const csrf = () => csrfToken(c.env, me.sessionId, ACCOUNT_CSRF);
  const r = await latestReset(c.env, me.userId);
  if (r && canStart(r, me)) return c.html(startPage(ui, { csrf: await csrf(), error: form.codeError }), form.codeError ? 422 : 200);
  if (r?.status === "approved") return c.html(signInAgainPage(ui, { expiresAt: r.expiresAt }));
  if (r?.status === "pending") return c.html(waitingPage(ui, { email: me.email, createdAt: r.createdAt, expiresAt: r.expiresAt }));
  if (!decidersFor(c.env, me.email).length) return c.html(nobodyPage(ui));
  return c.html(formPage(ui, { email: me.email, csrf: await csrf(), last: r && lastNote(r), reason: form.reason, error: form.error }), form.status || 200);
}

export function recoveryRoutes() {
  const app = new Hono<App>();

  app.use("*", async (c, next) => {
    // Without operators nobody could approve: there is no such page.
    if (!recoveryOn(c.env)) return c.notFound();
    if (c.req.method === "POST" && c.env.API_RL && !(await c.env.API_RL.limit({ key: c.req.header("cf-connecting-ip") || "unknown" })).success) {
      return c.text("Too many requests. Wait a minute, then try again.", 429);
    }
    await next();
    c.header("cache-control", "no-store");
    c.header("referrer-policy", "no-referrer");
  });

  app.get("/", async (c) => {
    const me = await signedIn(c);
    return me ? view(c, me) : c.html(introPage(uiOf(c.env)));
  });

  /** A signed-in person whose form came from this page. Anything else gets its answer here. */
  const poster = async (c: C): Promise<Me | Response> => {
    const me = await signedIn(c);
    if (!me) return c.redirect("/recover-me", 303);
    if (await checkCsrfFor(c, me.sessionId, ACCOUNT_CSRF)) return me;
    return c.html(messagePage(uiOf(c.env), "Request refused", "That form didn't come from this page. Open it again and try once more.", "forbidden"), 403);
  };

  app.post("/", async (c) => {
    const me = await poster(c);
    if (me instanceof Response) return me;
    // Someone who can change their passkeys, or already asked, gets the page that says so.
    if ((await passkeyAccess(c.env, me.db, me)).allowed) return c.redirect("/recover-me", 303);
    const raw = (await c.req.parseBody()).reason;
    const reason = (typeof raw === "string" ? raw : "").replace(/\r\n?/g, "\n").trim();
    if (reason.length < REASON_MIN || reason.length > REASON_MAX) return view(c, me, { reason: reason.slice(0, REASON_MAX), error: `Use ${REASON_MIN} to ${REASON_MAX} characters.`, status: 422 });
    const r = await requestReset(c.env, { id: me.userId, email: me.email }, reason, ray(c));
    if (!r.ok && r.error === "too_many") return view(c, me, { reason, error: `You can ask ${REQUESTS_PER_DAY} times a day. Try again tomorrow.`, status: 429 });
    if (r.ok) {
      const origin = new URL(c.env.STEM_URL).origin;
      const url = `${origin}/operator/resets/${encodeURIComponent(r.reset.id)}`;
      send(c, [
        ...decidersFor(c.env, me.email).map((to) => resetWaitingMail(to, { account: me.email, url, until: new Date(r.reset.expiresAt) })),
        resetRequestedMail(me.email, { at: new Date(r.reset.createdAt), sessions: `${origin}/account/security` }),
      ]);
    }
    return c.redirect("/recover-me", 303);
  });

  app.post("/start", async (c) => {
    const me = await poster(c);
    if (me instanceof Response) return me;
    const raw = (await c.req.parseBody()).code;
    const code = (typeof raw === "string" ? raw : "").replace(/[\s-]/g, "");
    // Nothing that could be a code doesn't count as a try.
    if (!new RegExp(`^[0-9]{${CODE_DIGITS}}$`).test(code)) return view(c, me, { codeError: `Enter the ${CODE_DIGITS} digits of the reset code.` });
    const r = await startReset(c.env, me, code, ray(c));
    if (!r.ok && r.error === "wrong") return view(c, me, { codeError: `That isn't the reset code. ${r.left === 1 ? "You have one more try." : `You have ${r.left} more tries.`}` });
    // Started: the Security page, where the passkeys are. Not possible (anymore): the page that says what is.
    return c.redirect(r.ok ? "/account/security" : "/recover-me", 303);
  });

  return app;
}
