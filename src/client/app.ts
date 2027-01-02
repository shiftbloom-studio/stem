// SPDX-License-Identifier: MIT
// Browser code for stem's pages. Bundled to /assets/app.js; no inline scripts anywhere (strict CSP).
import { createAuthClient } from "better-auth/client";
import { emailOTPClient, organizationClient } from "better-auth/client/plugins";
import { passkeyClient } from "@better-auth/passkey/client";
import { oauthProviderClient } from "@better-auth/oauth-provider/client";
import { approveMandate } from "./mandates";
import { agents } from "./agents";
import { PENDING_KEY, encodePending, restorePending, looksLikeEmail, CAPTCHA_FAILED_MESSAGE, CAPTCHA_NEEDED_MESSAGE, PASSKEY_TIMEOUT_MESSAGE, formatCountdown, isNotFresh, messageForCode, nextSendAt, passkeyTimedOut, remainingMs, resendAnnouncement, resendCaptchaStep, resendLabel, sameOriginPath, sendFailure, stepUpFailure, STEP_UP_NOT_STARTED, DEFAULT_RESEND_MS } from "./signin-helpers";
import { operator, secrets } from "../suite/client";

// Pages with a Turnstile widget get Cloudflare's clearance cookie once it has solved (pre-clearance).
// Without that cookie the zone's bot protection may answer a POST with a challenge page, which fetch
// can't show. So a POST waits, once per page, for the first token, at most a few seconds.
let clearedOnce = false;
async function waitForClearance(maxMs = 8000) {
  if (clearedOnce || !document.querySelector(".cf-turnstile")) return;
  const solved = () => Array.from(document.querySelectorAll<HTMLInputElement>("[name=cf-turnstile-response]")).some((i) => !!i.value);
  for (const end = Date.now() + maxMs; Date.now() < end; await new Promise((r) => setTimeout(r, 150))) {
    if (solved()) break;
  }
  // Wait only once per page, even if Turnstile never solves (blocked script, no network), so later
  // calls don't each stall for the full timeout.
  clearedOnce = true;
}

const client = createAuthClient({
  basePath: "/api/auth",
  // We follow redirects ourselves, so a new account can pick a name before going back to the app.
  disableDefaultFetchPlugins: true,
  fetchOptions: {
    async onRequest(ctx) {
      if ((ctx.method || "GET").toUpperCase() !== "GET") await waitForClearance();
      return ctx;
    },
  },
  plugins: [emailOTPClient(), passkeyClient(), organizationClient(), oauthProviderClient()],
});

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T | null;
const show = (el: HTMLElement | null, on = true) => el && (el.hidden = !on);
const SKIP_PASSKEY = "stem_skip_passkey";

/** Shows or clears the error. With `focus`, the cursor moves to the field to fix. */
function fail(msg: string | null, focus?: HTMLElement | null) {
  const e = $("error");
  if (!e) return;
  e.textContent = msg || "";
  show(e, !!msg);
  if (msg && focus) focus.focus();
  else if (msg) e.scrollIntoView({ block: "nearest" });
}

/**
 * Adding a passkey was refused because the session is old: show why, with the button to the step-up sign-in
 * (server-rendered, so the address is fixed), and move focus to it. Returns true when `err` was that refusal.
 */
function askToConfirm(err: ApiError): boolean {
  if (!isNotFresh(err)) return false;
  fail(null);
  const box = $("confirm-needed");
  show(box);
  box?.focus();
  return true;
}

/** Polite announcement for screen readers (status changes that aren't errors). */
function announce(msg: string) {
  const l = $("live");
  if (!l) return;
  // Clear first, so the same sentence twice in a row is read twice.
  l.textContent = "";
  setTimeout(() => { l.textContent = msg; }, 50);
}

type ApiError = { code?: string; message?: string; status?: number } | null | undefined;
function explain(err: ApiError, fallback = "Something went wrong. Try again."): string {
  if (!err) return fallback;
  const code = err.code || "";
  // The per-address limiter words its own refusals, and they say what to do: show them as they are.
  if ((code === "EMAIL_RATE_LIMITED" || code === "EMAIL_DAILY_LIMIT") && err.message) return err.message;
  if (err.status === 429) return "Too many attempts. Wait a minute, then try again.";
  // stem's own 403s carry a code. One without a code is Cloudflare's bot check answering a fetch with a
  // challenge page the browser can't show. A page load can pass that check, so reloading fixes it.
  if (err.status === 403 && !code) return "Our bot check stopped this request. Reload the page, then try again.";
  if (/INVALID_OTP|OTP_EXPIRED|TOO_MANY_ATTEMPTS/.test(code)) return code === "OTP_EXPIRED" ? "That code has expired. Ask for a new one." : code === "TOO_MANY_ATTEMPTS" ? "Too many wrong codes. Ask for a new one." : "That code isn't right. Check it and try again.";
  if (/CAPTCHA/i.test(code) || /captcha/i.test(err.message || "")) return "We couldn't confirm you're a person. Try the check again.";
  if (/SESSION|FRESH/i.test(code)) return "For your safety, sign in again first, then try once more.";
  return messageForCode(code) || err.message || fallback;
}

const inFlight = new WeakSet<HTMLButtonElement>();
/**
 * Runs `fn` while the button shows it is working: disabled, aria-busy, and the label from data-busy.
 * A second call while one is running does nothing. Everything is put back when `fn` ends, also on errors.
 */
async function busy<T>(btn: HTMLButtonElement | null, fn: () => Promise<T>): Promise<T | undefined> {
  if (btn && inFlight.has(btn)) return;
  const label = btn?.dataset.busy;
  const before = btn?.textContent ?? "";
  if (btn) {
    inFlight.add(btn);
    // A button marked data-keep-focus stays reachable by keyboard and screen reader while it works
    // (aria-disabled instead of disabled), so a prompt it opens can be reached from it.
    if (btn.hasAttribute("data-keep-focus")) btn.setAttribute("aria-disabled", "true"); else btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    if (label) btn.textContent = label;
  }
  try {
    return await fn();
  } finally {
    if (btn) {
      inFlight.delete(btn);
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
      if (label) btn.textContent = before;
      // A disabled button drops focus. Give it back unless the page already moved it somewhere.
      if (document.activeElement === document.body && btn.offsetParent !== null) btn.focus();
    }
  }
}

const passkeysSupported = () => typeof window.PublicKeyCredential === "function";

// WebAuthn Signal API (Chrome 132+, others to follow): tells the password manager what the server knows,
// so it can hide passkeys we no longer accept and show the current email and name. Best effort only.
type PasskeySignals = {
  isConditionalMediationAvailable?: () => Promise<boolean>;
  signalUnknownCredential?: (o: { rpId: string; credentialId: string }) => Promise<void>;
  signalCurrentUserDetails?: (o: { rpId: string; userId: string; name: string; displayName: string }) => Promise<void>;
};
const pkApi = () => (passkeysSupported() ? (window.PublicKeyCredential as unknown as PasskeySignals) : undefined);
async function signal<K extends "signalUnknownCredential" | "signalCurrentUserDetails">(kind: K, args: Parameters<NonNullable<PasskeySignals[K]>>[0]) {
  const api = pkApi();
  const fn = api?.[kind] as ((a: typeof args) => Promise<void>) | undefined;
  if (typeof fn !== "function") return;
  // Never hold up a sign-in for this.
  await Promise.race([fn.call(api, args).catch(() => {}), new Promise((r) => setTimeout(r, 1000))]);
}
/** The credential is gone on our side: the password manager can stop offering it. */
const forgetCredential = (credentialId: string) => signal("signalUnknownCredential", { rpId: location.hostname, credentialId });

type PasskeySignIn = {
  data: unknown;
  error: { code?: string; message?: string; status?: number } | null;
  webauthn?: { response: { id: string; response: { userHandle?: string } } };
};
// Same rules as safeNext on the server (see sameOriginPath).
const next = () => `${location.origin}${sameOriginPath(new URLSearchParams(location.search).get("next"), location.origin, "/account")}`;

/** After signing in: an OAuth flow answers with { redirect, url }; otherwise go to `next`. */
function destination(data: unknown): string {
  const d = data as { redirect?: boolean; url?: string } | null;
  if (d?.redirect && d.url) {
    try {
      const u = new URL(d.url, location.origin);
      if (u.protocol === "https:" || u.protocol === "http:") return u.toString();
    } catch {}
  }
  return next();
}

// ---------- sign in ----------
function signIn() {
  const startStep = $("step-start"), codeForm = $<HTMLFormElement>("code-form"), nameForm = $<HTMLFormElement>("name-form"), offer = $("passkey-offer");
  let email = "";
  let target = "/account";

  async function afterSignIn(data: unknown) {
    forgetCode();
    // The countdown and its announcements belong to the code step only.
    stopWait(); announce("");
    target = destination(data);
    const s = await client.getSession();
    const user = s.data?.user;
    show(startStep, false); show(codeForm, false);
    if (user && !user.name?.trim()) { show(nameForm); $<HTMLInputElement>("name")?.focus(); return; }
    await maybeOfferPasskey();
  }

  async function maybeOfferPasskey() {
    show(nameForm, false);
    // Sent here to confirm before adding a passkey: they just did, so offer the passkey now, whatever they chose before.
    const adding = document.body.dataset.adding === "passkey";
    let skip = false;
    try { skip = localStorage.getItem(SKIP_PASSKEY) === "1"; } catch {}
    if (passkeysSupported() && adding) { show(offer); $("add-passkey")?.focus(); return; }
    if (passkeysSupported() && !skip) {
      const list = await client.passkey.listUserPasskeys();
      if (!list.error && Array.isArray(list.data) && list.data.length === 0) { show(offer); return; }
    }
    location.assign(target);
  }

  /** Handles the result of a passkey sign-in, from the button or from autofill. True when signed in. */
  async function afterPasskey(res: PasskeySignIn, startedAt?: number): Promise<boolean> {
    const wa = res.webauthn;
    if (res.error) {
      if (res.error.code === "PASSKEY_NOT_FOUND") {
        // Deleted on the account page, or with the account: hide it in the password manager.
        if (wa?.response.id) await forgetCredential(wa.response.id);
        fail("That passkey isn't linked to a stem account anymore. Get a code by email instead.");
        return false;
      }
      const cancelled = res.error.status === 400 && /cancel|abort|NotAllowed/i.test(res.error.message || "");
      // Left alone until the browser gave up: that looks like nothing happened, so say it.
      if (cancelled && startedAt && passkeyTimedOut(res.error, Date.now() - startedAt)) { fail(PASSKEY_TIMEOUT_MESSAGE); return false; }
      if (!cancelled) fail(explain(res.error as ApiError, "That didn't work. Try again, or get a code by email."));
      return false;
    }
    forgetCode();
    target = destination(res.data);
    // Keep the email address and name in the password manager current, also for passkeys made
    // before the email was their user name. Our user handles are per passkey, so this only touches this one.
    const handle = wa?.response.response.userHandle;
    if (handle && pkApi()?.signalCurrentUserDetails) {
      const s = await client.getSession();
      const u = s.data?.user;
      if (u?.email) await signal("signalCurrentUserDetails", { rpId: location.hostname, userId: handle, name: u.email, displayName: u.name?.trim() || u.email });
    }
    location.assign(target);
    return true;
  }

  // Conditional UI: saved passkeys show up in the email field's autofill list. Runs until the person
  // picks one, presses the passkey button (which cancels it) or leaves the page.
  let autofillRunning = false;
  async function passkeyAutofill() {
    // Without the email field there is no list to show them in.
    if (autofillRunning || !$("email")) return;
    const api = pkApi();
    if (!api?.isConditionalMediationAvailable) return;
    try { if (!(await api.isConditionalMediationAvailable())) return; } catch { return; }
    autofillRunning = true;
    try {
      const res = (await client.signIn.passkey({ autoFill: true, returnWebAuthnResponse: true })) as unknown as PasskeySignIn;
      if (await afterPasskey(res)) return;
    } finally { autofillRunning = false; }
  }

  const pkBtn = $<HTMLButtonElement>("passkey-btn");
  if (passkeysSupported()) { show(pkBtn); show($("passkey-or")); }
  // An app asked for a fresh passkey: put it under the person's finger. Browsers need a tap to start it.
  if (passkeysSupported() && pkBtn?.dataset.stepUp !== undefined) pkBtn.focus();
  pkBtn?.addEventListener("click", () => busy(pkBtn, async () => {
    fail(null);
    const startedAt = Date.now();
    const res = (await client.signIn.passkey({ returnWebAuthnResponse: true })) as unknown as PasskeySignIn;
    // Starting this ceremony cancelled the autofill one; offer autofill again if this didn't sign in.
    if (!(await afterPasskey(res, startedAt))) void passkeyAutofill();
  }));
  void passkeyAutofill();

  // The page has at most one widget. On the code step it can sit next to the resend control, so a person
  // can see it when Cloudflare wants a tick. Rendering is explicit there: the node is emptied (remove),
  // moved, then rendered again. Never two widgets with the same sitekey.
  type Turnstile = { render: (el: HTMLElement, o: Record<string, unknown>) => string; remove: (el: HTMLElement) => void; reset: () => void };
  const ts = () => (window as unknown as { turnstile?: Turnstile }).turnstile;
  const widget = () => document.querySelector<HTMLElement>(".cf-turnstile");
  const hasCaptcha = () => !!widget();
  const captchaToken = () => (document.querySelector<HTMLInputElement>("[name=cf-turnstile-response]")?.value || "").trim();
  const home = (() => { const w = widget(); return w?.parentNode ? { parent: w.parentNode, before: w.nextSibling } : null; })();
  const widgetAtResend = () => !!$("resend-check")?.contains(widget());
  function placeWidget(atResend: boolean, appearance: "always" | "interaction-only") {
    const w = widget(), t = ts(), spot = $("resend-check");
    if (!w || !t || !spot || !home) return false;
    try { t.remove(w); } catch {}
    if (atResend) spot.appendChild(w); else home.parent.insertBefore(w, home.before);
    try { t.render(w, { sitekey: w.dataset.sitekey, action: w.dataset.action, theme: "light", size: "flexible", appearance }); } catch { return false; }
    return true;
  }
  const moveWidgetToResend = () => widgetAtResend() || placeWidget(true, "interaction-only");
  const putWidgetBack = () => { if (widgetAtResend()) placeWidget(false, "always"); };
  async function requestCode(captcha: string) {
    const res = await client.emailOtp.sendVerificationOtp({ email, type: "sign-in" }, captcha ? { headers: { "x-captcha-response": captcha } } : undefined);
    // A token works once. Get the next one ready, for a resend.
    ts()?.reset();
    return res;
  }

  // ----- send a new code -----
  // The server lets one address have a code every SEND_INTERVAL_MS (sent down in data-resend-ms) and a few per
  // day. The button only turns on when that wait is over, and shows the limiter's words when it still says no.
  const resendBtn = $<HTMLButtonElement>("resend");
  const resendMs = Number(codeForm?.dataset.resendMs) || DEFAULT_RESEND_MS;
  let resendAt = 0, waiting = false, spent = false, ticker: ReturnType<typeof setInterval> | undefined;
  function paintResend() {
    if (!resendBtn || resendBtn.hasAttribute("aria-busy")) return; // busy() owns the label meanwhile
    // Write only what changed: a rewrite every tick makes screen readers re-read the control.
    const set = (text: string, disabled: boolean) => {
      if (resendBtn.textContent !== text) resendBtn.textContent = text;
      if (resendBtn.getAttribute("aria-disabled") !== String(disabled)) resendBtn.setAttribute("aria-disabled", String(disabled));
    };
    if (spent) { set("No more codes today", true); return; }
    const left = remainingMs(resendAt, Date.now());
    set(resendLabel(left), left > 0);
    if (left === 0 && waiting) { waiting = false; clearInterval(ticker); announce("You can ask for a new code now."); }
  }
  /** Starts the countdown from `from` (when the last code went out). Quiet when restoring after a reload. */
  function startWait(from = Date.now(), quiet = false) {
    resendAt = nextSendAt(from, resendMs);
    clearInterval(ticker);
    waiting = remainingMs(resendAt, Date.now()) > 0;
    if (waiting) ticker = setInterval(paintResend, 250);
    paintResend();
    if (!quiet) announce(resendAnnouncement(resendMs));
  }
  function stopWait() { clearInterval(ticker); waiting = false; spent = false; resendAt = 0; }

  // ----- keep the code step across a reload (this tab only) -----
  const codeMs = Number(codeForm?.dataset.codeMs) || 600_000;
  const rememberCode = (sentAt: number) => { try { sessionStorage.setItem(PENDING_KEY, encodePending({ email, sentAt })); } catch {} };
  const forgetCode = () => { try { sessionStorage.removeItem(PENDING_KEY); } catch {} };

  resendBtn?.addEventListener("click", () => {
    if (resendBtn.hasAttribute("aria-busy")) return;
    if (resendBtn.getAttribute("aria-disabled") === "true") {
      announce(spent ? "No more codes today. Try again tomorrow." : `Not yet. You can ask again in ${formatCountdown(remainingMs(resendAt, Date.now()))}.`);
      return;
    }
    const otp = $<HTMLInputElement>("otp");
    void busy(resendBtn, async () => {
      fail(null);
      // Every send needs a fresh token. Without one, bring the widget into view and send once it has solved.
      const waitStart = Date.now();
      let captcha = "", prompted = false;
      for (;;) {
        captcha = captchaToken();
        const step = resendCaptchaStep({ hasWidget: hasCaptcha(), token: captcha, shown: widgetAtResend(), waitedMs: Date.now() - waitStart });
        if (step === "send") break;
        if (step === "give-up") { fail(CAPTCHA_FAILED_MESSAGE, otp); return; }
        if (step === "show" && !moveWidgetToResend()) { fail(CAPTCHA_FAILED_MESSAGE, otp); return; }
        if (!prompted) {
          prompted = true;
          resendBtn.textContent = "Waiting for the check…";
          announce(CAPTCHA_NEEDED_MESSAGE);
          // The button stays focusable (see busy), but the next stop for the keyboard is the widget.
          $("resend-check")?.focus();
        }
        await new Promise((r) => setTimeout(r, 200));
      }
      const res = await requestCode(captcha);
      // Whatever the answer, the widget has done its job: tuck it away until the next resend needs it.
      putWidgetBack();
      if (res.error) {
        const f = sendFailure(res.error as ApiError);
        fail(f.message, otp);
        if (f.retry === "tomorrow") spent = true;
        // The server counts from its own clock: after any refusal for waiting, wait the interval again.
        else if (res.error.status === 429) startWait();
        return;
      }
      if (otp) otp.value = "";
      otp?.focus();
      rememberCode(Date.now());
      startWait();
      announce(`A new code is on its way to ${email}.`);
    }).then(paintResend);
  });

  $<HTMLFormElement>("email-form")?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget as HTMLFormElement;
    const btn = form.querySelector<HTMLButtonElement>("button[type=submit]");
    void busy(btn, async () => {
      fail(null);
      const emailInput = $<HTMLInputElement>("email");
      email = (emailInput?.value || "").trim().toLowerCase();
      if (!looksLikeEmail(email)) { fail("That doesn't look like an email address. Check it for typos.", emailInput); return; }
      const captcha = captchaToken();
      if (hasCaptcha() && !captcha) { fail("Wait a moment for the check to finish, then try again."); return; }
      const res = await requestCode(captcha);
      if (res.error) { fail(explain(res.error as ApiError), emailInput); return; }
      const sent = $("sent-to"); if (sent) sent.textContent = email;
      show(startStep, false); show(codeForm); $<HTMLInputElement>("otp")?.focus();
      announce(`We sent a code to ${email}.`);
      rememberCode(Date.now());
      startWait();
    });
  });

  codeForm?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const btn = codeForm.querySelector<HTMLButtonElement>("button[type=submit]");
    void busy(btn, async () => {
      fail(null);
      const otpInput = $<HTMLInputElement>("otp");
      const otp = (otpInput?.value || "").replace(/\D/g, "");
      if (otp.length !== 6) { fail("The code has six digits.", otpInput); return; }
      const res = await client.signIn.emailOtp({ email, otp });
      if (res.error) {
        // A code that ran out can't be brought back after a reload either.
        if (/OTP_EXPIRED/.test(res.error.code || "")) forgetCode();
        fail(explain(res.error as ApiError), otpInput); otpInput?.select(); return;
      }
      await afterSignIn(res.data);
    });
  });
  $<HTMLInputElement>("otp")?.addEventListener("input", (e) => {
    const i = e.currentTarget as HTMLInputElement;
    i.value = i.value.replace(/\D/g, "").slice(0, 6);
    if (i.value.length === 6) codeForm?.requestSubmit();
  });

  $("restart")?.addEventListener("click", () => { stopWait(); forgetCode(); putWidgetBack(); announce(""); fail(null); show(codeForm, false); show(startStep); $<HTMLInputElement>("email")?.focus(); });

  // Reloaded on the code step: the person still holds a code, so bring that step back with its countdown.
  let saved: string | null = null;
  try { saved = sessionStorage.getItem(PENDING_KEY); } catch {}
  const back = codeForm ? restorePending(saved, Date.now(), codeMs) : null;
  if (back) {
    email = back.email;
    const sent = $("sent-to"); if (sent) sent.textContent = email;
    show(startStep, false); show(codeForm); $<HTMLInputElement>("otp")?.focus();
    startWait(back.sentAt, true);
    announce(`Your code was sent to ${email}. Enter it below.`);
  } else if (saved) forgetCode();

  nameForm?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const btn = nameForm.querySelector<HTMLButtonElement>("button[type=submit]");
    void busy(btn, async () => {
      fail(null);
      const name = ($<HTMLInputElement>("name")?.value || "").trim();
      if (name.length < 1) { fail("Tell us a name, even a short one.", $("name")); return; }
      const res = await client.updateUser({ name: name.slice(0, 80) });
      if (res.error) { fail(explain(res.error as ApiError), $("name")); return; }
      await maybeOfferPasskey();
    });
  });

  const addBtn = $<HTMLButtonElement>("add-passkey");
  addBtn?.addEventListener("click", () => busy(addBtn, async () => {
    fail(null); show($("confirm-needed"), false);
    const res = await client.passkey.addPasskey();
    if (askToConfirm(res?.error as ApiError)) return;
    if (res?.error && !/cancel|abort|NotAllowed/i.test(res.error.message || "")) { fail(explain(res.error as ApiError, "That didn't work. You can add a passkey later on your account page.")); return; }
    location.assign(target);
  }));
  $("skip-passkey")?.addEventListener("click", () => { try { localStorage.setItem(SKIP_PASSKEY, "1"); } catch {} location.assign(target); });
}

// ---------- operator step-up ----------
/**
 * The operator step-up page renders a link to the step-up sign-in page. With passkeys available it becomes a button
 * that starts the passkey sign-in right here, and goes to the address the server rendered (data-next) on success.
 * The link to the full sign-in page stays as the way out, and is the whole page without a script.
 */
function operatorStepUp() {
  const link = $<HTMLAnchorElement>("stepup-link");
  if (!link || !passkeysSupported()) return;
  const target = sameOriginPath(link.dataset.next, location.origin, "/operator");
  const msg = $("stepup-msg");
  const btn = document.createElement("button");
  btn.type = "button";
  btn.id = "stepup-btn";
  btn.className = link.className;
  btn.textContent = link.textContent;
  btn.dataset.busy = link.dataset.busy || "Waiting for your passkey…";
  link.replaceWith(btn);
  show($("stepup-other"));
  const say = (text: string) => { if (!msg) return; msg.textContent = text; show(msg); msg.focus(); };
  btn.addEventListener("click", () => busy(btn, async () => {
    show(msg, false);
    const startedAt = Date.now();
    let res: PasskeySignIn;
    try {
      res = (await client.signIn.passkey({ returnWebAuthnResponse: true })) as unknown as PasskeySignIn;
    } catch {
      say(STEP_UP_NOT_STARTED);
      return;
    }
    if (res.error) {
      // Deleted on the account page, or with the account: hide it in the password manager.
      if (res.error.code === "PASSKEY_NOT_FOUND" && res.webauthn?.response.id) await forgetCredential(res.webauthn.response.id);
      say(stepUpFailure(res.error, Date.now() - startedAt));
      return;
    }
    // The new session replaces the old one in the cookie; the gate checks it on the next request.
    location.assign(target);
  }));
}

// ---------- account ----------
// The dashboard's pages are rendered on the server (src/dashboard). This script adds what needs a script: the buttons
// that change things (shipped hidden, shown here), passkeys, secrets, the live line on an agent's ID page, and the
// shared upgrades of the operator pages (copy buttons, confirmation dialogs).
const fmt = (d: string | Date) => new Date(d).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
const fmtShort = (d: string | Date) => new Date(d).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
/** Times the server wrote in UTC, in the person's own clock. */
function localTimes() {
  for (const t of document.querySelectorAll<HTMLTimeElement>("time[data-local]")) { const d = t.dateTime; if (d) t.textContent = t.dataset.local === "short" ? fmtShort(d) : fmt(d); }
}
function li(main: string, meta: string, action?: { label: string; run: () => void }) {
  const el = document.createElement("li");
  const left = document.createElement("div"); left.className = "main";
  const t = document.createElement("strong"); t.textContent = main;
  const m = document.createElement("span"); m.className = "meta"; m.textContent = meta;
  left.append(t, m); el.append(left);
  const acts = document.createElement("div"); acts.className = "acts"; el.append(acts);
  if (action) {
    const b = document.createElement("button");
    b.className = "ob quiet sm"; b.type = "button"; b.textContent = action.label;
    b.addEventListener("click", action.run);
    acts.append(b);
  }
  return el;
}

const RESULT_KEY = "stem_result";
/** After a change: remember what to say, and reload, so the page shows the new state. The message appears after the reload. */
function done(message: string) {
  try { sessionStorage.setItem(RESULT_KEY, message); } catch {}
  location.reload();
}
function showResult() {
  let msg: string | null = null;
  try { msg = sessionStorage.getItem(RESULT_KEY); sessionStorage.removeItem(RESULT_KEY); } catch {}
  const el = $("result");
  if (!msg || !el) return;
  el.textContent = msg;
  show(el);
  announce(msg);
}

function account() {
  operator();
  // The tab bar on narrow screens scrolls sideways: bring the current area into view.
  const here = document.querySelector<HTMLElement>(".op-nav [aria-current=page]");
  const bar = here?.closest("ul");
  if (here && bar && bar.scrollWidth > bar.clientWidth) bar.scrollLeft = here.offsetLeft - (bar.clientWidth - here.offsetWidth) / 2;
  localTimes();
  for (const el of document.querySelectorAll<HTMLElement>("[data-act], [data-js]")) el.hidden = false;
  showResult();

  const nameInput = $<HTMLInputElement>("name");
  $<HTMLFormElement>("profile-form")?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const btn = (ev.currentTarget as HTMLFormElement).querySelector<HTMLButtonElement>("button");
    void busy(btn, async () => {
      fail(null);
      const name = (nameInput?.value || "").trim().slice(0, 80);
      if (!name) { fail("Tell us a name, even a short one.", nameInput); return; }
      const res = await client.updateUser({ name });
      if (res.error) { fail(explain(res.error as ApiError)); return; }
      show($("profile-saved")); announce("Saved."); setTimeout(() => show($("profile-saved"), false), 2000);
    });
  });

  const addBtn = $<HTMLButtonElement>("add-passkey");
  if (!passkeysSupported() && addBtn) { addBtn.disabled = true; addBtn.title = "This browser doesn't support passkeys."; }
  addBtn?.addEventListener("click", () => busy(addBtn, async () => {
    fail(null); show($("confirm-needed"), false);
    const res = await client.passkey.addPasskey();
    if (askToConfirm(res?.error as ApiError)) return;
    if (res?.error) { if (!/cancel|abort|NotAllowed/i.test(res.error.message || "")) fail(explain(res.error as ApiError)); return; }
    done("Passkey added.");
  }));

  // The row buttons: each carries what it acts on in data-* attributes.
  const acts: Record<string, (el: HTMLButtonElement) => Promise<void>> = {
    "rename-passkey": async (el) => {
      const before = el.dataset.name || "";
      const name = prompt("What should this passkey be called?", before)?.trim();
      if (name === undefined || name === before) return;
      if (!name) { fail("Give the passkey a name, even a short one."); return; }
      const r = await client.passkey.updatePasskey({ id: el.dataset.id || "", name });
      if (r.error) { fail(explain(r.error as ApiError)); return; }
      done("Passkey renamed.");
    },
    "remove-passkey": async (el) => {
      if (!confirm(`Remove "${el.dataset.name || "this passkey"}"? You can still sign in with a code by email.`)) return;
      const r = await client.passkey.deletePasskey({ id: el.dataset.id || "" });
      if (r.error) { fail(explain(r.error as ApiError)); return; }
      if (el.dataset.credential) await forgetCredential(el.dataset.credential);
      done("Passkey removed.");
    },
    "end-session": async (el) => {
      const r = await client.$fetch("/stem/sessions/end", { method: "POST", body: { id: el.dataset.id || "" } });
      if (r.error) fail(explain(r.error as ApiError)); else done("Signed out of that device.");
    },
    "make-primary": async (el) => {
      const r = await client.$fetch("/stem/teams/primary", { method: "POST", body: { organization_id: el.dataset.id } });
      if (r.error) fail(explain(r.error as ApiError)); else done("Primary team changed.");
    },
    "remove-app": async (el) => {
      if (!confirm(`Remove ${el.dataset.name || "this app"}'s access? It can't use your account anymore until you sign in to it again.`)) return;
      const r = await client.$fetch("/stem/apps/remove", { method: "POST", body: { client_id: el.dataset.id } });
      if (r.error) fail(explain(r.error as ApiError)); else done("Access removed.");
    },
  };
  document.addEventListener("click", (ev) => {
    const el = (ev.target as Element | null)?.closest<HTMLButtonElement>("button[data-act]");
    const run = el && acts[el.dataset.act || ""];
    if (el && run) { fail(null); void busy(el, () => run(el)); }
  });

  $("revoke-others")?.addEventListener("click", async () => {
    const r = await client.revokeOtherSessions();
    if (r.error) fail(explain(r.error as ApiError)); else done("Signed out everywhere else.");
  });
  $("sign-out")?.addEventListener("click", async () => { await client.signOut(); location.assign("/"); });
  $("delete-account")?.addEventListener("click", async () => {
    if (!confirm("Delete your stem account for good? You'll be signed out of every app that uses stem.")) return;
    const pks = await client.passkey.listUserPasskeys();
    const r = await client.deleteUser({});
    if (r.error) { fail(explain(r.error as ApiError)); return; }
    for (const pk of (pks.data || []) as { credentialID?: string }[]) if (pk.credentialID) await forgetCredential(pk.credentialID);
    location.assign("/");
  });

  void secrets(mandateHelpers);
  agents(mandateHelpers);
}

// ---------- consent ----------
function consent() {
  const answer = (accept: boolean, btn: HTMLButtonElement | null) => busy(btn, async () => {
    fail(null);
    const res = await client.oauth2.consent({ accept });
    if (res.error) { fail(explain(res.error as ApiError)); return; }
    const d = res.data as { redirect?: boolean; url?: string; redirect_uri?: string } | null;
    const url = d?.url || d?.redirect_uri;
    if (url) location.assign(url);
  });
  const allow = $<HTMLButtonElement>("allow"), deny = $<HTMLButtonElement>("deny");
  allow?.addEventListener("click", () => answer(true, allow));
  deny?.addEventListener("click", () => answer(false, deny));
}

// ---------- invitation ----------
async function invite() {
  const id = document.body.dataset.invite || "";
  const invited = (document.body.dataset.email || "").toLowerCase();
  const s = await client.getSession();
  if (!s.data) return;
  const hint = $("invite-hint");
  if (s.data.user.email.toLowerCase() !== invited) {
    if (hint) hint.textContent = `You're signed in as ${s.data.user.email}, but this invitation is for ${invited}. Sign out and sign in with that address to accept it.`;
    const link = $<HTMLAnchorElement>("invite-sign-in");
    if (link) {
      link.textContent = "Sign out and switch";
      link.addEventListener("click", async (e) => { e.preventDefault(); await client.signOut(); location.assign(link.href); });
    }
    return;
  }
  if (hint) hint.textContent = `You're signed in as ${s.data.user.email}.`;
  show($("invite-sign-in"), false);
  const accept = $<HTMLButtonElement>("accept"), decline = $<HTMLButtonElement>("decline");
  show(accept); show(decline);
  accept?.addEventListener("click", () => busy(accept, async () => {
    fail(null);
    const r = await client.organization.acceptInvitation({ invitationId: id });
    if (r.error) { fail(explain(r.error as ApiError)); return; }
    location.assign(`/invite/${encodeURIComponent(id)}/continue`);
  }));
  decline?.addEventListener("click", () => busy(decline, async () => {
    const r = await client.organization.rejectInvitation({ invitationId: id });
    if (r.error) { fail(explain(r.error as ApiError)); return; }
    location.assign("/account");
  }));
}

// ---------- landing ----------
async function landing() {
  const s = await client.getSession();
  const inside = !!s.data;
  document.querySelectorAll<HTMLElement>("[data-when]").forEach((el) => { el.hidden = (el.dataset.when === "in") !== inside; });
}

const mandateHelpers = { $fetch: client.$fetch as never, $, fail, busy, li, fmt };
const pages: Record<string, () => unknown> = { "sign-in": signIn, account, operator: () => { operator(); operatorStepUp(); }, recover: () => { localTimes(); operator(); }, consent, invite, landing, mandate: () => approveMandate(mandateHelpers) };
pages[document.body.dataset.page || ""]?.();
