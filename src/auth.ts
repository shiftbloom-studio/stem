// SPDX-License-Identifier: MIT
// The Better Auth instance behind stem. One instance per isolate and environment.
import { betterAuth } from "better-auth";
import { usageEvents } from "./analytics";
import { createAuthMiddleware, APIError, getSessionFromCtx } from "better-auth/api";
import { emailLimits, CODE_LIFETIME_MS } from "./limits";
import { accountTools } from "./account";
import { emailOTP, organization, jwt, captcha } from "better-auth/plugins";
import { passkey } from "@better-auth/passkey";
import { oauthProvider } from "@better-auth/oauth-provider";
import type { Env } from "./env";
import { accessControl } from "./roles";
import { sendMail, codeMail, inviteMail } from "./email";
import { teamClaims, type ClaimsAdapter } from "./claims";
import { timingSafeEqual, cleanName, NAME_MAX } from "./util";
import { authStrength, strengthClaims } from "./strength";
import { exportMandates, mandates, mandatesEnabled, stopMandatesOf } from "./mandates/plugin";
import { mandateExtension } from "./mandates/device-grant";
import { coarseSessions, isSealedApp, pairwiseSecret, sealedTokens } from "./sealed";
import { passkeyNotice } from "./passkey-notice";
import { extensionExport, extensionPlugins } from "./extensions";
import { operatorActions, audit } from "./operator/audit";
import { passkeyRule } from "./operator/passkeys";
import { exportResets } from "./recovery/reset";
import { adminApp, adminAudience } from "./operator/operators";
import { jwksOptions } from "./signing";
import { passkeyAlgorithms, passkeyAlgs } from "./passkey-algs";
import { nameNewPasskey, passkeyNames } from "./passkey-name";
import { AGENT_ALGS } from "./mandates/device-grant";

/** Scopes clients may ask for. `orgs` adds the user's organizations in the client's app to the access token. */
export const SCOPES: string[] = ["openid", "profile", "email", "offline_access", "orgs"];
export const DIRECTORY_SCOPE = "directory";
export const ACCESS_TOKEN_TTL = 600;

export const resourceList = (env: Env) =>
  (env.RESOURCES || "").split(",").map((r) => r.trim()).filter(Boolean);
/** Audience of client-credentials tokens for the directory API. */
export const directoryAudience = (env: Env) => `${env.STEM_URL}/api/v1`;

let pending: Promise<unknown> | null = null;
function background(ctx: { waitUntil?: (p: Promise<unknown>) => void } | undefined, p: Promise<unknown>) {
  const safe = p.catch((e) => console.error("[mail] send failed", e));
  if (ctx?.waitUntil) ctx.waitUntil(safe);
  else pending = safe;
}
/** Tests await queued mail through this. */
export const flushMail = () => pending;

/** Only waitUntil is used, so tests can pass a stub. */
export type Exec = { waitUntil(p: Promise<unknown>): void };

/**
 * Discovery as it is for stem. Apps prove themselves with their client secret: Better Auth's private_key_jwt knows
 * classical signatures only and can't be narrowed, so stem refuses client assertions (the before hook below) and doesn't
 * list the method or its algorithms.
 */
export async function ownMetadata(res: Response): Promise<Response> {
  if (!res.ok) return res;
  const meta = (await res.json()) as Record<string, unknown>;
  for (const k of Object.keys(meta)) {
    if (k.endsWith("_auth_signing_alg_values_supported")) delete meta[k];
    else if (k.endsWith("_auth_methods_supported") && Array.isArray(meta[k])) meta[k] = meta[k].filter((m) => m !== "private_key_jwt");
  }
  const headers = new Headers(res.headers);
  headers.delete("content-length");
  return new Response(JSON.stringify(meta), { status: res.status, headers });
}

/** Header the operator API sets on its own server-side calls. External requests can't know the token. */
export const OPERATOR_HEADER = "x-stem-operator";
const isOperator = (env: Env, headers?: Headers | null) => {
  const v = headers?.get(OPERATOR_HEADER);
  return !!(v && env.OPERATOR_TOKEN && env.OPERATOR_TOKEN.length >= 32 && timingSafeEqual(v, env.OPERATOR_TOKEN));
};

/** Admin endpoints that get the synthetic operator session when a server-side call carries the operator token. */
export const OPERATOR_ADMIN_PATHS = ["/admin/oauth2/create-client", "/admin/oauth2/update-client", "/oauth2/client/rotate-secret"];
/** Of those, the ones audited here. create-client is audited by the operator API, which knows the app. */
const OPERATOR_AUDITED: Record<string, string> = { "/admin/oauth2/update-client": "client.update", "/oauth2/client/rotate-secret": "client.rotate_secret" };

/** Better Auth endpoints that stem has no use for: passwords, email changes and social sign-in. */
export const UNUSED_PATHS = [
  // The account page lists and ends sessions through /stem/sessions, by id (src/account.ts).
  "/list-sessions",
  "/revoke-session",
  "/sign-up/email",
  "/sign-in/email",
  "/sign-in/social",
  "/link-social",
  "/request-password-reset",
  "/reset-password",
  "/change-password",
  "/verify-password",
  "/send-verification-email",
  "/change-email",
  "/email-otp/request-password-reset",
  "/forget-password/email-otp",
  "/email-otp/reset-password",
  "/email-otp/request-email-change",
  "/email-otp/change-email",
];
/** Where a person's own profile fields arrive: the account page, and a first sign-in with an email code. */
const PROFILE_PATHS = new Set(["/update-user", "/sign-in/email-otp"]);
/** Codes stem sends: sign-in, and confirming an address. Password-reset codes have nothing to reset. */
const OTP_TYPES = new Set(["sign-in", "email-verification"]);

/** Organization endpoints people may call themselves. Everything else about an organization
 * (name, slug, metadata, members, deletion) belongs to its app and goes through the directory API. */
export const USER_ORG_PATHS = new Set([
  "/organization/list",
  "/organization/get-invitation",
  "/organization/list-user-invitations",
  "/organization/accept-invitation",
  "/organization/reject-invitation",
]);

/** `orgs`, plus `primary_org` when the person's primary team is one the app sees. */
const teamsClaim = (t: { orgs: Record<string, string>; primary: string | null }) => (t.primary ? { orgs: t.orgs, primary_org: t.primary } : { orgs: t.orgs });

/**
 * `opts.dashboard` is set only by the operator dashboard's own code (src/suite/operator/routes.ts): its pages write a more
 * specific audit row themselves, so the automatic one for client changes stays out. It is an argument of this
 * function, not something a request can carry, so a caller with the operator token can't use it to skip the audit.
 */
export function createAuth(env: Env, exec?: Exec, opts: { dashboard?: boolean } = {}) {
  const dashboard = opts.dashboard === true;
  const url = new URL(env.STEM_URL);
  const { ac, roles } = accessControl(env.ORG_ROLES);
  const turnstile = env.TURNSTILE_SITE_KEY && env.TURNSTILE_SECRET;

  // Filled in once the instance exists; the claim callbacks only run on requests, after that.
  let adapter: () => Promise<ClaimsAdapter> = () => Promise.reject(new Error("auth not ready"));
  const auth = betterAuth({
    appName: "stem",
    baseURL: env.STEM_URL,
    basePath: "/api/auth",
    secret: env.BETTER_AUTH_SECRET,
    database: env.DB,
    trustedOrigins: [url.origin],
    // The session-to-JWT shortcut isn't needed: apps get tokens through OpenID Connect only.
    // The rest are password, email-change and social endpoints stem doesn't use. Some of them would
    // email codes without the bot check and the per-address limits, so they're switched off outright.
    disabledPaths: ["/token", ...UNUSED_PATHS],
    // Passwordless: email codes and passkeys only. No password to phish, reuse or reset.
    emailAndPassword: { enabled: false },
    emailVerification: { autoSignInAfterVerification: true },
    user: {
      // Before the rows go (they cascade), every active mandate of the person is stopped in its object.
      deleteUser: { enabled: true, beforeDelete: (user) => stopMandatesOf(env, user.id) },
      changeEmail: { enabled: false },
    },
    session: {
      expiresIn: 60 * 60 * 24 * 30,
      updateAge: 60 * 60 * 24,
      freshAge: 60 * 15,
    },
    rateLimit: {
      enabled: true,
      storage: "database",
      window: 60,
      max: 60,
      customRules: {
        "/email-otp/send-verification-otp": { window: 600, max: 5 },
        "/sign-in/email-otp": { window: 300, max: 10 },
        "/email-otp/verify-email": { window: 300, max: 10 },
        "/passkey/*": { window: 60, max: 20 },
        "/oauth2/token": { window: 60, max: 60 },
      },
    },
    advanced: {
      // Always check Origin on cookie requests. Better Auth skips it when NODE_ENV or TEST say "test",
      // and on Workers those can come from a stray variable; tests should see what production does.
      disableOriginCheck: false,
      disableCSRFCheck: false,
      useSecureCookies: url.protocol === "https:",
      cookiePrefix: "stem",
      // Host-only cookies on the stem origin. Apps never see them: they get tokens through OpenID Connect.
      crossSubDomainCookies: { enabled: false },
      defaultCookieAttributes: { sameSite: "lax", httpOnly: true, secure: url.protocol === "https:", path: "/" },
      ipAddress: { ipAddressHeaders: ["cf-connecting-ip"] },
      database: { generateId: () => crypto.randomUUID() },
    },
    hooks: {
      // Client changes the operator API makes (the synthetic session below) are audited once they went through.
      after: createAuthMiddleware(async (ctx) => {
        const action = OPERATOR_AUDITED[ctx.path];
        if (!action || dashboard || !isOperator(env, ctx.headers) || ctx.context.returned instanceof Error) return;
        const id = String((ctx.body as { client_id?: unknown } | undefined)?.client_id ?? "-");
        const update = (ctx.body as { update?: Record<string, unknown> } | undefined)?.update;
        await audit({ env, req: { header: (n) => ctx.headers?.get(n) ?? undefined } }, { actor: "token", action, targetType: "client", targetId: id, summary: action === "client.update" ? "Updated client" : "Rotated client secret", detail: update ? { fields: Object.keys(update) } : undefined });
      }),
      // The operator API registers clients through Better Auth's admin endpoint, which wants a session.
      // It gets a synthetic operator session, only for server-side calls that carry the operator token.
      before: createAuthMiddleware(async (ctx) => {
        if (ctx.path.startsWith("/organization/") && !USER_ORG_PATHS.has(ctx.path)) throw new APIError("NOT_FOUND");
        if ((ctx.body as { client_assertion?: unknown } | undefined)?.client_assertion !== undefined) throw new APIError("BAD_REQUEST", { error: "invalid_client", error_description: "client assertions are not accepted, send the client secret" });
        if (ctx.path === "/email-otp/send-verification-otp" && !OTP_TYPES.has(String(ctx.body?.type))) throw new APIError("BAD_REQUEST", { code: "INVALID_OTP_TYPE", message: "Invalid code type." });
        // What a person can set about themselves is a display name: printable and at most NAME_MAX characters, here
        // and when a first sign-in brings one. stem has no profile pictures, so none is taken.
        if (PROFILE_PATHS.has(ctx.path)) {
          const body = ctx.body as { name?: unknown; image?: unknown } | undefined;
          if (body && body.image !== undefined && body.image !== null) throw new APIError("BAD_REQUEST", { code: "INVALID_PROFILE", message: "Profile pictures aren't available here." });
          if (body && body.name !== undefined) {
            const name = cleanName(body.name);
            if (name === null || (ctx.path === "/update-user" && !name)) throw new APIError("BAD_REQUEST", { code: "INVALID_NAME", message: `Use a name of 1 to ${NAME_MAX} characters, without line breaks or control characters.` });
            return { context: { body: { ...body, name } } };
          }
          return;
        }
        // Password managers show a passkey under its WebAuthn user.name. Make that the email address, so
        // the passkey reads "you@example.com" there. Its label on the account page is another one
        // (src/passkey-name.ts).
        if (ctx.path === "/passkey/generate-register-options") {
          const s = await getSessionFromCtx(ctx);
          if (s?.user.email) return { context: { query: { ...(ctx.query || {}), name: s.user.email } } };
          return;
        }
        if (!OPERATOR_ADMIN_PATHS.includes(ctx.path) || !isOperator(env, ctx.headers)) return;
        const now = new Date();
        ctx.context.session = {
          session: { id: "operator", token: "operator", userId: "operator", expiresAt: new Date(now.getTime() + 60_000), createdAt: now, updatedAt: now },
          user: { id: "operator", email: "operator@stem.invalid", name: "stem operator", emailVerified: true, createdAt: now, updatedAt: now },
        } as never;
      }),
    },
    plugins: [
      ...(turnstile
        ? [captcha({ provider: "cloudflare-turnstile", secretKey: env.TURNSTILE_SECRET!, endpoints: ["/email-otp/send-verification-otp"], allowedHostnames: [url.hostname] })]
        : []),
      emailLimits(),
      accountTools(async (user) => ({ ...(await extensionExport(env, user.id)), ...(await exportMandates(env, user.id)), ...(await exportResets(env, user.id)), operator_actions: await operatorActions(env, user.id) })),
      authStrength(),
      passkeyRule(env),
      passkeyAlgorithms(env),
      passkeyNames(),
      mandates(env),
      coarseSessions(env),
      sealedTokens(env),
      usageEvents(env, exec),
      passkeyNotice(env, (mail) => background(exec, sendMail(env, mail))),
      // What the suite runs inside this instance (src/extensions.ts): shared secrets.
      ...extensionPlugins(env, (mail) => background(exec, sendMail(env, mail))),
      emailOTP({
        otpLength: 6,
        expiresIn: CODE_LIFETIME_MS / 1000,
        allowedAttempts: 5,
        storeOTP: "hashed",
        sendVerificationOnSignUp: false,
        async sendVerificationOTP({ email, otp, type }) {
          background(exec, sendMail(env, codeMail(email, otp, type)));
        },
      }),
      passkey({
        rpID: url.hostname,
        rpName: "stem",
        origin: url.origin,
        // A passkey is the only factor, so it must prove the person (PIN or biometric), not just possession.
        authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
        // ML-DSA first, P-256 as well until PQ_PASSKEYS_ONLY is on (src/passkey-algs.ts).
        registration: { supportedAlgorithmIDs: passkeyAlgs(env), afterVerification: nameNewPasskey },
      }),
      organization({
        ac,
        roles,
        creatorRole: "owner",
        // Organizations belong to an app and are created through the operator API.
        allowUserToCreateOrganization: false,
        invitationExpiresIn: 60 * 60 * 24 * 7,
        cancelPendingInvitationsOnReInvite: true,
        requireEmailVerificationOnInvitation: true,
        schema: {
          // No app means a stem-wide team (src/claims.ts): every app but sealed ones sees it.
          organization: { additionalFields: { app: { type: "string", required: false, input: false } } },
          // The person's primary team; at most one per person (unique index in migration 0005).
          member: { additionalFields: { isPrimary: { type: "boolean", required: false, input: false } } },
          invitation: { additionalFields: { redirectTo: { type: "string", required: false, input: false } } },
        },
        async sendInvitationEmail({ id, email, organization: org, inviter }) {
          const link = `${url.origin}/invite/${encodeURIComponent(id)}`;
          background(exec, sendMail(env, inviteMail(email, org.name, inviter?.user?.name || null, link)));
        },
      }),
      jwt({
        // Signing algorithm from SIGNING_ALG (src/signing.ts); new key every 90 days, old keys stay in the JWKS 30 days more.
        jwks: jwksOptions(env),
        jwt: { issuer: url.origin, expirationTime: "10m" },
        disableSettingJwtHeader: true,
      }),
      oauthProvider({
        loginPage: "/sign-in",
        consentPage: "/consent",
        scopes: [...SCOPES, DIRECTORY_SCOPE],
        clientRegistrationDefaultScopes: [...SCOPES],
        resources: [...resourceList(env), directoryAudience(env), ...(adminApp(env) ? [adminAudience(env)] : [])],
        resourceSeedScope: "process",
        accessTokenExpiresIn: ACCESS_TOKEN_TTL,
        m2mAccessTokenExpiresIn: 300,
        refreshTokenExpiresIn: 60 * 60 * 24 * 30,
        // Two tabs of an app may refresh with the same token at once: inside this window the second
        // request gets the same new pair instead of revoking the whole token family.
        refreshTokenReuseInterval: 60,
        storeClientSecret: "hashed",
        allowDynamicClientRegistration: false,
        dpop: { signingAlgorithms: [...AGENT_ALGS] },
        // Pairwise ids for sealed apps (src/sealed.ts). Only clients registered with subject_type "pairwise" use it.
        pairwiseSecret: pairwiseSecret(env),
        // Only the operator registers clients; signed-in users can't.
        clientPrivileges: ({ headers }) => isOperator(env, headers),
        clientReference: () => "operator",
        // How the person signed in (passkey or email code) and when, on every token issued for a session.
        // Apps that don't read these claims see no change. See "Sign-in strength" in docs/integration.md.
        extensions: [
          {
            claims: {
              accessToken: async ({ user, sessionId }) => (user ? { ...(await strengthClaims((await adapter()) as never, sessionId)) } : {}),
              idToken: async ({ sessionId }) => ({ ...(await strengthClaims((await adapter()) as never, sessionId)) }),
            },
          },
          // Agents ask for a mandate the person wrote over the device authorization grant (src/mandates/device-grant.ts).
          ...(mandatesEnabled(env) ? [mandateExtension(env)] : []),
        ],
        async customAccessTokenClaims({ user, scopes, metadata }) {
          if (!user) return {};
          const claims: Record<string, unknown> = {};
          const sealed = isSealedApp(env, metadata?.app);
          // Sealed apps can't be granted the email scope; this is the second lock on the same door.
          if (scopes.includes("email") && !sealed) Object.assign(claims, { email: user.email, email_verified: user.emailVerified });
          if (scopes.includes("profile") && user.name) claims.name = user.name;
          const app = typeof metadata?.app === "string" ? metadata.app : null;
          if (app && scopes.includes("orgs")) Object.assign(claims, teamsClaim(await teamClaims(await adapter(), user.id, app, !sealed)));
          return claims;
        },
        async customIdTokenClaims({ user, scopes, metadata }) {
          const app = typeof metadata?.app === "string" ? metadata.app : null;
          if (!app || !scopes.includes("orgs")) return {};
          return teamsClaim(await teamClaims(await adapter(), user.id, app, !isSealedApp(env, app)));
        },
      }),
    ],
  });
  adapter = async () => (await auth.$context).adapter as unknown as ClaimsAdapter;
  return auth;
}

export type Auth = ReturnType<typeof createAuth>;
