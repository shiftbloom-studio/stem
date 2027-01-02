// SPDX-License-Identifier: MIT

import type { PostHogEnv } from "./posthog";

/** POSTHOG_KEY (secret) and POSTHOG_HOST: anonymous usage counts and error tracking, see src/analytics.ts. */
export interface Env extends PostHogEnv {
  DB: D1Database;
  ASSETS: Fetcher;
  /** Cloudflare Email Sending. Without it, codes are only logged on localhost and sending fails elsewhere. */
  EMAIL?: SendEmail;
  /** Per IP and minute: sign-in attempts (codes, passkeys). */
  AUTH_RL?: RateLimit;
  /** Per IP and minute: directory and operator API calls. */
  API_RL?: RateLimit;

  /** Public origin of this deployment, e.g. https://stem.example.com. Also the OpenID Connect issuer. */
  STEM_URL: string;
  /** 32+ random bytes. Signs sessions and encrypts the JWKS private keys. */
  BETTER_AUTH_SECRET: string;
  /** Bearer token for the operator API (create apps, clients and organizations). Unset disables it. */
  OPERATOR_TOKEN?: string;
  /** Sender for sign-in codes and invitations, e.g. "stem <login@example.com>". */
  EMAIL_FROM?: string;
  /** Turnstile for the "send me a code" step. Both must be set to enable it. */
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET?: string;
  /** Extra organization roles besides owner, admin and member, comma separated (e.g. "dispatcher,pilot"). */
  ORG_ROLES?: string;
  /** Protected APIs that get signed JWT access tokens, comma separated absolute URIs. */
  RESOURCES?: string;
  /** Operator details for the imprint and privacy policy, as JSON. Legal pages are hidden when unset. */
  LEGAL?: string;
  /** Mandates (docs/mandates.md): one Durable Object per root mandate. Without it, mandates are off. */
  MANDATE?: DurableObjectNamespace<import("./mandates/object").Mandate>;
  /** Apps that take mandates and their actions, as JSON. See docs/mandates.md. Unset means mandates are off. */
  MANDATE_APPS?: string;
  /** Origins of app pages that may fetch passes for signed-in people, comma separated (e.g. "https://convert.example.com"). */
  PASS_ORIGINS?: string;
  /** Passes per account and UTC day, 1 to 1000. Unset or 0 means passes are off: they are blind RSA signatures, which are
   * not post-quantum (docs/passes.md). */
  PASSES_PER_DAY?: string;
  /** Sealed apps (docs/sealed-apps.md): app ids, comma separated (e.g. "drop,leaf,convert"). Unset means off. */
  SEALED_APPS?: string;
  /** 32+ random characters. Derives each sealed app's own `sub` for a person. Never change or remove it once
   * a sealed app has users: their ids would change. Without it, sealed apps are off. */
  PAIRWISE_SECRET?: string;
  /** "true" emails people when a passkey is added to their account (src/passkey-notice.ts). Off by default. */
  NOTIFY_NEW_PASSKEY?: string;
  /** "true" takes ML-DSA passkeys only: P-256 ones can't be added, sign in or confirm anything any more
   * (src/passkey-algs.ts). First make sure every operator has an ML-DSA passkey that signed in. Off by default. */
  PQ_PASSKEYS_ONLY?: string;
  /** Shared secrets (docs/shared-secrets.md): 32 random bytes, base64. Encrypts the data key of every shared
   * secret. Unset turns shared secrets off. Losing it makes every stored secret unreadable. */
  SECRETS_KEK?: string;
  /** The previous SECRETS_KEK while rotating. Secrets still wrapped with it are rewrapped on their next reveal. */
  SECRETS_KEK_PREVIOUS?: string;
  /** Token signature algorithm: empty or "ML-DSA-65", or "ML-DSA-87". A comma list ("ML-DSA-65,ML-DSA-87") signs with the
   * first and publishes the others in the JWKS too. Needs the webcrypto_modern_algorithms flag. See src/signing.ts. */
  SIGNING_ALG?: string;
  /** "true" logs sign-in codes to the console instead of sending them. Only honored when STEM_URL is localhost. */
  DEV_LOG_EMAIL?: string;
  /** Operator dashboard (/operator): email addresses, comma separated, of the people who may open it. Unset means off (404). */
  OPERATORS?: string;
  /** Admin gateway (docs/admin-gateway.md): the app id of the one Worker that may act for signed-in operators through
   * the AdminGateway entrypoint (e.g. "canopy"). Needs OPERATORS. Unset means off. */
  ADMIN_APP?: string;
}
