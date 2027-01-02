// SPDX-License-Identifier: MIT
import type { Env } from "../env";
import { parseLegal } from "../util";
import { mandatesEnabled } from "../mandates/plugin";
import { extensionFeatures } from "../extensions";
import { recoveryOn } from "../recovery/reset";
import type { Ui } from "../ui/pages";

/** What every page needs to know about the deployment: legal pages, Turnstile, and which optional areas exist. */
export const uiOf = (env: Env): Ui => ({
  legal: !!parseLegal(env.LEGAL),
  contact: parseLegal(env.LEGAL)?.email ?? null,
  turnstileSiteKey: env.TURNSTILE_SITE_KEY && env.TURNSTILE_SECRET ? env.TURNSTILE_SITE_KEY : null,
  origin: new URL(env.STEM_URL).origin,
  mandates: mandatesEnabled(env),
  secrets: extensionFeatures(env).secrets,
  recovery: recoveryOn(env),
});
