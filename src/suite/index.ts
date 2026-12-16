// SPDX-License-Identifier: MIT
// The suite: what people who operate this deployment or run a team use on top of the identity provider. The operator
// dashboard's pages, shared secrets, feature flags per app, and the Teams and Secrets areas of the account dashboard.
//
// This file is the only one stem's own code may import from this folder, and only src/index.ts does. Everything the
// suite adds to the sign-in service goes through the extension below (src/extensions.ts). The suite may import from
// stem; stem never imports from the suite. test/boundary.test.ts fails when that changes.
import type { Extension } from "../extensions";
import { cleanupSecrets, exportSecrets, hasOpenSecrets, sharedSecrets } from "./secrets/plugin";
import { parseKek, secretsEnabled } from "./secrets/crypto";
import { flagsOf } from "./flags";
import { operatorRoutes } from "./operator/routes";
import { accountAreas } from "./account";

const set = (v?: string) => !!(v && v.trim());

export const suite: Extension = {
  plugins: (env, send) => [sharedSecrets(env, send)],
  exportData: (env, userId) => exportSecrets(env, userId),
  // An unconfirmed account that still waits for a shared secret is kept.
  keepAccount: (env, userId) => hasOpenSecrets(env, userId),
  // With shared secrets off there is nothing to clean up, and the answer is empty.
  cleanup: async (env) => (await cleanupSecrets(env)) as Record<string, number>,
  checkEnv(env) {
    const warnings: { name: string; rule: string }[] = [];
    if (set(env.SECRETS_KEK) && !parseKek(env.SECRETS_KEK)) warnings.push({ name: "SECRETS_KEK", rule: "must be 32 random bytes, base64" });
    if (set(env.SECRETS_KEK_PREVIOUS) && !parseKek(env.SECRETS_KEK_PREVIOUS)) warnings.push({ name: "SECRETS_KEK_PREVIOUS", rule: "must be 32 random bytes, base64" });
    else if (set(env.SECRETS_KEK_PREVIOUS) && !set(env.SECRETS_KEK)) warnings.push({ name: "SECRETS_KEK_PREVIOUS", rule: "is set without SECRETS_KEK, so shared secrets are off" });
    return warnings;
  },
  features: (env) => ({ secrets: secretsEnabled(env) }),
  // The operator dashboard: behind its own gate (./operator/gate.ts), 404 unless OPERATORS is set.
  routes: (app) => void app.route("/operator", operatorRoutes()),
  accountRoutes: accountAreas,
  flags: (env, app) => flagsOf(env, app),
};
