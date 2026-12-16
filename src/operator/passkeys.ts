// SPDX-License-Identifier: MIT
// Operators change their passkeys from a passkey sign-in. The dashboard opens only for a passkey (src/suite/operator/gate.ts), so the
// passkeys of an operator account are added and removed only by someone who holds one of them. Deleting the account
// removes its passkeys with it, so it follows the same rule. The first passkey is the exception: an account without
// one adds it after the email code, like every account.
// If every passkey of an operator is lost, delete the account's rows in the "passkey" table (wrangler d1 execute);
// the next sign-in with an email code can then add a new one.
import type { BetterAuthPlugin } from "better-auth";
import { createAuthMiddleware, APIError, getSessionFromCtx } from "better-auth/api";
import type { Env } from "../env";
import { isOperatorUser } from "./operators";
import { strengthClaims } from "../strength";

/** The answer's code when an operator tries to change passkeys from an email-code session. The page shows the message. */
export const PASSKEY_SIGN_IN_NEEDED = "PASSKEY_SIGN_IN_NEEDED";
const DELETE_ACCOUNT = "/delete-user";
const CHANGES = new Set(["/passkey/generate-register-options", "/passkey/verify-registration", "/passkey/delete-passkey", DELETE_ACCOUNT]);

export const operatorPasskeys = (env: Env) =>
  ({
    id: "stem-operator-passkeys",
    hooks: {
      before: [
        {
          matcher: (ctx) => CHANGES.has(ctx.path || ""),
          handler: createAuthMiddleware(async (ctx) => {
            const s = await getSessionFromCtx(ctx);
            // Signed-out requests are refused by the endpoint itself.
            if (!s || !isOperatorUser(env, s.user)) return;
            const db = ctx.context.adapter;
            const has = await db.findOne<{ id: string }>({ model: "passkey", where: [{ field: "userId", value: s.user.id }] });
            if (!has) return;
            const claims = await strengthClaims(db as never, s.session.id);
            if (claims.auth_method !== "passkey")
              throw new APIError("FORBIDDEN", { code: PASSKEY_SIGN_IN_NEEDED, message: ctx.path === DELETE_ACCOUNT ? "Sign in with one of your passkeys to delete this account." : "Sign in with one of your passkeys to add or remove a passkey." });
          }),
        },
      ],
    },
  }) satisfies BetterAuthPlugin;
